import base64
import hashlib
import json

import httpx
import pytest

from sade_code_worker.analysis.sensitive.validation import validate_bundle
from sade_code_worker.github_source_reader import GitHubSourceReader
from sade_code_worker.node_dependency_sources import _static_exports, collect
from sade_code_worker.scan import scan_snapshot


SHA = "1" * 40
GIT = "git+https://github.com/example/routes.git#"


def blob_sha(data):
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()


def test_github_pinned_route_data_joins_the_application_without_scanning_a_second_app():
    deps = {"express": "4", "route-table": GIT + "release", "unused": "github:sample/unused#" + SHA}
    files = {
        "package.json": json.dumps({"name": "shop", "main": "index.js", "dependencies": deps}),
        "package-lock.json": json.dumps({"packages": {"node_modules/route-table": {"resolved": GIT + SHA}}}),
        "index.js": """import express from 'express';
import { paths } from 'route-table';
const legacy = require('route-table/raw');
const app = express();
app.get(paths.catalog, (req,res) => res.send('catalog'));
app.get(legacy.checkout, (req,res) => res.send('checkout'));
app.listen(8080);""",
    }
    contents = {
        "package.json": json.dumps({"name": "route-table", "exports": {".": "./decl.ts", "./raw": "./raw.json"}}),
        "decl.ts": "const catalog = '/products'; export const paths = {catalog} as const;",
        "raw.json": '{"checkout":"/cart"}',
    }
    mapped = {blob_sha(body.encode()): body for body in files.values()}
    fetched = []

    def app(request):
        assert request.headers["authorization"] == "Bearer app-secret"
        p = request.url.path
        if "/git/commits/" in p:
            return httpx.Response(200, json={"tree": {"sha": "2" * 40}})
        if "/git/trees/" in p:
            return httpx.Response(200, json={"tree": [{"path": name, "type": "blob", "sha": blob_sha(body.encode()),
                                                       "size": len(body)} for name, body in files.items()]})
        body = mapped[p.rsplit("/", 1)[1]]
        return httpx.Response(200, json={"encoding": "base64", "content": base64.b64encode(body.encode()).decode()})

    def library(request):
        assert "authorization" not in request.headers and "cookie" not in request.headers
        assert request.url.params["ref"] == SHA
        prefix = "/repos/example/routes/contents/"
        assert request.url.host == "api.github.com" and request.url.path.startswith(prefix)
        path = request.url.path[len(prefix):]
        fetched.append(path)
        data = contents[path].encode()
        return httpx.Response(200, json={"type": "file", "path": path, "encoding": "base64", "size": len(data),
                                         "sha": blob_sha(data), "content": base64.b64encode(data).decode()})

    reader = GitHubSourceReader("https://api.github.com", "app-secret", archive=False,
                                client=httpx.Client(transport=httpx.MockTransport(app)),
                                dependency_transport=httpx.MockTransport(library))
    snapshot = reader.read("a/shop", "a" * 40)
    assert sorted(fetched) == ["decl.ts", "package.json", "raw.json"]
    assert snapshot.files.keys() == files.keys()
    result = scan_snapshot(snapshot, "dep-scan")
    inv, doc, flow = result["code_inventory.json"], result["OpenAPI/shop.json"], result["code_flow.json"]
    validate_bundle({"inventory": inv, "flow": flow, "openapi": {"shop": doc}})
    assert {a["path"] for a in inv["apis"]} == {"/products", "/cart"}
    assert set(doc["paths"]) == {"/products", "/cart"}
    assert {(p["commit"], p["file"], p["importer"]) for p in doc["x-sade-snapshot-dependency-imports"]} == {
        (SHA, "decl.ts", "index.js"), (SHA, "raw.json", "index.js")}


@pytest.mark.parametrize("declared,locked,source", [
    (GIT + SHA, GIT + "2" * 40, "const p=require('routes')"),
    (GIT + "main", None, "const p=require('routes')"),
    (GIT + SHA, None, "import type { Routes } from 'routes'"),
    (GIT + SHA, None, "const comment='routes';"),
    (GIT + SHA, None, "function local(require) {return require('routes')}"),
    (GIT + SHA, "https://registry.npmjs.org/routes/-/routes-1.tgz", "const p=require('routes')"),
    ("1.0.0", GIT + SHA, "const p=require('routes')"),
])
def test_unproven_or_unreferenced_inputs_do_not_fetch(declared, locked, source):
    files = {"package.json": json.dumps({"dependencies": {"routes": declared}}), "app.ts": source}
    if locked:
        files["package-lock.json"] = json.dumps({"packages": {"node_modules/routes": {"resolved": locked}}})
    def never(request):
        raise AssertionError(str(request.url))
    assert not collect(files, {}, httpx.MockTransport(never))


@pytest.mark.parametrize("source", [
    "export const paths = {x:'/x'}; paths.x = '/other';",
    "export default {x: process.env.ROUTE};",
    "const app = express(); app.get('/not-started', handler);",
])
def test_dynamic_or_executable_source_is_not_a_static_route_table(source):
    with pytest.raises(ValueError):
        _static_exports("router.ts", source)
