"""Next App Router routes through the production worker and consumer contracts."""
import json

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.analysis.sensitive.validation import validate_bundle


def scan(files):
    artifacts = scan_snapshot(SourceSnapshot("example/web", "https://github.com/example/web",
                                             "a" * 40, None, files), "example")
    validate_bundle({"inventory": artifacts["code_inventory.json"], "flow": artifacts["code_flow.json"],
                     "openapi": {key[8:-5]: value for key, value in artifacts.items() if key.startswith("OpenAPI/")}})
    return artifacts


def package(name):
    return json.dumps({"name": name, "dependencies": {"next": "15.5.8", "mongoose": "8"}})


def test_pages_method_branches_keep_their_own_calls_and_source_locations():
    result = scan({
        "package.json": package("web"),
        "next.config.js": "module.exports = {pageExtensions:['api.ts']}",
        "src/pages/api/public/[[...items]]/index.api.ts": "export { default } from '../../../../handler';",
        "src/pages/api/ignored.ts": "export default function ignored() {}",
        "src/pages/home.api.ts": "export default function page() {}",
        "src/handler.ts": """import mongoose from 'mongoose';
const Item = mongoose.model('Item', new mongoose.Schema({name:String}));
export default async function handle(req, res) {
  const verb = req.method;
  if (verb === 'GET') return res.json(await Item.find({}));
  if (verb === 'POST') return res.json(await Item.create(req.body));
  return res.status(405).end();
}""",
    })
    apis = result["code_inventory.json"]["apis"]
    assert {(a["method"], a["path"]) for a in apis} == {("GET", "/api/public/{items}"), ("POST", "/api/public/{items}")}
    for api in apis:
        assert api["code"]["next_route"] == {"router": "pages", "method_resolved": True, "handler_resolved": True,
                                             "catch_all": "optional", "automatic_methods": []}
        assert api["code"]["registration_chain"][-1]["file"] == "src/handler.ts"
    assert {(e["entry_api"]["method"], e["database"]["operation"], e["evidence"][0]["line"])
            for e in result["code_flow.json"]["edges"] if e.get("entry_api") and e["kind"] == "database_access"} == {
        ("GET", "read", 5), ("POST", "write", 6)}


def test_pages_root_precedence_and_methodless_routes():
    result = scan({"package.json": package("web"),
                   "pages/api/index.js": "export {default} from 'external-package';",
                   "pages/api/guard.js": "export default (req,res)=>{if(req.method !== 'PUT') return res.status(405).end(); return res.end()}",
                   "src/pages/api/shadow.js": "export default (req,res)=>res.end();",
                   "app/api/app/route.js": "export function OPTIONS(){}"})
    apis = {(a["method"], a["path"]): a for a in result["code_inventory.json"]["apis"]}
    assert set(apis) == {("*", "/api"), ("PUT", "/api/guard"), ("OPTIONS", "/api/app")}
    assert apis["*", "/api"]["code"]["next_route"]["method_resolved"] is False
    assert apis["*", "/api"]["code"]["next_route"]["handler_resolved"] is False


@pytest.mark.parametrize("dependency_group", ["dependencies", "peerDependencies", "devDependencies", "optionalDependencies"])
def test_custom_module_route_and_named_value_reexport_through_reader(dependency_group):
    from sade_code_worker import node_sources

    files = {
        "package.json": json.dumps({"name": "web", dependency_group: {"next": "15.5.8"}}),
        "next.config.mjs": "export default { pageExtensions: ['mjs'] };",
        "app/files/route.mjs": 'export { "download" as "GET" } from "../../handlers";',
        "handlers.ts": 'function file() { return new Response("ok"); } export { file as "download" };',
        "app/_private/route.mjs": "export function POST() {}",
        "packages/widgets/package.json": json.dumps({"name": "widgets", "devDependencies": {"next": "15"}}),
        "packages/widgets/app/page.tsx": "export function POST() {}",
    }
    collected = {}
    def read(path):
        collected[path] = files[path]
        return files[path]
    node_sources.plan(list(files), None, read)
    assert "packages/widgets/app/page.tsx" not in collected
    apis = scan(collected)["code_inventory.json"]["apis"]
    assert [(a["method"], a["path"]) for a in apis] == [("GET", "/files")]
    assert apis[0]["code"]["next_route"]["handler_resolved"]
    assert apis[0]["code"]["registration_chain"][-1]["file"] == "handlers.ts"


def test_custom_module_extension_is_opt_in():
    result = scan({
        "package.json": package("web"),
        "app/module/route.mjs": "export function GET() {}",
        "app/regular/route.ts": "export function GET() {}",
    })
    assert [api["path"] for api in result["code_inventory.json"]["apis"]] == ["/regular"]


def test_app_directory_precedence_extensions_methods_and_registration():
    handler = "export function GET(){return Response.json({ok:true})}"
    result = scan({
        "one/package.json": package("one"), "one/next.config.ts": "export default {basePath:'/shop', pageExtensions:['api.ts']}",
        "one/app/route.api.ts": handler, "one/app/test/route.api.ts": "export * from '../route.api';", "one/app/(group)/items/[id]/route.api.ts": handler,
        "one/app/_private/route.api.ts": handler, "one/app/ignored/route.ts": handler,
        "one/app/%5Fpublic/route.api.ts": handler, "one/src/app/shadow/route.api.ts": handler, "one/pages/api/old.ts": handler,
        "two/package.json": package("two"), "two/src/app/files/[[...slug]]/route.js": handler,
        "two/src/app/proxy/[...path]/route.ts": "export {GET as POST} from '../../../handler';",
        "two/src/handler.ts": handler, "two/src/app/page.tsx": handler,
        "two/src/app/unknown/route.ts": "export {handler as DELETE} from 'external-sdk';",
    })
    apis = {(a["service"]["name"], a["method"], a["path"]): a for a in result["code_inventory.json"]["apis"]}
    assert set(apis) == {("one","GET","/shop"), ("one","GET","/shop/test"), ("one","GET","/shop/_public"), ("one","GET","/shop/items/{id}"), ("two","GET","/files/{slug}"),
                         ("two","POST","/proxy/{path}"), ("two","DELETE","/unknown")}
    assert apis["two","GET","/files/{slug}"]["code"]["next_route"] == {
        "automatic_methods": ["HEAD", "OPTIONS"], "handler_resolved": True, "catch_all": "optional"}
    route = apis["two","POST","/proxy/{path}"]["code"]
    assert route["next_route"]["catch_all"] == "required"
    assert [(s["kind"], s["file"]) for s in route["registration_chain"]] == [
        ("declaration", "two/src/app/proxy/[...path]/route.ts"), ("handler", "two/src/handler.ts")]
    unknown = apis["two","DELETE","/unknown"]
    assert not unknown["code"]["next_route"]["handler_resolved"]
    assert unknown["fields"]["request"]["body"]["state"] == "unresolved"
    assert unknown["code"]["access"] is None


def test_mongoose_operations_and_http_are_scoped_to_each_export():
    result = scan({
        "package.json": package("web"),
        "tsconfig.json": '{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*"]}}}',
        "src/app/items/route.ts": "export {read as GET, write as POST} from '@/handlers';",
        "src/handlers.ts": """import mongoose from 'mongoose';
const Item = mongoose.models.Item || mongoose.model('Item', new mongoose.Schema({title:String}));
export async function read(){return Response.json(await Item.findOne({}))}
export async function write(){await Item.create({title:'a'}); await fetch('https://example.org/events'); return Response.json({ok:true})}
""",
    })
    edges = [e for e in result["code_flow.json"]["edges"] if e.get("entry_api")]
    assert {(e["entry_api"]["method"], e["database"]["operation"]) for e in edges if e["kind"]=="database_access"} == {
        ("GET","read"), ("POST","write")}
    assert any(e["entry_api"]["method"]=="POST" and e["kind"]=="http_call" for e in edges)


def test_dynamic_prefix_is_diagnostic():
    result = scan({"package.json": package("web"), "app/ready/route.ts": "export const GET = () => new Response()",
                   "next.config.js": "module.exports = {basePath: '/base' + process.env.STAGE};"})
    inv = result["code_inventory.json"]
    assert [a["path"] for a in inv["apis"]] == ["/ready"]
    assert any(i["code"] == "PATH_PREFIX_UNRESOLVED" and "next.config.js" in i["detail"] for i in inv["scan"]["issues"])


def test_workspace_handler_picker_preserves_export_and_implementation_sites():
    from sade_code_worker import node_sources

    files = {
        "package.json": '{"name":"workspace","workspaces":["apps/*","packages/*"]}',
        "apps/web/package.json": '{"name":"web","dependencies":{"next":"15","@sample/shared":"workspace:*"}}',
        "packages/shared/package.json": '{"name":"@sample/shared","exports":"./src/index.ts"}',
        "packages/shared/src/index.ts": "export {lookup} from './catalog';",
        "packages/shared/src/catalog.ts": "export function lookup(){return Response.json({count:1})}",
        "apps/web/app/test/route.ts": """import {lookup} from '@sample/shared';
export {lookup as GET};
const wrap = (fn) => async () => fn();
export const POST = wrap(lookup);
export function HEAD(){return new Response(null)}
export function OPTIONS(){return new Response(null)}
export type DELETE = string;
""",
    }
    collected = {}
    def read(path):
        collected[path] = files[path]
        return files[path]
    node_sources.plan(list(files), None, read)
    result = scan(collected)
    rows = result["code_inventory.json"]["apis"]
    assert {(r["method"], r["path"]) for r in rows} == {(method, "/test") for method in ("GET", "POST", "HEAD", "OPTIONS")}
    for r in rows:
        assert r["code"]["next_route"] == {"handler_resolved": True, "automatic_methods": []}
        if r["method"] in ("GET", "POST"):
            sites = r["code"]["registration_chain"]
            assert sites[0]["file"] == "apps/web/app/test/route.ts"
            assert sites[0]["line"] == (2 if r["method"] == "GET" else 4)
            assert sites[-1]["file"] == "packages/shared/src/catalog.ts"
