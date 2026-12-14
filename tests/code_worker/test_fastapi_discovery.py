"""ZIP upload -> FastAPI route facts -> Inventory and Rust calls (no application imports)."""
import zipfile

import pytest

from sade_analysis_worker.mapping import MappingInputs, build_results
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts
from sade_code_worker.upload_source_reader import UploadSourceReader

from .pyrs_fixtures import FLOWS


def artifacts_for(tmp_path, files):
    archive = tmp_path / "project.zip"
    with zipfile.ZipFile(archive, "w") as z:
        for name, text in files.items():
            z.writestr("project/" + name, text)
    snapshot = UploadSourceReader(archive).read("upload/project")
    artifacts = scan_snapshot(snapshot, "scan-1")
    validate_artifacts(artifacts)
    return artifacts


def scan(tmp_path, files):
    artifacts = artifacts_for(tmp_path, files)
    return artifacts["code_inventory.json"], artifacts["code_flow.json"]


def rows(inv):
    return {(a["service"]["name"], a["method"], a["path"]): a["code"] for a in inv["apis"]}


def test_upload_without_manifest_keeps_handlers_fields_and_api_links(tmp_path):
    files = dict(FLOWS)
    path = "api-a/app/routers/orders.py"
    files[path] = files[path].replace('@router.post("")', "").replace('@router.get("/{order_id}")', "") + '''
for path, method, endpoint in [("", "POST", create_order), ("/{order_id}", "GET", get_order)]:
    router.add_api_route(path, endpoint, methods=[method])
'''
    files["api-b/main.py"] += '''
@app.post("/orders")
def other_service(): pass
'''
    files[path] += '\n@router.get("")\ndef list_orders(): return []\n'
    files["agent/src/main.rs"] = files["agent/src/main.rs"].replace(
        "    Ok(())", '    let u = env::var("UNKNOWN").unwrap();\n'
        '    client.post(format!("{}/orders", u)).send().await?;\n    Ok(())')
    pinned, old = scan(tmp_path, files)
    inv, flow = scan(tmp_path, {p: t for p, t in files.items() if not p.endswith("requirements.txt")})
    assert len(inv["apis"]) == len(pinned["apis"]) == 5
    assert rows(inv) == rows(pinned)
    assert {a["code"]["handler"]: a["fields"] for a in inv["apis"]} == {
        a["code"]["handler"]: a["fields"] for a in pinned["apis"]}
    assert rows(inv)["api-a", "POST", "/orders"]["handler"] == "create_order"
    assert rows(inv)["api-a", "GET", "/orders/{order_id}"]["handler"] == "get_order"
    assert any(i["code"] == "FASTAPI_MANIFEST_MISSING" for i in inv["scan"]["issues"])
    for result in (flow, old):
        sent = [e for e in result["edges"] if e["kind"] == "http_call"
                and result["nodes"][e["from"]]["name"] == "agent"]
        assert len(sent) == 3
        unknown = [e for e in sent if e["resolution"] == "unresolved"]
        assert len(unknown) == 1 and unknown[0]["to"] is None and not unknown[0].get("target_api")
        sent = [e for e in sent if e["resolution"] == "resolved"]
        assert {e["evidence"][0]["line"] for e in sent} == {9, 11}
        assert {(e["resolution"], result["nodes"][e["to"]]["name"], e["target_api"]["method"],
                 e["target_api"]["path"]) for e in sent} == {
            ("resolved", "api-a", "POST", "/orders"), ("resolved", "api-a", "GET", "/orders/{order_id}")}
    inventory, graph = build_results(MappingInputs(run_id="scan-1", code_inventory=inv, code_flow=flow))
    assert len(inventory["sade.apis"]) == 5
    targets = {pair["to_api"] for edge in graph["edges"] if edge["kind"] == "http" for pair in edge["apis"]}
    assert {"api-a:POST:/orders", "api-a:GET:/orders/{}"} <= targets
    assert not {"api-b:POST:/orders", "api-a:GET:/orders"} & targets


@pytest.mark.parametrize("manifest", [False, True])
def test_table_and_helper_invocations_do_not_mix(tmp_path, manifest):
    files = {"main.py": """from fastapi import FastAPI as Server
from wire import register as attach
from routes import table
app = Server()
for entry in table:
    app.add_api_route(entry["path"], entry["fn"], methods=[entry["verb"]])
def save(): pass
""" + "\n".join(f'attach(app, "/put/{i}", save, method="PUT")' for i in range(8)) + """
def not_called():
    app.add_api_route("/unused", save)
if external_flag:
    app.add_api_route("/maybe", save)
""", "routes.py": """def fetch(): pass
table = [""" + ",".join(f'{{"path":"/get/{i}","fn":fetch,"verb":"GET"}}' for i in range(16)) + "]",
             "wire.py": """def register(router, path, handler, method="GET"):
    router.add_api_route(path=path, endpoint=handler, methods=[method])
"""}
    if manifest:
        files["requirements.txt"] = "fastapi==0.137.0"
    inv, _ = scan(tmp_path, files)
    assert len(inv["apis"]) == 25
    assert next(a["code"] for a in inv["apis"] if a["path"] == "/maybe")["registration_chain"][0]["condition"]
    assert {(m, p, h["file"], h["handler"]) for (_, m, p), h in rows(inv).items()
            if not h.get("registration_chain")} == {
        *(("GET", f"/get/{i}", "routes.py", "fetch") for i in range(16)),
        *(("PUT", f"/put/{i}", "main.py", "save") for i in range(8))}
    assert any("condition" in i["detail"] for i in inv["scan"]["issues"])


def test_factory_dict_items_nested_prefixes_and_multiple_mounts(tmp_path):
    inv, _ = scan(tmp_path, {"main.py": """import fastapi as fw
from library import make
def build():
    app = fw.FastAPI()
    for prefix in ["/one", "/two"]:
        app.include_router(r, prefix=prefix)
    return app
r = make("/v1")
app = build()
""", "library.py": """from fastapi import APIRouter
def first(): pass
def second(): pass
def make(base):
    router = APIRouter(prefix=base)
    for path, endpoint in {"/a": first, "/b": second}.items():
        router.add_api_route(path, endpoint)
    return router
"""})
    assert {(p, c["handler"]) for (_, m, p), c in rows(inv).items()} == {
        (base + "/v1/" + tail, name) for base in ("/one", "/two") for tail, name in (("a", "first"), ("b", "second"))}


def test_no_ambient_app_for_test_files_dead_calls_or_unmounted_routers(tmp_path):
    app = 'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/test")\ndef ping(): pass'
    inv, _ = scan(tmp_path, {"test_app.py": app, "tests/main.py": app, "main.py": """
from fastapi import FastAPI, APIRouter
def fake(): pass
orphan = APIRouter()
orphan.add_api_route("/orphan", fake)
def unused():
    app = FastAPI()
    app.add_api_route("/dead", fake)
    return app
""", "other.py": """def FastAPI(): pass
app = FastAPI()
@app.get("/fake")
def handler(): pass
"""})
    assert inv["apis"] == []


def test_namespace_package_command_and_sibling_import(tmp_path):
    files = {"backend/Dockerfile": 'CMD ["uvicorn", "backend.main:app"]',
             "backend/main.py": """from fastapi import FastAPI
from . import endpoints
app = FastAPI()
app.include_router(endpoints.r)
""", "backend/endpoints.py": """from fastapi import APIRouter
r = APIRouter()
@r.get("/x")
def read(): pass
"""}
    source, _ = scan(tmp_path, files)
    pinned, _ = scan(tmp_path, {**files, "requirements.txt": "fastapi==0.137.0"})
    assert len(source["apis"]) == 1
    assert rows(source) == rows(pinned)
    assert source["apis"][0]["code"]["file"] == "backend/endpoints.py"


@pytest.mark.parametrize("version,expected", [("0.136.3", set()), ("0.137.0", {"/v1/late"})])
def test_helper_registration_order_uses_invocation_not_definition(tmp_path, version, expected):
    inv, _ = scan(tmp_path, {"requirements.txt": f"fastapi=={version}", "main.py": """from fastapi import FastAPI, APIRouter
app = FastAPI()
r = APIRouter()
def handle(): pass
def wire(router):
    router.add_api_route("/late", handle)
app.include_router(r, prefix="/v1")
wire(r)
"""})
    assert {a["path"] for a in inv["apis"]} == expected


def test_dynamic_table_and_changed_rows_are_not_assumed(tmp_path):
    inv, _ = scan(tmp_path, {"main.py": """from fastapi import FastAPI
app = FastAPI()
def handle(): pass
entries = ["/original"]
entries.clear()
for path in entries:
    app.add_api_route(path, handle)
for path in discover():
    app.add_api_route(path, handle)
for path in ["/first", "/second"]:
    if disabled(path): continue
    app.add_api_route(path, handle)
if False:
    app.add_api_route("/disabled", handle)
elif enabled():
    app.add_api_route("/unknown", handle)
"""})
    assert [row["path"] for row in inv["apis"]] == ["/unknown"]
    assert inv["apis"][0]["code"]["registration_chain"][0]["condition"] == "elif condition must be True"
    assert any(i["code"] == "API_MAPPING_UNRESOLVED" and "main.py:" in i["detail"] for i in inv["scan"]["issues"])


def test_factory_in_loop_and_snapshot_between_includes(tmp_path):
    files = {"main.py": """from fastapi import FastAPI, APIRouter
app = FastAPI()
def handler(): pass
def make(prefix):
    r = APIRouter(prefix=prefix)
    r.add_api_route("/nested", handler)
    return r
for group in ["/a", "/b"]:
    app.include_router(make(group))
r = APIRouter()
app.include_router(r, prefix="/first")
r.add_api_route("/later", handler)
app.include_router(r, prefix="/second")
"""}
    for version in ("0.136.3", "0.137.0"):
        inv, _ = scan(tmp_path, {**files, "requirements.txt": f"fastapi=={version}"})
        expected = {"/a/nested", "/b/nested", "/second/later"}
        if version == "0.137.0":
            expected.add("/first/later")
        assert {a["path"] for a in inv["apis"]} == expected
        assert len(inv["apis"]) == len(expected)


def test_conditional_registrations_survive_mapping_with_branch_evidence(tmp_path):
    artifacts = artifacts_for(tmp_path, {"main.py": """import os
from fastapi import FastAPI, APIRouter
app = FastAPI()
child = FastAPI()
r = APIRouter()
def run(): pass
child.add_api_route("/ping", run)
r.add_api_route("/users", run, methods=["POST"])
def install(router):
    app.include_router(router, prefix="/private")
if os.getenv("MODE") == "private-value":
    install(r)
elif os.getenv("DEBUG"):
    @app.get("/debug")
    def debug(): pass
else:
    app.mount("/v2", child)
if False:
    app.add_api_route("/never", run)
elif True:
    app.add_api_route("/health", run)
else:
    app.add_api_route("/dead", run)
disabled = FastAPI()
disabled.add_api_route("/hidden", run)
if False:
    app.mount("/disabled", disabled)
"""})
    inv = artifacts["code_inventory.json"]
    apis = {a["path"]: a for a in inv["apis"]}
    assert len(inv["apis"]) == 4
    assert set(apis) == {"/private/users", "/debug", "/v2/ping", "/health"}
    assert "registration_chain" not in apis["/health"]["code"]
    conditional = [i for i in inv["scan"]["issues"] if i["code"] == "API_CONDITIONAL"]
    assert len(conditional) == 3
    inventory, _ = build_results(MappingInputs(run_id="scan-1", code_inventory=inv,
                                              code_flow=artifacts["code_flow.json"]))
    mapped = {i["sade.path_template"]: i["sade.code"] for i in inventory["sade.apis"]}
    spec = next(v for k, v in artifacts.items() if k.startswith("OpenAPI/"))
    for path, decisions in {"/private/users": [(11, True)], "/debug": [(11, False), (13, True)],
                            "/v2/ping": [(11, False), (13, False)]}.items():
        chain = apis[path]["code"]["registration_chain"]
        assert [(i["line"], i["condition"].endswith("True")) for i in chain] == decisions
        assert "private-value" not in str(chain)
        assert mapped[path]["registration_chains"][0]["sites"] == chain
        operation = spec["paths"][path][apis[path]["method"].lower()]
        assert operation["x-sade-registration-conditions"] == chain


@pytest.mark.parametrize("entry", [
    'import uvicorn\nif __name__ == "__main__":\n    uvicorn.run("main:create_app", factory=True)',
    'from uvicorn import run as launch\nlaunch(app=create_app, factory=True)',
])
def test_python_factory_entry_point(tmp_path, entry):
    src = """from fastapi import FastAPI
def create_app():
    app = FastAPI()
    @app.get("/ping")
    def ping(): pass
    return app
"""
    inv, _ = scan(tmp_path, {"main.py": src + entry})
    assert [a["path"] for a in inv["apis"]] == ["/ping"]
    inv, _ = scan(tmp_path, {"main.py": src + entry.replace("factory=True", "factory=False")})
    assert not inv["apis"]


def test_unused_and_unrelated_runners_do_not_activate_a_factory(tmp_path):
    inv, _ = scan(tmp_path, {"main.py": """from fastapi import FastAPI
import uvicorn
def make():
    result = FastAPI()
    @result.get("/unused")
    def unused(): pass
    return result
def launch():
    uvicorn.run("main:make", factory=True)
def run(*args, **kwargs): pass
run("main:make", factory=True)
"""})
    assert not inv["apis"]


def test_auxiliary_apps_do_not_create_manifestless_services(tmp_path):
    src = 'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/demo")\ndef sample(): pass'
    files = {f"{folder}/example.py": src for folder in ("examples", "scripts", "docs_src")}
    assert not scan(tmp_path, files)[0]["apis"]
    files["main.py"] = src.replace("/demo", "/live")
    inv, _ = scan(tmp_path, files)
    assert [a["path"] for a in inv["apis"]] == ["/live"]
