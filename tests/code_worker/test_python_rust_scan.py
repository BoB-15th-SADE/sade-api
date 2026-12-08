"""FastAPI / Rust stage 2: the representative flows (Rust -> FastAPI A -> FastAPI B / PostgreSQL / Redis) end to end in
the scanner, the switches, the link certainty rules (G6-1) and the sensitive-value rule."""

import copy

import pytest

from sade_analysis_worker.mapping import MappingInputs, build_results
from sade_backend.models import DbAccess, FlowEdge

from .pyrs_fixtures import FLOWS, dump, snapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.analysis.sensitive.validation import validate
from sade_code_worker.scan.contract_validation import validate_artifacts
from sade_code_worker.scan.ir.sanitize import dsn_parts, safe_env, safe_text, safe_url


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setenv("SADE_LANG_PYTHON", "1")
    monkeypatch.setenv("SADE_LANG_RUST", "1")


def _edges(flow, kind):
    return [edge for edge in flow["edges"] if edge["kind"] == kind]


def test_switches_off_take_the_old_path(monkeypatch):
    monkeypatch.setenv("SADE_LANG_PYTHON", "0")
    monkeypatch.setenv("SADE_LANG_RUST", "0")
    out = scan_snapshot(snapshot(), "scan-1")
    assert out["code_inventory.json"]["apis"] == []
    assert _edges(out["code_flow.json"], "http_call") == []


def test_representative_flows(on):
    out = scan_snapshot(snapshot(), "scan-1")
    validate_artifacts(out)
    apis = {(api["service"]["name"], api["method"], api["path"]) for api in out["code_inventory.json"]["apis"]}
    assert apis == {("api-a", "POST", "/orders"), ("api-a", "GET", "/orders/{order_id}"),
                    ("api-b", "POST", "/notifications")}
    flow = out["code_flow.json"]
    nodes = flow["nodes"]
    calls = {(nodes[edge["from"]]["name"], edge["http_call"]["method"], nodes[edge["to"]]["name"] if edge["to"] else None,
              edge["resolution"], (edge.get("target_api") or {}).get("path"))
             for edge in _edges(flow, "http_call")}
    assert calls == {("agent", "POST", "api-a", "resolved", "/orders"),
                     ("agent", "GET", "api-a", "resolved", "/orders/{order_id}"),
                     ("api-a", "POST", "api-b", "resolved", "/notifications")}
    # the unsent builder (client.delete(...) without .send()) is not a request
    assert all(edge["http_call"]["method"] != "DELETE" for edge in _edges(flow, "http_call"))
    databases = sorted((nodes[edge["to"]]["system"], edge["database"]["technology"], edge["database"]["operation"],
                        str(edge["database"]["tables"]), edge["entry_api"]["path"])
                       for edge in _edges(flow, "database_access"))
    assert databases == [("postgresql", "asyncpg", "write", "[{'name': 'orders'}]", "/orders"),
                         ("redis", "redis", "read", "[]", "/orders/{order_id}"),
                         ("redis", "redis", "write", "[]", "/orders/{order_id}")]
    redis = next(edge for edge in _edges(flow, "database_access") if edge["database"]["technology"] == "redis")
    assert redis["database"]["execution"] == {"type_name": "redis.asyncio.Redis", "method_name": "get"}
    agent_call = next(edge for edge in _edges(flow, "http_call") if edge["http_call"]["library"] == "reqwest")
    assert agent_call["evidence"][0]["file"] == "agent/src/main.rs"


def test_no_secret_reaches_any_output(on):
    out = scan_snapshot(snapshot(), "scan-1")
    assert "S3CR3T" not in dump(out)


def test_default_port_only_is_a_candidate(on):
    files = copy.deepcopy(FLOWS)
    files["compose.yaml"] = files["compose.yaml"].replace(
        "    command: uvicorn app.main:app --host 0.0.0.0 --port 8000\n", "")
    flow = scan_snapshot(snapshot(files), "scan-1")["code_flow.json"]
    nodes = flow["nodes"]
    agent = [edge for edge in _edges(flow, "http_call") if nodes[edge["from"]]["name"] == "agent"]
    assert {edge["resolution"] for edge in agent} == {"candidate"}
    assert all(edge.get("target_api") for edge in agent)
    at = {f"/edges/{flow['edges'].index(edge)}" for edge in agent}
    assert {issue["at"] for issue in flow["scan"]["issues"] if issue["code"] == "SERVICE_TARGET_UNVERIFIED"} >= at
    # E-8 (다): without port evidence the URL's port is not compared either: 5555 is a candidate too, never resolved
    files["compose.yaml"] = files["compose.yaml"].replace("API_A_URL: http://api-a:8000", "API_A_URL: http://api-a:5555")
    flow = scan_snapshot(snapshot(files), "scan-1")["code_flow.json"]
    agent = [edge for edge in _edges(flow, "http_call") if flow["nodes"][edge["from"]]["name"] == "agent"]
    assert agent and {(flow["nodes"][edge["to"]]["name"], edge["resolution"]) for edge in agent} == {("api-a", "candidate")}


def test_path_matching_no_api_is_a_service_candidate_without_target_api(on):
    files = copy.deepcopy(FLOWS)
    files["agent/src/main.rs"] = files["agent/src/main.rs"].replace('"{}/orders", base', '"{}/missing", base')
    flow = scan_snapshot(snapshot(files), "scan-1")["code_flow.json"]
    nodes = flow["nodes"]
    edge = next(edge for edge in _edges(flow, "http_call") if edge["http_call"]["path"] == "/missing")
    index = flow["edges"].index(edge)
    assert (nodes[edge["to"]]["name"], edge["resolution"], "target_api" in edge) == ("api-a", "candidate", False)
    assert {"code": "TARGET_API_UNRESOLVED", "at": f"/edges/{index}"} in [
        {"code": issue["code"], "at": issue["at"]} for issue in flow["scan"]["issues"]]


def test_unknown_host_keeps_only_the_address_without_basis(on):
    files = copy.deepcopy(FLOWS)
    files["api-a/app/clients.py"] = files["api-a/app/clients.py"].replace(
        'f"{API_B}/notifications"', '"https://partner.example.com/v1/notify?api_key=S3CR3T-KEY"')
    out = scan_snapshot(snapshot(files), "scan-1")
    flow = out["code_flow.json"]
    edge = next(edge for edge in _edges(flow, "http_call") if edge["http_call"]["library"] == "httpx")
    assert flow["nodes"][edge["to"]]["kind"] == "http_endpoint" and "basis" not in edge
    index = flow["edges"].index(edge)
    assert {"code": "SERVICE_TARGET_UNVERIFIED", "at": f"/edges/{index}",
            "detail": "no service of this scan answers at partner.example.com (port not given, default 443)"} in flow["scan"]["issues"]
    assert "S3CR3T" not in dump(out)


def test_a_port_no_service_listens_on_keeps_only_the_address(on):
    # compose membership alone (host api-a) is no service link: the port must be one api-a declares
    files = copy.deepcopy(FLOWS)
    files["compose.yaml"] = files["compose.yaml"].replace("API_A_URL: http://api-a:8000", "API_A_URL: http://api-a:5555")
    flow = scan_snapshot(snapshot(files), "scan-1")["code_flow.json"]
    agent = [edge for edge in _edges(flow, "http_call") if edge["http_call"]["library"] == "reqwest"]
    assert {(flow["nodes"][edge["to"]]["kind"], "target_api" in edge) for edge in agent} == {("http_endpoint", False)}
    details = {issue["detail"] for issue in flow["scan"]["issues"] if issue["code"] == "SERVICE_TARGET_UNVERIFIED"}
    assert details == {"no service of this scan answers at api-a:5555"}


# the handler, then f1 .. f4 are followed (4 functions); f5 is past the depth
DEEP = """import httpx
from fastapi import FastAPI

app = FastAPI()


@app.post("/notifications")
def notify(payload: dict):
    return f1()


def f1():
    return f2()


def f2():
    return f3()


def f3():
    return f4()


def f4():
    httpx.get("http://api-a:8000/orders/1")
    return f5()


def f5():
    httpx.post("http://api-a:8000/orders")
"""


def test_calls_past_the_followed_depth_leave_a_partial_reason(on):
    files = copy.deepcopy(FLOWS)
    files["api-b/main.py"] = DEEP
    flow = scan_snapshot(snapshot(files), "scan-1")["code_flow.json"]
    calls = {(edge["http_call"]["method"], edge["http_call"]["path"]) for edge in _edges(flow, "http_call")
             if flow["nodes"][edge["from"]]["name"] == "api-b"}
    assert calls == {("GET", "/orders/1")}          # f4 is the 4th function from the handler; f5 is not followed
    assert flow["scan"]["status"] == "partial"
    assert {"code": "CALL_LIMIT", "at": "/edges",
            "detail": "Calls deeper than 4 functions are not followed: api-b/main.py:29"} in flow["scan"]["issues"]


def test_a_broken_python_file_keeps_the_other_routes(on):
    files = copy.deepcopy(FLOWS)
    files["api-a/app/broken.py"] = "def oops(:\n    pass\n"
    out = scan_snapshot(snapshot(files), "scan-1")
    validate_artifacts(out)
    assert len(out["code_inventory.json"]["apis"]) == 3


def test_sanitize():
    assert safe_url("postgresql://u:p@db:5432/x?sslmode=require#f") == "postgresql://db:5432/x?sslmode=REDACTED"
    assert safe_text("connect to redis://:pw@cache:6379 failed, password=hunter2 Bearer abc.def.ghi") == \
        "connect to redis://cache:6379 failed, password=REDACTED Bearer REDACTED"
    assert dsn_parts("postgresql+asyncpg://u:p@db:5/x") == {"scheme": "postgresql", "host": "db", "port": 5,
                                                            "database": "x"}
    assert safe_env({"DB_PASSWORD": ("hunter2", None), "API_URL": ("http://a:b@h/x?t=1", None)}) == {
        "env:DB_PASSWORD": "REDACTED", "env:API_URL": "http://h/x?t=REDACTED"}
    # a host named like a secret keeps its port and path; secret pairs outside a URL authority are still removed
    for host in ("auth", "token", "secret", "credentials"):
        assert safe_text(f"http://{host}:8000/verify") == f"http://{host}:8000/verify"
    assert safe_text("call http://auth:8000/verify with token: abc123, password=hunter2") == \
        "call http://auth:8000/verify with token: REDACTED, password=REDACTED"
    # a *_KEY setting is a secret; MONKEY / KEYBOARD_LAYOUT are not; a *_KEY URL is still a cleaned URL
    assert safe_env({"STRIPE_KEY": ("sk", None), "KEY": ("k", None), "MONKEY": ("m", None),
                     "KEYBOARD_LAYOUT": ("us", None), "CACHE_KEY": ("redis://u:p@cache:6379/0?x=1", None)}) == {
        "env:STRIPE_KEY": "REDACTED", "env:KEY": "REDACTED", "env:MONKEY": "m", "env:KEYBOARD_LAYOUT": "us",
        "env:CACHE_KEY": "redis://cache:6379/0?x=REDACTED"}


def _mapped(out):
    return build_results(MappingInputs("run", code_inventory=out["code_inventory.json"], code_flow=out["code_flow.json"],
                                       code_analysis={"status": "completed"}))


def test_redis_commands_reach_the_api_rows_and_the_backend_model(on):
    mapped, flow = _mapped(scan_snapshot(snapshot(), "scan-1"))
    rows = {api["sade.api_key"]: api["sade.code"]["db_access"] for api in mapped["sade.apis"]}
    redis = [DbAccess.model_validate(row) for row in rows["api-a:GET:/orders/{}"]]
    assert {(row.system, row.technology, row.execution.method_name) for row in redis} == {
        ("redis", "redis", "get"), ("redis", "redis", "set")}
    assert {(edge["source"], edge["target"]) for edge in flow["edges"]} == {
        ("svc:agent", "svc:api-a"), ("svc:api-a", "svc:api-b"), ("svc:api-a", "db:postgresql/db:5432/orders"),
        ("svc:api-a", "db:redis/cache:6379/0")}
    lines = {edge["id"]: FlowEdge.model_validate(edge) for edge in flow["edges"]}
    redis = lines["svc:api-a->db:redis/cache:6379/0#database"]
    assert [(site.command, site.operation, f"{site.file}:{site.line}") for site in redis.sites] == [
        ("get", "read", "api-a/app/routers/orders.py:22"), ("set", "write", "api-a/app/routers/orders.py:25")]
    agent = lines["svc:agent->svc:api-a#http"]
    assert [(site.method, site.path, f"{site.file}:{site.line}") for site in agent.sites] == [
        ("POST", "/orders", "agent/src/main.rs:9"), ("GET", "/orders/7", "agent/src/main.rs:11")]
    assert agent.issues is None


def test_the_reason_a_line_is_unconfirmed_reaches_the_flow_edge(on):
    files = copy.deepcopy(FLOWS)
    files["compose.yaml"] = files["compose.yaml"].replace(
        "    command: uvicorn app.main:app --host 0.0.0.0 --port 8000\n", "")
    _, flow = _mapped(scan_snapshot(snapshot(files), "scan-1"))
    line = FlowEdge.model_validate(next(edge for edge in flow["edges"] if edge["id"] == "svc:agent->svc:api-a#http"))
    assert (line.code, [issue.code for issue in line.issues]) == ("candidate", ["SERVICE_TARGET_UNVERIFIED"])
    assert {site.resolution for site in line.sites} == {"candidate"}


@pytest.mark.parametrize("client", [
    None,
    # every Python client the adapter lists (review of #165: aiohttp and urllib were missing in mapping/flow.py)
    """import aiohttp


async def notify(order_id: int):
    async with aiohttp.ClientSession() as session:
        await session.post("http://api-b:7777/notifications", json={"order": order_id})
""",
    """import requests


def notify(order_id: int):
    requests.post("http://api-b:7777/notifications", json={"order": order_id})
""",
    """import urllib.request


def notify(order_id: int):
    urllib.request.urlopen("http://api-b:7777/notifications")
""",
])
def test_a_new_language_address_is_not_promoted_to_a_service_by_its_host_name(on, client):
    # option A: api-b listens on 9000, so api-b:7777 is an address the code names, not a verified call to api-b
    files = copy.deepcopy(FLOWS)
    files["api-a/app/clients.py"] = client or files["api-a/app/clients.py"].replace(
        'f"{API_B}/notifications"', '"http://api-b:7777/notifications"')
    _, flow = _mapped(scan_snapshot(snapshot(files), "scan-1"))
    line = next(edge for edge in flow["edges"] if (edge["source"], edge["target"]) == ("svc:api-a", "ext:api-b:7777"))
    assert line["issues"] == [{"code": "SERVICE_TARGET_UNVERIFIED", "detail": "no service of this scan answers at api-b:7777"}]


def test_the_flow_mapping_knows_every_http_library_the_adapters_emit():
    from sade_analysis_worker.mapping.flow import NEW_HTTP_LIBRARIES
    from sade_code_worker.scan.python.calls import HTTP_CLIENTS, HTTP_FUNCTIONS
    python = {library for library, _ in HTTP_CLIENTS.values()} | {name.split(".")[0] for name in HTTP_FUNCTIONS}
    assert NEW_HTTP_LIBRARIES == python | {"reqwest"}


def _agent_calls(files):
    flow = scan_snapshot(snapshot(files), "scan-1")["code_flow.json"]
    agent = [edge for edge in _edges(flow, "http_call") if edge["http_call"]["library"] == "reqwest"]
    issues = {issue["detail"] for issue in flow["scan"]["issues"] if issue["code"] == "SERVICE_TARGET_UNVERIFIED"}
    return {(flow["nodes"][edge["to"]]["kind"], edge["resolution"]) for edge in agent}, issues


def test_a_url_without_a_port_reaches_a_service_declaring_the_scheme_default(on):
    files = copy.deepcopy(FLOWS)
    files["compose.yaml"] = files["compose.yaml"].replace("API_A_URL: http://api-a:8000", "API_A_URL: http://api-a").replace(
        "uvicorn app.main:app --host 0.0.0.0 --port 8000", "uvicorn app.main:app --host 0.0.0.0 --port 80")
    assert _agent_calls(files) == ({("service", "resolved")}, set())


def test_a_url_without_a_port_names_the_default_it_was_compared_with(on):
    files = copy.deepcopy(FLOWS)
    files["compose.yaml"] = files["compose.yaml"].replace("API_A_URL: http://api-a:8000", "API_A_URL: http://api-a")
    assert _agent_calls(files) == ({("http_endpoint", "resolved")},
                                   {"no service of this scan answers at api-a (port not given, default 80)"})


UNSUPPORTED = {
    "vote/requirements.txt": "Flask==3.0.3\nflask-cors\nredis\n",
    "vote/app.py": "from flask import Flask\napp = Flask(__name__)\n",
    "admin/pyproject.toml": '[project]\nname = "admin"\ndependencies = [\n  "Django>=5",\n  "django-environ",\n]\n',
    "admin/requirements-dev.txt": "flask\n",
    "shipping/Cargo.toml": '[package]\nname = "shipping"\n\n[dependencies]\nawc = { version = "3" }\n'
                           'actix-web = "4"\n\n[dev-dependencies]\nureq = "2"\n',
    "shipping/src/main.rs": "fn main() {}\n",
    # a server crate alone (no HTTP client): its APIs are not listed either (review of #165)
    "gateway/Cargo.toml": '[package]\nname = "gateway"\n\n[dependencies]\naxum = "0.7"\ntokio = "1"\n',
    "gateway/src/main.rs": "fn main() {}\n",
}


def test_unsupported_python_frameworks_and_rust_clients_are_reported(on):
    out = scan_snapshot(snapshot(UNSUPPORTED), "scan-1")
    validate_artifacts(out)
    unsupported = sorted((artifact, issue["at"], issue["detail"]) for artifact in ("code_inventory.json", "code_flow.json")
                         for issue in out[artifact]["scan"]["issues"] if issue["code"] == "FRAMEWORK_UNSUPPORTED")
    assert unsupported == [
        ("code_flow.json", "/edges", "awc is a dependency of shipping/Cargo.toml (shipping/Cargo.toml:5); "
                                     "its HTTP calls are not listed"),
        ("code_inventory.json", "/apis", "Django is a dependency of admin/pyproject.toml (admin/pyproject.toml:4); "
                                         "its APIs are not listed"),
        ("code_inventory.json", "/apis", "Flask is a dependency of vote/requirements.txt (vote/requirements.txt:1); "
                                         "its APIs are not listed"),
        ("code_inventory.json", "/apis", "actix-web is a dependency of shipping/Cargo.toml (shipping/Cargo.toml:6); "
                                         "its APIs are not listed"),
        ("code_inventory.json", "/apis", "axum is a dependency of gateway/Cargo.toml (gateway/Cargo.toml:5); "
                                         "its APIs are not listed")]
    assert out["code_inventory.json"]["scan"]["status"] == "partial"


def test_unsupported_dependencies_are_not_read_while_the_switches_are_off(monkeypatch):
    monkeypatch.setenv("SADE_LANG_PYTHON", "0")
    monkeypatch.setenv("SADE_LANG_RUST", "0")
    out = scan_snapshot(snapshot(UNSUPPORTED), "scan-1")
    assert not [issue for artifact in ("code_inventory.json", "code_flow.json")
                for issue in out[artifact]["scan"]["issues"] if issue["code"] == "FRAMEWORK_UNSUPPORTED"]


def _agent_links(files, code="SERVICE_TARGET_UNVERIFIED"):
    out = scan_snapshot(snapshot(files), "scan-1")
    validate_artifacts(out)
    flow, nodes = out["code_flow.json"], out["code_flow.json"]["nodes"]
    links = {(edge["http_call"]["method"], edge["http_call"]["path"], nodes[edge["to"]]["name"], edge["resolution"],
              (edge.get("target_api") or {}).get("path"))
             for edge in _edges(flow, "http_call") if edge["http_call"]["library"] == "reqwest"}
    issues = {issue["detail"] for issue in flow["scan"]["issues"] if issue["code"] == code}
    apis = {api["path"] for api in out["code_inventory.json"]["apis"] if api["service"]["name"] == "api-a"}
    return links, issues, apis


def _root_path_call(files):
    files["compose.yaml"] = files["compose.yaml"].replace("API_A_URL: http://api-a:8000",
                                                          "API_A_URL: http://api-a:8000/api/v1")


def test_a_root_path_in_code_is_served_by_the_app_itself(on):
    files = copy.deepcopy(FLOWS)
    files["api-a/app/main.py"] = files["api-a/app/main.py"].replace("app = FastAPI()", 'app = FastAPI(root_path="/api/v1")')
    assert _agent_links(files)[0] == {("POST", "/orders", "api-a", "resolved", "/orders"),
                                      ("GET", "/orders/7", "api-a", "resolved", "/orders/{order_id}")}
    _root_path_call(files)
    links, issues, apis = _agent_links(files)
    assert links == {("POST", "/api/v1/orders", "api-a", "resolved", "/orders"),
                     ("GET", "/api/v1/orders/7", "api-a", "resolved", "/orders/{order_id}")}
    assert (issues, apis) == (set(), {"/orders", "/orders/{order_id}"})      # the inventory path keeps no root_path


def test_a_root_path_of_the_server_command_needs_a_proxy_to_confirm(on):
    files = copy.deepcopy(FLOWS)
    files["compose.yaml"] = files["compose.yaml"].replace(
        "uvicorn app.main:app --host 0.0.0.0 --port 8000", "uvicorn app.main:app --host 0.0.0.0 --port 8000 --root-path /api/v1")
    assert _agent_links(files)[0] == {("POST", "/orders", "api-a", "resolved", "/orders"),
                                      ("GET", "/orders/7", "api-a", "resolved", "/orders/{order_id}")}
    _root_path_call(files)
    assert _agent_links(files)[1] == set()               # the service is reached by its port: only the API is not
    # F-API-19: the prefixed path is no evidence for an API until a proxy that strips it is confirmed
    links, issues, apis = _agent_links(files, "TARGET_API_UNRESOLVED")
    assert links == {("POST", "/api/v1/orders", "api-a", "candidate", None),
                     ("GET", "/api/v1/orders/7", "api-a", "candidate", None)}
    assert issues == {f"root_path /api/v1 is set by the server command (--root-path): api-a serves {path} itself, and "
                      f"/api/v1{path} only through a proxy that strips /api/v1, which no route of this scan confirms"
                      for path in ("/orders", "/orders/7")}
    assert apis == {"/orders", "/orders/{order_id}"}


GATEWAY = "server {\n  listen 80;\n  location /api/v1/ { proxy_pass http://localhost:8000/; }\n}\n"


def _gateway_routes(files):
    flow = scan_snapshot(snapshot(files), "scan-1")["code_flow.json"]
    routes = {(flow["nodes"][edge["from"]]["name"], flow["nodes"][edge["to"]]["name"]) for edge in _edges(flow, "route")}
    skipped = [rule["reason"] for rule in flow.get("routing", {}).get("skipped", [])]
    return routes, skipped


def test_a_gateway_on_localhost_reaches_the_fastapi_service_by_its_uvicorn_port(on):
    routes, skipped = _gateway_routes({**FLOWS, "gateway/nginx.conf": GATEWAY})
    assert routes == {("gateway", "api-a")} and skipped == []


def test_a_uvicorn_port_two_services_declare_names_neither(on):
    files = {**FLOWS, "gateway/nginx.conf": GATEWAY}
    files["compose.yaml"] = files["compose.yaml"].replace('"--port", "9000"', '"--port", "8000"')
    routes, skipped = _gateway_routes(files)
    assert routes == set()
    assert skipped == ["target localhost:8000 is this machine; no service in this repository uses port 8000"]


def test_a_host_two_services_answer_to_lists_both_and_reaches_neither(on):
    files = copy.deepcopy(FLOWS)
    alias = "    networks:\n      default:\n        aliases: [notify]\n"
    files["compose.yaml"] = files["compose.yaml"].replace("API_B_URL: http://api-b:9000", "API_B_URL: http://notify:9000").replace(
        '"--port", "9000"]\n', '"--port", "9000"]\n' + alias + "  api-c:\n    build: ./api-c\n"
        '    command: ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "9000"]\n' + alias)
    files["api-c/requirements.txt"], files["api-c/main.py"] = files["api-b/requirements.txt"], files["api-b/main.py"]
    out = scan_snapshot(snapshot(files), "scan-1")
    validate_artifacts(out)
    flow = out["code_flow.json"]
    index, edge = next((index, edge) for index, edge in enumerate(flow["edges"])
                       if edge["kind"] == "http_call" and edge["http_call"]["library"] == "httpx")
    assert (edge["to"], edge["resolution"], "target_api" in edge) == (None, "unresolved", False)
    assert sorted(flow["nodes"][item["to"]]["name"] for item in edge["target_candidates"]) == ["api-b", "api-c"]
    assert [issue for issue in flow["scan"]["issues"] if issue["at"] == f"/edges/{index}"] == [
        {"code": "SERVICE_TARGET_AMBIGUOUS", "at": f"/edges/{index}",
         "detail": "Multiple services match the HTTP address host notify: api-b, api-c"}]


def _background(files):
    files["api-a/app/routers/orders.py"] = files["api-a/app/routers/orders.py"].replace(
        "from fastapi import APIRouter", "from fastapi import APIRouter, BackgroundTasks").replace(
        "async def create_order(order: Order):", "async def create_order(order: Order, background_tasks: BackgroundTasks):").replace(
        "    await clients.notify(order_id)\n", "    background_tasks.add_task(clients.notify, order_id)\n")
    return files


def test_a_background_task_runs_after_the_response_of_its_api(on):
    out = scan_snapshot(snapshot(_background(copy.deepcopy(FLOWS))), "scan-1")
    validate_artifacts(out)
    flow, nodes = out["code_flow.json"], out["code_flow.json"]["nodes"]
    calls = {(nodes[edge["from"]]["name"], edge["http_call"]["method"], edge["resolution"], edge["entry_api"]["path"],
              edge.get("after_response")) for edge in _edges(flow, "http_call") if edge.get("entry_api")}
    assert calls == {("api-a", "POST", "resolved", "/orders", True)}
    writes = [edge.get("after_response") for edge in _edges(flow, "database_access")]
    assert writes == [None, None, None]          # the handler's own DB work answers before the response


def test_a_background_task_is_not_marked_without_its_api(on):
    files = _background(copy.deepcopy(FLOWS))
    files["api-a/app/routers/orders.py"] = files["api-a/app/routers/orders.py"].replace('@router.post("")', "")
    flow = scan_snapshot(snapshot(files), "scan-1")["code_flow.json"]
    assert not [edge for edge in flow["edges"] if edge.get("after_response")]


def test_after_response_reaches_the_api_rows_and_the_flow_line(on):
    files = _background(copy.deepcopy(FLOWS))
    files["api-a/app/routers/orders.py"] = files["api-a/app/routers/orders.py"].replace(
        "    order_id = await db.save(order)\n", "    background_tasks.add_task(db.save, order)\n    order_id = 1\n")
    out = scan_snapshot(snapshot(files), "scan-1")
    validate_artifacts(out)
    mapped, flow = _mapped(out)
    rows = {api["sade.api_key"]: api["sade.code"]["db_access"] for api in mapped["sade.apis"]}
    assert [DbAccess.model_validate(row).after_response for row in rows["api-a:POST:/orders"]] == [True]
    assert [DbAccess.model_validate(row).after_response for row in rows["api-a:GET:/orders/{}"]] == [None, None]
    lines = {edge["id"]: FlowEdge.model_validate(edge) for edge in flow["edges"]}
    assert [site.after_response for site in lines["svc:api-a->svc:api-b#http"].sites] == [True]
    assert [site.after_response for site in lines["svc:agent->svc:api-a#http"].sites] == [None, None]
    assert "after_response" not in lines["svc:agent->svc:api-a#http"].model_dump(mode="json")["sites"][0]


DEPS = '''import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer, OAuth2PasswordBearer

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")
optional_bearer = HTTPBearer(auto_error=False)


def get_current_user(token: str = Depends(oauth2_scheme)):
    return jwt.decode(token, "key", algorithms=["HS256"])


def maybe_user(credentials=Depends(optional_bearer)):
    return credentials


def required_user(credentials=Depends(optional_bearer)):
    if credentials is None:
        raise HTTPException(status_code=401)
    return credentials
'''


def _auth(files, *checks):
    out = scan_snapshot(snapshot(files), "scan-1")
    validate_artifacts(out)
    validate("inventory", out["code_inventory.json"])
    rows = {(api["service"]["name"], api["method"], api["path"]): api["code"] for api in out["code_inventory.json"]["apis"]}
    issues = {issue["at"]: issue["detail"] for issue in out["code_inventory.json"]["scan"]["issues"]
              if issue["code"] == "ACCESS_DECLARATION_UNRESOLVED"}
    return rows, issues, out


def _orders(files, handler_param=None, decorator=None, router=None):
    text = files["api-a/app/routers/orders.py"].replace("from app import cache, clients, db",
                                                        "from fastapi import Depends\n\nfrom app import cache, clients, db, deps")
    if handler_param:
        text = text.replace("async def create_order(order: Order):", f"async def create_order(order: Order, {handler_param}):")
    if decorator:
        text = text.replace('@router.get("/{order_id}")', f'@router.get("/{{order_id}}", dependencies=[{decorator}])')
    if router:
        text = text.replace('router = APIRouter(tags=["orders"])', f'router = APIRouter(tags=["orders"], dependencies=[{router}])')
    files["api-a/app/routers/orders.py"], files["api-a/app/deps.py"] = text, DEPS
    return files


def test_routes_read_whole_without_any_credential_are_anonymous(on):
    # A8: every dependency, decorator and middleware read, nothing about a credential
    rows, issues, out = _auth(copy.deepcopy(FLOWS))
    assert issues == {}
    assert {key: (code["access"], code.get("auth_evidence")) for key, code in rows.items()} == {
        key: ([], {"mode": "anonymous", "conditions": [], "declarations": [], "checks": []}) for key in rows}
    mapped, _ = _mapped(out)
    assert {api["sade.api_key"]: api["sade.access"]["auth"]["code"] for api in mapped["sade.apis"]} == {
        "api-a:POST:/orders": "not_declared", "api-a:GET:/orders/{}": "not_declared",
        "api-b:POST:/notifications": "not_declared"}


def test_a_security_scheme_reached_through_dependencies_requires_a_credential(on):
    files = _orders(copy.deepcopy(FLOWS), handler_param="user=Depends(deps.get_current_user)",
                    decorator="Depends(deps.oauth2_scheme)")
    rows, issues, out = _auth(files)
    assert issues == {}
    create, get = rows[("api-a", "POST", "/orders")], rows[("api-a", "GET", "/orders/{order_id}")]
    assert create["access"] == [{"name": "deps.get_current_user", "arguments": [],
                                 "source": {"file": "api-a/app/routers/orders.py", "line": 16}}]
    assert create["access_declarations"]["items"] == [{
        "name": "OAuth2PasswordBearer", "arguments": [], "source": {"file": "api-a/app/deps.py", "line": 5},
        "scope": "callee_method", "declared_at": {"file": "api-a/app/routers/orders.py", "line": 16}}]
    assert create["auth_evidence"] == {
        "mode": "required", "conditions": ["token_verification"],
        "declarations": [{"name": "OAuth2PasswordBearer", "values": ["oauth2_scheme"],
                          "source": {"file": "api-a/app/deps.py", "line": 5}}],
        "checks": [{"kind": "credential_check", "file": "api-a/app/deps.py", "line": 10},
                   {"kind": "credential_read", "file": "api-a/app/routers/orders.py", "line": 16}]}
    assert (get["auth_evidence"]["mode"], get["auth_evidence"]["conditions"],
            get["access_declarations"]["items"][0]["scope"]) == ("required", ["credential_presence_only"], "route_method")
    mapped, _ = _mapped(out)
    assert {api["sade.api_key"]: api["sade.access"]["auth"]["code"] for api in mapped["sade.apis"]} == {
        "api-a:POST:/orders": "declared", "api-a:GET:/orders/{}": "declared",
        "api-b:POST:/notifications": "not_declared"}


def test_a_scheme_without_auto_error_is_required_only_when_the_code_rejects(on):
    rows, issues, _ = _auth(_orders(copy.deepcopy(FLOWS), router="Depends(deps.maybe_user)"))
    assert {code["auth_evidence"]["mode"] for key, code in rows.items() if key[0] == "api-a"} == {"unknown"}
    assert set(issues) == {"/apis/0/code/access", "/apis/1/code/access"}
    assert issues["/apis/0/code/access"].endswith(
        "the security scheme lets a request without a credential in (auto_error=False) and no rejection was read")
    rows, issues, _ = _auth(_orders(copy.deepcopy(FLOWS), router="Depends(deps.required_user)"))
    evidence = rows[("api-a", "POST", "/orders")]["auth_evidence"]
    assert (evidence["mode"], evidence["conditions"], issues) == ("required", ["credential_presence_only"], {})
    assert {"kind": "401", "file": "api-a/app/deps.py", "line": 19} in evidence["checks"]


def test_access_stays_unresolved_behind_middleware_or_an_unread_dependency(on):
    files = copy.deepcopy(FLOWS)
    files["api-a/app/main.py"] += ('\n\n@app.middleware("http")\nasync def gate(request, call_next):\n'
                                   '    request.state.user = request.headers.get("authorization")\n'
                                   '    return await call_next(request)\n')
    rows, issues, _ = _auth(files)
    assert rows[("api-a", "POST", "/orders")]["access"] is None and rows[("api-b", "POST", "/notifications")]["access"] == []
    assert "middleware gate at api-a/app/main.py:9 reads a credential and no rejection was read" in \
        issues["/apis/0/code/access"]
    files["api-a/app/main.py"] = files["api-a/app/main.py"].replace(
        "app.include_router", "from starlette.middleware.cors import CORSMiddleware\nfrom x import Gate\n"
        "app.add_middleware(CORSMiddleware)\napp.add_middleware(Gate)\napp.include_router")
    rows, issues, _ = _auth(files)
    assert "middleware Gate at api-a/app/main.py:9 is not read" in issues["/apis/0/code/access"]
    files = _orders(copy.deepcopy(FLOWS), handler_param="user=Depends(fastapi_users.current_user())")
    files["api-a/app/routers/orders.py"] = "import fastapi_users\n" + files["api-a/app/routers/orders.py"]
    rows, issues, _ = _auth(files)
    assert rows[("api-a", "POST", "/orders")]["access"] is None
    assert "dependency fastapi_users.current_user is not read" in issues["/apis/0/code/access"]


SETTINGS = '''from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    redis_url: str = "redis://:S3CR3T-BS@cache:6379/0"
    api_key: str = "S3CR3T-BS-KEY"


settings = Settings()
'''


def test_no_secret_of_a_dotenv_file_or_a_settings_class_reaches_any_output(on, caplog):
    caplog.set_level("DEBUG")
    files = copy.deepcopy(FLOWS)
    files["compose.yaml"] = files["compose.yaml"].replace(
        "      DATABASE_URL: postgresql://app:S3CR3T-PG@db:5432/orders?sslmode=disable&password=S3CR3T-Q\n", "").replace(
        "      REDIS_URL: redis://:S3CR3T-RD@cache:6379/0\n", "")
    files["api-a/.env"] = ("DATABASE_URL=postgresql://app:S3CR3T-ENV@db:5432/orders?password=S3CR3T-ENV-Q\n"
                           "API_TOKEN=S3CR3T-ENV-TOKEN\n")
    files["api-a/app/db.py"] = files["api-a/app/db.py"].replace("import asyncpg\n", "import asyncpg\nfrom dotenv import load_dotenv\n\nload_dotenv()\n")
    files["api-a/app/settings.py"] = SETTINGS
    files["api-a/app/cache.py"] = ("import redis.asyncio as redis\n\nfrom app.settings import settings\n\n"
                                   "client = redis.from_url(settings.redis_url)\n")
    out = scan_snapshot(snapshot(files), "scan-1")
    validate_artifacts(out)
    assert "S3CR3T" not in dump(out) and "S3CR3T" not in caplog.text
    nodes = out["code_flow.json"]["nodes"]
    # the safe parts stay: the database kind, host, port and name the settings give
    assert {(node["system"], node.get("host"), node.get("port")) for node in nodes.values() if node["kind"] == "database"} \
        == {("postgresql", "db", 5432), ("redis", "cache", 6379)}


SECRET_ERROR = "connect postgresql://app:S3CR3T-DIAG@db:5432/x?password=S3CR3T-DIAG-Q failed; token=S3CR3T-DIAG-T"


def _raise(*args, **kwargs):
    raise ValueError(SECRET_ERROR)


def test_no_secret_of_a_failure_reaches_the_diagnostics_or_the_log(on, monkeypatch, caplog):
    caplog.set_level("DEBUG")
    from sade_code_worker.scan import python as python_adapter
    monkeypatch.setattr(python_adapter, "_routes", _raise)
    out = scan_snapshot(snapshot(), "scan-1")
    failure = [issue["detail"] for issue in out["code_inventory.json"]["scan"]["issues"]
               if issue["code"] == "PYTHON_ANALYSIS_FAILED"]
    assert failure and all("db:5432" in detail for detail in failure)          # the safe host stays
    assert "S3CR3T" not in dump(out) and "S3CR3T" not in caplog.text


def test_no_secret_of_an_analyzer_exception_reaches_the_result_the_log_or_the_raised_error(on, monkeypatch, caplog):
    caplog.set_level("DEBUG")
    from sade_code_worker.scan import python as python_adapter
    monkeypatch.setattr(python_adapter, "analyze_fastapi", _raise)
    out = scan_snapshot(snapshot(), "scan-1")                   # the Rust analysis still runs
    failure = [issue["detail"] for issue in out["code_flow.json"]["scan"]["issues"]
               if issue["code"] == "LANGUAGE_ANALYSIS_FAILED"]
    assert failure and "S3CR3T" not in dump(out)
    only_python = {path: text for path, text in FLOWS.items() if not path.startswith("agent/")}
    with pytest.raises(ValueError) as raised:                   # nothing else ran: the scan fails with the error
        scan_snapshot(snapshot(only_python), "scan-1")
    assert "S3CR3T" not in str(raised.value) and "db:5432" in str(raised.value)
    assert "S3CR3T" not in caplog.text


def test_an_unsupported_python_dependency_in_a_one_line_list_is_found():
    from sade_code_worker.pyrs_sources import unsupported_dependencies
    files = {"setup.py": 'setup(name="django tools", install_requires=["fastapi>=0.100", "Django[argon2]>=4"])\n',
             "pyproject.toml": '[project]\ndescription = "flask helpers"\ndependencies = ["flask ; python_version>\'3\'"]\n'
                               '[project.optional-dependencies]\ndev = ["django"]\n'}
    assert sorted((item["manifest"], item["name"], item["line"])
                  for item in unsupported_dependencies(files, None, "python")) == [
        ("pyproject.toml", "Flask", 3), ("setup.py", "Django", 1)]


def _server_port(compose: str, main: str, extra: dict | None = None):
    from sade_code_worker.scan.compose_config import analyze_compose
    from sade_code_worker.scan.python import analyze_fastapi
    files = {"compose.yaml": compose, "other/requirements.txt": "fastapi\nuvicorn\n",
             "other/otherapp.py": "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/o')\ndef o():\n"
                                  "    return []\n" + main, **(extra or {})}
    ledger = analyze_fastapi(files, analyze_compose(files)).ir_ledger
    return [config.value for config in ledger.configs if config.key == "uvicorn.port"]


def test_the_server_command_decides_the_port_over_uvicorn_run_in_code():
    # a server command without --port listens on its default; uvicorn.run(port=) under __main__ is not what it runs
    main = '\nimport uvicorn\n\nif __name__ == "__main__":\n    uvicorn.run(app, port=8001)\n'
    command = "services:\n  other:\n    build: ./other\n    command: uvicorn otherapp:app --host 0.0.0.0\n"
    assert _server_port(command, main) == []
    assert _server_port(command.replace("--host", "--port 9000 --host"), main) == [9000]
    plain = "services:\n  other:\n    build: ./other\n"
    assert _server_port(plain, main) == [8001]
    assert _server_port(plain, '\nif __name__ == "__main__":\n    import uvicorn\n    uvicorn.run(app, port=8003)\n') \
        == [8003]
    # only uvicorn.run counts: a project function named run is not the server
    assert _server_port(plain, "\ndef run(port):\n    return port\n\nrun(port=8002)\n") == []


def test_a_compose_command_replaces_the_dockerfile_cmd():
    # Compose `command: python otherapp.py` runs the script's uvicorn.run(port=9000), not the image's uvicorn CMD
    main = '\nimport uvicorn\n\nif __name__ == "__main__":\n    uvicorn.run(app, host="0.0.0.0", port=9000)\n'
    dockerfile = {"other/Dockerfile": 'FROM python:3.12\nCMD ["uvicorn", "otherapp:app", "--host", "0.0.0.0"]\n'}
    plain = "services:\n  other:\n    build: ./other\n"
    assert _server_port(plain + "    command: python otherapp.py\n", main, dockerfile) == [9000]
    assert _server_port(plain, main, dockerfile) == []


def test_an_api_below_a_prefix_hole_reaches_the_mapper_with_its_db_access_and_no_link(on):
    # F-API-18: the hole `{?NAME}` is kept whole in the Mapper key (its "?" is no query); the agent's call to /orders
    # never resolves to it, the code-worker's link targets keep the unresolved path out
    files = dict(FLOWS)
    files["api-a/app/main.py"] = "import os\n" + files["api-a/app/main.py"].replace(
        'prefix="/orders"', 'prefix=os.environ["ORDERS_PREFIX"]')
    out = scan_snapshot(snapshot(files), "scan-1")
    mapped, _ = _mapped(out)
    rows = {api["sade.api_key"]: api["sade.code"]["db_access"] for api in mapped["sade.apis"]}
    assert {"api-a:POST:/{?ORDERS_PREFIX}", "api-a:GET:/{?ORDERS_PREFIX}/{}"} <= set(rows)
    assert rows["api-a:POST:/{?ORDERS_PREFIX}"] and rows["api-a:GET:/{?ORDERS_PREFIX}/{}"]
    flow = out["code_flow.json"]
    agent = [edge for edge in _edges(flow, "http_call") if flow["nodes"][edge["from"]]["name"] == "agent"]
    assert agent and all(edge["resolution"] != "resolved" and "target_api" not in edge for edge in agent)
    from sade_analysis_worker.mapping.paths import code_path_key
    assert code_path_key("/{?A}/x/", {"code": {"language": "python"}}) == "/{?A}/x"
    assert code_path_key("/{?A}/x", {"code": {"language": "java"}}) == "/{"   # other languages: the rule unchanged


def test_a_snapshot_without_python_or_rust_manifests_does_not_load_the_analyzers(on, monkeypatch):
    """Stage 7 cost: the presence check answers False without importing the FastAPI / Rust analyzers."""
    import sys
    from types import SimpleNamespace
    from sade_code_worker.scan.languages import python_rust_present
    for name in ("sade_code_worker.scan.python", "sade_code_worker.scan.rust"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    files = {"app.js": "require('express')", "pom.xml": "<project/>", "src/main.py": "import os"}
    assert not python_rust_present(SimpleNamespace(files=files, scan_root=None))
    assert "sade_code_worker.scan.python" not in sys.modules and "sade_code_worker.scan.rust" not in sys.modules
    # with a manifest the check still reads it
    assert python_rust_present(SimpleNamespace(files={**files, "requirements.txt": "fastapi\n"}, scan_root=None))
