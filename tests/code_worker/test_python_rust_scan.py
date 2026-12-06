"""FastAPI / Rust stage 2: the representative flows (Rust -> FastAPI A -> FastAPI B / PostgreSQL / Redis) end to end in
the scanner, the switches, the link certainty rules (G6-1) and the sensitive-value rule."""

import copy

import pytest

from sade_analysis_worker.mapping import MappingInputs, build_results
from sade_backend.models import DbAccess

from .pyrs_fixtures import FLOWS, dump, snapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts
from sade_code_worker.scan.ir.sanitize import dsn_parts, safe_env, safe_text, safe_url


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setenv("SADE_LANG_PYTHON", "1")
    monkeypatch.setenv("SADE_LANG_RUST", "1")


def _edges(flow, kind):
    return [edge for edge in flow["edges"] if edge["kind"] == kind]


def test_switches_off_take_the_old_path(monkeypatch):
    monkeypatch.delenv("SADE_LANG_PYTHON", raising=False)
    monkeypatch.delenv("SADE_LANG_RUST", raising=False)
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
    assert "S3CR3T" not in dump(out)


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


def test_a_new_language_address_is_not_promoted_to_a_service_by_its_host_name(on):
    # option A: api-b listens on 9000, so api-b:7777 is an address the code names, not a verified call to api-b
    files = copy.deepcopy(FLOWS)
    files["api-a/app/clients.py"] = files["api-a/app/clients.py"].replace(
        'f"{API_B}/notifications"', '"http://api-b:7777/notifications"')
    _, flow = _mapped(scan_snapshot(snapshot(files), "scan-1"))
    assert ("svc:api-a", "ext:api-b:7777") in {(edge["source"], edge["target"]) for edge in flow["edges"]}
