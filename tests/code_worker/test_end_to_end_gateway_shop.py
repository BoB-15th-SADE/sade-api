"""A9: one repository fixture end to end - gateway rules -> CodeScan artifacts -> sensitive classification -> mapper
-> Inventory, Flows and priority. fixtures/gateway_shop: a public nginx edge (/api/ open, /ops/ for 10.0.0.0/8 only) in
front of a Spring Cloud Gateway (orders, members with a Header predicate, ops) in front of two Spring services.

What the pipeline gets right is asserted; where a stage disagrees with what the code means, the expected answer is
written as a strict xfail (it fails the suite the day it is fixed, so the mark is removed then)."""

from pathlib import Path

import pytest

from sade_analysis_worker.mapping.build import build_results
from sade_analysis_worker.mapping.model import MappingInputs
from sade_code_worker.analysis.sensitive.pipeline import analyze
from sade_code_worker.analysis.sensitive.worker import _for_storage
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

ROOT = Path(__file__).parent / "fixtures" / "gateway_shop"


def _files():
    return {path.relative_to(ROOT).as_posix(): path.read_text(encoding="utf-8")
            for path in sorted(ROOT.rglob("*")) if path.is_file()}


@pytest.fixture(scope="module")
def pipeline():
    return _run(_files())


# The same repository with a Caddy edge instead of nginx: the Caddyfile says what edge/nginx.conf says
CADDYFILE = """api.shop.example {
	handle_path /api/* {
		reverse_proxy gateway:8080
	}
	@ops_outside {
		path /ops/*
		not remote_ip 10.0.0.0/8
	}
	respond @ops_outside 403
	reverse_proxy /ops/* gateway:8080
}
"""


@pytest.fixture(scope="module")
def caddy_pipeline():
    files = _files()
    del files["edge/nginx.conf"]
    files["edge/Caddyfile"] = CADDYFILE
    files["docker-compose.yml"] = files["docker-compose.yml"].replace(
        "image: nginx:1.27", "image: caddy:2").replace("./edge/nginx.conf:/etc/nginx/nginx.conf:ro", "./edge/Caddyfile:/etc/caddy/Caddyfile:ro")
    files["sade-routing.yml"] = files["sade-routing.yml"].replace("kind: nginx", "kind: caddy").replace("edge/nginx.conf", "edge/Caddyfile")
    assert "edge/Caddyfile" in files["sade-routing.yml"] and "caddy:2" in files["docker-compose.yml"]
    return _run(files)


def _run(files):
    artifacts = scan_snapshot(SourceSnapshot("fixture/gateway_shop", "https://github.com/fixture/gateway_shop",
                                             "f" * 40, None, files), "e2e")
    inventory, flow = artifacts["code_inventory.json"], artifacts["code_flow.json"]
    openapi = {name.removeprefix("OpenAPI/").removesuffix(".json"): document
               for name, document in artifacts.items() if name.startswith("OpenAPI/")}
    bundle = {"inventory": inventory, "flow": flow, "openapi": openapi}
    report, _ = analyze(bundle, {}, "2026-11-30T00:00:00Z")
    sensitive = _for_storage(bundle, report)
    mapped, mapped_flow = build_results(MappingInputs(
        "run-e2e", code_inventory=inventory, code_flow=flow, code_sensitive=sensitive, code_analysis={"status": "completed"},
        generated_specs=tuple(openapi[name] for name in sorted(openapi))))
    return {"inventory": inventory, "flow": flow, "sensitive": sensitive,
            "apis": {api["sade.api_key"]: api for api in mapped["sade.apis"]},
            "nodes": {node["label"]: node for node in mapped_flow["nodes"]}}


def _code_api(pipeline, method, path):
    return next(api for api in pipeline["inventory"]["apis"] if (api["method"], api["path"]) == (method, path))


def test_gateway_rules_become_route_edges_with_their_conditions(pipeline):
    flow = pipeline["flow"]
    routes = {(flow["nodes"][edge["from"]]["name"], flow["nodes"][edge["to"]]["name"], edge["route"]["match"]["path"]):
              edge["route"].get("conditions") for edge in flow["edges"] if edge["kind"] == "route"}
    assert routes == {("edge", "gateway", "/api/"): None, ("edge", "gateway", "/ops/"): ["remoteaddr"],
                      ("gateway", "order-service", "/orders"): None, ("gateway", "member-service", "/members"): ["header"],
                      ("gateway", "order-service", "/ops"): None}
    # the entry (nothing forwards to the nginx edge) carries the code scan's judgement: a public host; the gateway
    # behind it does not need one
    judged = {(flow["nodes"][edge["from"]]["name"], edge["route"]["match"]["path"]): edge["route"].get("edge")
              for edge in flow["edges"] if edge["kind"] == "route"}
    # /ops/ has allow / deny: its access conditions are not verified, so its edge is not known
    assert judged == {("edge", "/api/"): True, ("edge", "/ops/"): None, ("gateway", "/orders"): None,
                      ("gateway", "/members"): None, ("gateway", "/ops"): None}


def test_code_scan_exposure_follows_both_gateways(pipeline):
    orders = _code_api(pipeline, "POST", "/orders")["exposure"]
    assert orders["status"] == "EXPOSED" and [u["url"] for u in orders["urls"]] == ["https://api.shop.example/api/orders"]
    members = _code_api(pipeline, "GET", "/members/{id}")["exposure"]
    assert members["status"] == "UNKNOWN" and members["urls"][0]["conditions"] == ["header"]
    # /ops/ at the edge is for 10.0.0.0/8 only, but /api/ forwards everything to the gateway: /api/ops/stats is open
    stats = _code_api(pipeline, "GET", "/ops/stats")["exposure"]
    assert stats["status"] == "EXPOSED"
    assert {(u["url"], tuple(u.get("conditions") or ())) for u in stats["urls"]} == {
        ("https://api.shop.example/api/ops/stats", ()), ("https://api.shop.example/ops/stats", ("remoteaddr",))}


def test_code_scan_flows_and_sensitive_fields(pipeline):
    database = [edge for edge in pipeline["flow"]["edges"] if edge["kind"] == "database_access"]
    assert [(edge["entry_api"]["path"], edge["resolution"]) for edge in database] == [("/orders", "resolved")]
    labels = {(item["path"], tuple(item["field_path"]), tuple(item["labels"])) for item in pipeline["sensitive"]}
    assert ("/orders", ("email",), ("email",)) in labels and ("/members/{id}", ("phoneNumber",), ("phone",)) in labels
    taint = _code_api(pipeline, "POST", "/orders")["code"]["privacy_taint"]
    assert ("email", "log") in {(f["source"]["field"], f["sink"]["kind"]) for f in taint["findings"]}


def test_mapper_inventory_exposure_and_priority(pipeline):
    apis = pipeline["apis"]
    assert (apis["order-service:POST:/orders"]["sade.external"], apis["order-service:POST:/orders"]["sade.reachable"]) == ("public", True)
    assert (apis["member-service:GET:/members/{}"]["sade.external"], apis["member-service:GET:/members/{}"]["sade.reachable"]) == ("unknown", None)
    assert apis["order-service:GET:/ops/stats"]["sade.external"] == "public"
    signals = apis["order-service:POST:/orders"]["sade.priority"]["signals"]
    assert (signals["S"], signals["E"]) == (True, True)               # personal data, exposed
    assert apis["order-service:POST:/orders"]["sade.priority"]["context"]["W"] is True   # writes the database
    assert apis["member-service:GET:/members/{}"]["sade.priority"]["signals"]["S"] is True
    assert apis["member-service:GET:/members/{}"]["sade.priority"]["signals"]["E"] is None


def test_mapper_flow_nodes(pipeline):
    nodes = pipeline["nodes"]
    assert (nodes["order-service"]["exposed"], nodes["order-service"]["sensitive"]) == (True, True)
    assert (nodes["member-service"]["exposed"], nodes["member-service"]["sensitive"]) == (False, True)


def test_the_value_written_to_the_database_is_a_finding(pipeline):
    taint = _code_api(pipeline, "POST", "/orders")["code"]["privacy_taint"]
    assert ("email", "database") in {(f["source"]["field"], f["sink"]["kind"]) for f in taint["findings"]}


def test_the_outside_path_through_both_gateways_reaches_the_inventory(pipeline):
    paths = [row["path"] for row in pipeline["apis"]["order-service:POST:/orders"]["sade.external_paths"]]
    assert "/api/orders" in paths


def test_caddy_edge_gives_the_same_route_edges_and_exposure(caddy_pipeline):
    flow = caddy_pipeline["flow"]
    routes = {(flow["nodes"][edge["from"]]["name"], flow["nodes"][edge["to"]]["name"], edge["route"]["match"]["path"]):
              edge["route"].get("conditions") for edge in flow["edges"] if edge["kind"] == "route"}
    assert routes == {("edge", "gateway", "/api/"): None, ("edge", "gateway", "/ops/"): ["remoteaddr"],
                      ("gateway", "order-service", "/orders"): None, ("gateway", "member-service", "/members"): ["header"],
                      ("gateway", "order-service", "/ops"): None}
    edges = {edge["route"]["match"]["path"]: edge["route"] for edge in flow["edges"]
             if edge["kind"] == "route" and flow["nodes"][edge["from"]]["name"] == "edge"}
    assert {path: route["gateway_kind"] for path, route in edges.items()} == {"/api/": "caddy", "/ops/": "caddy"}
    assert (edges["/api/"].get("edge"), edges["/ops/"].get("edge")) == (True, None)
    assert [c["value"] for c in edges["/ops/"]["access_scope_evidence"][0]["controls"]] == ["10.0.0.0/8", "all"]
    orders = _code_api(caddy_pipeline, "POST", "/orders")["exposure"]
    assert orders["status"] == "EXPOSED" and [u["url"] for u in orders["urls"]] == ["https://api.shop.example/api/orders"]
    stats = _code_api(caddy_pipeline, "GET", "/ops/stats")["exposure"]
    assert stats["status"] == "EXPOSED"
    assert {(u["url"], tuple(u.get("conditions") or ())) for u in stats["urls"]} == {
        ("https://api.shop.example/api/ops/stats", ()), ("https://api.shop.example/ops/stats", ("remoteaddr",))}
    apis = caddy_pipeline["apis"]
    assert apis["order-service:POST:/orders"]["sade.external"] == "public"
    assert apis["member-service:GET:/members/{}"]["sade.external"] == "unknown"
