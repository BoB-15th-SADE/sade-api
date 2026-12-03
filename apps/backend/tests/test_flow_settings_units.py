"""Tests that need no database: Flow layers, size limit, explore, settings validation, results_stale."""

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from sade_backend.dev.fake_results import fake_flow
from sade_backend.main import app
from sade_backend.models import FlowResponse, SettingsPatch
from sade_backend.services import flow
from sade_backend.services.results import Run, results_stale

client = TestClient(app)


def test_service_name_collision_survives_flow_response_filtering():
    warning = {"name": "api", "scopes": [{"service": "api--a", "repository": "team/a", "scan_root": None},
                                           {"service": "api--b", "repository": "team/b", "scan_root": None}],
               "log_matching": "unassigned_without_explicit_scope"}
    graph = flow.Graph.from_payload({"nodes": [], "edges": [], "sade.service_name_collisions": [warning]})
    response = FlowResponse.model_validate(flow.truncate(flow.filter_layers(graph, [])).response())
    assert response.service_name_collisions[0].name == "api"
    assert response.service_name_collisions[0].scopes[0].repository == "team/a"


def graph(edges: list[tuple[str, str]], counts: dict[tuple[str, str], int] | None = None) -> flow.Graph:
    ids = sorted({i for e in edges for i in e})
    return flow.Graph(
        nodes=[{"id": i} for i in ids],
        edges=[
            {"id": f"{s}->{t}#http", "source": s, "target": t, "count": (counts or {}).get((s, t), 0)}
            for s, t in edges
        ],
    )


def ids(items: list[dict]) -> set[str]:
    return {i["id"] for i in items}


# layers


def test_fake_flow_matches_the_contract():
    body = FlowResponse.model_validate(flow.Graph.from_payload(fake_flow()).response()).model_dump(by_alias=True)
    assert {n["type"] for n in body["nodes"]} == {"service", "clients", "database", "external"}
    assert {e["kind"] for e in body["edges"]} == {"http", "route", "database"}
    assert {e["code"] for e in body["edges"]} == {"resolved", "candidate", None}
    assert {e["observed"] for e in body["edges"]} == {True, False}
    assert not any(e["code"] is None and not e["observed"] for e in body["edges"])
    assert all(body["layers"][name]["nodes"] for name in ("code", "spec", "log"))
    assert body["unresolved"][0]["from"] == "svc:order-service"
    assert {n["id"] for n in body["nodes"] if n["type"] == "service"} == {
        "svc:api-gateway", "svc:user-service", "svc:order-service", "svc:payment-service",
    }


def test_fake_flow_attack_path_fields():
    body = FlowResponse.model_validate(flow.Graph.from_payload(fake_flow()).response()).model_dump(by_alias=True)
    nodes = {n["id"]: n for n in body["nodes"]}
    edges = {e["id"]: e for e in body["edges"]}
    assert nodes["svc:order-service"]["bypass"] and nodes["svc:order-service"]["exposed"]
    assert nodes["svc:user-service"]["exposed"] and not nodes["svc:user-service"]["bypass"]
    # api-gateway has no APIs of its own; Clients call it, so it is exposed
    assert nodes["svc:api-gateway"]["exposed"] and not nodes["svc:api-gateway"]["bypass"]
    assert not any(n["exposed"] or n["bypass"] for n in body["nodes"] if n["type"] != "service")
    assert all(h and ":" not in h for n in body["nodes"] if n["type"] == "service" for h in n["hosts"])
    route = edges["svc:api-gateway->svc:user-service#route"]["apis"]
    assert route and all(a["from_api"] is None for a in route)
    assert any(a["response_labels"] for a in route) and any(a["request_labels"] for a in route)
    ext = edges["svc:payment-service->ext:api.pg-gateway.example:443#http"]["apis"]
    assert ext == [{"from_api": "payment-service:POST:/api/payments/{}/refund", "to_api": None,
                    "request_labels": ["account_number"], "response_labels": [], "estimated": True}]
    for e in body["edges"]:
        if e["kind"] == "database":
            assert e["apis"] == [] and e["labels_estimated"] is True
        else:
            assert e["tables"] == [] and e["labels"] == [] and e["labels_estimated"] is False
        if e["code"] is None:
            assert e["apis"] == []  # log-only edges have no API pairs
    db = edges["svc:order-service->db:postgresql/order-db:5432/orders#database"]
    assert db["tables"][0]["schema"] == "public" and db["tables"][0]["operation"] == "read_write"
    assert db["tables"][0]["by_api"] and db["labels"]


def test_explore_keeps_unresolved_of_reached_nodes_only():
    g = flow.Graph.from_payload(fake_flow())
    down = flow.explore(g, "svc:order-service", direction="downstream", depth=1)
    assert down.unresolved == [{"from": "svc:order-service", "kind": "http", "count": 2}]
    db = flow.explore(g, "db:postgresql/user-db:5432/users", direction="upstream", depth=1)
    assert ids(db.nodes) == {"db:postgresql/user-db:5432/users", "svc:user-service"}
    assert db.unresolved == []
    gateway = flow.explore(g, "client:clients", direction="downstream", depth=1)
    assert gateway.unresolved == [
        {"from": "svc:order-service", "kind": "http", "count": 2}, {"from": "svc:api-gateway", "kind": "route", "count": 1},
    ]


def test_log_layer_keeps_observed_edges_and_their_nodes():
    g = flow.filter_layers(flow.Graph.from_payload(fake_flow()), ["log"])
    assert g.edges and all(e["observed"] for e in g.edges)
    ends = {i for e in g.edges for i in (e["source"], e["target"])}
    assert ids(g.nodes) == ends
    assert g.unresolved == []  # unresolved is code evidence


def test_layers_are_a_union():
    full = flow.Graph.from_payload(fake_flow())
    code = flow.filter_layers(full, ["code"])
    log = flow.filter_layers(full, ["log"])
    both = flow.filter_layers(full, ["code", "log"])
    assert ids(both.edges) == ids(code.edges) | ids(log.edges)
    assert ids(both.nodes) == ids(code.nodes) | ids(log.nodes)
    assert both.unresolved == full.unresolved


def test_spec_layer_has_service_nodes_only():
    g = flow.filter_layers(flow.Graph.from_payload(fake_flow()), ["spec"])
    assert g.edges == []
    assert ids(g.nodes) == {"svc:user-service", "svc:payment-service"}
    body = g.response()
    assert body["layers"]["code"]["edges"] == []  # layer lists only name what is still in the graph


def test_no_layers_keeps_everything():
    full = flow.Graph.from_payload(fake_flow())
    assert flow.filter_layers(full, ()) is full


# size limit


def test_truncate_keeps_busiest_edges_and_both_ends():
    g = graph([("a", "b"), ("b", "c"), ("c", "d"), ("x", "y")], {("c", "d"): 9, ("a", "b"): 5, ("x", "y"): 1})
    cut = flow.truncate(g, max_nodes=10, max_edges=2)
    assert cut.truncated
    assert ids(cut.edges) == {"c->d#http", "a->b#http"}
    for e in cut.edges:
        assert {e["source"], e["target"]} <= ids(cut.nodes)


def test_truncate_by_nodes_never_leaves_dangling_edges():
    g = graph([("a", "b"), ("c", "d"), ("e", "f")], {("a", "b"): 3, ("c", "d"): 2, ("e", "f"): 1})
    cut = flow.truncate(g, max_nodes=3, max_edges=100)
    assert cut.truncated and len(cut.nodes) == 3
    assert ids(cut.edges) == {"a->b#http"}
    for e in cut.edges:
        assert {e["source"], e["target"]} <= ids(cut.nodes)


def test_truncate_keeps_focus_first():
    g = graph([("a", "b"), ("c", "d")], {("a", "b"): 100})
    cut = flow.truncate(g, max_nodes=2, max_edges=10, keep=["c"])
    assert "c" in ids(cut.nodes)


def test_small_graph_is_not_truncated():
    g = flow.Graph.from_payload(fake_flow())
    cut = flow.truncate(g)
    assert not cut.truncated and len(cut.nodes) == len(g.nodes) and len(cut.edges) == len(g.edges)


def test_layers_then_limit_on_a_large_graph():
    n = 3000
    edges = [(f"n{i:05d}", f"n{i + 1:05d}") for i in range(n)]
    g = graph(edges, {e: i for i, e in enumerate(edges)})
    cut = flow.truncate(g)
    assert cut.truncated and len(cut.nodes) <= flow.MAX_NODES and len(cut.edges) <= flow.MAX_EDGES
    for e in cut.edges:
        assert {e["source"], e["target"]} <= ids(cut.nodes)


# explore

CHAIN = [("client", "a"), ("a", "b"), ("b", "c"), ("c", "d"), ("client", "sib"), ("sib", "b"), ("x", "a")]


def test_downstream_depth_1_is_direct_neighbours():
    part = flow.explore(graph(CHAIN), "a", direction="downstream", depth=1)
    assert ids(part.nodes) == {"a", "b"}
    assert ids(part.edges) == {"a->b#http"}


def test_depth_reaches_further():
    part = flow.explore(graph(CHAIN), "a", direction="downstream", depth=3)
    assert ids(part.nodes) == {"a", "b", "c", "d"}


def test_upstream_follows_edges_backwards():
    part = flow.explore(graph(CHAIN), "b", direction="upstream", depth=2)
    assert ids(part.nodes) == {"b", "a", "sib", "client", "x"}


def test_both_excludes_siblings():
    # sib also calls b, but reaching it from a would need a turn (a <- client -> sib)
    part = flow.explore(graph(CHAIN), "a", direction="both", depth=2)
    assert ids(part.nodes) == {"a", "b", "c", "client", "x"}
    assert "sib" not in ids(part.nodes)


def test_cycle_ends():
    g = graph([("a", "b"), ("b", "c"), ("c", "a")])
    part = flow.explore(g, "a", direction="both", depth=5)
    assert ids(part.nodes) == {"a", "b", "c"}
    assert len(part.edges) == 3


def test_fake_flow_downstream_and_cycle():
    g = flow.Graph.from_payload(fake_flow())
    down = flow.explore(g, "svc:order-service", direction="downstream", depth=1)
    assert ids(down.nodes) == {
        "svc:order-service", "svc:payment-service", "db:postgresql/order-db:5432/orders",
        "db:log/order-service/redis/order-cache:6379", "ext:geo.example.com",
    }
    # client -> order -> payment -> pg gateway: the shortest way there is 3 steps
    chain = flow.explore(g, "client:clients", direction="downstream", depth=3)
    assert "ext:api.pg-gateway.example:443" in ids(chain.nodes)
    short = flow.explore(g, "client:clients", direction="downstream", depth=2)
    assert "ext:api.pg-gateway.example:443" not in ids(short.nodes)


def test_unknown_focus():
    with pytest.raises(KeyError):
        flow.explore(graph(CHAIN), "nope", direction="both", depth=2)


# settings validation


@pytest.mark.parametrize(
    "body, loc",
    [
        ({"internal_networks": ["10.0.0.1/8"]}, ["internal_networks", 0]),
        ({"internal_networks": ["10.0.0.0"]}, ["internal_networks", 0]),
        ({"internal_networks": ["10.0.0.0/33"]}, ["internal_networks", 0]),
        ({"internal_networks": ["not-a-network"]}, ["internal_networks", 0]),
        ({"partner_ips": [{"name": "acme", "cidr": "203.0.113.5/24"}]}, ["partner_ips", 0, "cidr"]),
        ({"partner_ips": [{"name": "", "cidr": "203.0.113.0/24"}]}, ["partner_ips", 0, "name"]),
        ({"partner_ips": [{"name": " acme", "cidr": "203.0.113.0/24"}]}, ["partner_ips", 0, "name"]),
        ({"partner_ips": None}, ["partner_ips"]),
        ({"service_aliases": [{"alias": "u", "service": "user-service"}, {"alias": "u", "service": "x"}]},
         ["service_aliases"]),
        ({"gateway_rules": [{"prefix": "cart", "service": "c", "rewrite_to": "/"}]}, ["gateway_rules", 0, "prefix"]),
        ({"gateway_rules": [{"prefix": "/cart", "service": "c", "rewrite_to": ""}]}, ["gateway_rules", 0, "rewrite_to"]),
        ({"gateway_rules": [{"prefix": "/c", "service": "c", "rewrite_to": "/"},
                            {"prefix": "/c", "service": "d", "rewrite_to": "/"}]}, ["gateway_rules"]),
        ({"context_paths": [{"service": "s", "path": "api"}]}, ["context_paths", 0, "path"]),
        ({"context_paths": [{"service": "s", "path": "/a"}, {"service": "s", "path": "/b"}]}, ["context_paths"]),
        ({"address_services": [{"address": "pay:8080", "service": "p"}, {"address": "pay:8080", "service": "q"}]},
         ["address_services"]),
        ({"address_services": [{"address": "http://pay", "service": "p"}]}, ["address_services", 0, "address"]),
        ({"service_aliases": [{"alias": "a", "service": "b", "extra": 1}]}, ["service_aliases", 0, "extra"]),
        ({"bogus": []}, ["bogus"]),
    ],
)
def test_settings_patch_rejects(body, loc):
    with pytest.raises(ValidationError) as e:
        SettingsPatch.model_validate({"base_version": 1, **body})
    assert [list(err["loc"]) for err in e.value.errors()][0] == loc


def test_settings_patch_with_only_base_version_has_no_changes():
    assert SettingsPatch.model_validate({"base_version": 2}).changes() == {}


def test_settings_patch_keeps_only_sent_fields_and_normalizes_cidr():
    patch = SettingsPatch.model_validate(
        {
            "base_version": 3,
            "internal_networks": ["10.0.0.0/255.0.0.0", "fd00::/8"],
            "address_services": [{"address": "[fd00::1]:8443", "service": "pay"}, {"address": "pay.local", "service": "pay"}],
            "partner_ips": [],
        }
    )
    assert patch.changes() == {
        "internal_networks": ["10.0.0.0/8", "fd00::/8"],
        "partner_ips": [],
        "address_services": [{"address": "[fd00::1]:8443", "service": "pay"}, {"address": "pay.local", "service": "pay"}],
    }


def test_settings_patch_422_over_http():
    r = client.patch("/api/v1/settings", json={"base_version": 1, "internal_networks": ["10.0.0.1/8"]})
    assert r.status_code == 422
    assert r.headers["content-type"] == "application/problem+json"
    assert r.json()["errors"][0]["loc"] == ["body", "internal_networks", 0]


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/flow?layers=code,,log",
        "/api/v1/flow?layers=db",
        "/api/v1/flow/explore",
        "/api/v1/flow/explore?focus=svc:a&depth=0",
        "/api/v1/flow/explore?focus=svc:a&depth=6",
        "/api/v1/flow/explore?focus=svc:a&direction=sideways",
        "/api/v1/services?limit=501",
        "/api/v1/apis?exposure=outside",
        "/api/v1/apis?external=partner",
        "/api/v1/apis?exposure=public,,partner",
        "/api/v1/apis?reachable=maybe",
        "/api/v1/apis?gateway_bypass=false",
    ],
)
def test_query_format_errors_are_422_without_db(path):
    r = client.get(path)
    assert r.status_code == 422
    assert r.headers["content-type"] == "application/problem+json"


def test_openapi_lists_new_response_models():
    doc = client.get("/api/v1/openapi.json").json()

    def ref(path, method="get", code="200"):
        return doc["paths"][path][method]["responses"][code]["content"]["application/json"]["schema"]["$ref"]

    assert ref("/api/v1/services").endswith("/ServicePage")
    assert ref("/api/v1/flow").endswith("/FlowResponse")
    assert ref("/api/v1/flow/explore").endswith("/ExploreResponse")
    assert ref("/api/v1/settings").endswith("/Settings")
    assert ref("/api/v1/settings", "patch").endswith("/SettingsSaved")
    assert ref("/api/v1/settings", "patch", "202").endswith("/SettingsSaved")
    assert "409" in doc["paths"]["/api/v1/settings"]["patch"]["responses"]
    assert "from" in doc["components"]["schemas"]["Unresolved"]["properties"]


def test_openapi_has_the_v1_2_fields():
    schemas = client.get("/api/v1/openapi.json").json()["components"]["schemas"]
    assert {"external", "exposure", "reachable", "gateway_bypass"} <= set(schemas["ApiListItem"]["required"])
    assert schemas["ApiListItem"]["properties"]["external"]["enum"] == ["public", "none", "unknown"]
    assert "settings_gateway" in schemas["ApiDetail"]["properties"]["exposure_from"]["items"]["enum"]
    assert "exposure_from" in schemas["ApiDetail"]["properties"]
    assert {"exposed_apis", "bypass_apis"} <= set(schemas["Counts"]["required"])
    assert {"exposed", "bypass"} <= set(schemas["FlowNode"]["required"])
    assert {"apis", "tables", "labels", "labels_estimated"} <= set(schemas["FlowEdge"]["required"])
    assert {"from_api", "to_api", "request_labels", "response_labels", "estimated"} <= set(schemas["EdgeApi"]["required"])
    assert {"name", "schema", "operation", "by_api"} <= set(schemas["EdgeTable"]["properties"])
    assert "unresolved" in schemas["ExploreGraph"]["required"]


def test_openapi_has_the_v1_6_fields():
    spec = client.get("/api/v1/openapi.json").json()
    schemas = spec["components"]["schemas"]
    assert "base_urls" in schemas["ApiListItem"]["required"]
    assert "external_paths" in schemas["ApiDetail"]["required"]
    assert "auth_summary" in schemas["Access"]["required"]
    assert schemas["Access"]["properties"]["auth_summary"]["enum"] == ["required", "none", "mismatch", "unknown"]
    assert set(schemas["BaseUrl"]["required"]) == {"url", "from", "calls"}
    assert set(schemas["ExternalPath"]["required"]) == {"path", "from"}
    params = {p["name"]: p for p in spec["paths"]["/api/v1/apis"]["get"]["parameters"]}
    assert "auth" in params
    assert {"external", "-external", "auth", "base_url", "-last_seen"} <= set(params["sort"]["schema"]["enum"])


# results_stale


def _run(settings_version: str | None = "1", inputs: dict | None = None) -> Run:
    return Run(run_id="r", finished_at=datetime(2026, 11, 6, tzinfo=UTC), inputs=inputs or {},
               settings_version=settings_version)


def test_stale_without_run_depends_on_inputs():
    assert results_stale(None, {"code": None, "spec": None, "log": None}) is False
    assert results_stale(None, {"code": {"id": 1}, "spec": None, "log": None}) is True


def test_stale_when_settings_changed():
    none = {"code": None, "spec": None, "log": None}
    assert results_stale(_run("1"), none, 1) is False
    assert results_stale(_run("1"), none, 2) is True
    assert results_stale(_run(None), none, 1) is True
    assert results_stale(_run(None), none, None) is False  # no ops.settings table yet


def test_stale_when_input_changed():
    latest = {"code": {"id": 7}, "spec": None, "log": None}
    assert results_stale(_run(inputs={"code": {"id": 7}}), latest, 1) is False
    assert results_stale(_run(inputs={"code": {"id": 6}}), latest, 1) is True
