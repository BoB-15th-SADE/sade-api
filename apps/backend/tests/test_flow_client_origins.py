"""Stored origin metadata survives response validation and graph views without reclassification."""

from contextlib import nullcontext
from copy import deepcopy
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from sade_backend.api import results as api
from sade_backend.main import app
from sade_backend.models import FlowNode
from sade_backend.services import flow
from sade_backend.services.results import Run


ORIGINS = [
    {"scope": "public", "partner_name": None, "partner_cidrs": [], "settings_version": 1,
     "ip_count": 2, "ips_truncated": False, "complete": True, "reasons": []},
    {"scope": "partner", "partner_name": "Partner A", "partner_cidrs": ["203.0.113.0/24"],
     "settings_version": 1, "ip_count": 101, "ips_truncated": True, "complete": True, "reasons": []},
    {"scope": "internal", "partner_name": None, "partner_cidrs": [], "settings_version": 1,
     "ip_count": 2, "ips_truncated": False, "complete": False, "reasons": ["incomplete_ip_counts"]},
    {"scope": "unknown", "partner_name": None, "partner_cidrs": [], "settings_version": 1,
     "ip_count": 1, "ips_truncated": False, "complete": True, "reasons": ["ambiguous_partner"]},
    {"scope": "unknown", "partner_name": None, "partner_cidrs": [], "settings_version": 1,
     "ip_count": 0, "ips_truncated": False, "complete": True, "reasons": ["missing_or_invalid_ip"]},
    {"scope": "unknown", "partner_name": None, "partner_cidrs": [], "settings_version": None,
     "ip_count": 2, "ips_truncated": False, "complete": True, "reasons": ["settings_unavailable"]},
    {"scope": "unknown", "partner_name": None, "partner_cidrs": [], "settings_version": 1,
     "ip_count": None, "ips_truncated": True, "complete": False,
     "reasons": ["ambiguous_partner", "incomplete_ip_counts"]},
    {"scope": "legacy", "partner_name": None, "partner_cidrs": [], "settings_version": None,
     "ip_count": None, "ips_truncated": None, "complete": False, "reasons": ["legacy_input"]},
]


def node(node_id, node_type="clients"):
    return {"id": node_id, "type": node_type, "label": "Opaque stored label",
            "sources": {"code": False, "spec": False, "log": True}, "hosts": [],
            "ips": ["203.0.113.7", "2001:db8::7"], "system": None,
            "sensitive": False, "exposed": False, "bypass": False}


def payload(origin):
    # Consumers must not derive a scope or Partner identity from this opaque ID/label.
    root = node("client:opaque-stored-id")
    if origin is not None:
        root["client_origin"] = deepcopy(origin)
        if origin["ip_count"] == 0:
            root["ips"] = []
        elif origin["ip_count"] == 1:
            root["ips"] = root["ips"][:1]
        elif origin["ip_count"] == 101:
            root["ips"] = [f"203.0.113.{i}" for i in range(1, 101)]
    nodes = [root, node("svc:a", "service"), node("svc:b", "service")]
    edges = [
        {"id": "root-a", "source": root["id"], "target": "svc:a", "kind": "http", "code": None,
         "observed": True, "count": 13, "apis": [], "tables": [], "labels": [], "labels_estimated": False},
        {"id": "a-b", "source": "svc:a", "target": "svc:b", "kind": "http", "code": "resolved",
         "observed": False, "count": 0, "apis": [], "tables": [], "labels": [], "labels_estimated": False},
    ]
    return {"nodes": nodes, "edges": edges, "unresolved": [],
            "layers": {"code": {"nodes": ["svc:a", "svc:b"], "edges": ["a-b"]},
                       "spec": {"nodes": ["svc:a"], "edges": []},
                       "log": {"nodes": [root["id"], "svc:a"], "edges": ["root-a"]}}}


@pytest.fixture
def stored(monkeypatch):
    graph = payload(None)
    pinned = Run("historical-run", datetime(2026, 11, 10, tzinfo=UTC), {}, settings_version="1")
    monkeypatch.setattr(api.db, "connection", lambda: nullcontext(object()))

    def resolve(conn, run_id):
        assert run_id == pinned.run_id
        return pinned

    monkeypatch.setattr(api.results, "resolve_run", resolve)
    monkeypatch.setattr(api.results, "get_flow", lambda conn, run_id: deepcopy(graph))
    # Explore also lists the traces through the focus (settings aliases, then ClickHouse); none here.
    monkeypatch.setattr(api.traces, "aliases", lambda conn, settings_version: {})
    monkeypatch.setattr(api.traces, "traces_through", lambda *args, **kwargs: {"items": [], "next_cursor": None})

    def no_current_settings(*args, **kwargs):
        pytest.fail("Flow responses must not read current settings or reclassify stored origins")

    monkeypatch.setattr(api.settings, "current", no_current_settings)
    monkeypatch.setattr(api.settings, "current_version", no_current_settings)
    # No lifespan context: these requests use mocked result reads, never schema/Vector startup work.
    return graph, TestClient(app)


@pytest.mark.parametrize("origin", ORIGINS, ids=["public", "partner", "internal-capped", "ambiguous",
                                               "missing-ip", "no-settings", "unknown-remainder", "legacy"])
def test_origin_roundtrip_through_flow_and_explore(stored, origin):
    graph, client = stored
    graph.update(payload(origin))
    before = deepcopy(graph)
    for path, params in [
        ("/api/v1/flow", {}),
        ("/api/v1/flow/explore", {"focus": graph["nodes"][0]["id"], "direction": "downstream", "depth": 1}),
    ]:
        response = client.get(path, params={"run_id": "historical-run", "layers": "log", **params})
        assert response.status_code == 200, response.text
        assert response.headers["SADE-Run-Id"] == "historical-run"
        body = response.json()
        shown = body["graph"] if "graph" in body else body
        assert len(shown["nodes"]) == 2 and len(shown["edges"]) == 1
        assert shown["nodes"][0] == {**graph["nodes"][0], "client_origin": {**origin, "ip_snapshot": None}}
        assert shown["nodes"][1]["client_origin"] is None
        assert shown["edges"][0] == graph["edges"][0]
        assert shown["truncated"] is False
        if "traces" in body:
            assert body["traces"] == {"items": [], "next_cursor": None}
    assert graph == before


@pytest.mark.parametrize("explicit_null", [False, True])
def test_old_payload_without_origin_and_explicit_null_remain_readable(stored, explicit_null):
    graph, client = stored
    graph["nodes"][0]["id"] = "client:clients"
    graph["edges"][0]["source"] = "client:clients"
    graph["layers"]["log"]["nodes"][0] = "client:clients"
    if explicit_null:
        graph["nodes"][0]["client_origin"] = None
    for path, params in [("/api/v1/flow", {}),
                         ("/api/v1/flow/explore", {"focus": "client:clients"})]:
        response = client.get(path, params={"run_id": "historical-run", **params})
        assert response.status_code == 200, response.text
        shown = response.json().get("graph", response.json())
        assert shown["nodes"][0]["client_origin"] is None
        assert shown["nodes"][0]["type"] == "clients"


def test_layers_union_and_truncation_keep_origin_metadata_without_dangling_edges(stored, monkeypatch):
    graph, client = stored
    graph.update(payload(ORIGINS[1]))
    code = client.get("/api/v1/flow", params={"run_id": "historical-run", "layers": "code"}).json()
    assert {n["id"] for n in code["nodes"]} == {"svc:a", "svc:b"}
    absent = client.get("/api/v1/flow/explore", params={"run_id": "historical-run", "layers": "code",
                                                     "focus": graph["nodes"][0]["id"]})
    assert absent.status_code == 404
    union = client.get("/api/v1/flow", params={"run_id": "historical-run", "layers": "code,log"}).json()
    assert len(union["nodes"]) == 3 and len(union["edges"]) == 2
    assert union["nodes"][0]["client_origin"] == {**ORIGINS[1], "ip_snapshot": None}
    original = flow.truncate
    monkeypatch.setattr(flow, "truncate", lambda graph, **kwargs: original(graph, max_nodes=2, max_edges=1, **kwargs))
    for path, params in [("/api/v1/flow", {}),
                         ("/api/v1/flow/explore", {"focus": graph["nodes"][0]["id"], "depth": 2})]:
        response = client.get(path, params={"run_id": "historical-run", **params})
        assert response.status_code == 200, response.text
        shown = response.json().get("graph", response.json())
        assert shown["truncated"] is True
        assert shown["nodes"][0]["client_origin"] == {**ORIGINS[1], "ip_snapshot": None}
        ids = {n["id"] for n in shown["nodes"]}
        assert all({e["source"], e["target"]} <= ids for e in shown["edges"])


@pytest.mark.parametrize("field,value", [("scope", "external"), ("reasons", ["guessed"]),
                                          ("ip_count", -1), ("ip_count", 1.5), ("ip_count", True)])
def test_invalid_origin_contract_is_rejected(field, value):
    raw = {**node("client:origin"), "client_origin": {**ORIGINS[0], field: value}}
    with pytest.raises(ValidationError):
        FlowNode.model_validate(raw)


def test_present_origin_requires_all_explicit_fields():
    for field in ORIGINS[0]:
        origin = {k: v for k, v in ORIGINS[0].items() if k != field}
        with pytest.raises(ValidationError):
            FlowNode.model_validate({**node("client:origin"), "client_origin": origin})


def test_openapi_origin_is_nullable_optional_shared_and_has_exact_contract_fields():
    schemas = app.openapi()["components"]["schemas"]
    origin = schemas["ClientOrigin"]
    assert set(origin["properties"]) == set(ORIGINS[0]) | {"ip_snapshot"}
    assert set(origin["required"]) == set(ORIGINS[0])
    assert origin["properties"]["scope"]["enum"] == ["public", "partner", "internal", "unknown", "legacy"]
    assert origin["properties"]["reasons"]["items"]["enum"] == [
        "ambiguous_partner", "missing_or_invalid_ip", "settings_unavailable", "legacy_input", "incomplete_ip_counts", "untraced_ingress_estimate"]
    model = schemas["FlowNode"]
    assert model["properties"]["type"]["enum"] == ["service", "clients", "host", "database", "external"]
    assert "client_origin" not in model["required"]
    assert FlowNode.model_fields["client_origin"].default is None
    assert model["properties"]["client_origin"]["anyOf"] == [
        {"$ref": "#/components/schemas/ClientOrigin"}, {"type": "null"}]
    for name in ("FlowResponse", "ExploreGraph"):
        assert schemas[name]["properties"]["nodes"]["items"] == {"$ref": "#/components/schemas/FlowNode"}


@pytest.fixture
def policy_case():
    from sade_backend.dev.fake_results import api as fake_api
    from sade_backend.services import policy_engine as engine

    api_policy = engine.parse_policy("id: origin-api\ninfo: {name: API exposure, severity: high, category: exposure}\n"
                                     "target: api\nassert: {external: public}\n")
    flow_policy = engine.parse_policy("id: origin-flow\ninfo: {name: Observed clients, severity: low, category: exposure}\n"
                                      "target: flow\nscope: {source_type: clients}\nassert: {observed: true}\n")
    inventory = [fake_api("user-service", "GET", "/users", status="shadow", sources="log")]
    inventory[0]["sade.external"] = "public"
    inventory[0]["sade.exposure"] = "public"
    graph = payload(None)
    graph["nodes"][0].update(id="client:clients", label="clients")
    graph["edges"][0].update(id="client:clients->svc:a#http", source="client:clients")
    return engine, [api_policy, flow_policy], inventory, graph


def test_legacy_metadata_preserves_api_and_flow_finding_identity(policy_case):
    engine, policies, inventory, graph = policy_case
    before = deepcopy(inventory)
    old_findings = engine.evaluate(policies, inventory, graph)
    graph["nodes"][0]["client_origin"] = {**ORIGINS[-1], "ip_snapshot": {
        "status": "legacy", "total": None, "unattributed_count": 13, "reanalysis_required": True}}
    assert engine.evaluate(policies, inventory, graph) == old_findings
    assert len(old_findings) == 2
    assert {finding["target"]["kind"] for finding in old_findings} == {"api", "flow"}
    assert inventory == before


def test_flow_findings_persist_edge_ids_while_api_targets_use_api_keys(policy_case):
    from sade_backend import api_ref

    engine, policies, inventory, graph = policy_case
    old = {f["target"]["kind"]: f for f in engine.evaluate(policies, inventory, graph)}
    graph["nodes"][0].update(id="client:legacy", label="legacy")
    graph["edges"][0].update(id="client:legacy->svc:a#http", source="client:legacy")
    new = {f["target"]["kind"]: f for f in engine.evaluate(policies, inventory, graph)}
    assert new["api"] == old["api"]
    assert new["api"]["target"]["ref"] == api_ref.encode(inventory[0]["sade.api_key"])
    assert new["flow"]["target"]["ref"] == "client:legacy->svc:a#http"
    assert old["flow"]["target"]["ref"] == "client:clients->svc:a#http"
    assert new["flow"]["id"] != old["flow"]["id"]
    open_row = {"id": old["flow"]["id"], "target_kind": "flow", "target_ref": old["flow"]["target"]["ref"]}
    closes, skipped = engine.auto_close_plan([open_row], 1, object(), inventory, graph)
    assert closes == [(old["flow"]["id"], "target_removed")] and skipped is None


def test_split_origins_can_increase_flow_findings_without_changing_inventory_or_root_counts(policy_case):
    engine, policies, inventory, graph = policy_case
    before = deepcopy(inventory)
    old = engine.evaluate(policies, inventory, graph)
    roots = [("public", 7), ("partner:QQ", 3), ("internal", 2), ("unknown", 1)]
    split = deepcopy(graph)
    split["nodes"] = [{**node(f"client:{scope}"), "label": scope} for scope, _ in roots] + graph["nodes"][1:]
    split["edges"] = [{**graph["edges"][0], "id": f"client:{scope}->svc:a#http", "source": f"client:{scope}",
                       "count": count} for scope, count in roots] + graph["edges"][1:]
    new = engine.evaluate(policies, inventory, split)
    assert [f for f in old if f["target"]["kind"] == "api"] == [f for f in new if f["target"]["kind"] == "api"]
    assert len([f for f in old if f["target"]["kind"] == "flow"]) == 1
    assert len([f for f in new if f["target"]["kind"] == "flow"]) == 4
    assert sum(e["count"] for e in split["edges"]) == sum(e["count"] for e in graph["edges"]) == 13
    assert inventory == before
