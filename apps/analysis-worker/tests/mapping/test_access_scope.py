"""The final scope needs verified reachability for the same API and environment."""
import pytest

from sade_analysis_worker.mapping import MappingInputs, SpecUpload, build_results
from .test_priority import access_observation, log_row
from .test_rules import code_api, inventory, log_api, logs, spec


def rule(scope="public", *, disposition="forward", environment="poc", host="api.example.test", path="/front", kind="segment_prefix"):
    return {"scope": scope, "environment": environment, "host": host, "disposition": disposition,
            "match": {"kind": kind, "path": path, "methods": ["GET"]},
            "reason": "fixture_rule", "source": {"file": "nginx.conf", "line": 9}}


def mapped(*, observations=(), rules=(), resolution="resolved", basis="route_rule", settings=None, specification=False):
    inv = inventory(code_api("shop", "GET", "/items"))
    row = log_row("GET")
    row["sade.access_observations"] = list(observations)
    doc = spec({"/items": {"get": {"responses": {}}}}, servers=[{"url": "https://api.example.test"}])
    flow = {"scan": {"id": "s1"}, "nodes": {"g": {"kind": "service", "name": "gw"},
            "s": {"kind": "service", "name": "shop"}}, "edges": [
                {"kind": "route", "from": "g", "to": "s", "resolution": resolution, "basis": basis,
                 "route": {"match": {"kind": "segment_prefix", "path": "/front", "methods": ["GET"]},
                           "rewrite": {"kind": "replace_prefix", "from": "/front", "to": ""},
                           "access_scope_evidence": list(rules)}}
            ]} if rules else None
    result, _ = build_results(MappingInputs("r", code_inventory=inv, code_flow=flow,
        code_flow_input_ref="file:flow", log_inventory=logs(row), log_input_ref="file:log", settings_version=1,
        settings=settings or {}, spec_uploads=(SpecUpload("shop", doc),) if specification else ()))
    return result["sade.apis"][0]


def test_partner_wins_for_single_ip_but_public_wins_in_the_same_environment():
    ip = "10.0.0.8"
    approved = {"partner_ips": [{"cidr": "10.0.0.0/8", "name": "partner", "environment": "poc"}]}
    partner = mapped(observations=[access_observation(ip)], settings=approved)
    assert partner["sade.access_scope"] == "partner"
    assert partner["sade.priority"]["context"]["public_access"] is False
    scope = mapped(observations=[access_observation(ip), access_observation("203.0.113.9", status=403)],
                   settings=approved)
    assert scope["sade.access_scope"] == "public"
    assert scope["sade.external_access_unconfirmed"] is False and scope["sade.priority"]["signals"]["E"] is True
    proof = [item for item in scope["sade.access_scope_evidence"] if item["scope"] == "public"][0]
    assert proof["response_from"] == "app" and proof["status"] == 403 and "ip" not in proof
    assert any(p["signal"] == "E" and p["input_ref"] == "file:log"
               and p["pointer"] == "/sade.apis/0/sade.access_observations/1"
               for p in scope["sade.priority"]["evidence"])


@pytest.mark.parametrize("disposition", ["blocked", "local", "overridden"])
def test_more_specific_rule_shadows_forwarding_in_the_same_boundary(disposition):
    specific = rule("unknown", disposition=disposition, path="/front/items", kind="exact")
    result = mapped(rules=[rule(), specific], specification=True)
    assert result["sade.access_scope"] == "unknown" and result["sade.priority"]["signals"]["E"] is None
    assert result["sade.external_access_unconfirmed"] is True
    records = result["sade.access_scope_evidence"]
    assert [r["state"] for r in records] == ["candidate", "unresolved"]
    assert records[0]["reason"] == "overridden_by_gateway_rule"
    assert records[1]["disposition"] == disposition and records[1]["selected"] is False
    result = mapped(rules=[rule(), {**specific, "host": "other.example.test"}])
    assert result["sade.access_scope"] == "public"


def test_candidate_route_and_gateway_block_do_not_raise_e():
    blocked = access_observation("203.0.113.2", outcome="gateway_blocked", response_from="gateway", status=403)
    result = mapped(observations=[blocked], rules=[rule()], resolution="candidate")
    assert result["sade.access_scope"] == "unknown" and result["sade.priority"]["signals"]["E"] is None
    assert [r["disposition"] for r in result["sade.access_scope_evidence"]] == ["forward", "blocked"]


def test_internal_observation_is_scope_evidence_without_excluding_external_access():
    result = mapped(observations=[access_observation("10.0.0.2")], specification=True)
    assert result["sade.access_scope"] == "internal" and result["sade.external_access_unconfirmed"] is True
    assert result["sade.priority"]["signals"]["E"] is None


def test_environment_is_checked_before_merging_gateway_and_log_evidence():
    log = access_observation("203.0.113.2", environment="prod")
    result = mapped(observations=[log], rules=[rule("partner", environment="stage")])
    assert result["sade.access_scope"] == "unknown" and result["sade.priority"]["signals"]["E"] is None
    assert {r["environment"] for r in result["sade.access_scope_evidence"]} == {"prod", "stage"}
    assert all(not r["selected"] for r in result["sade.access_scope_evidence"])

    result = mapped(observations=[access_observation("203.0.113.2", environment=None)],
                    rules=[rule("partner", environment=None)])
    assert result["sade.access_scope"] == "unknown" and result["sade.priority"]["signals"]["E"] is None


def test_confirmed_config_scope_uses_original_gateway_rule_locator():
    result = mapped(rules=[rule("partner")])
    assert result["sade.access_scope"] == "partner" and result["sade.external_access_unconfirmed"] is False
    assert result["sade.priority"]["signals"]["E"] is True
    assert any(p["signal"] == "E" and p["source"] == "code" and p["input_ref"] == "file:flow"
               and p["pointer"] == "/edges/0/route/access_scope_evidence/0"
               for p in result["sade.priority"]["evidence"])


@pytest.mark.parametrize(("host", "host_independent", "resolution", "basis", "expected"), [
    (None, True, "resolved", "route_rule", "public"),
    (None, False, "resolved", "route_rule", "unknown"),
    (None, "true", "resolved", "route_rule", "unknown"),
    (None, True, "candidate", "route_rule", "unknown"),
    (None, True, "resolved", "service_name", "unknown"),
    ("*.example.test", True, "resolved", "route_rule", "unknown"),
])
def test_host_independent_forward_still_needs_a_resolved_route_rule(host, host_independent, resolution, basis, expected):
    result = mapped(rules=[{**rule(host=host), "host_independent": host_independent}],
                    resolution=resolution, basis=basis)
    assert result["sade.access_scope"] == expected
    assert result["sade.external_access_unconfirmed"] is (expected == "unknown")
    assert result["sade.priority"]["signals"]["E"] is (True if expected == "public" else None)
    if expected == "public":
        proof = result["sade.access_scope_evidence"][0]
        assert proof["host"] is None and proof["host_independent"] is True


@pytest.mark.parametrize(("ip", "expected"), [
    ("203.0.113.7", "public"),
    ("198.51.100.7", "partner"),
    ("10.0.0.7", "internal"),
])
def test_flow_public_badge_follows_any_public_api_in_its_service(ip, expected):
    row = log_api("shop", "GET", "/items", **{"sade.access_observations": [access_observation(ip)]})
    settings = {"partner_ips": [{"cidr": "198.51.100.0/24", "name": "partner", "environment": "poc"}]}
    result, flow = build_results(MappingInputs("r", code_inventory=inventory(
        code_api("shop", "GET", "/items"), code_api("shop", "POST", "/items"),
        code_api("other", "GET", "/status"),
    ), log_inventory=logs(row), settings=settings, settings_version=1))
    assert {api["sade.api_key"]: api["sade.access_scope"] for api in result["sade.apis"]} == {
        "shop:GET:/items": expected, "shop:POST:/items": "unknown", "other:GET:/status": "unknown",
    }
    exposed = {node["id"]: node["exposed"] for node in flow["nodes"]}
    assert exposed == {"svc:shop": expected == "public", "svc:other": False}
