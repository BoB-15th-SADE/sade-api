"""V4 policy tested at the published mapper entry point with independent source artifacts."""

import pytest
from functools import partial

from .test_priority import declared_api, declaration, log_row, priority
from .test_rules import inventory, logs, spec
from sade_analysis_worker.mapping import SpecUpload


@pytest.fixture(autouse=True)
def historical_v4_policy(monkeypatch):
    from sade_analysis_worker.mapping import priority as module
    monkeypatch.setattr(module, "normalize_priority", partial(module.normalize_priority, rule_version="api-priority-v4"))


def mark(label, direction="request", part="body"):
    return dict(service="shop", method="GET", path="/items", direction=direction,
                part=part, field_path=["account", "email"], status_code="200" if direction == "response" else None,
                mime_type="application/json", labels=[label])


def run(label=None, scope=None, *, direction="request", **inputs):
    if scope:
        inputs["log_inventory"] = logs(log_row("GET", ip="10.0.0.1" if scope == "internal" else "203.0.113.1", sensitive=False))
        if scope == "partner":
            inputs["settings"] = {"partner_ips": [{"name": "Partner", "cidr": "203.0.113.0/24"}]}
    inputs.setdefault("code_inventory", inventory(declared_api("GET")))
    if label != "unknown":
        inputs["code_sensitive"] = [mark(label, direction)] if label else []
        inputs["code_analysis"] = {"status": "completed"}
    return priority(**inputs)


@pytest.mark.parametrize("label,impact,expected", [
    ("rrn", "high", ["P2", "P2", "P3"]),
    ("email", "medium", ["P2", "P3", "P3"]),
    (None, "low", ["P3", "P3", None]),
    ("unknown", "unknown", ["P3", "P3", None]),
])
def test_matrix_via_collected_inputs(label, impact, expected):
    for scope, grade in zip(("public", "partner", None), expected):
        p = run(label, scope)
        a = p["assessment"]
        assert (a["impact"], a["reachability"], a["matrix_rank"], p["grade"]) == (impact, scope or "unknown", grade, grade)
        assert p["rule_version"] == "api-priority-v4"
        assert not p["provisional"]


@pytest.mark.parametrize("label", ["ci", "di", "card_number", "account_number", "birth_date"])
def test_medium_is_policy_not_classifier_severity(label):
    assert run(label)["assessment"]["impact"] == "medium"


def test_floor_uses_code_anonymous_and_sensitive_response_with_independent_spec():
    p = run("email", "partner", direction="response")
    assert p["assessment"]["matrix_rank"] == "P3" and p["grade"] == "P2"
    assert p["assessment"]["sensitive_response"] == ["declared"]
    doc = spec({"/items": {"get": {"security": [], "responses": {}}}})
    auth = declared_api("GET", [declaration("PreAuthorize", ["isAuthenticated()"])])
    p = run("email", "partner", direction="response", code_inventory=inventory(auth), spec_uploads=[SpecUpload("shop", doc)])
    assert p["grade"] == "P3" and p["assessment"]["auth_conflict_direction"] == "code_stricter"
    assert (p["assessment"]["code_anonymous"], p["assessment"]["spec_anonymous"]) == (False, True)


def test_same_field_and_sink_required_for_taint_escalation():
    code = declared_api("GET")
    site = {"file": "Repo.java", "line": 17}
    finding = {"source": {"field": "account.email", "file": "Shop.java", "line": 10, "types": ["email"]},
               "sink": {**site, "kind": "database", "operation": "write"}, "via": []}
    code["code"]["privacy_taint"] = {"status": "partial", "findings": [finding], "unresolved": ["other_call"]}
    edge = {"kind": "database_access", "from": "s", "to": None, "resolution": "unresolved",
            "database": {"operation": "write"}, "entry_api": {"method": "GET", "path": "/items"},
            "evidence": [{**site, "handler": "Repo.save"}]}
    flow = {"scan": {"id": "s1"}, "nodes": {"s": {"kind": "service", "name": "shop"}}, "edges": [edge]}
    def check(impact):
        p = run("email", code_inventory=inventory(code), code_flow=flow)
        assert p["assessment"]["impact"] == impact
        assert p["assessment"]["sort"]["db_write"] is True
        assert any(e["code"] == "VERIFIED_SENSITIVE_DB_VALUE_FLOW" for e in p["evidence"]) == (impact == "high")
    check("high")
    for foreign in ({"scan": {"id": "other"}}, {"repo": {"name": "other"}}, {"repo": {"commit": "other"}},
                    {"scan": {}, "repo": {}}):
        p = run("email", code_inventory=inventory(code), code_flow={**flow, **foreign})
        assert p["assessment"]["impact"] == "medium"
        assert p["assessment"]["sort"]["db_write"] is None
        assert p["assessment"]["sort"]["dependency_count"] is None
        assert "flow_source_identity_unconfirmed" in p["assessment"]["unknowns"]
    finding["sink"]["line"] = 18
    check("medium")
    finding["sink"]["line"] = 17
    finding["source"]["field"] = "other.email"
    check("medium")


def test_nondeployed_capture_and_conditional_registration_do_not_join_partner_scope():
    code = declared_api("GET")
    for details in ({"environments": {"poc": "not_registered"}}, {"registration_chain": [{"condition": "runtime flag"}]}):
        code["code"].update(details)
        p = run("email", "partner", direction="response", code_inventory=inventory(code))
        assert p["assessment"]["reachability"] == "unknown" and p["grade"] == "P3"
        assert "environment_or_route_ambiguous" in p["assessment"]["unknowns"]
        code["code"].pop(next(iter(details)))


def test_partial_input_keeps_known_impact_and_unknown_higher_impact():
    p = priority(code_inventory=inventory(declared_api("GET"), status="partial"),
                 code_sensitive=[mark("email")], code_analysis={"status": "partial"})
    assert p["grade"] == "P3" and p["assessment"]["impact"] == "medium"
    assert "higher_impact_possible" in p["assessment"]["unknowns"]
    assert run("unknown", "internal")["grade"] is None


def test_url_floor_and_qualified_event_override():
    base = {"code_inventory": inventory(declared_api("GET")), "code_sensitive": [mark("password", part="query")]}
    assert priority(**base)["grade"] == "P2"
    observed = priority(**base, log_inventory=logs(log_row("GET", confirmed_url_credential=True)))
    assert observed["grade"] == "P1" and observed["matched_rules"] == ["P1_URL_LONG_CREDENTIAL"]


def test_shadow_without_official_spec_and_gateway_response_do_not_raise_floor():
    p = priority(code_inventory=inventory(declared_api("GET")), log_inventory=logs(log_row("GET", ip="10.0.0.2")))
    assert p["assessment"]["management"]["registration_gap"] is None and p["grade"] is None
    row = log_row("GET")
    row["sade.access_observations"][0].update(outcome="gateway_blocked", response_from="gateway", status=403)
    p = priority(log_inventory=logs(row))
    assert p["grade"] is None and "gateway_direct_response" in p["assessment"]["unknowns"]



def test_mixed_log_environments_do_not_join_sensitive_response_to_reachability():
    row = log_row("GET", sensitive=True)
    aggregate = row["sade.priority_evidence"]
    aggregate["examples"].append(dict(
        environment="poc", event_id="event1", input_ref=aggregate["scope"]["input_refs"][0], point_id="app", point_kind="service_http",
        direction="response", scheme="https", scheme_basis="observed", external=False,
        sensitive=[dict(type_id="email", location="body", detection="format", value_present=True,
                        credential_kind="not_credential", context_confirmed=True)]))
    partner = {"partner_ips": [{"name": "test", "cidr": "203.0.113.0/24"}]}
    args = dict(code_inventory=inventory(declared_api("GET")), log_inventory=logs(row), settings=partner)
    p = priority(**args)
    assert p["grade"] == "P2" and p["assessment"]["sensitive_response"] == ["observed"]
    reason = next(r for r in p["reasons"] if r["code"] == "P2_EXTERNAL_ANONYMOUS_CHANGE_OR_RESPONSE")
    assert {e["code"] for e in p["evidence"] if e["id"] in reason["evidence_ids"]} == {
        "VERIFIED_API_ACCESS_SCOPE", "CODE_AUTH_DECLARATION", "LOG_SENSITIVE_EXAMPLE"}
    for env in ("other", None):
        sample = aggregate["examples"][0]
        if env:
            sample["environment"] = env
        else:
            sample.pop("environment")
        p = priority(**args)
        assert p["grade"] == "P3" and "response_environment_unconfirmed" in p["assessment"]["unknowns"]
        assert p["assessment"]["reachability"] == "partner" and p["assessment"]["impact"] == "unknown"
        omitted = next(e for e in p["evidence"] if e["code"] == "LOG_SENSITIVE_EXAMPLE")
        matrix = next(r for r in p["reasons"] if r["code"] == "V4_MATRIX")
        assert omitted["id"] not in matrix["evidence_ids"]


def test_official_registration_and_field_comparison_are_independent():
    doc = spec({"/other": {"get": {"responses": {}}}})
    from sade_analysis_worker.mapping import MappingInputs, build_results
    def selected(**kwargs):
        result, _ = build_results(MappingInputs("r", spec_uploads=[SpecUpload("shop", doc)], **kwargs))
        return next(a["sade.priority"] for a in result["sade.apis"] if a["sade.path_template"] == "/items")
    p = selected(code_inventory=inventory(declared_api("GET")))
    assert p["grade"] == "P3" and p["assessment"]["management"] == dict(registration_gap=True, field_mismatch=None)
    row = log_row("GET")
    row["sade.access_observations"][0].update(outcome="gateway_blocked", response_from="gateway", status=403)
    p = selected(log_inventory=logs(row))
    assert p["grade"] is None and p["assessment"]["management"]["registration_gap"] is None

def test_complete_paired_flow_without_edges_has_zero_dependencies():
    flow = {"scan": {"id": "s1", "status": "completed"}, "nodes": {"s": {"kind": "service", "name": "shop"}}, "edges": []}
    assert run(code_flow=flow)["assessment"]["sort"]["dependency_count"] == 0
    flow["scan"]["status"] = "partial"
    assert run(code_flow=flow)["assessment"]["sort"]["dependency_count"] is None
    assert run()["assessment"]["sort"]["dependency_count"] is None


def test_confirmed_capture_identifies_display_context_without_asserting_external_reach():
    code = declared_api("GET")
    code["code"]["library"] = {"captures": [{"environment": "staging", "deployment_version": "v2026"}]}
    assessment = run(code_inventory=inventory(code))["assessment"]
    assert (assessment["environment"], assessment["deployment_version"]) == ("staging", "v2026")
    assert assessment["reachability"] == "unknown"
