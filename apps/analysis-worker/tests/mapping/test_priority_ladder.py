import pytest

from sade_analysis_worker.log_analysis import priority_evidence
from sade_analysis_worker.mapping import MappingInputs, SpecUpload, build_results
from sade_analysis_worker.mapping.priority_v5 import evaluate_priority_v5
from .test_priority import declaration, declared_api, log_row
from .test_priority_v4 import mark
from .test_rules import inventory, logs, spec


def mapped(*, auth="unknown", method="GET", data="unknown", scope=None, write=None,
           direction="request", location="body", taint=False, log=None, uploads=(), impacts=None):
    declarations = {"unknown": [], "anon": [declaration()], "required": [
        declaration("PreAuthorize", ["isAuthenticated()"])]}
    api = declared_api(method, declarations[auth])
    inputs = dict(settings_version=1, spec_uploads=uploads, data_impacts=impacts or {})
    if write is not None:
        edges = [{"kind":"database_access", "from":"s", "to":None, "resolution":"unresolved",
            "database":{"operation":"write"}, "entry_api":{"method":method, "path":"/items"},
            "evidence":[{"file":"db.ts","line":19}]}] if write else []
        inputs["code_flow"] = {"scan":{"id":"s1","status":"completed"}, "nodes":{"s":{"kind":"service","name":"shop"}}, "edges":edges}
    if taint:
        api["code"]["privacy_taint"] = {"status":"complete", "findings":[{
            "source":{"file":"app.ts","line":8,"field":"account.email","types":["email"]},
            "sink":{"file":"db.ts","line":19,"kind":"database","operation":"write"}}]}
    if data != "unknown":
        inputs["code_sensitive"] = [dict(mark(data, direction, location), method=method)] if data else []
        inputs["code_analysis"] = {"status":"completed"}
    if scope or log:
        row = log if log is not None else log_row(method, sensitive=False)
        inputs["log_inventory"] = logs(row)
        if scope == "partner":
            inputs["settings"] = {"partner_ips":[{"name":"partner","cidr":"203.0.113.0/24"}]}
    inputs["code_inventory"] = inventory(api)
    results,_ = build_results(MappingInputs("test", **inputs))
    out = next(x["sade.priority"] for x in results["sade.apis"] if x["http.request.method"] == method)
    assert out == evaluate_priority_v5(out)
    assert out["rule_version"]=="api-priority-v5" and out["evidence_version"]=="priority-evidence-v2"
    return out


@pytest.mark.parametrize("inputs,grade,rule", [
    ({"data":"password","location":"query"}, "P2","P2_URL_CREDENTIAL"),
    ({"scope":"public","data":"email","auth":"required"}, "P3","P3_EXTERNAL_MEDIUM_IMPACT"),
    ({"scope":"partner","data":"email","auth":"required"}, "P3","P3_EXTERNAL_MEDIUM_IMPACT"),
    ({"data":"rrn"}, "P3","P3_HIGH_IMPACT_UNKNOWN_REACH"),
    ({"data":"email","direction":"response"}, "P4","P4_CHECK_REACHABILITY"),
    ({"scope":"public","data":None,"write":True}, "P4","P4_CHECK_AUTH"),
    ({"scope":"partner","data":None,"auth":"anon","write":True}, "P2","P2_EXTERNAL_ANONYMOUS_CHANGE_OR_RESPONSE"),
    ({"scope":"public","data":None,"auth":"anon"}, "P4","P4_CHECK_WRITE"),
    ({"scope":"public","method":"PUT","auth":"required","data":None}, "P5","P5_CHECKS_COMPLETE"),
    ({"scope":"public","method":"POST","data":None}, None, None),
    ({"scope":"public","auth":"anon","data":None,"write":False}, "P5","P5_CHECKS_COMPLETE"),
    ({"scope":"partner","data":"unknown"}, "P4","P4_CHECK_DATA"),
    ({"auth":"anon","write":True}, "P4","P4_CHECK_REACHABILITY"),
    ({"data":"email","write":True}, "P4","P4_CHECK_REACHABILITY"),
    ({"data":"email","write":True,"taint":True}, "P3","P3_HIGH_IMPACT_UNKNOWN_REACH"),
    ({},None,None)])
def test_source_to_ladder(inputs,grade,rule):
    out=mapped(**inputs)
    assert out["grade"] == grade
    assert all(r.startswith(grade+"_") for r in out["matched_rules"]) if grade else out["matched_rules"] == []
    if rule:
        assert rule in out["matched_rules"]
        assert next(r for r in out["reasons"] if r["code"]==rule)["evidence_ids"]
    if inputs.get("data")=="email" and inputs.get("write"):
        assert out["assessment"]["data_level"] == "medium"
        assert out["assessment"]["impact"] == ("high" if inputs.get("taint") else "medium")


def test_saved_data_impact_overrides_the_default():
    medium = mapped(scope="public", data="email", auth="required")
    assert medium["assessment"]["impact"] == "medium"
    high = mapped(scope="public", data="email", auth="required", impacts={"email": "high"})
    assert high["assessment"]["impact"] == high["assessment"]["data_level"] == "high"
    assert high["grade"] < medium["grade"]
    # low: still detected and listed as the data basis, but it raises no impact by itself
    low = mapped(scope="public", data="email", auth="required", impacts={"email": "low"})
    assert low["assessment"]["impact"] == "low" and low["assessment"]["data_level"] == "none"
    assert "sensitive_type_policy_unknown" not in low["missing_inputs"]
    basis = next(r for r in low["reasons"] if r["code"] == "LADDER_DATA_BASIS")["evidence_ids"]
    assert any(e["id"] in basis and e["type_id"] == "email" for e in low["evidence"])
    assert mapped(scope="public", data="rrn", auth="required", impacts={"email": "low"})["assessment"]["impact"] == "high"


def versioned(row, http, count, last=None):
    s=row["sade.priority_evidence"]
    s["schema_version"]="priority-evidence-v2"
    s["facts"]["external_http"]={"true_count":int(http),"false_count":int(not http),"unknown_count":0}
    s["o_events"]={"count":count,"last_seen_at":last}
    return row


def test_external_plaintext_is_joint_and_repeats_are_distinct():
    legacy=log_row("GET", observed_http=True)
    assert "P3_EXTERNAL_HTTP" not in mapped(log=legacy)["matched_rules"]
    same=versioned(log_row("GET", observed_http=True), True, 0)
    assert mapped(log=same)["matched_rules"]==["P3_EXTERNAL_HTTP"]
    o=versioned(log_row("GET", external_http_sensitive=True, confirmed_url_credential=True), True,1,"2026-11-01T01:00:00Z")
    result=mapped(log=o)
    assert set(result["matched_rules"])=={"P1_EXTERNAL_HTTP_SENSITIVE","P1_URL_LONG_CREDENTIAL"}
    assert result["assessment"]["sort"]["o_event_count"]==1
    assert result["assessment"]["sort"]["o_last_seen_at"]=="2026-11-01T01:00:00Z"
    old=mapped(log=log_row("GET", confirmed_url_credential=True))
    assert old["grade"]=="P1" and old["assessment"]["sort"]["o_event_count"] is None


def test_winning_tier_collects_all_reasons_and_resolves_auth_conflict_direction():
    doc=spec({"/items":{"get":{"responses":{}, "security":[{"bearer":[]} ]}}},
             components={"securitySchemes":{"bearer":{"type":"http","scheme":"bearer"}}})
    out=mapped(auth="anon",scope="public",data="rrn",direction="response",uploads=[SpecUpload("shop",doc)])
    assert set(out["matched_rules"])=={"P2_EXTERNAL_HIGH_IMPACT","P2_EXTERNAL_ANONYMOUS_CHANGE_OR_RESPONSE"}
    assert mapped(auth="anon",uploads=[SpecUpload("shop",doc)])["matched_rules"]==["P3_AUTH_CONFLICT"]
    doc["paths"]["/items"]["get"]["security"]=[]
    strict = mapped(auth="required",uploads=[SpecUpload("shop",doc)])
    assert strict["matched_rules"]==["P3_MAINTENANCE"]
    assert strict["signals"]["D"] is True and strict["signals"]["H"] is False


def test_off_spec_method_needs_app_reach_and_same_path():
    docs=[SpecUpload("shop",spec({"/items":{"post":{"responses":{}}}}))]
    assert mapped(uploads=docs)["matched_rules"]==["P4_CHECK_METHOD_REACH"]
    reached = mapped(uploads=docs,scope="partner")
    assert reached["matched_rules"]==["P3_MAINTENANCE"] and reached["assessment"]["sort"]["evidence_basis"]=="observation"


def test_access_only_legacy_observation_does_not_invalidate_completed_source_scope():
    row = log_row("GET")
    del row["sade.priority_evidence"]
    out = mapped(auth="anon", data=None, write=False, log=row)
    assert (out["grade"], out["assessment"]["data_level"]) == ("P5", "none")
    assert {check["code"]:check["status"] for check in out["assessment"]["checks"]}["external_http"] == "unknown"


@pytest.mark.parametrize("environment_length", [129, 200])
@pytest.mark.parametrize("inspection, grade", [
    ("partial", "P4"), ("unsupported", "P4"), ("not_available", "P5"), ("complete", "P5"),
])
def test_produced_inspection_scope_and_environment_reach_mapper(environment_length, inspection, grade):
    row = log_row("GET")
    row["sade.api_key"] = "shop:GET:/items"
    document = logs(row)
    window = document["sade.window"]
    observation = dict(point_id="app-in", point_kind="service_http", direction="response", scheme="https",
                       scheme_basis="observed", external=False, sensitive=[])
    metadata = dict(schema_version=priority_evidence.VERSION, observations=[observation],
                    coverage={**dict.fromkeys(priority_evidence.COVERAGE, "not_available"), "response_body": inspection})
    environment = "e" * environment_length
    row["sade.access_observations"][0]["environment"] = environment
    raw = dict(service="shop", method="GET", path="/items", priority_events=[
        (metadata, "synthetic-event", "csv", window["from"], "203.0.113.1", environment)])
    priority_evidence.attach(document, [raw], {}, set(), {})
    summary = row["sade.priority_evidence"]
    assert summary["examples"][0]["environment"] == environment
    out = mapped(auth="required", data=None, log=row)
    assert out["grade"] == grade
    if inspection in ("partial", "unsupported"):
        assert "P4_CHECK_DATA" in out["matched_rules"]
        assert out["assessment"]["data_level"] == "unknown"
        row["sade.access_observations"][0]["environment"] = "other"
        assert mapped(auth="required", data=None, log=row)["grade"] == "P5"
        summary["partial_sensitive_environments"] = [None]
        assert mapped(auth="required", data=None, log=row)["grade"] == "P4"
    # Validation is shared with the producer, including the upper boundary.
    summary["examples"][0]["environment"] = "e" * 201
    with pytest.raises(ValueError, match="environment"):
        mapped(auth="required", data=None, log=row)


def test_confirmed_negative_scope_without_comparable_auth_is_not_p5():
    doc = spec({"/items":{"get":{"responses":{"200":{"description":"no body"}}}}})
    out = mapped(auth="unknown", data=None, write=False, uploads=[SpecUpload("shop",doc, [], {"status":"completed"})])
    assert out["grade"]=="P4" and "P4_CHECK_AUTH_COMPARISON" in out["matched_rules"]
