"""Framework checks judged from the mapping result by fixed rules (services/framework_checks.py)."""
from datetime import datetime, timedelta
from uuid import uuid4

import pytest
from psycopg.types.json import Jsonb
from sade_common.tables.code_sensitive import digest

from sade_backend import api_ref
from sade_backend.dev.fake_results import api, fake_apis, fake_services, field, insert_run
from sade_backend.models import ApiDetail, FrameworkChecks, read_priority
from sade_backend.services import framework_checks as checks, log_daily


def _detail(payload, owners=()):
    return ApiDetail.model_validate({**payload, "api_ref": api_ref.encode(payload["sade.api_key"]),
                                     "owner_assignment": {"owners": list(owners), "source": "manual" if owners else "none",
                                                          "version": 1 if owners else 0, "updated_at": None}})


def _find(result, check_id):
    return next(c for a in result["areas"] for i in a["items"] for c in i["checks"] if c["id"] == check_id)


def test_every_check_of_the_catalog_is_shown_and_rules_name_real_checks():
    ids = [c["id"] for a in checks.CATALOG["영역"] for i in a["항목"] for c in i["점검"]]
    assert len(ids) == 103 and len(set(ids)) == 103
    assert set(checks.RULES) <= set(ids)
    result = checks.evaluate([])
    assert sum(result["summary"].values()) == 103
    # With no API every judged check has no target; the others say why SADE does not judge them.
    assert result["summary"]["not_applicable"] == len(checks.RULES)
    assert all(c["reason"] for a in result["areas"] for i in a["items"] for c in i["checks"])


def test_each_rule_has_copy_text_so_a_finding_can_be_handed_over():
    templates = {c["id"]: c.get("복사용_조치") for a in checks.CATALOG["영역"] for i in a["항목"] for c in i["점검"]}
    for check_id in checks.RULES:
        assert templates[check_id] and "{evidence}" in templates[check_id], check_id


def test_a_shadow_api_fails_its_checks_with_counts_but_no_logged_value():
    source = api("order-service", "GET", "/orders/legacy", status="shadow", sources="log", calls=33, minutes_ago=5,
                 fields=[field("response", "body", ["phone"], "str", labels=("phone",), seen_in="log")])
    assert checks.r_shadow(_detail(source), {})[0] == "unknown"
    service_shadow = _detail({**source, "sade.state_value": "shadow", "sade.state_scope_status": "service_logs"})
    assert checks.r_shadow(service_shadow, {})[0] == "fail"
    shadow = _detail({**source, "sade.state_value": "shadow", "sade.deployment_evidence": [
        {"service": "order-service", "environment": "north", "usage": {"calls": 33}, "shadow": True}]})
    documented = _detail(api("order-service", "GET", "/orders", status="documented", sources="code+spec"), owners=["@team"])
    result = checks.evaluate([shadow, documented])
    check = _find(result, "3.2.5-1")
    assert check["status"] == "fail" and check["counts"]["targets"] == 1
    finding = check["findings"][0]
    assert finding["path"] == "/orders/legacy" and "north" in finding["evidence"]
    spec = _find(result, "3.2.1-1")
    assert spec["counts"] == {"targets": 2, "fail": 1, "unknown": 0, "pass": 1}
    owner = _find(result, "3.1.3-1")
    assert owner["counts"]["pass"] == 1 and [f["path"] for f in owner["findings"]] == ["/orders/legacy"]


def test_without_a_connected_spec_the_spec_check_needs_evidence_instead_of_failing():
    log_only = _detail(api("order-service", "GET", "/orders", status="unknown", sources="log", calls=3, minutes_ago=5))
    check = _find(checks.evaluate([log_only]), "3.2.1-1")
    assert check["status"] == "unknown" and check["findings"][0]["status"] == "unknown"



def test_an_api_the_rules_could_not_grade_for_lack_of_evidence_is_unknown_not_failed():
    graded = _detail(api("order-service", "GET", "/orders", status="documented", sources="code+spec"))
    graded = graded.model_copy(update={"priority": graded.priority.model_copy(update={"grade": "P3"})})
    lacking = _detail(api("order-service", "GET", "/orders/{id}", status="documented", sources="code+spec"))
    assert lacking.priority.grade is None and lacking.priority.missing_inputs
    ungraded = _detail(api("order-service", "DELETE", "/orders/{id}", status="documented", sources="code+spec"))
    ungraded = ungraded.model_copy(update={"priority": ungraded.priority.model_copy(update={"missing_inputs": []})})
    check = _find(checks.evaluate([graded, lacking, ungraded]), "3.1.1-1")
    assert check["counts"] == {"targets": 3, "fail": 1, "unknown": 1, "pass": 1}
    by_path = {(f["method"], f["path"]): f for f in check["findings"]}
    assert by_path[("GET", "/orders/{id}")]["status"] == "unknown"
    assert "판단 근거 1건이 부족" in by_path[("GET", "/orders/{id}")]["evidence"]
    assert by_path[("DELETE", "/orders/{id}")]["status"] == "fail"

def test_a_public_api_answering_card_numbers_fails_response_minimisation():
    payload = api("order-service", "GET", "/orders/{id}", status="documented", sources="code+spec+log", calls=10,
                  minutes_ago=5, labels=("card_number",),
                  fields=[field("response", "body", ["card"], "str", labels=("card_number",))])
    payload.update({"sade.external": "public", "sade.exposure": "public"})
    check = _find(checks.evaluate([_detail(payload)]), "3.5.2-2")
    assert check["status"] == "fail" and "card(카드번호)" in check["findings"][0]["evidence"]


@pytest.mark.parametrize(("sources", "spec_auth", "effective_security", "conflict", "status", "reason"), [
    ("code", "unknown", "absent", None, "unknown", "명세"),
    ("log", "unknown", "absent", None, "unknown", "명세"),
    ("code+spec", "declared", "absent", None, "unknown", "확인"),
    ("code+spec", "declared", True, False, "unknown", "예외 사유"),
    ("code+spec", "not_declared", True, False, "unknown", "예외 사유"),
    ("code+spec", "not_declared", None, None, "unknown", "비교할 수 없습니다"),
    ("code+spec", "declared", None, None, "unknown", "확인"),
    ("code+spec", "declared", False, True, "fail", "불일치"),
    ("spec", "declared", False, None, "pass", None),
])
def test_auth_definition_checks_effective_spec_security(
    sources, spec_auth, effective_security, conflict, status, reason,
):
    payload = api("user-service", "GET", "/account", sources=sources, status="documented",
                  auth_code="declared", auth_spec=spec_auth)
    priority = read_priority().model_dump(by_alias=True)
    if effective_security != "absent":
        priority["evidence"] = [{
            "id": "ev-1", "signal": "anonymous_allowed", "value": effective_security,
            "source": "spec", "kind": "declaration", "input_ref": "spec:user-service",
            "pointer": "/paths/~1account/get", "api_key": payload["sade.api_key"],
            "window": {"from": None, "to": None}, "point": None, "request": None,
            "type_id": None, "location": None, "code": "SPEC_EFFECTIVE_SECURITY",
            "credential_kind": None, "value_present": None, "context_confirmed": None,
        }]
    priority["signals"]["H"] = conflict
    payload["sade.priority"] = priority
    check = _find(checks.evaluate([_detail(payload)]), "3.4.1-1")
    assert check["status"] == status
    if reason:
        assert reason in check["findings"][0]["evidence"]


@pytest.mark.parametrize(("sources", "coverage", "api_labels", "status", "reason"), [
    ("code+spec", {"code": {"status": "completed"}, "spec": {"status": "completed"}},
     ("email",), "pass", None),
    ("code+spec", {"code": {"status": "completed"}, "spec": {"status": "partial"}},
     ("email",), "unknown", "명세"),
    ("code", {"code": {"status": "completed", "unresolved_declarations": 1}},
     ("email",), "unknown", "코드"),
    ("code", {}, ("email",), "unknown", "코드"),
    ("code+log", {"code": {"status": "completed"}}, ("email", "phone"), "unknown", "필드 위치"),
    ("log", {}, (), "unknown", "코드나 명세"),
])
def test_important_field_check_uses_analysis_coverage(sources, coverage, api_labels, status, reason):
    payload = api("user-service", "GET", "/profile", status="documented", sources=sources,
                  labels=api_labels, sensitive_state="analyzed",
                  fields=[field("response", "body", ["email"], "str", labels=("email",))])
    payload["sade.sensitive_analysis"] = coverage
    check = _find(checks.evaluate([_detail(payload)]), "3.5.1-1")
    assert check["status"] == status
    if reason:
        assert reason in check["findings"][0]["evidence"]


def test_checks_without_a_rule_are_manual_and_say_why():
    result = checks.evaluate([_detail(p) for p in fake_apis()])
    manual = [c for a in result["areas"] for i in a["items"] for c in i["checks"] if c["id"] not in checks.RULES]
    assert manual and all(c["status"] == "manual" and c["counts"] is None and not c["findings"] for c in manual)
    org = next(c for c in manual if c["unit"] == "조직")
    assert "내부 문서" in org["reason"]
    FrameworkChecks.model_validate({"run": None, **result})


def test_field_classification_records_require_field_locations():
    classified = api("user-service", "GET", "/classified", status="documented", sources="code",
                     labels=("email",), fields=[field("response", "body", ["email"], "str", labels=("email",))])
    classified["sade.sensitive_analysis"] = {"code": {"status": "completed"}}
    unlocated = {**classified, "sade.sensitive_labels": ["email", "phone"]}
    no_important_fields = {**classified, "sade.sensitive_labels": [], "sade.fields": []}
    check = _find(checks.evaluate([_detail(classified), _detail(unlocated), _detail(no_important_fields)]),
                  "3.5.1-2")
    assert check["counts"] == {"targets": 2, "pass": 1, "unknown": 1, "fail": 0}
    assert "필드 위치" in check["findings"][0]["evidence"]


def test_the_endpoint_judges_the_selected_run(conn, client):
    run = "checks-test-" + uuid4().hex
    insert_run(conn, run, fake_apis(), fake_services(), latest=False)
    try:
        response = client.get("/api/v1/framework-checks", params={"run_id": run})
        assert response.status_code == 200 and response.headers["SADE-Run-Id"] == run
        body = response.json()
        assert body["run"]["run_id"] == run and body["rule_count"] == len(checks.RULES)
        assert sum(body["summary"].values()) == 103 and body["summary"]["fail"] > 0
        assert client.get("/api/v1/framework-checks", params={"run_id": "no-such-run"}).status_code == 404
    finally:
        conn.execute("DELETE FROM result.inventory WHERE run_id=%s", (run,))
        conn.execute("DELETE FROM result.service WHERE run_id=%s", (run,))
        conn.execute("DELETE FROM result.run WHERE run_id=%s", (run,))


def test_api_history_checks_compare_persisted_times_with_the_selected_run(conn, client):
    run = "checks-history-" + uuid4().hex
    cases = [
        ("same", "ok", 3, 0),
        ("newer", "ok", 3, 1),
        ("stale", "ok", 3, -1),
        ("missing-last", "ok", 3, None),
        ("legacy", "ok", 3, None),
        ("no-observed-time", "ok", 3, 0),
        ("no-logs", "no_logs_for_service", 0, 0),
        ("no-calls", "not_called", 0, 0),
    ]
    apis = [
        api("order-service", "GET", f"/history-check/{name}", status="documented",
            sources="code+log" if calls else "code", reason=reason, calls=calls,
            minutes_ago=None if name == "no-observed-time" else 5)
        for name, reason, calls, _ in cases
    ]
    keys = [a["sade.api_key"] for a in apis]
    observed = datetime.fromisoformat(apis[0]["sade.usage"]["last_seen"])
    with conn.transaction():
        insert_run(conn, run, apis, fake_services(), latest=False)
        for payload, (name, _, _, offset) in zip(apis, cases, strict=True):
            if name == "legacy":
                continue
            conn.execute(
                "INSERT INTO ops.api_history (api_key, service, method, path_template, first_found_at, last_found_at,"
                " last_called_at, last_run_id)"
                " VALUES (%s, 'order-service', 'GET', %s, %s, %s, %s, %s)",
                (payload["sade.api_key"], payload["sade.path_template"], observed, observed,
                 observed + timedelta(seconds=offset) if offset is not None else None, run),
            )
    try:
        response = client.get("/api/v1/framework-checks", params={"run_id": run})
        assert response.status_code == 200
        result = response.json()
        first = _find(result, "3.2.4-1")
        assert first["counts"] == {"targets": 8, "pass": 7, "unknown": 1, "fail": 0}
        assert [finding["path"] for finding in first["findings"]] == ["/history-check/legacy"]

        last = _find(result, "3.2.4-2")
        assert last["counts"] == {"targets": 7, "pass": 2, "unknown": 3, "fail": 2}
        findings = {finding["path"].rsplit("/", 1)[-1]: finding for finding in last["findings"]}
        assert {name: finding["status"] for name, finding in findings.items()} == {
            "stale": "fail", "missing-last": "fail", "legacy": "unknown",
            "no-logs": "unknown", "no-observed-time": "unknown",
        }
        assert "로그" in findings["no-logs"]["evidence"]
    finally:
        with conn.transaction():
            conn.execute("DELETE FROM ops.api_history WHERE api_key = ANY(%s)", (keys,))
            conn.execute("DELETE FROM result.run WHERE run_id = %s", (run,))


def test_last_call_check_has_no_target_when_collected_logs_saw_no_call():
    uncalled = _detail(api("order-service", "GET", "/uncalled", status="documented",
                           sources="code", reason="not_called"))
    check = _find(checks.evaluate([uncalled]), "3.2.4-2")
    assert check["status"] == "not_applicable"
    assert check["counts"]["targets"] == 0
    assert "관측된 호출이 없어" in check["reason"]


def test_spec_metadata_is_checked_on_the_selected_upload(conn, client):
    run = "checks-spec-" + uuid4().hex
    upload = uuid4()
    apis = []
    spec = {"info": {"version": "1", "contact": {"name": "API team"}},
            "servers": [{"url": "https://api.example.test", "x-environment": "production"}],
            "paths": {"/ready": {"get": {}}, "/dev": {"get": {
                "servers": [{"url": "https://dev.example.test"}]}}}}
    for path in spec["paths"]:
        payload = api("order-service", "GET", path, status="documented", sources="spec")
        priority = read_priority().model_dump(by_alias=True)
        priority.update(rule_version="api-priority-v1", evidence_version="priority-evidence-v1")
        priority["evidence"] = [{
            "id": "ev-1", "signal": "anonymous_allowed", "value": None,
            "source": "spec", "kind": "declaration", "input_ref": f"staging.openapi_spec:{upload}",
            "pointer": "/paths/" + path.replace("/", "~1") + "/get", "api_key": payload["sade.api_key"],
            "window": {"from": None, "to": None}, "point": None, "request": None,
            "type_id": None, "location": None, "code": "SPEC_EFFECTIVE_SECURITY",
            "credential_kind": None, "value_present": None, "context_confirmed": None,
        }]
        payload["sade.priority"] = priority
        apis.append(payload)
    with conn.transaction():
        insert_run(conn, run, apis, fake_services(), latest=False)
        conn.execute("INSERT INTO staging.openapi_spec (id, source_ref, status, source, service, payload)"
                     " VALUES (%s, '{}', 'scanned', 'upload', 'order-service', %s)", (upload, Jsonb(spec)))
        conn.execute("UPDATE result.run SET inputs=%s WHERE run_id=%s",
                     (Jsonb({"uploads": [{"id": str(upload), "sha256": digest(spec)}]}), run))
    try:
        result = client.get("/api/v1/framework-checks", params={"run_id": run}).json()
        check = _find(result, "3.2.1-3")
        assert check["counts"] == {"targets": 2, "pass": 1, "unknown": 1, "fail": 0}
        assert check["findings"][0]["path"] == "/dev"
        assert "운영" in check["findings"][0]["evidence"]
    finally:
        with conn.transaction():
            conn.execute("DELETE FROM result.run WHERE run_id = %s", (run,))
            conn.execute("DELETE FROM staging.openapi_spec WHERE id = %s", (upload,))


def test_log_inventory_check_accounts_for_gateway_rewrites_and_unmapped_rows(conn, client):
    run = "checks-log-inventory-" + uuid4().hex
    log_id = uuid4()
    gateway_key = "gateway:GET:/front/items"
    payload = api("order-service", "GET", "/items", status="documented", sources="code+log", calls=2)
    payload["sade.source_log_keys"] = [gateway_key]
    with conn.transaction():
        insert_run(conn, run, [payload], fake_services(), latest=False)
        raw = {"sade.apis": [{"sade.api_key": gateway_key, "sade.calls": 2}]}
        conn.execute("INSERT INTO staging.log_inventory (id, source_ref, status, payload)"
                     " VALUES (%s, '{}', 'done', %s)", (log_id, Jsonb(raw)))
        conn.execute("UPDATE result.run SET inputs=%s WHERE run_id=%s",
                     (Jsonb({"log": {"id": str(log_id)}}), run))
    try:
        response = client.get("/api/v1/framework-checks", params={"run_id": run})
        assert _find(response.json(), "3.2.3-1")["status"] == "pass"
        raw["sade.apis"].append({"sade.api_key": "gateway:GET:/front/other", "sade.calls": 1})
        conn.execute("UPDATE staging.log_inventory SET payload=%s WHERE id=%s", (Jsonb(raw), log_id))
        result = client.get("/api/v1/framework-checks", params={"run_id": run}).json()
        check = _find(result, "3.2.3-1")
        assert check["status"] == "fail" and "미반영 1개" in check["reason"]
        assert not check["findings"]
    finally:
        with conn.transaction():
            conn.execute("DELETE FROM result.run WHERE run_id = %s", (run,))
            conn.execute("DELETE FROM staging.log_inventory WHERE id = %s", (log_id,))


def test_period_call_counts_reconcile_to_selected_log_input(conn, client, monkeypatch):
    run = "checks-period-" + uuid4().hex
    log_id = uuid4()
    apis = [
        api("order-service", "GET", path, status="documented", sources="log", calls=5, minutes_ago=5)
        for path in ("/ready", "/incomplete")
    ]
    raw = {"sade.window": {"from": "2026-11-23T00:00:00Z", "to": "2026-12-02T00:00:00Z"},
           "sade.apis": [{"sade.api_key": a["sade.api_key"], "sade.service": "order-service", "sade.calls": 5}
                         for a in apis]}
    rows = [
        {"day": "2026-11-29", "service": "order-service", "method": "GET", "path_template": "/ready", "calls": "2"},
        {"day": "2026-12-01", "service": "order-service", "method": "GET", "path_template": "/ready", "calls": "3"},
        {"day": "2026-11-29", "service": "order-service", "method": "GET", "path_template": "/incomplete", "calls": "2"},
    ]
    def query(_sql, parameters, **_options):
        assert parameters["start"] == "2026-11-23" and parameters["end"] == "2026-12-02"
        return rows
    monkeypatch.setattr(log_daily.clickhouse, "query", query)
    with conn.transaction():
        insert_run(conn, run, apis, fake_services(), latest=False)
        conn.execute("INSERT INTO staging.log_inventory (id, source_ref, status, payload)"
                     " VALUES (%s, '{}', 'done', %s)", (log_id, Jsonb(raw)))
        conn.execute("UPDATE result.run SET inputs=%s WHERE run_id=%s",
                     (Jsonb({"log": {"id": str(log_id)}}), run))
    try:
        result = client.get("/api/v1/framework-checks", params={"run_id": run}).json()
        check = _find(result, "3.2.4-3")
        assert check["counts"] == {"targets": 2, "pass": 1, "unknown": 1, "fail": 0}
        assert check["findings"][0]["path"] == "/incomplete"
        periods = log_daily.period_counts(raw["sade.window"], {"order-service"})
        assert periods["order-service:GET:/ready"] == {
            "day": {"2026-11-29": 2, "2026-12-01": 3},
            "week": {"2026-W48": 2, "2026-W49": 3},
            "month": {"2026-11": 2, "2026-12": 3},
        }
    finally:
        with conn.transaction():
            conn.execute("DELETE FROM result.run WHERE run_id = %s", (run,))
            conn.execute("DELETE FROM staging.log_inventory WHERE id = %s", (log_id,))


def test_period_call_counts_of_a_gateway_access_log_are_read_through_the_gateway(conn, client, monkeypatch):
    # A gateway access log is written by the gateway; the API belongs to the service the gateway forwarded to.
    run = "checks-gateway-period-" + uuid4().hex
    log_id, flow_id = uuid4(), uuid4()
    apis = [api("order-service", "POST", "/orders", status="documented", sources="code+log", calls=2, minutes_ago=5),
            api("order-service", "GET", "/health", status="documented", sources="code+log", calls=1, minutes_ago=5),
            api("payment-service", "GET", "/health", status="documented", sources="code+log", calls=1, minutes_ago=5)]
    raw = {"sade.window": {"from": "2026-11-28T00:00:00Z", "to": "2026-11-30T00:00:00Z"},
           "sade.apis": [{"sade.api_key": a["sade.api_key"], "sade.service": a["sade.service"],
                          "http.request.method": a["http.request.method"], "sade.calls": a["sade.usage"]["calls"]}
                         for a in apis]}
    flow = {"sade.calls": [{"from": "clients", "to": "gateway", "to_type": "service", "count": 4},
                           {"from": "gateway", "to": "order-service", "to_type": "service", "count": 3},
                           {"from": "gateway", "to": "payment-service", "to_type": "service", "count": 1}]}
    rows = [
        {"day": "2026-11-28", "service": "gateway", "method": "POST", "path_template": "/orders", "calls": "2"},
        {"day": "2026-11-28", "service": "gateway", "method": "GET", "path_template": "/health", "calls": "2"},
    ]
    def query(_sql, parameters, **_options):
        assert "gateway" in parameters["services"]
        return rows
    monkeypatch.setattr(log_daily.clickhouse, "query", query)
    with conn.transaction():
        insert_run(conn, run, apis, fake_services(), latest=False)
        conn.execute("INSERT INTO staging.log_inventory (id, source_ref, status, payload)"
                     " VALUES (%s, '{}', 'done', %s)", (log_id, Jsonb(raw)))
        conn.execute("INSERT INTO staging.log_flow (id, source_ref, parent_id, status, payload)"
                     " VALUES (%s, '{}', %s, 'done', %s)", (flow_id, log_id, Jsonb(flow)))
        conn.execute("UPDATE result.run SET inputs=%s WHERE run_id=%s", (Jsonb({"log": {
            "id": str(log_id), "flow_id": str(flow_id), "sha256": digest([raw, flow])}}), run))
    try:
        check = _find(client.get("/api/v1/framework-checks", params={"run_id": run}).json(), "3.2.4-3")
        by_path = {(f["service"], f["path"]): f for f in check["findings"]}
        assert check["counts"] == {"targets": 3, "pass": 1, "unknown": 2, "fail": 0}
        # Both services answer GET /health behind the same gateway: its daily count cannot be split.
        assert "나눌 수 없습니다" in by_path[("order-service", "/health")]["evidence"]
        assert "나눌 수 없습니다" in by_path[("payment-service", "/health")]["evidence"]
    finally:
        with conn.transaction():
            conn.execute("DELETE FROM result.run WHERE run_id = %s", (run,))
            conn.execute("DELETE FROM staging.log_flow WHERE id = %s", (flow_id,))
            conn.execute("DELETE FROM staging.log_inventory WHERE id = %s", (log_id,))


def test_gateway_bypass_is_judged_only_for_apis_with_logged_calls():
    called = api("order-service", "GET", "/orders", status="documented", sources="code+log", calls=3, minutes_ago=5)
    idle = api("order-service", "GET", "/orders/{id}", status="documented", sources="code+log")
    for payload in (called, idle):
        payload["sade.gateway_bypass"] = False
    check = _find(checks.evaluate([_detail(called), _detail(idle)]), "3.3.2-3")
    assert check["counts"] == {"targets": 1, "fail": 0, "unknown": 0, "pass": 1}


def test_an_external_api_without_a_known_address_needs_evidence_for_https():
    called = api("order-service", "GET", "/orders", status="documented", sources="log", calls=3, minutes_ago=5,
                 base_urls=[])
    payload = {**called, "sade.external": "public"}
    check = _find(checks.evaluate([_detail(payload)]), "3.5.4-1")
    assert check["status"] == "unknown" and "프로토콜" in check["findings"][0]["evidence"]


def test_without_a_connected_spec_the_code_and_spec_comparison_needs_evidence():
    code_only = _detail(api("order-service", "GET", "/orders", status="unknown", sources="code"))
    check = _find(checks.evaluate([code_only]), "3.2.2-1")
    assert check["status"] == "unknown" and check["counts"]["unknown"] == 1
    documented = _detail(api("order-service", "GET", "/orders/{id}", status="documented", sources="code+spec"))
    check = _find(checks.evaluate([code_only, documented]), "3.2.2-1")
    # Once a spec is connected, an API missing from it is 3.2.1-1's finding, not a comparison.
    assert check["counts"]["targets"] == 1


def test_credentials_seen_only_in_logs_fail_and_upper_case_labels_still_read():
    # Log labels sit on the API, not on a field (mapping_rules.md): a label no field carries came from the logs.
    logged = api("user-service", "POST", "/login", status="documented", sources="spec+log", calls=5, minutes_ago=5,
                 labels=("PASSWORD",), fields=[field("request", "body", ["user"], "str")])
    clean = api("user-service", "GET", "/health", status="documented", sources="spec+log", calls=5, minutes_ago=5)
    shared = api("user-service", "POST", "/token", status="documented", sources="code+log", calls=5, minutes_ago=5,
                 labels=("access_token",), fields=[field("response", "body", ["token"], "str", labels=("access_token",))])
    check = _find(checks.evaluate([_detail(logged), _detail(clean), _detail(shared)]), "3.6.1-3")
    by_path = {f["path"]: f for f in check["findings"]}
    assert by_path["/login"]["status"] == "fail" and "비밀번호" in by_path["/login"]["evidence"]
    assert by_path["/token"]["status"] == "unknown"
    assert check["counts"] == {"targets": 3, "fail": 1, "unknown": 1, "pass": 1}
