"""Policy tab and Overview APIs (api/policy.py). The `client` tests need SADE_TEST_DATABASE_URL (conftest.py) and
skip without it; the others need no database. All values are made up."""

import os
import uuid
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from sade_backend import api_ref
from sade_backend.api import policy as policy_api
from sade_backend.dev.fake_results import api, fake_services, insert_run
from sade_backend.main import app
from sade_backend.services import log_detection, policy_engine

# ---- no database


def test_rule_test_endpoint():
    c = TestClient(app)
    ok = c.post("/api/v1/rules/sensitive/test", json={"mode": "value", "pattern": "ORD-[0-9]{6}", "sample": '{"m": "ORD-123456"}'})
    assert ok.status_code == 200 and ok.json() == {"matched": True, "matches": ["ORD-123456"]}
    bad = c.post("/api/v1/rules/sensitive/test", json={"mode": "value", "pattern": "(a+)+$", "sample": "aaaa"})
    assert bad.status_code == 422 and bad.json()["errors"][0]["loc"] == ["body", "pattern"]
    too_long = c.post("/api/v1/rules/sensitive/test", json={"mode": "value", "pattern": "a", "sample": "a" * 10_001})
    assert too_long.status_code == 422


def _fake_save(monkeypatch, before, applied="synced"):
    """Stub the database for PUT /rules/sensitive (code_scan classification in state `applied`); returns
    (calls, saved payload)."""
    from contextlib import contextmanager
    calls, saved = [], {}

    @contextmanager
    def connection():
        yield object()

    def save(conn, base, payload):
        saved.clear()
        saved.update(payload)
        return base + 1, payload

    monkeypatch.setattr(policy_api.db, "connection", connection)
    monkeypatch.setattr(policy_api.recompute, "lock_inputs", lambda conn: None)
    monkeypatch.setattr(policy_api.engine, "current_rules", lambda conn: (1, {**policy_engine.DEFAULT_RULES, **before}))
    monkeypatch.setattr(policy_api.engine, "save_rules", save)
    monkeypatch.setattr(policy_api.recompute, "request_classify",
                        lambda conn: calls.append("classify") or [{"job_id": "j", "target_id": "t", "target_type": "openapi_spec"}])
    monkeypatch.setattr(policy_api.recompute, "request_mapping", lambda conn: calls.append("mapping") or "job-1")
    monkeypatch.setattr(policy_api.recompute, "code_scan_applied",
                        lambda conn, current: {"engine": "code_scan", "state": applied, "version": None})
    monkeypatch.setattr(policy_api.logs, "apply_saved_sources", lambda: None)
    return calls, saved


def _put(**extra):
    return TestClient(app).put("/api/v1/rules/sensitive", json={
        "base_version": 1, "enabled_types": policy_engine.TYPE_IDS, "custom_rules": [], **extra})


def test_builtin_edit_is_saved_returned_and_queues_reclassification(monkeypatch):
    calls, saved = _fake_save(monkeypatch, {})
    response = _put(builtin_overrides={"builtin:birth_date:field": {"names": ["birth_record"]}})
    assert response.status_code == 202, response.text
    assert saved["builtin_overrides"]["builtin:birth_date:field"]["names"] == ["birth_record"]
    rule = next(t for t in response.json()["types"] if t["id"] == "birth_date")["rules"][0]
    assert rule["names"] == ["birth_record"] and rule["modified"]
    assert "dob" in rule["default_names"]
    assert calls == ["classify"]


def test_exact_rules_are_saved_and_returned(monkeypatch):
    calls, saved = _fake_save(monkeypatch, {})
    response = _put(custom_rules=[{"type_id": "email", "mode": "field", "names": ["gayoung"], "exact": True}],
                    builtin_overrides={"builtin:email:field": {"names": ["email"], "exact": True}})
    assert response.status_code == 202, response.text
    assert saved["custom_rules"][0]["exact"] is True
    assert saved["builtin_overrides"]["builtin:email:field"]["exact"] is True
    rules = {r["id"]: r for r in next(t for t in response.json()["types"] if t["id"] == "email")["rules"]}
    assert rules["rule_1"]["exact"] is True and rules["builtin:email:field"]["exact"] is True
    assert rules["builtin:email:value"]["exact"] is False
    assert calls == ["classify"]


def test_omitted_builtin_overrides_preserves_edits_and_empty_map_restores(monkeypatch):
    before = {"builtin_overrides": {"builtin:birth_date:field": {"names": ["birth_record"], "pattern": None, "enabled": True}}}
    calls, saved = _fake_save(monkeypatch, before)
    assert _put().status_code == 200
    assert saved["builtin_overrides"] == before["builtin_overrides"]
    response = _put(builtin_overrides={})
    assert response.status_code == 202, response.text
    assert not saved.get("builtin_overrides")
    rule = next(t for t in response.json()["types"] if t["id"] == "birth_date")["rules"][0]
    assert "dob" in rule["names"] and not rule["modified"]
    assert calls == ["classify"]


def test_catalog_skips_a_saved_edit_of_a_rule_that_no_longer_exists():
    payload = {**policy_engine.DEFAULT_RULES, "builtin_overrides": {
        "builtin:gone:field": {"names": ["x"], "pattern": None, "enabled": True},
        "builtin:birth_date:field": {"names": ["birth_record"], "pattern": None, "enabled": True}}}
    rules = {r["id"]: r for t in policy_engine.catalog(1, payload)["types"] for r in t["rules"]}
    assert "builtin:gone:field" not in rules and rules["builtin:birth_date:field"]["modified"]


def test_builtin_sample_test_keeps_real_matching_semantics():
    c = TestClient(app)
    response = c.post("/api/v1/rules/sensitive/test", json={"mode": "value", "builtin_rule_id": "builtin:card_number:value",
        "pattern": r"(?P<c>4\d{15})", "sample": "4111111111111112"})
    assert response.status_code == 200, response.text
    assert response.json() == {"matched": False, "matches": []}


@pytest.mark.parametrize("rid, change", [
    ("builtin:nope:field", {"names": ["x"]}),
    ("builtin:birth_date:field", {"names": []}),
    ("builtin:email:value", {"pattern": "(a+)+$"}),
    ("builtin:card_number:value", {"pattern": r"4\d{15}"}),
])
def test_invalid_builtin_edit_is_422_without_saving(monkeypatch, rid, change):
    calls, saved = _fake_save(monkeypatch, {})
    response = _put(builtin_overrides={rid: change})
    assert response.status_code == 422, response.text
    assert response.json()["errors"][0]["loc"] == ["body", "builtin_overrides", rid]
    assert not calls and not saved


@pytest.mark.parametrize("before, impacts, mapping", [
    ({}, {"email": "high"}, True),
    ({"impacts": {"email": "high"}}, {"email": "high"}, False),
])
def test_impact_only_save_queues_mapping_not_classify(monkeypatch, before, impacts, mapping):
    calls, saved = _fake_save(monkeypatch, before)
    res = _put(impacts=impacts)
    assert res.status_code == (202 if mapping else 200), res.text
    assert saved["impacts"] == {"email": "high"} and calls == (["mapping"] if mapping else [])
    assert res.json()["jobs"] == []
    assert next(t for t in res.json()["types"] if t["id"] == "email")["impact"] == "high"


def test_rules_change_still_queues_classify(monkeypatch):
    calls, _ = _fake_save(monkeypatch, {})
    res = _put(custom_rules=[{"type_id": "email", "mode": "field", "names": ["cust_eml"]}], impacts={"email": "high"})
    assert res.status_code == 202, res.text
    assert calls == ["classify"] and len(res.json()["jobs"]) == 1


@pytest.mark.parametrize("impacts", [{"email": "high"}, None])
def test_pending_classification_is_queued_again_without_rule_change(monkeypatch, impacts):
    # a failed or stale classification (built-in rules changed on deploy) is re-run by any save
    calls, _ = _fake_save(monkeypatch, {}, applied="pending")
    res = _put(**({"impacts": impacts} if impacts else {}))
    assert res.status_code == 202, res.text
    assert calls == ["classify"] and len(res.json()["jobs"]) == 1


def test_omitted_impacts_keeps_stored(monkeypatch):
    calls, saved = _fake_save(monkeypatch, {"impacts": {"email": "high"}})
    res = _put()
    assert res.status_code == 200, res.text
    assert saved["impacts"] == {"email": "high"} and calls == []
    assert next(t for t in res.json()["types"] if t["id"] == "email")["impact"] == "high"


def test_empty_impacts_resets_to_defaults(monkeypatch):
    calls, saved = _fake_save(monkeypatch, {"impacts": {"email": "high"}})
    res = _put(impacts={})
    assert res.status_code == 202, res.text
    assert "impacts" not in saved and calls == ["mapping"]
    email = next(t for t in res.json()["types"] if t["id"] == "email")
    assert email["impact"] == email["default_impact"]


def test_invalid_impact_is_422(monkeypatch):
    _fake_save(monkeypatch, {})
    res = _put(impacts={"nope": "low"})
    assert res.status_code == 422 and res.json()["errors"][0]["loc"] == ["body", "impacts", "nope"]


def test_policy_validate_endpoint():
    c = TestClient(app)
    good = c.post("/api/v1/policies/validate", json={"yaml": policy_engine.CATALOG["inv-shadow-api"].yaml})
    assert good.json() == {"valid": True, "errors": []}
    bad = c.post("/api/v1/policies/validate", json={"yaml": "id: p1\ninfo: [\n"})
    assert bad.status_code == 200 and bad.json()["valid"] is False and bad.json()["errors"][0]["line"] == 3


class _House:
    def __init__(self, rows, span=None):
        self.rows, self.span, self.calls = rows, span, []

    def query(self, sql, params=None, **_):
        self.calls.append((sql, params))
        if sql == policy_api.RANGE:
            return [self.span or {"n": "0", "lo": "0", "hi": "0"}]
        return self.rows


T0 = int(datetime(2026, 11, 9, 3, 0, tzinfo=timezone.utc).timestamp())


def test_timeline_fills_empty_buckets(monkeypatch):
    house = _House([{"t": str(T0), "calls": "5", "errors": "1"}, {"t": str(T0 + 120), "calls": "2", "errors": "0"}])
    monkeypatch.setattr(policy_api.clickhouse, "query", house.query)
    res = TestClient(app).get("/api/v1/calls/timeline", params={"from": "2026-11-09T03:00:30Z", "to": "2026-11-09T03:03:00Z"})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["bucket_seconds"] == 60
    assert [(b["t"], b["calls"], b["errors"]) for b in body["buckets"]] == [
        ("2026-11-09T03:00:00Z", 5, 1), ("2026-11-09T03:01:00Z", 0, 0), ("2026-11-09T03:02:00Z", 2, 0)]
    sql, params = house.calls[-1]
    assert params == {"s": 60, "f": "2026-11-09 03:00:30.000", "t": "2026-11-09 03:03:00.000"}
    assert "`http.response.status_code` >= 500" in sql and "FINAL" in sql


def test_timeline_without_logs_is_empty(monkeypatch):
    monkeypatch.setattr(policy_api.clickhouse, "query", _House([]).query)
    body = TestClient(app).get("/api/v1/calls/timeline").json()
    assert body == {"bucket_seconds": 60, "from": None, "to": None, "buckets": []}


def test_timeline_range_defaults_to_the_stored_logs(monkeypatch):
    house = _House([{"t": str(T0), "calls": "1", "errors": "0"}],
                   span={"n": "1", "lo": str(T0 * 1000), "hi": str((T0 + 86400 * 2) * 1000)})
    monkeypatch.setattr(policy_api.clickhouse, "query", house.query)
    body = TestClient(app).get("/api/v1/calls/timeline").json()
    assert body["bucket_seconds"] == 3600 and body["from"] == "2026-11-09T03:00:00Z" and len(body["buckets"]) == 49


@pytest.mark.parametrize("params", [{"from": "2026-11-09T03:00:00Z", "to": "2026-11-09T03:00:00Z"},
                                    {"from": "2026-01-01T00:00:00Z", "to": "2026-11-01T00:00:00Z", "bucket": "minute"}])
def test_timeline_refuses_bad_ranges(monkeypatch, params):
    monkeypatch.setattr(policy_api.clickhouse, "query", _House([]).query)
    assert TestClient(app).get("/api/v1/calls/timeline", params=params).status_code == 422


def test_timeline_without_clickhouse_is_503(monkeypatch):
    # conftest points ClickHouse at a port that refuses. settings.load() needs a database address to load at all.
    if not os.environ.get("SADE_DATABASE_URL"):
        monkeypatch.setenv("SADE_DATABASE_URL", "postgresql://unused@127.0.0.1:1/unused_test")
    res = TestClient(app).get("/api/v1/calls/timeline")
    assert res.status_code == 503 and res.json()["detail"] == "ClickHouse is not reachable"


# ---- with the test database


@pytest.fixture
def rules_restored(conn):
    yield
    conn.execute("DELETE FROM ops.sensitive_rules WHERE version > 1")


def test_data_types_read_save_and_conflict(client, rules_restored):
    first = client.get("/api/v1/rules/sensitive").json()
    assert first["version"] == 1 and first["read_only"] is False and len(first["types"]) == 19
    assert all(t["enabled"] and t["builtin"] for t in first["types"])
    body = {"base_version": 1, "enabled_types": [t["id"] for t in first["types"] if t["id"] != "ci"],
            "custom_rules": [{"type_id": "email", "mode": "field", "names": ["cust_eml"]},
                             {"type_id": "account_number", "mode": "value", "pattern": "ACC-[0-9]{8}", "enabled": False}]}
    saved = client.put("/api/v1/rules/sensitive", json=body)
    assert saved.status_code == 200, saved.text
    stored = {k: v for k, v in saved.json().items() if k != "jobs"}
    assert saved.json()["version"] == 2 and client.get("/api/v1/rules/sensitive").json() == stored
    types = {t["id"]: t for t in saved.json()["types"]}
    assert types["ci"]["enabled"] is False
    assert types["account_number"]["rules"][-1] == {"id": "rule_2", "mode": "value", "names": [], "pattern": "ACC-[0-9]{8}",
                                                    "enabled": False, "builtin": False, "exact": False, "modified": False,
                                                    "default_names": [], "default_pattern": None, "validator": None}
    stale = client.put("/api/v1/rules/sensitive", json=body)
    assert stale.status_code == 409 and stale.json()["errors"][0]["loc"] == ["body", "base_version"]
    bad = client.put("/api/v1/rules/sensitive", json={**body, "base_version": 2,
                     "custom_rules": [{"type_id": "email", "mode": "value", "pattern": "(a+)+$"}]})
    assert bad.status_code == 422 and bad.json()["errors"][0]["loc"] == ["body", "custom_rules", 0, "pattern"]
    rated = client.put("/api/v1/rules/sensitive", json={**body, "base_version": 2, "impacts": {"email": "high"}})
    assert rated.status_code in (200, 202), rated.text
    reread = {t["id"]: t for t in client.get("/api/v1/rules/sensitive").json()["types"]}
    assert reread["email"]["impact"] == "high" and reread["name"]["impact"] == "medium"
    unknown = client.put("/api/v1/rules/sensitive", json={**body, "base_version": 3, "impacts": {"nope": "low"}})
    assert unknown.status_code == 422 and unknown.json()["errors"][0]["loc"] == ["body", "impacts", "nope"]


@pytest.fixture
def uploaded_spec(conn):
    """One uploaded spec (the input a rules save classifies again); its jobs are removed afterwards."""
    from psycopg.types.json import Jsonb
    spec_id = str(uuid.uuid4())
    conn.execute("INSERT INTO staging.openapi_spec(id,source_ref,status,source,service,payload) "
                 "VALUES (%s,'{}','scanned','upload',%s,%s)",
                 (spec_id, f"svc-{spec_id[:8]}", Jsonb({"openapi": "3.0.3", "info": {"title": "t", "version": "1"},
                                                       "paths": {}})))
    yield spec_id
    conn.execute("DELETE FROM ops.jobs WHERE payload->>'target_id' = %s", (spec_id,))
    conn.execute("DELETE FROM staging.openapi_spec WHERE id = %s", (spec_id,))


def test_rules_save_queues_classification(client, conn, rules_restored, uploaded_spec):
    body = {"base_version": 1, "enabled_types": policy_engine.TYPE_IDS,
            "custom_rules": [{"type_id": "email", "mode": "field", "names": ["cust_eml"]}]}
    first = client.put("/api/v1/rules/sensitive", json=body)
    assert first.status_code == 202, first.text
    mine = [j for j in first.json()["jobs"] if j["target_id"] == uploaded_spec]
    assert len(mine) == 1 and mine[0]["target_type"] == "openapi_spec"
    # other rules again (the same rules would queue nothing)
    again = client.put("/api/v1/rules/sensitive", json={**body, "base_version": 2, "custom_rules": [
        {"type_id": "email", "mode": "field", "names": ["cust_eml", "cust_mail"]}]})
    assert [j for j in again.json()["jobs"] if j["target_id"] == uploaded_spec] == mine  # still queued: no second job
    rows = conn.execute("SELECT status, created_by, dedupe_key FROM ops.jobs WHERE kind = 'sensitive_classify'"
                        " AND payload->>'target_id' = %s", (uploaded_spec,)).fetchall()
    assert rows == [("queued", "backend", f"sensitive_classify:spec:{uploaded_spec}")]
    applied = client.get("/api/v1/rules/sensitive/applied").json()
    assert {"engine": "code_scan", "state": "pending", "version": None} in applied["engines"]


def test_impact_only_save_requeues_failed_classification(client, conn, rules_restored, uploaded_spec):
    body = {"base_version": 1, "enabled_types": policy_engine.TYPE_IDS,
            "custom_rules": [{"type_id": "email", "mode": "field", "names": ["cust_eml"]}]}
    first = client.put("/api/v1/rules/sensitive", json=body)
    assert first.status_code == 202, first.text
    conn.execute("UPDATE ops.jobs SET status = 'failed' WHERE kind = 'sensitive_classify'"
                 " AND payload->>'target_id' = %s", (uploaded_spec,))
    rated = client.put("/api/v1/rules/sensitive", json={**body, "base_version": 2, "impacts": {"email": "high"}})
    assert rated.status_code == 202, rated.text
    assert [j["target_id"] for j in rated.json()["jobs"] if j["target_id"] == uploaded_spec] == [uploaded_spec]
    rows = conn.execute("SELECT status FROM ops.jobs WHERE kind = 'sensitive_classify'"
                        " AND payload->>'target_id' = %s ORDER BY created_at", (uploaded_spec,)).fetchall()
    assert rows == [("failed",), ("queued",)]


def test_saved_rules_are_what_csv_detection_reads(client, rules_restored):
    # The client fixture points SADE_DATABASE_URL at the test database.
    assert log_detection.saved_rules() == log_detection.user_rules(policy_engine.DEFAULT_RULES)
    client.put("/api/v1/rules/sensitive", json={"base_version": 1, "enabled_types": policy_engine.TYPE_IDS,
               "custom_rules": [{"type_id": "email", "mode": "field", "names": ["cust_eml"]}]})
    assert log_detection.detect('{"cust_eml": "x"}', log_detection.saved_rules()) == {"email"}


def test_saved_rules_unreadable_falls_back_to_builtin(monkeypatch):
    monkeypatch.setenv("SADE_DATABASE_URL", "postgresql://unused@127.0.0.1:1/unused_test")
    assert log_detection.saved_rules() is None


def test_scope_test_uses_current_settings(client):
    res = client.post("/api/v1/settings/scope/test", json={"client_ip": "10.9.9.9", "forwarded_for": ["203.0.113.7"]})
    assert res.json() == {"scope": "public", "matched": None, "effective_ip": "203.0.113.7"}
    bad = client.post("/api/v1/settings/scope/test", json={"client_ip": "x"})
    assert bad.status_code == 422


def test_scope_defaults_say_when_they_apply(client):
    body = client.get("/api/v1/settings/scope/defaults").json()
    assert body["default_internal_networks"] == list(policy_engine.DEFAULT_INTERNAL)
    current = client.get("/api/v1/settings").json()
    assert body["applied"] is (not current["internal_networks"])


@pytest.fixture
def policies_restored(conn):
    yield
    conn.execute("DELETE FROM ops.policies")


def test_policies_list_toggle_and_edit(client, policies_restored):
    items = client.get("/api/v1/policies").json()["items"]
    assert [i["id"] for i in items] == list(policy_engine.CATALOG)
    by_id = {i["id"]: i for i in items}
    shadow = policy_engine.CATALOG["inv-shadow-api"]
    assert by_id["inv-shadow-api"] == {
        "id": "inv-shadow-api", "name": "Deployed API missing from its official spec", "severity": "medium", "category": "inventory",
        "enabled": True, "builtin": True, "yaml": shadow.yaml, "availability": "ready", "data_needed": [],
        "akto_ref": None, "owasp": "API9:2023", **shadow.texts(), "format": "sade", "unsupported_reason": None,
        "modified": False, "default_yaml": shadow.yaml, "default_enabled": True, "off_reason": None}
    cors = by_id["akto-cors-misconfiguration-all-origin"]
    assert (cors["format"], cors["availability"], cors["enabled"], cors["data_needed"], cors["akto_ref"]) == (
        "akto", "needs_data", False, ["response headers"], "CORS_MISCONFIGURATION_ALL_ORIGIN")
    hsts = by_id["akto-misconfigured-hsts-header"]
    assert hsts["availability"] == "unsupported" and hsts["unsupported_reason"] == "operator percentage_match"
    assert client.put("/api/v1/policies/akto-misconfigured-hsts-header", json={"enabled": True}).status_code == 422
    off = client.put("/api/v1/policies/inv-shadow-api", json={"enabled": False})
    assert off.status_code == 200 and off.json()["enabled"] is False
    text = shadow.yaml.replace("severity: medium", "severity: low")
    edited = client.put("/api/v1/policies/inv-shadow-api", json={"yaml": text}).json()
    assert edited["severity"] == "low" and edited["enabled"] is False and edited["yaml"] == text and edited["modified"]
    reset = client.put("/api/v1/policies/inv-shadow-api", json={"yaml": edited["default_yaml"]}).json()
    assert reset["modified"] is False and reset["severity"] == "medium" and reset["enabled"] is False
    broken = client.put("/api/v1/policies/inv-shadow-api",
                        json={"yaml": "id: inv-shadow-api\ninfo: {name: a, severity: x, category: c}\n"})
    assert broken.status_code == 422 and any(e["line"] == 2 for e in broken.json()["errors"])
    assert client.put("/api/v1/policies/nope", json={"enabled": True}).status_code == 404


@pytest.mark.parametrize("change, field", [
    (("id: inv-shadow-api", "id: other"), "id"),
    (("name: Deployed API missing from its official spec", "name: Renamed"), "info.name"),
    (("category: inventory", "category: data"), "info.category"),
    (("owasp: API9:2023", "owasp: API8:2023"), "info.owasp"),
    (("assert:", "target: flow\nassert:"), None),  # a flow policy cannot assert an API field: invalid YAML
])
def test_builtin_identity_fields_cannot_change(client, policies_restored, change, field):
    text = policy_engine.CATALOG["inv-shadow-api"].yaml.replace(*change)
    res = client.put("/api/v1/policies/inv-shadow-api", json={"yaml": text})
    assert res.status_code == 422
    if field:
        assert res.json()["errors"][0]["msg"].startswith(f"{field} cannot change in a built-in policy")


def test_akto_policy_edit_keeps_identity(client, policies_restored):
    entry = policy_engine.CATALOG["akto-redis-config"]
    severity = entry.yaml.replace("severity: MEDIUM", "severity: HIGH")
    assert severity != entry.yaml
    ok = client.put("/api/v1/policies/akto-redis-config", json={"yaml": severity}).json()
    assert ok["severity"] == "high" and ok["modified"] and ok["format"] == "akto"
    renamed = entry.yaml.replace("name: Redis Configuration File Exposure", "name: Other")
    assert renamed != entry.yaml
    res = client.put("/api/v1/policies/akto-redis-config", json={"yaml": renamed})
    assert res.status_code == 422 and res.json()["errors"][0]["msg"].startswith("info.name cannot change")
    execute = entry.yaml.replace("${urlVar}/redis.conf", "${urlVar}/other.conf")
    res = client.put("/api/v1/policies/akto-redis-config", json={"yaml": execute})
    assert res.status_code == 422 and res.json()["errors"][0]["msg"].startswith("execute cannot change")


def test_lang_ko_and_en_have_the_same_shape(client):
    en = client.get("/api/v1/policies").json()
    ko = client.get("/api/v1/policies", params={"lang": "ko"}).json()
    assert en["lang"] == "en" and ko["lang"] == "ko"
    assert [i["id"] for i in en["items"]] == [i["id"] for i in ko["items"]]
    assert all(set(a) == set(b) for a, b in zip(en["items"], ko["items"]))
    by_ko = {i["id"]: i for i in ko["items"]}
    assert by_ko["auth-public-no-auth"]["name"] == "인증 설정이 없는 공개 API"
    assert by_ko["auth-public-no-auth"]["summary"].endswith("찾습니다.")
    assert by_ko["akto-redis-config"]["name"] == "Redis 설정 파일 노출"
    assert by_ko["akto-redis-config"]["summary"] == "외부에서 접근할 수 있는 Redis 설정 파일(redis.conf)을 찾습니다."
    assert by_ko["akto-cors-misconfiguration-all-origin"]["data_needed"] == ["응답 헤더"]
    assert all(i["name"] and i["summary"] and i["impact"] and i["remediation"] for i in ko["items"])
    assert by_ko["auth-public-no-auth"]["yaml"] == {i["id"]: i for i in en["items"]}["auth-public-no-auth"]["yaml"]
    assert client.get("/api/v1/policies", params={"lang": "fr"}).status_code == 422


@pytest.fixture
def latest_run(conn):
    """A latest run: a public API without auth, a shadow API, a clean one, and a flow edge to an external target."""
    before = conn.execute("SELECT run_id FROM result.run WHERE is_latest").fetchone()
    run_id = f"test-policy-{uuid.uuid4().hex[:8]}"
    no_auth = api("user-service", "GET", "/users/{id}", status="documented", sources="code+spec",
                  auth_code="not_declared", auth_spec="not_declared", calls=3, minutes_ago=5)
    no_auth["sade.external"] = "public"
    no_auth["sade.usage"]["status_counts"] = {"200": 2, "401": 1}
    shadow = api("user-service", "GET", "/old", status="shadow", sources="log", calls=1, minutes_ago=5)
    shadow["sade.state_value"] = "shadow"
    clean = api("user-service", "GET", "/fine", status="documented", sources="code+spec", auth_code="declared",
                auth_spec="declared", calls=2, minutes_ago=5)
    for payload in (no_auth, shadow, clean):
        payload["sade.gateway_bypass"] = False
    flow = {"nodes": [{"id": "svc:order", "type": "service", "label": "order-service"},
                      {"id": "ext:pay.example.test", "type": "external", "label": "pay.example.test"}],
            "edges": [{"id": "svc:order->ext:pay.example.test#http", "source": "svc:order",
                       "target": "ext:pay.example.test", "kind": "http", "observed": True,
                       "apis": [{"from_api": None, "to_api": None, "request_labels": ["card_number"],
                                 "response_labels": [], "estimated": True}]}],
            "unresolved": [], "layers": {}}
    with conn.transaction():
        insert_run(conn, run_id, [no_auth, shadow, clean], fake_services(), latest=True, flow=flow)
    conn.execute("DELETE FROM ops.findings")
    conn.execute("DELETE FROM ops.policy_evaluation")
    # The two egress policies are off by default; turned on here as people would (a stored change is kept).
    conn.execute("INSERT INTO ops.policies (id, enabled) VALUES ('egress-sensitive-external', true),"
                 " ('egress-direct-external', true) ON CONFLICT (id) DO UPDATE SET enabled = true")
    yield {"run_id": run_id, "no_auth": no_auth, "clean": clean}
    conn.execute("DELETE FROM ops.findings")
    conn.execute("DELETE FROM ops.policy_evaluation")
    conn.execute("DELETE FROM result.run WHERE run_id = %s", (run_id,))
    if before:
        conn.execute("UPDATE result.run SET is_latest = true WHERE run_id = %s", (before[0],))


EXPECTED = [("critical", "egress-sensitive-external", "flow"), ("high", "auth-public-no-auth", "api"),
            ("medium", "inv-shadow-api", "api"), ("low", "egress-direct-external", "flow")]


def test_findings_are_stored_only_after_explicit_run(client, conn, latest_run, policies_restored):
    assert client.get("/api/v1/findings").json()["items"] == []
    assert conn.execute("SELECT count(*) FROM ops.policy_evaluation").fetchone()[0] == 0
    assert client.post("/api/v1/policies/run").status_code == 200
    body = client.get("/api/v1/findings").json()
    assert [(f["severity"], f["policy_id"], f["target"]["kind"]) for f in body["items"]] == EXPECTED
    assert body["total"] == 4 and body["counts"] == {"critical": 1, "high": 1, "medium": 1, "low": 1, "info": 0}
    no_auth = next(f for f in body["items"] if f["policy_id"] == "auth-public-no-auth")
    assert no_auth["target"] == {"kind": "api", "ref": api_ref.encode(latest_run["no_auth"]["sade.api_key"]),
                                 "label": "GET /users/{id}", "method": "GET", "path": "/users/{id}"}
    assert no_auth["response_codes"] == [200, 401] and no_auth["category"] == "auth" and no_auth["owasp"] == "API2:2023"
    assert no_auth["status"] == "open" and no_auth["status_changed_at"] is None
    assert no_auth["first_seen"] == no_auth["last_seen"]
    assert no_auth["policy"] == policy_engine.CATALOG["auth-public-no-auth"].texts()
    assert no_auth["evidence"] == "Public API with no authentication declared in the spec or the code."
    ko = {f["id"]: f for f in client.get("/api/v1/findings", params={"lang": "ko"}).json()["items"]}[no_auth["id"]]
    assert ko["policy_name"] == "인증 설정이 없는 공개 API" and ko["evidence"] == "접근 범위가 Public인 API이고, 명세와 코드 어디에도 인증 설정이 없습니다."
    assert ko["policy"]["impact"].endswith("드러납니다.")
    assert client.get(f"/api/v1/apis/{no_auth['target']['ref']}").status_code == 200  # the ref opens the API
    assert conn.execute("SELECT count(*) FROM ops.findings").fetchone()[0] == 4


def _findings(client):
    return {f["id"]: f for f in client.get("/api/v1/findings").json()["items"]}


def test_a_finding_whose_api_left_the_run_is_resolved(client, conn, latest_run, policies_restored):
    client.post("/api/v1/policies/run")
    first = _findings(client)
    shadow = next(f for f in first.values() if f["policy_id"] == "inv-shadow-api")
    acked = client.patch(f"/api/v1/findings/{shadow['id']}", json={"status": "acknowledged"}).json()
    assert acked["status"] == "acknowledged" and acked["resolution"] is None and acked["reopen_count"] == 0
    conn.execute("DELETE FROM result.inventory WHERE run_id = %s AND status = 'shadow'", (latest_run["run_id"],))
    run = client.post("/api/v1/policies/run").json()
    assert run["policies"] == 15 and run["findings"] == 3  # 13 on by default + the two egress policies turned on
    assert (run["auto_closed"], run["reopened"], run["auto_close_skipped"]) == (1, 0, None)
    after = _findings(client)
    assert set(after) == set(first)  # resolved findings stay listed
    gone = after[shadow["id"]]
    assert (gone["status"], gone["resolution"]) == ("resolved", "target_removed")
    assert gone["status_changed_at"] > acked["status_changed_at"]
    assert gone["last_seen"] == first[shadow["id"]]["last_seen"]  # not found again
    still = next(i for i, f in first.items() if f["policy_id"] == "auth-public-no-auth")
    assert after[still]["status"] == "open" and after[still]["first_seen"] == first[still]["first_seen"]
    assert after[still]["last_seen"] > first[still]["last_seen"]


def test_a_finding_whose_condition_cleared_is_resolved_and_comes_back(client, conn, latest_run, policies_restored):
    client.post("/api/v1/policies/run")
    no_auth = next(f for f in _findings(client).values() if f["policy_id"] == "auth-public-no-auth")
    key = latest_run["no_auth"]["sade.api_key"]

    def external(value):
        conn.execute("UPDATE result.inventory SET payload = jsonb_set(payload, '{sade.external}', to_jsonb(%s::text))"
                     " WHERE run_id = %s AND api_key = %s", (value, latest_run["run_id"], key))

    external("none")
    run = client.post("/api/v1/policies/run").json()
    assert run["auto_closed"] == 1
    closed = _findings(client)[no_auth["id"]]
    assert (closed["status"], closed["resolution"]) == ("resolved", "no_longer_detected")
    external("public")
    run = client.post("/api/v1/policies/run").json()
    assert (run["reopened"], run["auto_closed"]) == (1, 0)
    back = _findings(client)[no_auth["id"]]
    assert (back["status"], back["resolution"], back["reopen_count"]) == ("open", None, 1)
    assert back["first_seen"] == no_auth["first_seen"]


def test_a_finding_resolved_by_hand_reopens_when_found_again(client, latest_run, policies_restored):
    client.post("/api/v1/policies/run")
    no_auth = next(f for f in _findings(client).values() if f["policy_id"] == "auth-public-no-auth")
    done = client.patch(f"/api/v1/findings/{no_auth['id']}", json={"status": "resolved"}).json()
    assert (done["status"], done["resolution"]) == ("resolved", "manual")
    run = client.post("/api/v1/policies/run").json()
    assert run["reopened"] == 1
    back = _findings(client)[no_auth["id"]]
    assert (back["status"], back["resolution"], back["reopen_count"]) == ("open", None, 1)
    reopened = client.patch(f"/api/v1/findings/{no_auth['id']}", json={"status": "open"}).json()
    assert reopened["resolution"] is None


def test_nothing_closes_without_analysis_input(client, conn, latest_run, policies_restored):
    client.post("/api/v1/policies/run")
    conn.execute("DELETE FROM result.inventory WHERE run_id = %s", (latest_run["run_id"],))
    conn.execute("DELETE FROM result.flow WHERE run_id = %s", (latest_run["run_id"],))
    run = client.post("/api/v1/policies/run").json()
    assert run["findings"] == 0 and run["auto_closed"] == 0 and run["auto_close_skipped"].startswith("no analysis input")
    assert all(f["status"] == "open" for f in _findings(client).values())


def test_a_policy_turned_off_does_not_close_its_findings(client, conn, latest_run, policies_restored):
    client.post("/api/v1/policies/run")
    client.put("/api/v1/policies/inv-shadow-api", json={"enabled": False})
    run = client.post("/api/v1/policies/run").json()
    assert run["auto_closed"] == 0
    shadow = conn.execute("SELECT status, resolution FROM ops.findings WHERE policy_id = 'inv-shadow-api'").fetchone()
    assert (shadow[0], shadow[1]) == ("open", None)


def test_findings_filters_search_sort_and_paging(client, latest_run, policies_restored):
    assert client.post("/api/v1/policies/run").status_code == 200
    get = lambda **q: client.get("/api/v1/findings", params=q).json()  # noqa: E731
    assert [f["policy_id"] for f in get(severity="high,critical")["items"]] == ["egress-sensitive-external",
                                                                                "auth-public-no-auth"]
    assert get(severity="high")["counts"] == {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0}
    assert [f["policy_id"] for f in get(category="egress")["items"]] == ["egress-sensitive-external", "egress-direct-external"]
    assert [f["policy_id"] for f in get(q="/users")["items"]] == ["auth-public-no-auth"]
    assert [f["policy_id"] for f in get(q="pay.example")["items"]] == ["egress-sensitive-external", "egress-direct-external"]
    assert get(q="100%")["total"] == 0  # % is a literal character
    assert [f["severity"] for f in get(sort="severity", order="asc")["items"]] == ["low", "medium", "high", "critical"]
    assert [f["category"] for f in get(sort="category", order="asc")["items"]] == ["auth", "egress", "egress", "inventory"]
    assert get(status="resolved")["total"] == 0
    page1 = get(limit=3)
    page2 = get(limit=3, cursor=page1["next_cursor"])
    assert [f["id"] for f in page1["items"] + page2["items"]] == [f["id"] for f in get()["items"]]
    assert page2["next_cursor"] is None and page1["total"] == 4
    assert client.get("/api/v1/findings", params={"limit": 3, "sort": "first_seen", "cursor": page1["next_cursor"]}).status_code == 422
    assert client.get("/api/v1/findings", params={"severity": "urgent"}).status_code == 422
    assert client.get("/api/v1/findings", params={"status": "ack"}).status_code == 422


def test_patch_finding(client, latest_run, policies_restored):
    assert client.post("/api/v1/policies/run").status_code == 200
    fid = client.get("/api/v1/findings").json()["items"][0]["id"]
    done = client.patch(f"/api/v1/findings/{fid}", json={"status": "resolved"}).json()
    assert done["status"] == "resolved"
    again = client.patch(f"/api/v1/findings/{fid}", json={"status": "resolved"}).json()
    assert again["status_changed_at"] == done["status_changed_at"]  # no change, no new time
    assert client.patch("/api/v1/findings/nope", json={"status": "open"}).status_code == 404
    assert client.patch(f"/api/v1/findings/{fid}", json={"status": "ack"}).status_code == 422


def test_a_policy_turned_off_hides_its_findings(client, latest_run, policies_restored):
    assert client.post("/api/v1/policies/run").status_code == 200
    client.put("/api/v1/policies/inv-shadow-api", json={"enabled": False})
    body = client.get("/api/v1/findings").json()
    assert "inv-shadow-api" not in {f["policy_id"] for f in body["items"]} and body["total"] == 3


def test_policy_checks_for_one_api(client, latest_run, policies_restored):
    assert client.post("/api/v1/policies/run").status_code == 200
    ref = api_ref.encode(latest_run["no_auth"]["sade.api_key"])
    body = client.get("/api/v1/policies/checks", params={"api_ref": ref}).json()
    assert body["api"] == {"ref": ref, "method": "GET", "path": "/users/{id}", "label": "GET /users/{id}"}
    by_id = {c["policy_id"]: c for c in body["items"]}
    assert by_id["auth-public-no-auth"]["status"] == "fail" and by_id["auth-public-no-auth"]["finding_id"]
    assert by_id["egress-gateway-bypass"]["status"] == "pass"
    assert by_id["akto-misconfigured-hsts-header"]["status"] == "needs_data"
    assert by_id["exp-config-file"]["status"] == "disabled"  # off by default: not judged
    ko = client.get("/api/v1/policies/checks", params={"api_ref": ref, "lang": "ko"}).json()
    assert ko["lang"] == "ko" and [c["policy_id"] for c in ko["items"]] == [c["policy_id"] for c in body["items"]]
    ko_fail = next(c for c in ko["items"] if c["policy_id"] == "auth-public-no-auth")
    assert ko_fail["name"] == "인증 설정이 없는 공개 API" and ko_fail["evidence"] == "접근 범위가 Public인 API이고, 명세와 코드 어디에도 인증 설정이 없습니다."
    statuses = [c["status"] for c in body["items"]]
    assert body["passed"] == statuses.count("pass") and body["total"] == statuses.count("pass") + statuses.count("fail")
    assert body["items"][0]["status"] == "fail"
    assert client.get("/api/v1/policies/checks", params={"api_ref": api_ref.encode("no:such:api")}).status_code == 404
    assert client.get("/api/v1/policies/checks", params={"api_ref": "@@"}).status_code == 422


def test_policy_summary(client, latest_run, policies_restored):
    assert client.post("/api/v1/policies/run").status_code == 200
    body = client.get("/api/v1/overview/policy-summary").json()
    assert len(body["days"]) == 31 and body["score"] == {"compliant": 1, "total": 3, "percent": 33}  # no_auth and shadow have open findings
    assert body["kpis"]["open_findings"]["value"] == 4 and body["kpis"]["open_findings"]["series"][-1] == 4
    assert all(len(k["series"]) == 31 for k in body["kpis"].values())
    assert body["detected_vs_closed"]["detected"] == 4 and body["detected_vs_closed"]["closed"] == 0
    assert {r["key"] for r in body["by_category"]} == {"auth", "inventory", "egress"}
    assert len(body["by_owasp"]) == 10 and body["by_owasp"][1]["total"] == 1  # API2: the public API without auth
    assert body["unmapped"]["total"] == 2  # egress findings have no OWASP item
    only_high = client.get("/api/v1/overview/policy-summary", params={"severity": "high"}).json()
    assert only_high["kpis"]["open_findings"]["value"] == 1 and only_high["score"]["compliant"] == 2
    assert client.get("/api/v1/overview/policy-summary", params={"severity": "nope"}).status_code == 422
    assert client.get("/api/v1/overview/policy-summary",
                      params={"from": "2026-11-09T00:00:00Z", "to": "2026-11-08T00:00:00Z"}).status_code == 422


def test_findings_offset_paging(client, latest_run, policies_restored):
    assert client.post("/api/v1/policies/run").status_code == 200
    get = lambda **q: client.get("/api/v1/findings", params=q).json()  # noqa: E731
    everything = [f["id"] for f in get()["items"]]
    assert len(everything) == 4
    assert [f["id"] for f in get(limit=2, offset=0)["items"]] == everything[:2]
    assert [f["id"] for f in get(limit=2, offset=2)["items"]] == everything[2:]
    last = get(limit=2, offset=3)
    assert [f["id"] for f in last["items"]] == everything[3:] and last["total"] == 4
    beyond = get(limit=2, offset=10)
    assert beyond["items"] == [] and beyond["total"] == 4 and beyond["next_cursor"] is None
    cursor = get(limit=2)["next_cursor"]
    both = client.get("/api/v1/findings", params={"limit": 2, "offset": 2, "cursor": cursor})
    assert both.status_code == 422 and both.json()["errors"][0]["loc"] == ["query", "offset"]
    assert client.get("/api/v1/findings", params={"offset": -1}).status_code == 422


def test_top_apis_endpoint(client, latest_run, policies_restored):
    assert client.post("/api/v1/policies/run").status_code == 200
    body = client.get("/api/v1/overview/top-apis").json()
    assert body["by"] == "calls" and [i["path"] for i in body["items"]] == ["/users/{id}", "/fine", "/old"]
    first = body["items"][0]
    assert first["calls"] == 3 and first["errors_5xx"] == 0 and first["open_findings"] == 1
    assert body["counts_to"] is not None
    assert client.get("/api/v1/overview/top-apis", params={"by": "errors"}).json()["items"] == []
    assert len(client.get("/api/v1/overview/top-apis", params={"limit": 1}).json()["items"]) == 1
    assert client.get("/api/v1/overview/top-apis", params={"limit": 0}).status_code == 422


def test_traffic_by_scope_endpoint(client, monkeypatch):
    calls = []

    def query(sql, params=None, **_):
        calls.append(params)
        return [{"ip": "203.0.113.9", "calls": "8"}, {"ip": "10.1.1.1", "calls": "2"}]

    monkeypatch.setattr(policy_api.clickhouse, "query", query)
    body = client.get("/api/v1/overview/traffic-by-scope",
                      params={"from": "2026-11-01T00:00:00Z", "to": "2026-11-09T00:00:00Z"}).json()
    assert body["total_calls"] == 10 and body["truncated"] is False
    assert [(s["scope"], s["percent"]) for s in body["scopes"]] == [("public", 80), ("partner", 0), ("internal", 20)]
    assert calls[0]["f"] == "2026-11-01 00:00:00.000" and calls[0]["t"] == "2026-11-09 00:00:00.000"
    monkeypatch.setattr(policy_api.clickhouse, "query", lambda *a, **k: [])
    empty = client.get("/api/v1/overview/traffic-by-scope").json()
    assert empty["total_calls"] == 0 and empty["top_clients"] == []


def test_traffic_by_scope_without_clickhouse_is_503(client):
    assert client.get("/api/v1/overview/traffic-by-scope").status_code == 503


ALIAS_BOMB = "a: &a [x, x]\nb: &b [*a, *a]\nc: &c [*b, *b]\nd: &d [*c, *c]\ne: &e [*d, *d]\nf: [*e, *e]\n"


def test_alias_yaml_is_refused_fast_by_validate_and_put(client, policies_restored):
    import time
    for text in (ALIAS_BOMB, "id: &loop {self: *loop}\n"):
        started = time.monotonic()
        res = client.post("/api/v1/policies/validate", json={"yaml": text})
        assert res.status_code == 200 and res.json()["valid"] is False
        assert res.json()["errors"][0]["msg"] == "YAML aliases (*name) are not supported in policies"
        for policy_id in ("inv-shadow-api", "akto-redis-config"):
            put = client.put(f"/api/v1/policies/{policy_id}", json={"yaml": text})
            assert put.status_code == 422
        assert time.monotonic() - started < 2


@pytest.mark.parametrize("target", ["[]", "{}"])
def test_target_of_the_wrong_type_is_422_not_500(client, policies_restored, target):
    text = policy_engine.CATALOG["inv-shadow-api"].yaml.replace("assert:", f"target: {target}\nassert:")
    res = client.post("/api/v1/policies/validate", json={"yaml": text})
    assert res.status_code == 200 and {"line": res.json()["errors"][0]["line"], "msg": "target: api or flow"} in res.json()["errors"]
    assert client.put("/api/v1/policies/inv-shadow-api", json={"yaml": text}).status_code == 422


def test_default_off_policies_and_turning_one_on(client, policies_restored):
    items = {i["id"]: i for i in client.get("/api/v1/policies").json()["items"]}
    assert items["exp-config-file"]["enabled"] is False and items["exp-config-file"]["default_enabled"] is False
    assert items["exp-config-file"]["off_reason"]
    on = client.put("/api/v1/policies/exp-config-file", json={"enabled": True}).json()
    assert on["enabled"] is True and on["default_enabled"] is False and on["modified"] is False


def test_data_types_say_where_rules_apply(client):
    body = client.get("/api/v1/rules/sensitive").json()
    assert body["applies_to"] == ["csv_upload", "syslog", "kafka", "code_scan"] and body["not_applied_to"] == []
