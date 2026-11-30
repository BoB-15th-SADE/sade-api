"""dashboard-alignment-v1: completed snapshots and read-only legacy policy boundaries.

Synthetic results only; conftest rebuilds the dedicated backend *_test database.
"""
from contextlib import contextmanager
import json
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from psycopg.types.json import Jsonb

from sade_backend import api_ref, db
from sade_backend.api import policy as policy_api
from sade_backend.main import app
from sade_backend.models import read_priority
from sade_backend.services import results, settings, recompute, log_store
from sade_backend.dev.fake_results import api, fake_services, insert_run

PREFIX = "/api/v1"
PATHS = ("/overview/assets", "/assessments")
STATES = ("pending", "running", "completed", "partial", "failed", "unknown", "not_analyzed")
READINESS = {"framework": "not_configured", "model": "not_connected", "execution": "not_started"}
MAPPER_WINDOW = json.loads((Path(__file__).resolve().parents[3] /
    "apps/analysis-worker/tests/mapping/inputs/log_inventory.json").read_text(encoding="utf-8"))["sade.window"]


def priority(grade, status="evaluated"):
    value = read_priority().model_dump(by_alias=True)
    value.update(grade=grade, status=status, provisional=status == "provisional", rule_version="api-priority-v1",
                 evidence_version="priority-evidence-v1", matched_rules=[{
                     "P1": "P1_EXTERNAL_HTTP_SENSITIVE", "P2": "P2_SENSITIVE_EXTERNAL", "P4": "P4_EVALUATED_NEGATIVE",
                 }[grade]])
    return read_priority(value).model_dump(by_alias=True)


@pytest.fixture
def snapshots(conn):
    suffix = uuid4().hex
    old, latest, empty, running, failed = [f"align-{name}-{suffix}" for name in ("old", "new", "zero", "running", "failed")]
    previous = conn.execute("SELECT run_id FROM result.run WHERE is_latest").fetchone()
    # Seven precedence outcomes, legacy metadata, log-only, absent/null/all-false sources.
    pairs = [("failed", "completed"), ("running", "pending"), ("pending", "partial"),
             ("partial", "unknown"), ("unknown", "not_analyzed"), ("not_analyzed", "completed"),
             ("completed", "completed")]
    apis = [api("user-service", "GET", f"/align/{suffix}/{i}", status=("documented", "shadow", "not_in_spec", "unknown")[i % 4],
                sources="code+spec" if i < 7 else "log" if i == 8 else "code",
                labels=("email",) if i in (0, 3) else ()) for i in range(12)]
    for payload, (code, spec) in zip(apis, pairs):
        payload["sade.sensitive_analysis"] = {"code": {"status": code}, "spec": {"status": spec}}
    for payload in apis:
        payload["sade.external"] = "none"
        payload["sade.gateway_bypass"] = False
    apis[0]["sade.sources"]["log"] = True
    apis[0]["sade.external"] = "public"
    apis[3]["sade.external"] = "public"  # legacy external includes partner exposure
    apis[3]["sade.exposure"] = "partner"
    apis[3]["sade.gateway_bypass"] = True
    other = api("order-service", "POST", f"/align/{suffix}/다른:API", status="documented", sources="spec")
    with conn.transaction():
        insert_run(conn, old, apis, [s for s in fake_services() if s["sade.service"] == "user-service"], latest=False)
        insert_run(conn, latest, [other], [s for s in fake_services() if s["sade.service"] == "order-service"], latest=True)
        insert_run(conn, empty, [], [], latest=False)
        conn.execute("INSERT INTO result.run(run_id,status) VALUES (%s,'running'),(%s,'failed')", (running, failed))
        for index, sources in ((9, "missing"), (10, None), (11, {"code": False, "spec": None, "log": False})):
            payload = apis[index]
            if sources == "missing":
                payload.pop("sade.sources")
            else:
                payload["sade.sources"] = sources
            conn.execute("UPDATE result.inventory SET payload=%s WHERE run_id=%s AND api_key=%s",
                         (Jsonb(payload), old, payload["sade.api_key"]))
        for index, grade, status in ((0, "P1", "evaluated"), (3, "P2", "provisional"), (6, "P4", "evaluated")):
            conn.execute("UPDATE result.inventory SET priority_grade=%s,priority_status=%s,"
                         "payload=jsonb_set(payload,'{sade.priority}',%s) WHERE run_id=%s AND api_key=%s",
                         (grade, status, Jsonb(priority(grade, status)), old, apis[index]["sade.api_key"]))
        for run_id, scope, version, window in ((old, "historical-upload", "api-priority-v1", MAPPER_WINDOW),
                (latest, "current-upload", None, None)):
            conn.execute("UPDATE result.run SET inputs=%s,priority_rule_version=%s,log_window=%s WHERE run_id=%s",
                         (Jsonb({"input_scope": scope}), version, Jsonb(window), run_id))
    yield {"old": old, "latest": latest, "empty": empty, "running": running, "failed": failed, "apis": apis, "other": other}
    with conn.transaction():
        conn.execute("DELETE FROM result.run WHERE run_id=ANY(%s)", ([old, latest, empty, running, failed],))
        if previous:
            conn.execute("UPDATE result.run SET is_latest=true WHERE run_id=%s", (previous[0],))


def get(client, path, run_id=None, **query):
    response = client.get(PREFIX + path, params={**({"run_id": run_id} if run_id else {}), **query})
    assert response.status_code == 200, response.text
    if run_id:
        assert response.headers["SADE-Run-Id"] == run_id
        assert response.json()["run"]["run_id"] == run_id
    return response.json()


def test_historical_counts_sources_analysis_and_priority(client, snapshots):
    body = get(client, "/overview/assets", snapshots["old"])
    assert set(body) == {"state", "run", "counts", "source_counts", "exposure_counts", "access_scope_counts",
                         "log_window", "assessment_score", "metric_history"}
    assert body["access_scope_counts"] == {"public": 0, "partner": 0, "internal": 0, "unknown": 12}
    assert body["state"] == "ready" and body["run"]["input_scope"] == "historical-upload"
    assert body["run"]["priority_rule_version"] == "api-priority-v1"
    assert body["log_window"] == {"start": "2026-11-01T00:00:00Z", "end": "2026-11-02T00:00:00Z"}
    counts = body["counts"]
    assert counts["apis"] == 12 and counts["services"] == 1
    assert counts["sensitive_apis"] == 2 and counts["exposed_apis"] == 2 and counts["bypass_apis"] == 1
    assert counts["by_status"] == dict.fromkeys(("documented", "shadow", "not_in_spec", "unknown"), 3)
    assert counts["by_analysis"] == {**dict.fromkeys(STATES, 1), "unknown": 6}
    assert counts["by_priority"] == {"P1": 1, "P2": 1, "P3": 0, "P4": 1, "P5": 0, "unassessed": 9}
    assert counts["by_priority_status"] == {"evaluated": 2, "provisional": 1, "unassessed": 9}
    for key in ("by_status", "by_analysis", "by_priority", "by_priority_status"):
        assert sum(counts[key].values()) == counts["apis"]
    assert body["source_counts"] == {"code": 8, "spec": 7, "log": 2, "unknown": 3}
    assert sum(body["source_counts"].values()) > counts["apis"]  # attribution overlaps, never a discovery percentage
    # The score is the rule-judged framework checks of the same run: good out of good and vulnerable.
    checks = get(client, "/framework-checks", snapshots["old"])["summary"]
    assert body["assessment_score"]["evaluated"] == checks["pass"] + checks["fail"]
    assert body["assessment_score"]["satisfied"] == checks["pass"]
    current = get(client, "/overview/assets")
    assert current["run"]["run_id"] == snapshots["latest"] and current["counts"]["apis"] == 1
    assert current["source_counts"] == {"code": 0, "spec": 1, "log": 0, "unknown": 0}
    assert current["log_window"] is None and current["run"]["priority_rule_version"] is None


def test_access_scope_summary_filter_and_api_rows_share_the_stored_result(client, conn, snapshots):
    run = snapshots["old"]
    row = snapshots["apis"][0]
    key = row["sade.api_key"]
    proof = {"scope": "partner", "environment": "poc", "source": "log", "disposition": "forward",
             "reason": "api_reached", "state": "confirmed", "selected": True}
    override = {"scope": "unknown", "environment": "poc", "source": "code", "disposition": "overridden",
                "reason": "more specific forwarding rule", "state": "unresolved", "selected": False}
    conn.execute("UPDATE result.inventory SET payload=payload || %s WHERE run_id=%s AND api_key=%s",
                 (Jsonb({"sade.access_scope": "partner", "sade.access_scope_evidence": [proof, override],
                         "sade.external_access_unconfirmed": False}), run, key))
    overview = get(client, "/overview/assets", run)
    assert overview["access_scope_counts"] == {"public": 0, "partner": 1, "internal": 0, "unknown": 11}
    for scope, count in overview["access_scope_counts"].items():
        response = client.get(PREFIX + "/apis", params={"run_id": run, "access_scope": scope})
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["total"] == count
        assert all(api["access_scope"] == scope for api in body["items"])
        if scope == "partner":
            api = body["items"][0]
            assert api["api_key"] == key and api["external_access_unconfirmed"] is False
            assert {name: api["access_scope_evidence"][0][name] for name in proof} == proof
            assert {name: api["access_scope_evidence"][1][name] for name in override} == override
        if scope == "unknown":
            assert all(api["external_access_unconfirmed"] and api["access_scope_evidence"] == [] for api in body["items"])


def test_completed_zero_api_run_is_ready_with_fixed_zero_buckets(client, snapshots):
    body = get(client, "/overview/assets", snapshots["empty"])
    assert body["state"] == "ready" and body["log_window"] is None
    assert body["counts"]["apis"] == body["counts"]["services"] == 0
    assert set(body["counts"]["by_analysis"]) == set(STATES)
    assert all(value == 0 for key in ("by_status", "by_analysis", "by_priority", "by_priority_status")
               for value in body["counts"][key].values())
    assert body["source_counts"] == dict.fromkeys(("code", "spec", "log", "unknown"), 0)
    assert body["exposure_counts"] == dict.fromkeys(("public", "partner", "internal", "unknown"), 0)


@pytest.mark.parametrize("stored, expected", [
    (MAPPER_WINDOW, {"start": MAPPER_WINDOW["from"], "end": MAPPER_WINDOW["to"]}),
    (None, None),
    ({}, {"start": None, "end": None}),
    ({"from": MAPPER_WINDOW["from"]}, {"start": MAPPER_WINDOW["from"], "end": None}),
    ({"to": MAPPER_WINDOW["to"]}, {"start": None, "end": MAPPER_WINDOW["to"]}),
    ({"from": None, "to": MAPPER_WINDOW["to"]}, {"start": None, "end": MAPPER_WINDOW["to"]}),
    ({"from": None, "to": None}, {"start": None, "end": None}),
    ({"start": MAPPER_WINDOW["from"], "end": MAPPER_WINDOW["to"]},
     {"start": MAPPER_WINDOW["from"], "end": MAPPER_WINDOW["to"]}),
    ({"start": MAPPER_WINDOW["from"]}, {"start": MAPPER_WINDOW["from"], "end": None}),
    ({"end": MAPPER_WINDOW["to"]}, {"start": None, "end": MAPPER_WINDOW["to"]}),
    ({"from": None, "to": None, "start": MAPPER_WINDOW["from"], "end": MAPPER_WINDOW["to"]},
     {"start": None, "end": None}),
])
def test_stored_log_window_normalizes_without_rewriting_or_inventing_dates(client, conn, snapshots, stored, expected):
    run = snapshots["old"]  # historical selection stays different from latest
    conn.execute("UPDATE result.run SET log_window=%s WHERE run_id=%s", (Jsonb(stored), run))
    before = conn.execute("SELECT to_jsonb(r) FROM result.run r WHERE run_id=%s", (run,)).fetchone()[0]
    body = get(client, "/overview/assets", run)
    assert body["log_window"] == expected
    assert body["run"]["input_scope"] == "historical-upload" and body["counts"]["apis"] == 12
    assert body["source_counts"] == {"code": 8, "spec": 7, "log": 2, "unknown": 3}
    assert conn.execute("SELECT to_jsonb(r) FROM result.run r WHERE run_id=%s", (run,)).fetchone()[0] == before


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("run_kind", ("running", "failed", "missing"))
def test_explicit_noncompleted_run_never_falls_back(client, snapshots, path, run_kind):
    response = client.get(PREFIX + path, params={"run_id": snapshots.get(run_kind, "missing")})
    assert response.status_code == 404 and "SADE-Run-Id" not in response.headers
    assert response.headers["content-type"].startswith("application/problem+json")


def test_no_completed_run_is_empty_unless_an_api_is_requested(client, conn, snapshots):
    conn.execute("UPDATE result.run SET is_latest=false WHERE is_latest")
    try:
        for path in PATHS:
            response = client.get(PREFIX + path)
            assert response.status_code == 200 and "SADE-Run-Id" not in response.headers
            assert response.json()["run"] is None
        body = get(client, "/overview/assets")
        assert body["state"] == "no_completed_run" and body["counts"]["apis"] == 0
        assert body["counts"]["by_analysis"] == dict.fromkeys(STATES, 0)
        assert body["source_counts"] == dict.fromkeys(("code", "spec", "log", "unknown"), 0)
        assert body["exposure_counts"] == dict.fromkeys(("public", "partner", "internal", "unknown"), 0)
        ref = api_ref.encode(snapshots["apis"][0]["sade.api_key"])
        assert client.get(PREFIX + "/assessments", params={"api_ref": ref}).status_code == 404
    finally:
        conn.execute("UPDATE result.run SET is_latest=true WHERE run_id=%s", (snapshots["latest"],))


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("query", ({"from": ""}, {"to": "2026-11-01"}, {"from": "bad", "to": "bad"},
                                    {"run_id": ""}, {"run_id": "x" * 201}))
def test_dates_and_invalid_run_query_are_422_before_database(monkeypatch, path, query):
    def forbidden():
        pytest.fail("invalid query touched DB")
    monkeypatch.setattr(db, "connection", forbidden)
    response = TestClient(app).get(PREFIX + path, params=query)
    assert response.status_code == 422 and response.json()["errors"][0]["loc"][0] == "query"
    assert response.headers["content-type"].startswith("application/problem+json")


@pytest.mark.parametrize("ref", ("", "@@", "YQ=", "YR", "_w", "a", "x" * 2001))
def test_assessments_reject_malformed_api_ref_without_echo_or_db(monkeypatch, ref):
    def forbidden():
        pytest.fail("invalid API ref touched DB")
    monkeypatch.setattr(db, "connection", forbidden)
    response = TestClient(app).get(PREFIX + "/assessments", params={"api_ref": ref})
    assert response.status_code == 422
    assert response.json()["errors"][0]["loc"] == ["query", "api_ref"]
    assert "input" not in response.text


def test_assessment_api_membership_and_empty_preparation(client, snapshots):
    ref = api_ref.encode(snapshots["apis"][0]["sade.api_key"])
    for run, query in ((snapshots["old"], {}), (snapshots["old"], {"api_ref": ref}),
                       (snapshots["latest"], {"api_ref": api_ref.encode(snapshots["other"]["sade.api_key"])})):
        body = get(client, "/assessments", run, **query)
        assert set(body) == {"run", "api_ref", "readiness", "history", "results", "score"}
        assert body["api_ref"] == query.get("api_ref")
        assert body["readiness"] == READINESS and body["history"] == body["results"] == []
    for run in (snapshots["latest"], snapshots["empty"]):
        response = client.get(PREFIX + "/assessments", params={"run_id": run, "api_ref": ref})
        assert response.status_code == 404 and response.headers["SADE-Run-Id"] == run
    injection = api_ref.encode("x' OR true --")
    assert client.get(PREFIX + "/assessments", params={"run_id": snapshots["old"], "api_ref": injection}).status_code == 404


def test_default_selects_once_even_if_latest_changes_mid_request(client, conn, snapshots, monkeypatch):
    original = results.resolve_run
    selected = []
    def resolve(connection, run_id):
        run = original(connection, run_id)
        selected.append(run.run_id)
        with conn.transaction():
            conn.execute("UPDATE result.run SET is_latest=false WHERE is_latest")
            conn.execute("UPDATE result.run SET is_latest=true WHERE run_id=%s", (snapshots["old"],))
        return run
    monkeypatch.setattr(results, "resolve_run", resolve)
    response = client.get(PREFIX + "/overview/assets")
    assert selected == [snapshots["latest"]]
    assert response.headers["SADE-Run-Id"] == response.json()["run"]["run_id"] == snapshots["latest"]
    assert response.json()["counts"]["apis"] == 1 and response.json()["source_counts"]["spec"] == 1


def snapshot_tables(conn):
    tables = conn.execute("SELECT schemaname,tablename FROM pg_tables WHERE schemaname IN ('ops','staging','result')"
                          " ORDER BY schemaname,tablename").fetchall()
    # Table identifiers come from PostgreSQL, never from request input.
    from psycopg import sql
    return {(schema, table): conn.execute(sql.SQL(
        "SELECT COALESCE(jsonb_agg(doc ORDER BY doc::text),'[]'::jsonb) FROM (SELECT to_jsonb(t) doc FROM {}.{} t) rows"
    ).format(sql.Identifier(schema), sql.Identifier(table))).fetchone()[0] for schema, table in tables}


@pytest.fixture
def legacy_records(conn):
    from psycopg import sql
    tables = ("findings", "policy_evaluation")
    stored = {table: conn.execute(sql.SQL("SELECT to_jsonb(t) FROM ops.{} t").format(sql.Identifier(table))).fetchall()
              for table in tables}
    for table in tables:
        conn.execute(sql.SQL("DELETE FROM ops.{}").format(sql.Identifier(table)))
    yield
    for table in tables:
        conn.execute(sql.SQL("DELETE FROM ops.{}").format(sql.Identifier(table)))
        conn.execute(sql.SQL("INSERT INTO ops.{} SELECT * FROM jsonb_populate_recordset(NULL::ops.{}, %s)")
                     .format(sql.Identifier(table), sql.Identifier(table)), (Jsonb([r[0] for r in stored[table]]),))


@pytest.mark.parametrize("evaluated", (False, True))
def test_all_summary_policy_gets_are_readonly_even_when_stale(client, conn, snapshots, legacy_records, monkeypatch, evaluated):
    engine = policy_api.engine
    if evaluated:
        assert client.post(PREFIX + "/policies/run").status_code == 200
        assert conn.execute("SELECT count(*) FROM ops.findings").fetchone()[0] > 0
        conn.execute("UPDATE ops.policy_evaluation SET run_at='2000-01-01'")
    before = snapshot_tables(conn)
    def forbidden(*args, **kwargs):
        pytest.fail("GET invoked evaluation, freshness, job queue or network")
    monkeypatch.setattr(engine, "is_stale", forbidden)
    monkeypatch.setattr(engine, "run_policies", forbidden)
    monkeypatch.setattr(recompute, "request_classify", forbidden)
    monkeypatch.setattr(policy_api.clickhouse, "query", forbidden)
    import socket
    original_socket_connect = socket.socket.connect
    def postgres_only(sock, address):
        # DB sockets remain allowed; no external model/provider/network calls.
        assert isinstance(address, tuple) and address[1] == 5432, "GET opened a non-DB socket"
        return original_socket_connect(sock, address)
    monkeypatch.setattr(socket.socket, "connect", postgres_only)
    # PostgreSQL enforces read-only for all application transactions, in addition to before/after row equality.
    original_connection = db.connection
    @contextmanager
    def readonly_connection():
        with original_connection() as connection:
            connection.execute("SET TRANSACTION READ ONLY")
            yield connection
    monkeypatch.setattr(db, "connection", readonly_connection)
    ref = api_ref.encode(snapshots["other"]["sade.api_key"])
    for _ in range(2):
        for path, query in (("/overview/assets", {"run_id": snapshots["old"]}), ("/assessments", {}),
                            ("/assessments", {"api_ref": ref}), ("/policies", {}),
                            ("/policies/checks", {"api_ref": ref}), ("/findings", {}),
                            ("/overview/policy-summary", {}), ("/overview/top-apis", {})):
            response = client.get(PREFIX + path, params=query)
            assert response.status_code == 200, response.text
            if path == "/assessments":
                assert response.json()["history"] == response.json()["results"] == []
                assert response.json()["readiness"] == READINESS
            if path == "/findings" and not evaluated:
                assert response.json()["items"] == []
    assert snapshot_tables(conn) == before


def test_historical_summary_never_reads_current_inputs_settings_or_log_store(client, snapshots, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("historical summary read live state")
    monkeypatch.setattr(results, "latest_inputs", forbidden)
    monkeypatch.setattr(settings, "current", forbidden)
    monkeypatch.setattr(settings, "current_version", forbidden)
    monkeypatch.setattr(log_store, "freshness", forbidden)
    monkeypatch.setattr(policy_api.clickhouse, "query", forbidden)
    assert get(client, "/overview/assets", snapshots["old"])["counts"]["apis"] == 12


def test_current_setting_and_new_staging_do_not_change_historical_summary(client, conn, snapshots):
    before = get(client, "/overview/assets", snapshots["old"])
    version = conn.execute("SELECT max(version) FROM ops.settings").fetchone()[0] + 1
    spec_id = uuid4()
    try:
        conn.execute("INSERT INTO ops.settings(version,payload) SELECT %s,"
                     "jsonb_set(payload,'{internal_networks}','[\"192.0.2.0/24\"]') FROM ops.settings ORDER BY version DESC LIMIT 1", (version,))
        conn.execute("INSERT INTO staging.openapi_spec(id,source_ref,status,source,service,payload) "
                     "VALUES (%s,'{}','scanned','upload','align-current-staging','{}')", (spec_id,))
        assert get(client, "/overview/assets", snapshots["old"]) == before
    finally:
        conn.execute("DELETE FROM staging.openapi_spec WHERE id=%s", (spec_id,))
        conn.execute("DELETE FROM ops.settings WHERE version=%s", (version,))


@pytest.mark.parametrize("path", PATHS)
def test_storage_failure_is_safe_500_not_empty_state(monkeypatch, caplog, path):
    secret = "SYNTHETIC_PRIVATE_BODY_DO_NOT_ECHO"
    def broken(*args, **kwargs):
        raise RuntimeError(secret)
    monkeypatch.setattr(db, "connection", broken)
    response = TestClient(app, raise_server_exceptions=False).get(PREFIX + path)
    assert response.status_code == 500 and secret not in response.text and secret not in caplog.text
    assert response.json()["status"] == 500 and "readiness" not in response.json()
