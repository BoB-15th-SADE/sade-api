"""/services, /flow, /flow/explore, /settings against PostgreSQL. Skipped unless SADE_TEST_DATABASE_URL is set."""

import os
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg
import pytest
from psycopg.rows import dict_row

from sade_backend import api_ref
from sade_backend.dev.fake_results import api, fake_apis, fake_flow, fake_services, insert_run
from sade_backend.services import settings as settings_service

pytestmark = pytest.mark.skipif(not os.environ.get("SADE_TEST_DATABASE_URL"), reason="SADE_TEST_DATABASE_URL is not set")

TEST_URL = os.environ.get("SADE_TEST_DATABASE_URL")
MIGRATIONS = Path(__file__).resolve().parents[3] / "db" / "postgres" / "migrations"


@pytest.fixture(scope="module")
def run(conn):
    """A completed run with the fake inventory, services and flow; `other` has a different flow."""
    suffix = uuid.uuid4().hex[:8]
    main, other = f"flow-main-{suffix}", f"flow-other-{suffix}"
    with conn.transaction():
        insert_run(conn, main, fake_apis(), fake_services(), latest=False)
        insert_run(conn, other, fake_apis()[:1], fake_services()[:1], latest=False,
                   flow={"nodes": [], "edges": [], "unresolved": [], "layers": {}})
    yield {"main": main, "other": other}
    conn.execute("DELETE FROM result.run WHERE run_id = ANY(%s)", ([main, other],))


def test_migrations_build_an_empty_database(conn, applied_migrations):
    assert applied_migrations == sorted(p.name for p in MIGRATIONS.glob("*.sql"))
    assert applied_migrations[0] == "0001_create_schemas.sql"
    for table in ("result.run", "result.inventory", "result.service", "result.flow", "ops.settings"):
        assert conn.execute("SELECT to_regclass(%s)", (table,)).fetchone()[0] is not None, table


# GET /services


def test_services_with_counts(client, run):
    r = client.get("/api/v1/services", params={"run_id": run["main"]})
    assert r.status_code == 200
    assert r.headers["SADE-Run-Id"] == run["main"]
    items = r.json()["items"]
    assert [i["service"] for i in items] == ["api-gateway", "order-service", "payment-service", "user-service"]
    apis = fake_apis()
    for item in items:
        mine = [a for a in apis if a["sade.service"] == item["service"]]
        assert item["counts"] == {
            "apis": len(mine),
            "sensitive_apis": sum(1 for a in mine if a["sade.sensitive_labels"]),
            "shadow": sum(1 for a in mine if a.get("sade.state_value") == "shadow"),
        }
    assert set(items[0]) == {"service", "sources", "hosts", "counts", "gateway_traffic", "alias_suggestions"}


def test_services_paging(client, run):
    seen, cursor = [], None
    while True:
        params = {"run_id": run["main"], "limit": 1, **({"cursor": cursor} if cursor else {})}
        body = client.get("/api/v1/services", params=params).json()
        seen += [i["service"] for i in body["items"]]
        cursor = body["next_cursor"]
        if cursor is None:
            break
    assert seen == ["api-gateway", "order-service", "payment-service", "user-service"]


def test_services_cursor_from_other_run_is_400(client, run):
    first = client.get("/api/v1/services", params={"run_id": run["main"], "limit": 1}).json()
    r = client.get("/api/v1/services", params={"run_id": run["other"], "cursor": first["next_cursor"]})
    assert r.status_code == 400
    assert r.json()["errors"][0]["loc"] == ["query", "cursor"]


def test_services_rejects_an_apis_cursor(client, run):
    apis = client.get("/api/v1/apis", params={"run_id": run["main"], "limit": 1}).json()
    r = client.get("/api/v1/services", params={"run_id": run["main"], "cursor": apis["next_cursor"]})
    assert r.status_code == 400


def test_unknown_run_is_404(client):
    for path, extra in (("/api/v1/services", {}), ("/api/v1/flow", {}), ("/api/v1/flow/explore", {"focus": "svc:user-service"})):
        r = client.get(path, params={"run_id": "no-such-run", **extra})
        assert r.status_code == 404, path


# GET /flow


def _as_shown(unresolved):
    """Unresolved items as the API returns them: `evidence` defaults to an empty list."""
    return [{**u, "evidence": u.get("evidence", [])} for u in unresolved]


def test_flow_whole_graph(client, run):
    r = client.get("/api/v1/flow", params={"run_id": run["main"]})
    assert r.status_code == 200
    assert r.headers["SADE-Run-Id"] == run["main"]
    body = r.json()
    want = fake_flow()
    assert {n["id"] for n in body["nodes"]} == {n["id"] for n in want["nodes"]}
    assert {e["id"] for e in body["edges"]} == {e["id"] for e in want["edges"]}
    assert body["unresolved"] == _as_shown(want["unresolved"])
    assert set(body["layers"]) == {"code", "spec", "log"}
    assert body["truncated"] is False
    assert "sade.run_id" not in body


def test_flow_edges_carry_apis_and_tables(client, run):
    body = client.get("/api/v1/flow", params={"run_id": run["main"]}).json()
    edges = {e["id"]: e for e in body["edges"]}
    want = {e["id"]: e for e in fake_flow()["edges"]}
    for edge_id, edge in edges.items():
        for key in ("apis", "tables", "labels", "labels_estimated"):
            assert edge[key] == want[edge_id][key], (edge_id, key)
    call = edges["svc:user-service->svc:order-service#http"]["apis"][0]
    assert call == {
        "from_api": "user-service:GET:/api/users/{}", "to_api": "order-service:GET:/api/orders/{}",
        "request_labels": [], "response_labels": ["address", "phone"], "estimated": False,
    }
    table = edges["svc:user-service->db:postgresql/user-db:5432/users#database"]["tables"][0]
    assert set(table) == {"name", "schema", "operation", "by_api"}
    nodes = {n["id"]: n for n in body["nodes"]}
    assert nodes["svc:order-service"]["bypass"] is True and nodes["svc:user-service"]["bypass"] is False
    assert nodes["svc:user-service"]["hosts"] == ["pc2"]


def test_flow_log_layer(client, run):
    body = client.get("/api/v1/flow", params={"run_id": run["main"], "layers": "log"}).json()
    assert body["edges"] and all(e["observed"] for e in body["edges"])
    ends = {i for e in body["edges"] for i in (e["source"], e["target"])}
    assert {n["id"] for n in body["nodes"]} == ends
    assert body["unresolved"] == []


def test_flow_layers_union(client, run):
    def edges(layers):
        body = client.get("/api/v1/flow", params={"run_id": run["main"], "layers": layers}).json()
        return {e["id"] for e in body["edges"]}

    assert edges("code,log") == edges("code") | edges("log") == edges("log,code")


def test_flow_empty_payload(client, run):
    body = client.get("/api/v1/flow", params={"run_id": run["other"]}).json()
    assert body["nodes"] == [] and body["edges"] == [] and body["unresolved"] == []
    assert body["layers"] == {n: {"nodes": [], "edges": []} for n in ("code", "spec", "log")}


# GET /flow/explore


def test_explore_downstream_depth_1(client, run):
    r = client.get(
        "/api/v1/flow/explore",
        params={"run_id": run["main"], "focus": "svc:user-service", "direction": "downstream", "depth": 1},
    )
    assert r.status_code == 200
    assert r.headers["SADE-Run-Id"] == run["main"]
    body = r.json()
    assert body["focus"] == "svc:user-service"
    assert {n["id"] for n in body["graph"]["nodes"]} == {
        "svc:user-service", "svc:order-service", "db:postgresql/user-db:5432/users",
    }
    assert all(e["source"] == "svc:user-service" for e in body["graph"]["edges"])
    assert body["graph"]["truncated"] is False
    assert body["traces"] == {"items": [], "next_cursor": None}
    # order-service is in the graph, so its unresolved calls come along (api.md 3장, 11-06 v1.2)
    assert body["graph"]["unresolved"] == [{"from": "svc:order-service", "kind": "http", "count": 2, "evidence": []}]


def test_explore_both_skips_siblings(client, run):
    # users DB <- user-service <- api-gateway; the gateway also routes to payment-service, which is not upstream
    body = client.get(
        "/api/v1/flow/explore",
        params={"run_id": run["main"], "focus": "db:postgresql/user-db:5432/users", "depth": 2},
    ).json()
    assert {n["id"] for n in body["graph"]["nodes"]} == {
        "db:postgresql/user-db:5432/users", "svc:user-service", "svc:api-gateway",
    }
    assert body["graph"]["unresolved"] == [{"from": "svc:api-gateway", "kind": "route", "count": 1, "evidence": []}]


def test_explore_cycle_with_max_depth(client, run):
    r = client.get("/api/v1/flow/explore", params={"run_id": run["main"], "focus": "svc:order-service", "depth": 5})
    assert r.status_code == 200
    ids = {e["id"] for e in r.json()["graph"]["edges"]}
    assert {"svc:order-service->svc:payment-service#http", "svc:payment-service->svc:order-service#http"} <= ids


def test_explore_missing_focus_is_404(client, run):
    r = client.get("/api/v1/flow/explore", params={"run_id": run["main"], "focus": "svc:nope"})
    assert r.status_code == 404
    assert r.headers["content-type"] == "application/problem+json"
    assert r.headers["SADE-Run-Id"] == run["main"]


def test_explore_focus_filtered_out_by_layers_is_404(client, run):
    # the Redis cache was only seen in logs
    focus = "db:log/order-service/redis/order-cache:6379"
    ok = client.get("/api/v1/flow/explore", params={"run_id": run["main"], "focus": focus, "layers": "log"})
    assert ok.status_code == 200
    r = client.get("/api/v1/flow/explore", params={"run_id": run["main"], "focus": focus, "layers": "code"})
    assert r.status_code == 404


def test_explore_traces_cursor_is_400(client, run):
    r = client.get(
        "/api/v1/flow/explore", params={"run_id": run["main"], "focus": "svc:user-service", "traces_cursor": "abc"}
    )
    assert r.status_code == 400
    assert r.json()["errors"][0]["loc"] == ["query", "traces_cursor"]


# GET, PATCH /settings


@pytest.fixture
def settings_version(conn):
    """Current version; versions and mapping jobs added by the test are removed afterwards."""
    start = conn.execute("SELECT max(version) FROM ops.settings").fetchone()[0]
    yield start
    conn.execute("DELETE FROM ops.settings WHERE version > %s", (start,))
    conn.execute("DELETE FROM ops.jobs WHERE kind = 'mapping'")


def test_settings_get(client, settings_version):
    r = client.get("/api/v1/settings")
    assert r.status_code == 200
    body = r.json()
    assert body["version"] == settings_version
    assert set(body) == {
        "version", "updated_at", "internal_networks", "partner_ips", "service_aliases", "gateway_rules",
        "context_paths", "address_services", "deployment_scopes", "zombie_min_observation_days",
    }


def test_migration_seeds_empty_version_1(conn):
    row = conn.execute("SELECT payload FROM ops.settings WHERE version = 1").fetchone()
    assert row is not None and all(v == [] for v in row[0].values()) and len(row[0]) == 6


def test_settings_pin_deployment_evidence_and_reject_ambiguous_or_invalid_scopes(client, settings_version):
    scope = {"service": "orders", "environment": "test", "official_spec_ref": "staging.openapi_spec:one",
             "official_path_prefix": "/v1", "observation": {"log_input_ref": "staging.log_inventory:two",
             "start": "2026-12-01T10:00:00Z", "end": "2026-12-01T12:00:00Z", "minimum_seconds": 3600, "complete": False}}
    url = "/api/v1/settings"
    for scopes in ([scope, scope], [{**scope, "code_service": "unbound"}],
                   [{**scope, "observation": {**scope["observation"], "end": scope["observation"]["start"]}}]):
        assert client.patch(url, json={"base_version": settings_version, "deployment_scopes": scopes}).status_code == 422
    response = client.patch(url, json={"base_version": settings_version, "deployment_scopes": [scope]})
    assert response.is_success, response.text
    stored, = client.get(url).json()["deployment_scopes"]
    assert stored["official_spec_ref"] == scope["official_spec_ref"] and stored["observation"] == scope["observation"]


def test_settings_patch_replaces_only_sent_fields(client, settings_version):
    v = settings_version
    first = client.patch("/api/v1/settings", json={
        "base_version": v,
        "internal_networks": ["10.0.0.0/8"],
        "service_aliases": [{"alias": "users", "service": "user-service"}],
    })
    assert first.status_code == 202, first.text
    assert first.json()["version"] == v + 1
    second = client.patch("/api/v1/settings", json={"base_version": v + 1, "partner_ips": [{"name": "acme", "cidr": "203.0.113.0/24"}]})
    assert second.status_code == 202
    body = second.json()
    assert body["version"] == v + 2
    assert body["internal_networks"] == ["10.0.0.0/8"]
    assert body["service_aliases"] == [{"alias": "users", "service": "user-service"}]
    assert body["partner_ips"] == [{"name": "acme", "cidr": "203.0.113.0/24"}]
    body.pop("job_id")
    assert client.get("/api/v1/settings").json() == body


def test_settings_save_queues_one_mapping(client, conn, settings_version):
    """A new version answers 202 with the mapping job; saving again before it starts adds no second job."""
    first = client.patch("/api/v1/settings", json={"base_version": settings_version, "internal_networks": ["10.0.0.0/8"]})
    assert first.status_code == 202
    job_id = first.json()["job_id"]
    assert first.headers["Location"] == f"/api/v1/jobs/{job_id}"
    second = client.patch("/api/v1/settings", json={"base_version": settings_version + 1, "internal_networks": []})
    assert second.status_code == 202 and second.json()["job_id"] == job_id
    rows = conn.execute("SELECT id, status, created_by, dedupe_key FROM ops.jobs WHERE kind = 'mapping'").fetchall()
    assert [(str(r[0]), r[1], r[2], r[3]) for r in rows] == [(job_id, "queued", "backend", "mapping:main")]
    assert client.get(f"/api/v1/jobs/{job_id}").json()["status"] == "queued"


def test_settings_old_versions_are_kept(client, conn, settings_version):
    client.patch("/api/v1/settings", json={"base_version": settings_version, "internal_networks": ["10.1.0.0/16"]})
    versions = [r[0] for r in conn.execute("SELECT version FROM ops.settings ORDER BY version").fetchall()]
    assert versions[-2:] == [settings_version, settings_version + 1]


def test_settings_stale_base_is_409(client, settings_version):
    r = client.patch("/api/v1/settings", json={"base_version": settings_version + 5, "internal_networks": []})
    assert r.status_code == 409
    assert r.headers["content-type"] == "application/problem+json"
    assert r.json()["errors"][0]["loc"] == ["body", "base_version"]


def test_settings_patch_without_changes_returns_current(client, conn, settings_version):
    before = client.get("/api/v1/settings").json()
    r = client.patch("/api/v1/settings", json={"base_version": settings_version})
    assert r.status_code == 200
    assert r.json() == {**before, "job_id": None}
    assert conn.execute("SELECT max(version) FROM ops.settings").fetchone()[0] == settings_version
    assert conn.execute("SELECT count(*) FROM ops.jobs WHERE kind = 'mapping'").fetchone()[0] == 0


def test_settings_patch_without_changes_on_stale_base_is_409(client, settings_version):
    r = client.patch("/api/v1/settings", json={"base_version": settings_version + 1})
    assert r.status_code == 409


def test_settings_bad_cidr_is_422(client, settings_version):
    r = client.patch("/api/v1/settings", json={"base_version": settings_version, "internal_networks": ["10.0.0.1/8"]})
    assert r.status_code == 422
    assert client.get("/api/v1/settings").json()["version"] == settings_version


def test_concurrent_patches_one_wins(client, settings_version):
    n = 8
    gate = threading.Barrier(n)

    def patch(i):
        gate.wait()
        return client.patch(
            "/api/v1/settings", json={"base_version": settings_version, "partner_ips": [{"name": f"p{i}", "cidr": "203.0.113.0/24"}]}
        ).status_code

    with ThreadPoolExecutor(n) as pool:
        codes = list(pool.map(patch, range(n)))
    assert sorted(codes) == [202] + [409] * (n - 1)
    assert client.get("/api/v1/settings").json()["version"] == settings_version + 1


def test_insert_race_is_a_conflict_not_an_error(settings_version):
    """Both requests read the same version; the second insert waits for the first, then hits the primary key."""
    with (
        psycopg.connect(TEST_URL, row_factory=dict_row) as a,
        psycopg.connect(TEST_URL, row_factory=dict_row) as b,
    ):
        settings_service.update(a, settings_version, {"internal_networks": ["10.0.0.0/8"]})  # not committed
        result: dict = {}

        def second():
            try:
                settings_service.update(b, settings_version, {"internal_networks": ["10.9.0.0/16"]})
                result["ok"] = True
            except settings_service.VersionConflict as e:
                result["conflict"] = e
            b.rollback()

        worker = threading.Thread(target=second)
        worker.start()
        worker.join(timeout=1)
        assert worker.is_alive()  # blocked on the first insert
        a.commit()
        worker.join(timeout=10)
        assert "conflict" in result and result["conflict"].current is None


# /status with settings


def test_status_stale_after_settings_change(client, conn, run, settings_version):
    conn.execute("UPDATE result.run SET settings_version = %s WHERE run_id = %s", (str(settings_version), run["main"]))
    conn.execute("UPDATE result.run SET is_latest = true WHERE run_id = %s", (run["main"],))
    try:
        assert client.get("/api/v1/status").json()["results_stale"] is False
        client.patch("/api/v1/settings", json={"base_version": settings_version, "internal_networks": []})
        assert client.get("/api/v1/status").json()["results_stale"] is True
    finally:
        conn.execute("UPDATE result.run SET is_latest = false WHERE run_id = %s", (run["main"],))


def test_service_without_apis_has_zero_counts(client, conn):
    """A service row with no APIs in the run still lists, with zero counts."""
    run_id = f"svc-only-{uuid.uuid4().hex[:8]}"
    with conn.transaction():
        insert_run(conn, run_id, [api("user-service", "GET", "/x", status="unknown", sources="code")],
                   fake_services(), latest=False)
    try:
        items = client.get("/api/v1/services", params={"run_id": run_id}).json()["items"]
        counts = {i["service"]: i["counts"]["apis"] for i in items}
        assert counts == {"api-gateway": 0, "order-service": 0, "payment-service": 0, "user-service": 1}
    finally:
        conn.execute("DELETE FROM result.run WHERE run_id = %s", (run_id,))


# Contract values the response models once rejected with a 500 (stage 6, v1.6.2)


@pytest.fixture(scope="module")
def nullable_run(conn):
    """A run with `unresolved.kind = database`, `db_access.database = null` and `access[].arguments` null and []."""
    run_id = f"flow-nullable-{uuid.uuid4().hex[:8]}"
    apis = fake_apis()
    code_apis = [a for a in apis if a["sade.code"]]
    code_apis[0]["sade.code"]["access"] = [
        {"name": "PreAuthorize", "arguments": None, "source": {"file": None, "line": None}},
        {"name": "Authenticated", "arguments": [], "source": {"file": "A.java", "line": 3}},
    ]
    code_apis[1]["sade.code"]["db_access"].append({
        "database": None, "system": None, "operation": None, "tables": None, "entity_type": None,
        "repository_call": None, "resolution": "unresolved", "evidence": [{"file": "B.java", "line": None, "handler": None}],
    })
    flow = fake_flow()
    flow["unresolved"].append({"from": "svc:payment-service", "kind": "database", "count": 3, "evidence": []})
    with conn.transaction():
        insert_run(conn, run_id, apis, fake_services(), latest=False, flow=flow)
    yield {"run_id": run_id, "apis": apis, "flow": flow}
    conn.execute("DELETE FROM result.run WHERE run_id = %s", (run_id,))


def test_flow_accepts_database_unresolved(client, nullable_run):
    r = client.get("/api/v1/flow", params={"run_id": nullable_run["run_id"]})
    assert r.status_code == 200, r.text
    body, flow = r.json(), nullable_run["flow"]
    assert body["unresolved"] == _as_shown(flow["unresolved"])
    assert body["nodes"] == [{**node, "client_origin": None} for node in flow["nodes"]]
    assert body["edges"] == flow["edges"]


def test_explore_every_node_is_200(client, nullable_run):
    flow = nullable_run["flow"]
    for node in flow["nodes"]:
        r = client.get("/api/v1/flow/explore", params={"run_id": nullable_run["run_id"], "focus": node["id"]})
        assert r.status_code == 200, (node["id"], r.text)
        graph = r.json()["graph"]
        kept = {n["id"] for n in graph["nodes"]}
        assert graph["unresolved"] == _as_shown([u for u in flow["unresolved"] if u["from"] in kept])
    pay = client.get(
        "/api/v1/flow/explore", params={"run_id": nullable_run["run_id"], "focus": "svc:payment-service", "depth": 1}
    ).json()
    assert {"from": "svc:payment-service", "kind": "database", "count": 3, "evidence": []} in pay["graph"]["unresolved"]


def test_every_api_detail_is_200_and_keeps_nulls(client, nullable_run):
    for payload in nullable_run["apis"]:
        r = client.get(f"/api/v1/apis/{api_ref.encode(payload['sade.api_key'])}", params={"run_id": nullable_run["run_id"]})
        assert r.status_code == 200, (payload["sade.api_key"], r.text)
        body = r.json()
        expected_code = payload["sade.code"]
        if expected_code is not None:
            expected_code = {"owner_candidates": [], "first_change": None, "last_change": None, "build_status": None,
                             "environments": None, "library": None, "privacy_taint": None,
                             "registration_chains": [], "request_versions": [], **expected_code}
        assert body["code"] == expected_code
        assert body["mismatch"] == payload["sade.mismatch"]
    code_apis = [a for a in nullable_run["apis"] if a["sade.code"]]
    first = client.get(f"/api/v1/apis/{api_ref.encode(code_apis[0]['sade.api_key'])}",
                       params={"run_id": nullable_run["run_id"]}).json()
    assert [a["arguments"] for a in first["code"]["access"]] == [None, []]
    second = client.get(f"/api/v1/apis/{api_ref.encode(code_apis[1]['sade.api_key'])}",
                        params={"run_id": nullable_run["run_id"]}).json()
    assert second["code"]["db_access"][-1]["database"] is None
