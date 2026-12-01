"""Dashboard reads against isolated PostgreSQL; no worker execution or storage changes."""
import copy
import os
from uuid import uuid4

import pytest
from psycopg.types.json import Jsonb

pytestmark = pytest.mark.skipif(not os.environ.get("SADE_TEST_DATABASE_URL"), reason="test DB not configured")


def decision(name="email"):
    return {"target": {"api": {"service": "orders", "method": "GET", "path": "/orders"},
        "location": "response.body", "status_code": "200", "media_type": "application/json",
        "path": [{"property": name}]}, "state": "detected", "schema": {"type": "string"},
        "matches": [{"type_id": "email", "reasons": ["KEY_MATCH"], "excluded": False}],
        "sources": [{"artifact": "code_inventory.json", "at": "/apis/0", "via": []}]}


@pytest.fixture
def stored(conn):
    """Each test cleans its own rows and gives judgments a typed, existing target."""
    rows = []

    def add(table, document, *, status="partial"):
        key, job = uuid4(), uuid4()
        conn.execute("INSERT INTO ops.jobs(id,kind,created_by) VALUES (%s,'code_scan','dashboard-test')", (job,))
        if table == "sensitive_result":
            parent = add("code_inventory", {"repo": {"name": "dashboard-fixture", "commit": None}, "apis": []})
            conn.execute("""INSERT INTO staging.sensitive_result
                (id,job_id,source_ref,rule_version,target_type,parent_id,status,payload,analysis)
                VALUES (%s,%s,'{}','test-rules','code_inventory',%s,'done','[]',%s)""",
                (key,job,parent,Jsonb({"report": document})))
        else:
            conn.execute("""INSERT INTO staging.code_inventory
                (id,job_id,source_ref,status,payload,scan_id,scan_status)
                VALUES (%s,%s,'{}','scanned',%s,%s,%s)""", (key,job,Jsonb(document),str(key),status))
        rows.append((table,key,job))
        return str(key)

    yield add
    for table,key,job in reversed(rows):
        # Names are fixed in this test, never request values.
        conn.execute(f"DELETE FROM staging.{table} WHERE id=%s", (key,))
        conn.execute("DELETE FROM ops.jobs WHERE id=%s", (job,))


def report(fields):
    return {"status": "partial", "source": "code", "issues": [{"code": "PARTIAL", "at": "/apis/0",
        "detail": "fixture: partial declaration", "artifact": "code_inventory.json"}], "fields": fields}


def test_catalog_does_not_guess_latest_input_links(client, stored):
    payload = {"repo": {"name": "dashboard-fixture", "commit": None}, "apis": []}
    stored("code_inventory", payload, status="completed")
    stored("code_inventory", payload, status="failed")
    stored("sensitive_result", report([decision()]))
    assert client.get("/api/v1/sensitive/catalog").json() == {"integration_pending": True}
    assert client.get("/api/v1/sensitive/catalog?source=invalid").status_code == 422


def test_scan_detail_lists_code_evidence_alongside_build_evidence(client, conn, stored):
    commit = "a" * 40
    scan = stored("code_inventory", {
        "repo": {"name": "example/orders", "commit": commit}, "apis": [],
        "build_evidence": [{"file": ".sade-ci/sade-build-evidence.json", "service": "orders",
                            "build": {"sha256": "b" * 64}, "revision_match": "match"}],
    }, status="completed")
    job = conn.execute("SELECT job_id FROM staging.code_inventory WHERE id=%s", (scan,)).fetchone()[0]
    conn.execute("UPDATE ops.jobs SET payload=%s WHERE id=%s",
                 (Jsonb({"scan_id": scan, "repo": "example/orders", "commit": commit}), job))
    conn.execute("INSERT INTO staging.code_evidence (inventory_id,payload) VALUES (%s,%s)", (scan, Jsonb({
        "schema_version": "code-evidence-v1", "kind": "code_artifact", "payload": {"status": "partial"},
    })))

    response = client.get(f"/api/v1/sources/code/scans/{scan}")
    assert response.status_code == 200
    detail = response.json()
    assert {"name": "code_evidence", "scan_status": "partial"} in detail["artifacts"]
    assert detail["build_evidence"][0]["service"] == "orders"


def test_analyses_derive_source_from_typed_target_even_without_report_source(client, stored):
    key = stored("sensitive_result", report([decision()]))
    missing = stored("sensitive_result", {"status": "failed", "issues": []})
    items = {item["id"]: item for item in client.get("/api/v1/sensitive/analyses").json()["items"]}
    assert items[key]["field_count"] == 1
    assert items[missing]["field_count"] is None
    assert items[missing]["source"] == "code"
    assert "parent_id" not in items[key] and "name" not in items[key]


@pytest.mark.parametrize("query", ["%", "_", "!"])
def test_search_treats_pattern_characters_literally(client, stored, query):
    key = stored("sensitive_result", report([decision("literal"+query), decision("literalX")]))
    response = client.get(f"/api/v1/sensitive/analyses/{key}", params={"q": "literal"+query})
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    assert body["items"][0]["target"]["path"] == [{"property": "literal"+query}]


def test_analysis_paging_and_evidence_preserved(client, stored):
    key = stored("sensitive_result", report([decision("first"), decision("second")]))
    body = client.get(f"/api/v1/sensitive/analyses/{key}?offset=1&limit=1").json()
    assert body["total"] == 2
    assert body["items"][0]["target"]["path"] == [{"property": "second"}]
    assert body["items"][0]["schema"] == {"type": "string"}
    assert body["report"]["issues"][0]["artifact"] == "code_inventory.json"
    assert "fields" not in body["report"]
    assert client.get(f"/api/v1/sensitive/analyses/{uuid4()}").status_code == 404
    assert client.get(f"/api/v1/sensitive/analyses/{key}?state=invalid").status_code == 422


@pytest.mark.parametrize("broken", [None, "missing_location"])
def test_incomplete_analysis_is_not_a_successful_empty_result(client, stored, broken):
    fields = None
    if broken:
        field = decision()
        del field["target"]["location"]
        fields = [field]
    key = stored("sensitive_result", report(fields))
    assert client.get(f"/api/v1/sensitive/analyses/{key}").status_code == 409


def test_inventory_handles_unknown_handlers_and_preserves_failed_latest(client, stored):
    payload = {"repo": {"name": "dashboard-fixture", "commit": None},
        "apis": [{"service": {"name": "orders"}, "code": {"handler": None}}]}
    first = stored("code_inventory", payload)
    partial = copy.deepcopy(payload)
    del partial["apis"][0]["code"]["handler"]
    second = stored("code_inventory", partial, status="failed")
    response = client.get("/api/v1/sources/code/inventories")
    assert response.status_code == 200
    items = {item["id"]: item for item in response.json()["items"]}
    assert items[first]["unbound_handlers"] == items[second]["unbound_handlers"] == 1
    assert items[second]["status"] == "failed"


def test_inventory_api_changes_use_prior_scan_of_same_branch_beyond_page_limit(client, conn, stored):
    def api(path):
        return {"service": {"name": "orders"}, "method": "GET", "path": path,
                "code": {"handler": "Orders#get()"}}

    repo = {"name": "acme/change-test", "commit": None}
    old = stored("code_inventory", {"repo": repo, "apis": [api("/same"), api("/removed")]}, status="completed")
    new = stored("code_inventory", {"repo": repo, "apis": [api("/same"), api("/added")]}, status="partial")
    other_branch = stored("code_inventory", {"repo": repo, "apis": [api("/other")]}, status="completed")
    failed = stored("code_inventory", {"repo": repo, "apis": []}, status="failed")
    for identifier, branch, hours in ((old, "main", 4), (new, "main", 3),
                                      (other_branch, "dev", 2), (failed, "main", 1)):
        conn.execute("UPDATE staging.code_inventory SET source_ref=%s,created_at=now() - (%s * interval '1 hour') WHERE id=%s",
                     (Jsonb({"source_id": "source-1", "repo": repo["name"], "branch": branch}), hours, identifier))

    items = {item["id"]: item for item in client.get("/api/v1/sources/code/inventories?limit=3").json()["items"]}
    assert old not in items
    assert (items[new]["added_apis"], items[new]["removed_apis"], items[new]["previous_scan_id"]) == (1, 1, old)
    assert (items[other_branch]["added_apis"], items[other_branch]["removed_apis"]) == (None, None)
    assert (items[failed]["added_apis"], items[failed]["removed_apis"]) == (None, None)


def test_delete_selected_code_inventory_removes_its_bundle_only(client, conn, stored):
    payload = {"repo": {"name": "acme/first", "commit": None}, "apis": []}
    first = stored("code_inventory", payload, status="completed")
    second = stored("code_inventory", {**payload, "repo": {"name": "acme/second", "commit": None}}, status="completed")
    job = conn.execute("SELECT job_id FROM staging.code_inventory WHERE id=%s", (first,)).fetchone()[0]
    conn.execute("UPDATE ops.jobs SET status='done', finished_at=now(), result_ref=%s, payload=%s WHERE id=%s",
                 (first, Jsonb({"scan_id": first, "repo": "acme/first"}), job))
    flow_id, spec_id, result_id, classify_job = (uuid4() for _ in range(4))
    mapping_jobs_before = {row[0] for row in conn.execute("SELECT id FROM ops.jobs WHERE kind='mapping'")}
    try:
        scans = client.get("/api/v1/sources/code/scans").json()["items"]
        assert next(item for item in scans if item["job_id"] == str(job))["inventory_available"] is True
        conn.execute("""INSERT INTO staging.code_flow
            (id,job_id,source_ref,status,scan_id,scan_status,payload)
            VALUES (%s,%s,'{}','scanned',%s,'completed',%s)""",
            (flow_id, job, first, Jsonb({"edges": [{"kind": "route"}]})))
        conn.execute("""INSERT INTO staging.openapi_spec
            (id,job_id,source_ref,status,scan_id,scan_status,source,service,payload)
            VALUES (%s,%s,'{}','scanned',%s,'completed','generated','first',%s)""",
            (spec_id, job, first, Jsonb({"openapi": "3.1.0", "info": {"title": "first", "version": "1"}, "paths": {}})))
        conn.execute("INSERT INTO ops.jobs(id,kind,created_by,payload) VALUES (%s,'sensitive_classify','test',%s)",
                     (classify_job, Jsonb({"target_type": "code_inventory", "target_id": first})))
        conn.execute("""INSERT INTO staging.sensitive_result
            (id,job_id,source_ref,rule_version,target_type,parent_id,status,payload,analysis)
            VALUES (%s,%s,'{}','test','code_inventory',%s,'done','[]','{}')""",
            (result_id, classify_job, first))

        missing = str(uuid4())
        assert client.request("DELETE", "/api/v1/sources/code/inventories/batch",
                              json={"ids": [first, missing]}).status_code == 404
        assert conn.execute("SELECT 1 FROM staging.code_inventory WHERE id=%s", (first,)).fetchone()
        response = client.request("DELETE", "/api/v1/sources/code/inventories/batch", json={"ids": [first, first]})
        assert response.status_code == 200
        assert response.json() == {"deleted": 1}
        for table, identifier in (("code_inventory", first), ("code_flow", flow_id),
                                  ("openapi_spec", spec_id), ("sensitive_result", result_id)):
            assert conn.execute(f"SELECT 1 FROM staging.{table} WHERE id=%s", (identifier,)).fetchone() is None
        assert conn.execute("SELECT 1 FROM staging.code_inventory WHERE id=%s", (second,)).fetchone()
        assert conn.execute("SELECT status,result_ref FROM ops.jobs WHERE id=%s", (classify_job,)).fetchone() == ("failed", None)
        assert conn.execute("SELECT status,result_ref FROM ops.jobs WHERE id=%s", (job,)).fetchone() == ("done", None)
        scans = client.get("/api/v1/sources/code/scans").json()["items"]
        assert next(item for item in scans if item["job_id"] == str(job))["inventory_available"] is False
        assert conn.execute("SELECT 1 FROM ops.jobs WHERE kind='mapping' AND status='queued'").fetchone()
    finally:
        conn.execute("DELETE FROM staging.sensitive_result WHERE id=%s", (result_id,))
        conn.execute("DELETE FROM staging.openapi_spec WHERE id=%s", (spec_id,))
        conn.execute("DELETE FROM staging.code_flow WHERE id=%s", (flow_id,))
        conn.execute("DELETE FROM ops.jobs WHERE id=%s", (classify_job,))
        for mapping_job in {row[0] for row in conn.execute("SELECT id FROM ops.jobs WHERE kind='mapping'")} - mapping_jobs_before:
            conn.execute("DELETE FROM ops.jobs WHERE id=%s", (mapping_job,))


def test_inventory_points_to_latest_completed_run_containing_its_scan(client, conn, stored):
    inventory_id = stored("code_inventory", {"repo": {"name": "dashboard-fixture", "commit": None}, "apis": []})
    older, newer = f"test-old-{uuid4()}", f"test-new-{uuid4()}"
    from datetime import UTC, datetime, timedelta
    now = datetime.now(UTC)
    for run_id, finished_at, status in ((older, now - timedelta(minutes=2), "done"),
                                        (newer, now, "done")):
        conn.execute("""INSERT INTO result.run (run_id,inputs,status,finished_at)
            VALUES (%s,%s,%s,%s)""", (run_id, Jsonb({"codes": [{"scan_id": inventory_id}]}), status, finished_at))
    try:
        items = client.get("/api/v1/sources/code/inventories").json()["items"]
        assert next(item for item in items if item["id"] == inventory_id)["mapped_run_id"] == newer
    finally:
        conn.execute("DELETE FROM result.run WHERE run_id=ANY(%s)", ([older, newer],))


def test_invalid_inventory_returns_explicit_conflict(client, stored):
    stored("code_inventory", {"apis": []})
    assert client.get("/api/v1/sources/code/inventories").status_code == 409


def test_specs_return_typed_metadata_and_unmodified_original(client, conn):
    key = uuid4()
    doc = {"openapi": "3.1.0", "info": {"title": "dashboard-fixture", "version": "1"},
        "paths": {"/orders": {"get": {"responses": {"200": {"description": "OK"}}}}},
        "x-customer": {"preserved": True}}
    conn.execute("""INSERT INTO staging.openapi_spec(id,source_ref,status,payload,service,source)
        VALUES (%s,'{}','scanned',%s,'dashboard-fixture','upload')""", (key,Jsonb(doc)))
    try:
        response = client.get(f"/api/v1/specs/{key}")
        assert response.status_code == 200 and response.json() == doc
        body = client.get("/api/v1/specs").json()
        item = next(row for row in body["items"] if row["spec_id"] == str(key))
        assert item["operation_count"] == 1 and item["repo"] is None
        assert item["source"] == "upload"
        assert body["next_cursor"] is None
        assert client.get(f"/api/v1/specs/{uuid4()}").status_code == 404
    finally:
        conn.execute("DELETE FROM staging.openapi_spec WHERE id=%s", (key,))


def test_scan_list_preserves_unknown_job_metadata(client, conn):
    job = uuid4()
    conn.execute("INSERT INTO ops.jobs(id,kind,created_by) VALUES (%s,'code_scan','dashboard-test')", (job,))
    try:
        response = client.get("/api/v1/sources/code/scans")
        assert response.status_code == 200
        item = next(row for row in response.json()["items"] if row["job_id"] == str(job))
        assert item["scan_id"] is None and item["repo"] is None
        assert item["status"] == "queued"
        assert item["inventory_available"] is False
    finally:
        conn.execute("DELETE FROM ops.jobs WHERE id=%s", (job,))


def test_disconnecting_an_upload_removes_its_files_and_results_and_keeps_other_uploads(client, conn, tmp_path, monkeypatch):
    monkeypatch.setenv("SADE_CODE_UPLOAD_DIR", str(tmp_path))
    jobs_, zips = [], {}

    def upload(label, status="done", *, inventory=True):
        job, upload_id, scan_id = uuid4(), str(uuid4()), str(uuid4())
        conn.execute("INSERT INTO ops.jobs(id,kind,created_by,status,payload) VALUES (%s,'code_scan','test',%s,%s)",
                     (job, status, Jsonb({"source_id": "upload", "upload_id": upload_id, "repo": f"upload/{label}",
                                          "branch": None, "scan_id": scan_id})))
        jobs_.append(job)
        zips[job] = tmp_path / f"{upload_id}.zip"
        zips[job].write_bytes(b"zip")
        if inventory:
            conn.execute("""INSERT INTO staging.code_inventory (id,job_id,source_ref,status,payload,scan_id,scan_status)
                VALUES (%s,%s,'{}','scanned',%s,%s,'completed')""",
                (uuid4(), job, Jsonb({"repo": {"name": f"upload/{label}", "commit": None}, "apis": []}), scan_id))
            conn.execute("""INSERT INTO staging.code_flow (id,job_id,source_ref,status,scan_id,scan_status,payload)
                VALUES (%s,%s,'{}','scanned',%s,'completed','{"edges": []}')""", (uuid4(), job, scan_id))
        return job

    first, again, failed = upload("shop"), upload("shop"), upload("shop", "failed", inventory=False)
    other = upload("other")
    try:
        assert client.delete("/api/v1/sources/code/uploads/missing").status_code == 404
        assert client.delete("/api/v1/sources/code/uploads/..bad").status_code == 422
        response = client.delete("/api/v1/sources/code/uploads/shop")
        assert response.status_code == 200
        assert response.json() == {"removed_scans": 3, "removed_inventories": 2}
        shop = [first, again, failed]
        assert conn.execute("SELECT count(*) FROM staging.code_inventory WHERE job_id=ANY(%s)", (shop,)).fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM staging.code_flow WHERE job_id=ANY(%s)", (shop,)).fetchone()[0] == 0
        assert not any(zips[job].exists() for job in shop) and zips[other].exists()
        listed = {item["job_id"] for item in client.get("/api/v1/sources/code/scans?limit=100").json()["items"]}
        assert str(other) in listed and not listed & {str(job) for job in shop}
        assert conn.execute("SELECT 1 FROM staging.code_inventory WHERE job_id=%s", (other,)).fetchone()
        assert conn.execute("SELECT 1 FROM ops.jobs WHERE kind='mapping' AND status='queued'").fetchone()
        # Removed already: the name is free, so a second disconnect finds nothing.
        assert client.delete("/api/v1/sources/code/uploads/shop").status_code == 404

        running = upload("busy", "running", inventory=False)
        assert client.delete("/api/v1/sources/code/uploads/busy").status_code == 409
        assert zips[running].exists()
    finally:
        conn.execute("DELETE FROM staging.code_flow WHERE job_id=ANY(%s)", (jobs_,))
        conn.execute("DELETE FROM staging.code_inventory WHERE job_id=ANY(%s)", (jobs_,))
        conn.execute("DELETE FROM ops.jobs WHERE id=ANY(%s)", (jobs_,))
