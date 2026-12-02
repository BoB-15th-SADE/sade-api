import asyncio
import hashlib
import io
import json
from uuid import UUID, uuid4
import pytest
from fastapi import HTTPException, UploadFile
from psycopg.types.json import Jsonb
from sade_backend.code_sources import _parse_spec_bytes, upload_spec_file


@pytest.mark.parametrize("filename", ["api.yaml", "api.yml"])
def test_spec_upload_rejects_yaml_with_format_guidance(filename):
    file = UploadFile(file=io.BytesIO(b"openapi: 3.1.0"), filename=filename)
    with pytest.raises(HTTPException) as error:
        asyncio.run(upload_spec_file(file, service="api"))
    assert error.value.status_code == 422
    assert error.value.detail == "YAML is not supported. Upload OpenAPI JSON (.json)."


@pytest.mark.parametrize(("raw", "detail"), [
    (b"{not json", "Invalid OpenAPI JSON."),
    (b"\xff", "OpenAPI JSON must be UTF-8 encoded."),
])
def test_spec_parser_distinguishes_json_format_and_encoding_errors(raw, detail):
    with pytest.raises(HTTPException) as error:
        _parse_spec_bytes(raw)
    assert error.value.status_code == 422
    assert error.value.detail == detail


def test_file_upload_preserves_exact_bytes_and_reuses_logical_id(client, conn):
    document = {"openapi": "3.0.3", "info": {"title": "Payments API", "version": "1"}, "paths": {}}
    first_bytes = (json.dumps(document, indent=2) + "\n").encode()
    second_bytes = json.dumps({**document, "openapi": "3.1.1"}, separators=(",", ":")).encode()
    rows = []
    jobs = []
    try:
        first = client.post("/api/v1/specs/files", data={"service": "payment-service"},
            files={"file": ("payment.json", first_bytes, "application/json")})
        assert first.status_code == 202, first.text
        first_data = first.json()
        rows.append(first_data["spec_id"])
        jobs.append(first_data["job_id"])
        logical_id = first_data["logical_spec_id"]
        UUID(logical_id)
        assert first_data["sha256"] == hashlib.sha256(first_bytes).hexdigest()
        assert conn.execute("SELECT original_bytes,conversion_status FROM staging.openapi_spec WHERE id=%s",
                            (rows[-1],)).fetchone() == (first_bytes, "pending")
        assert conn.execute("SELECT kind FROM ops.jobs WHERE id=%s", (jobs[-1],)).fetchone()[0] == "spec_convert"
        assert client.get(f"/api/v1/specs/{rows[-1]}").content == first_bytes

        second = client.post("/api/v1/specs/files", data={"service": "payment-service",
            "logical_spec_id": logical_id}, files={"file": ("payment.json", second_bytes, "application/json")})
        assert second.status_code == 202, second.text
        second_data = second.json()
        rows.append(second_data["spec_id"])
        jobs.append(second_data["job_id"])
        assert second_data["logical_spec_id"] == logical_id
        assert second_data["spec_id"] != rows[0]
        assert second_data["sha256"] != first_data["sha256"]
        item = next(row for row in client.get("/api/v1/specs").json()["items"]
                    if row["spec_id"] == second_data["spec_id"])
        assert item["logical_spec_id"] == logical_id
        assert item["conversion_status"] == "pending"
        assert item["original_sha256"] == second_data["sha256"]
        assert item["original_filename"] == "payment.json"
        assert client.get(f"/api/v1/specs/{rows[-1]}/converted").status_code == 409
    finally:
        for row in rows:
            conn.execute("DELETE FROM staging.openapi_spec WHERE id=%s", (row,))
        for job in jobs:
            conn.execute("DELETE FROM ops.jobs WHERE id=%s", (job,))


def test_file_upload_rejects_bad_identity_and_spoofed_metadata(client):
    doc = {"openapi": "3.1.0", "info": {"title": "API", "version": "1"}, "paths": {}}
    raw = json.dumps(doc).encode()
    unknown = client.post("/api/v1/specs/files", data={"service": "s", "logical_spec_id": str(UUID(int=1))},
        files={"file": ("api.json", raw, "application/json")})
    assert unknown.status_code == 404
    spoofed = client.post("/api/v1/specs/files", data={"service": "s"},
        files={"file": ("api.json", json.dumps({**doc, "x-sade": {"source_type": "code"}}).encode(), "application/json")})
    assert spoofed.status_code == 422


def test_rename_spec_service_updates_revisions_and_queues_reanalysis(client, conn):
    document = {"openapi": "3.1.0", "info": {"title": "Payments API", "version": "1"}, "paths": {}}
    raw = json.dumps(document).encode()
    before_jobs = {row[0] for row in conn.execute("SELECT id FROM ops.jobs")}
    rows, job_ids = [], []
    try:
        first = client.post("/api/v1/specs/files", data={"service": "wrong-service"},
            files={"file": ("payment.json", raw, "application/json")}).json()
        rows.append(first["spec_id"])
        job_ids.append(first["job_id"])
        second = client.post("/api/v1/specs/files", data={"service": "wrong-service",
            "logical_spec_id": first["logical_spec_id"]},
            files={"file": ("payment.json", raw, "application/json")}).json()
        rows.append(second["spec_id"])
        job_ids.append(second["job_id"])
        converted = {**document, "x-sade": {"schema_version": "1.0.0", "source_type": "spec",
            "spec": {"id": first["logical_spec_id"], "sha256": first["sha256"]}}}
        conn.execute("UPDATE staging.openapi_spec SET payload=%s,conversion_status='converted' WHERE id=%s",
                     (Jsonb(converted), rows[0]))
        conn.execute("""INSERT INTO staging.sensitive_result
            (source_ref,rule_version,parent_id,target_type,status,payload,analysis)
            VALUES (%s,'old',%s,'openapi_spec','done',%s,%s)""",
            (Jsonb({}), rows[0], Jsonb([{"service": "wrong-service"}]),
             Jsonb({"report": {"service": "wrong-service"}})))

        renamed = client.patch(f"/api/v1/specs/{second['spec_id']}/service", json={"service": "payment-service"})
        assert renamed.status_code == 200, renamed.text
        assert renamed.json()["service"] == "payment-service"
        assert conn.execute("SELECT DISTINCT service FROM staging.openapi_spec WHERE id=ANY(%s)",
                            (rows,)).fetchall() == [("payment-service",)]
        assert conn.execute("SELECT original_bytes,original_sha256 FROM staging.openapi_spec WHERE id=%s",
                            (rows[-1],)).fetchone() == (raw, hashlib.sha256(raw).hexdigest())
        assert conn.execute("SELECT count(*) FROM ops.jobs WHERE kind='spec_convert' AND id=ANY(%s)",
                            (job_ids,)).fetchone()[0] == 2
        assert conn.execute("SELECT count(*) FROM ops.jobs WHERE kind='mapping' AND status='queued'").fetchone()[0] >= 1
        assert conn.execute("SELECT count(*) FROM ops.jobs WHERE kind='sensitive_classify' "
                            "AND payload->>'target_id'=%s AND status='queued'", (rows[0],)).fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM staging.sensitive_result WHERE parent_id=%s", (rows[0],)).fetchone()[0] == 0
        assert client.post("/api/v1/specs/files", data={"service": "payment-service",
            "logical_spec_id": first["logical_spec_id"]},
            files={"file": ("payment.json", raw, "application/json")}).status_code == 202
    finally:
        logical_id = first.get("logical_spec_id") if 'first' in locals() else None
        if logical_id:
            conn.execute("DELETE FROM staging.openapi_spec WHERE logical_spec_id=%s", (logical_id,))
        new_jobs = [row[0] for row in conn.execute("SELECT id FROM ops.jobs") if row[0] not in before_jobs]
        conn.execute("DELETE FROM ops.jobs WHERE id=ANY(%s)", (new_jobs,))


def test_rename_spec_service_rejects_another_registered_service(client, conn):
    raw = b'{"openapi":"3.1.0","info":{"title":"API","version":"1"},"paths":{}}'
    before_jobs = {row[0] for row in conn.execute("SELECT id FROM ops.jobs")}
    rows = []
    try:
        for service in ("orders", "payments"):
            result = client.post("/api/v1/specs/files", data={"service": service},
                files={"file": ("api.json", raw, "application/json")}).json()
            rows.append(result["spec_id"])
        response = client.patch(f"/api/v1/specs/{rows[0]}/service", json={"service": "payments"})
        assert response.status_code == 409
        assert conn.execute("SELECT service FROM staging.openapi_spec WHERE id=%s", (rows[0],)).fetchone()[0] == "orders"
    finally:
        for row in rows:
            conn.execute("DELETE FROM staging.openapi_spec WHERE id=%s", (row,))
        new_jobs = [row[0] for row in conn.execute("SELECT id FROM ops.jobs") if row[0] not in before_jobs]
        conn.execute("DELETE FROM ops.jobs WHERE id=ANY(%s)", (new_jobs,))


def test_delete_uploaded_spec_removes_all_service_revisions_and_results(client, conn):
    raw = b'{"openapi":"3.1.0","info":{"title":"API","version":"1"},"paths":{}}'
    before_jobs = {row[0] for row in conn.execute("SELECT id FROM ops.jobs")}
    uploads = []
    try:
        first = client.post("/api/v1/specs/files", data={"service": "delete-service"},
            files={"file": ("api.json", raw, "application/json")}).json()
        uploads.append(first)
        second = client.post("/api/v1/specs/files", data={"service": "delete-service",
            "logical_spec_id": first["logical_spec_id"]},
            files={"file": ("api.json", raw, "application/json")}).json()
        uploads.append(second)
        other = client.post("/api/v1/specs/files", data={"service": "keep-service"},
            files={"file": ("api.json", raw, "application/json")}).json()
        uploads.append(other)
        conn.execute("""INSERT INTO staging.sensitive_result
            (source_ref,rule_version,parent_id,target_type,status,payload,analysis)
            VALUES (%s,'delete-test',%s,'openapi_spec','done',%s,%s)""",
            (Jsonb({}), first["spec_id"], Jsonb([]), Jsonb({})))

        response = client.delete(f"/api/v1/specs/{second['spec_id']}")
        assert response.status_code == 200, response.text
        assert response.json() == {"deleted": 2}
        assert conn.execute("SELECT count(*) FROM staging.openapi_spec WHERE service='delete-service' AND source='upload'").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM staging.sensitive_result WHERE parent_id=%s", (first["spec_id"],)).fetchone()[0] == 0
        assert conn.execute("SELECT status,result_ref FROM ops.jobs WHERE id=%s", (first["job_id"],)).fetchone() == ("failed", None)
        assert conn.execute("SELECT id FROM staging.openapi_spec WHERE id=%s", (other["spec_id"],)).fetchone()
        assert conn.execute("SELECT 1 FROM ops.jobs WHERE kind='mapping' AND status='queued'").fetchone()
        assert client.delete(f"/api/v1/specs/{second['spec_id']}").status_code == 404
    finally:
        conn.execute("DELETE FROM staging.openapi_spec WHERE id=ANY(%s)", ([item["spec_id"] for item in uploads],))
        new_jobs = [row[0] for row in conn.execute("SELECT id FROM ops.jobs") if row[0] not in before_jobs]
        conn.execute("DELETE FROM ops.jobs WHERE id=ANY(%s)", (new_jobs,))


def test_delete_spec_rejects_generated_document(client, conn):
    inventory_id, spec_id, job_id = uuid4(), uuid4(), uuid4()
    document = {"openapi": "3.1.0", "info": {"title": "Code API", "version": "1"}, "paths": {}}
    try:
        conn.execute("INSERT INTO ops.jobs(id,kind,created_by) VALUES (%s,'code_scan','test')", (job_id,))
        conn.execute("""INSERT INTO staging.code_inventory
            (id,job_id,source_ref,status,payload,scan_id,scan_status)
            VALUES (%s,%s,%s,'scanned',%s,%s,'completed')""",
            (inventory_id, job_id, Jsonb({}), Jsonb({"repo": {"name": "test"}, "apis": []}), str(inventory_id)))
        conn.execute("""INSERT INTO staging.openapi_spec
            (id,source_ref,status,payload,source,service,scan_id,scan_status)
            VALUES (%s,%s,'scanned',%s,'generated','code-service',%s,'completed')""",
            (spec_id, Jsonb({}), Jsonb(document), str(inventory_id)))
        assert client.delete(f"/api/v1/specs/{spec_id}").status_code == 409
        assert conn.execute("SELECT 1 FROM staging.openapi_spec WHERE id=%s", (spec_id,)).fetchone()
    finally:
        conn.execute("DELETE FROM staging.openapi_spec WHERE id=%s", (spec_id,))
        conn.execute("DELETE FROM staging.code_inventory WHERE id=%s", (inventory_id,))
        conn.execute("DELETE FROM ops.jobs WHERE id=%s", (job_id,))
