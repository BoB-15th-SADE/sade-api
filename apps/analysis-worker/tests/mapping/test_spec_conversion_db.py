import hashlib
import json
import os
from pathlib import Path
from uuid import uuid4

import pytest
from psycopg.types.json import Jsonb

from sade_analysis_worker.mapping.staging import read_main
from sade_analysis_worker.mapping.worker import process_one
from sade_common import db, jobs


@pytest.fixture
def conn():
    url = os.environ.get("SADE_TEST_DATABASE_URL")
    if not url:
        pytest.skip("SADE_TEST_DATABASE_URL is not set")
    with db.connect(url, autocommit=True) as connection:
        assert connection.execute("SELECT current_database()").fetchone()[0] == "sade_test"
        connection.execute("DROP SCHEMA IF EXISTS staging, result, ops CASCADE")
        root = Path(__file__).resolve().parents[4]
        for path in sorted((root / "db/postgres/migrations").glob("*.sql")):
            connection.execute(path.read_text(encoding='utf-8'))
        yield connection


def test_conversion_job_preserves_raw_and_mapper_uses_converted_document(conn):
    raw = b'{ "openapi":"3.0.3", "info":{"title":"Payments API","version":"1"},"paths":{} }\n'
    doc = json.loads(raw)
    row_id, logical_id = uuid4(), uuid4()
    sha = hashlib.sha256(raw).hexdigest()
    with conn.transaction():
        conn.execute("""INSERT INTO staging.openapi_spec
            (id,source_ref,status,service,source,payload,logical_spec_id,original_bytes,original_sha256,conversion_status)
            VALUES (%s,%s,'scanned','payment-service','upload',%s,%s,%s,%s,'pending')""",
            (row_id, Jsonb({"upload_id": str(row_id)}), Jsonb(doc), logical_id, raw, sha))
        job_id = jobs.enqueue(conn, "spec_convert", {"spec_id": str(row_id)}, created_by="test")
        conn.execute("UPDATE staging.openapi_spec SET job_id=%s WHERE id=%s", (job_id, row_id))

    assert read_main(conn, run_id="before").inputs.spec_uploads == ()
    with db.connect(os.environ["SADE_TEST_DATABASE_URL"], autocommit=True) as heartbeat:
        result = process_one(conn, heartbeat_conn=heartbeat)
    assert result["status"] == "done"
    payload, stored_raw, status = conn.execute("SELECT payload,original_bytes,conversion_status FROM staging.openapi_spec WHERE id=%s",
                                               (row_id,)).fetchone()
    assert stored_raw == raw and status == "converted"
    assert payload["x-sade"] == {"schema_version": "1.0.0", "source_type": "spec",
        "spec": {"id": str(logical_id), "sha256": sha}}
    assert payload["info"]["title"] == "Payments API"
    loaded = read_main(conn, run_id="after").inputs.spec_uploads
    assert len(loaded) == 1 and loaded[0].service == "payment-service"
    assert loaded[0].document == payload
    assert conn.execute("SELECT count(*) FROM ops.jobs WHERE kind='mapping' AND status='queued'").fetchone()[0] == 0
    assert conn.execute("SELECT payload FROM ops.jobs WHERE kind='sensitive_classify' AND parent_job_id=%s",
        (job_id,)).fetchone()[0] == {'target_type': 'openapi_spec', 'target_id': str(row_id)}


def test_exhausted_conversion_marks_upload_failed(conn):
    raw = b'{"openapi":"3.1.0","info":{"title":"API","version":"1"},"paths":{}}'
    row_id, logical_id = uuid4(), uuid4()
    with conn.transaction():
        conn.execute("""INSERT INTO staging.openapi_spec
            (id,source_ref,status,service,source,payload,logical_spec_id,original_bytes,original_sha256,conversion_status)
            VALUES (%s,%s,'scanned','service','upload',%s,%s,%s,%s,'pending')""",
            (row_id, Jsonb({"upload_id": str(row_id)}), Jsonb(json.loads(raw)), logical_id,
             raw, hashlib.sha256(raw).hexdigest()))
        job_id = jobs.enqueue(conn, "spec_convert", {"spec_id": str(row_id)}, created_by="test")
        conn.execute("UPDATE staging.openapi_spec SET job_id=%s WHERE id=%s", (job_id, row_id))
        conn.execute("UPDATE ops.jobs SET attempts=max_attempts WHERE id=%s", (job_id,))

    assert process_one(conn) is None
    assert conn.execute("SELECT conversion_status FROM staging.openapi_spec WHERE id=%s",
                        (row_id,)).fetchone()[0] == "failed"
    assert conn.execute("SELECT status FROM ops.jobs WHERE id=%s", (job_id,)).fetchone()[0] == "failed"


def test_main_keeps_latest_and_pinned_official_scope_of_same_service(conn):
    docs = []
    for i in range(3):
        identifier = uuid4()
        doc = {"openapi": "3.1.0", "info": {"title": "ledger", "version": str(i)}, "paths": {}}
        conn.execute("INSERT INTO staging.openapi_spec (id,status,source_ref,service,source,payload,created_at)"
                     " VALUES (%s,'scanned','{}','ledger','upload',%s,now() + make_interval(days => %s))",
                     (identifier, Jsonb(doc), i))
        docs.append("staging.openapi_spec:" + str(identifier))
    conn.execute("INSERT INTO ops.settings (version,payload) VALUES (2,%s)", (Jsonb({"deployment_scopes": [
        {"service": "ledger", "environment": "north", "official_spec_ref": docs[0], "official_path_prefix": "/v1"}
    ]}),))
    loaded = read_main(conn, run_id="scoped")
    assert [u.input_ref for u in loaded.inputs.spec_uploads] == [docs[2], docs[0]]
