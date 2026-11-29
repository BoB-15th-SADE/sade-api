"""CodeScan HTTP path, backed by a disposable PostgreSQL test database."""

import os

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from sade_backend.main import app
from sade_common import db, jobs
from sade_code_worker.job_runner import run_code_scan
from tests.code_worker.test_job_integration import FakeReader


pytestmark = pytest.mark.skipif("SADE_DATABASE_URL" not in os.environ,
                                reason="requires disposable PostgreSQL")


def test_connection_to_scan_to_artifact(monkeypatch):
    from sade_backend import code_sources

    monkeypatch.setenv("SADE_SECRET_KEY", Fernet.generate_key().decode())
    monkeypatch.setattr(code_sources, "_github_get", lambda *args, **kwargs: {"login": "test"})
    client = TestClient(app)
    created = client.post("/api/v1/sources/code", json={"provider": "github",
        "base_url": "https://github.com/acme", "token": "test-token"})
    assert created.status_code == 201
    source_id = created.json()["source_id"]
    assert "token" not in str(client.get("/api/v1/sources/code").json())

    requested = client.post(f"/api/v1/sources/code/{source_id}/scans", json={
        "repo": "acme/app", "branch": "main"})
    assert requested.status_code == 202
    job_id, scan_id = requested.json()["job_id"], requested.json()["scan_id"]
    assert client.get(f"/api/v1/jobs/{job_id}").json()["status"] == "queued"
    assert client.get(f"/api/v1/sources/code/scans/{scan_id}").json()["scan_status"] is None

    with db.connect(autocommit=True) as conn:
        job = jobs.claim(conn, ["code_scan"], "api-integration")
        assert str(job["id"]) == job_id
        run_code_scan(conn, job, reader_factory=FakeReader)
    assert client.get(f"/api/v1/jobs/{job_id}").json()["status"] == "done"
    summary = client.get(f"/api/v1/sources/code/scans/{scan_id}").json()
    assert summary["scan_status"] == "partial"
    assert summary["artifacts"]
    assert {entry["name"] for entry in summary["artifacts"]} == {
        "code_inventory", "code_flow", "code_evidence", "openapi/app"}
    inventory = client.get(f"/api/v1/sources/code/scans/{scan_id}/artifacts/code_inventory")
    assert inventory.status_code == 200
    assert inventory.json()["scan"]["id"] == scan_id
    assert client.get(f"/api/v1/sources/code/scans/{scan_id}/artifacts/openapi/app").status_code == 200


def test_uploaded_spec_is_distinct_from_generated_and_queues_classification():
    client = TestClient(app)
    document = {"openapi": "3.1.0", "info": {"title": "upload", "version": "1"},
                "paths": {}}
    response = client.post("/api/v1/specs", json={"service": "uploaded-service", "document": document})
    assert response.status_code == 202
    spec_id = response.json()["spec_id"]
    assert any(item["spec_id"] == spec_id and item["source"] == "upload"
               for item in client.get("/api/v1/specs").json()["items"])
    with db.connect(autocommit=True) as conn:
        row = conn.execute("SELECT source,payload FROM staging.openapi_spec WHERE id=%s", (spec_id,)).fetchone()
        assert row == ("upload", document)
        queued = conn.execute("SELECT payload FROM ops.jobs WHERE id=%s", (response.json()["job_id"],)).fetchone()
        assert queued[0]["target_id"] == spec_id


def test_validation_errors_use_problem_json_without_echoing_token():
    client = TestClient(app)
    response = client.post("/api/v1/sources/code", json={"provider": "github",
        "base_url": "not-a-url", "token": "super-secret-value"})
    assert response.status_code == 422
    assert response.headers["content-type"].startswith("application/problem+json")
    assert "super-secret-value" not in response.text
