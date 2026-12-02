import json
from contextlib import nullcontext
from datetime import UTC, datetime
from uuid import NAMESPACE_URL, uuid4, uuid5

from fastapi.testclient import TestClient

from sade_backend import code_scan_auth, code_sources
from sade_backend.main import app
from sade_common import db


TOKEN = "a" * 43
AUTH = {"Authorization": f"Bearer {TOKEN}"}
CODE = "/api/v1/sources/code"


class FakeConnection:
    def transaction(self):
        return nullcontext()

    def execute(self, sql, params=()):
        if "SELECT id,kind,status" in sql:
            kind = "code_scan" if params[0] == CODE_JOB else "mapping"
            return self.result((params[0], kind, "done", None, 100, None, datetime.now(UTC), None, None, None))
        if "SELECT id,payload FROM ops.jobs" in sql:
            return self.result((CODE_JOB, {"repo": "acme/app", "commit": "f" * 40}))
        if "SELECT payload FROM staging.code_flow" in sql:
            return self.result(({"edges": []},))
        if "SELECT payload,original_bytes" in sql or "SELECT payload,conversion_status" in sql:
            return self.result(({"paths": {}}, None, "generated" if params[0] == GENERATED else "upload"))
        if "SELECT DISTINCT ON (service,source)" in sql:
            assert "WHERE (%s OR source IS DISTINCT FROM 'generated')" in sql
            document = {"info": {"title": "App", "version": "1"}, "openapi": "3.1.0", "paths": {}}
            rows = [(UPLOADED, "upload", "upload", None, datetime.now(UTC), document, None, None, None, {}, None)]
            if params[0]:
                rows.append((GENERATED, "generated", "generated", "scan-1", datetime.now(UTC), document, None, None, None, {}, None))
            return self.result(None, rows)
        return self.result(None)

    @staticmethod
    def result(row, rows=()):
        class Result(list):
            def fetchone(self):
                return row

            def fetchall(self):
                return self

        return Result(rows)


CODE_JOB, MAPPING_JOB, GENERATED, UPLOADED = (uuid4() for _ in range(4))


def test_code_scan_routes_reject_missing_wrong_and_query_tokens(monkeypatch):
    monkeypatch.setenv("SADE_CODE_SCAN_API_TOKEN", TOKEN)
    monkeypatch.setattr(db, "connect", lambda: nullcontext(FakeConnection()))
    client = TestClient(app, base_url="https://sade.test")
    endpoints = [
        ("POST", f"{CODE}/{uuid4()}/scans", {"repo": "acme/app", "branch": "main"}),
        ("POST", f"{CODE}/{uuid4()}/routing/preview", None),
        ("POST", f"{CODE}/{uuid4()}/profiles/preview", None),
        ("GET", f"{CODE}/scans/scan-1", None),
        ("GET", f"{CODE}/scans/scan-1/artifacts/code_flow", None),
        ("GET", f"{CODE}/scans", None),
        ("POST", f"{CODE}/uploads", None),
        ("DELETE", f"{CODE}/uploads/example", None),
        ("GET", f"{CODE}/inventories", None),
        ("GET", f"/api/v1/jobs/{CODE_JOB}", None),
        ("GET", f"/api/v1/specs/{GENERATED}", None),
        ("GET", f"/api/v1/specs/{GENERATED}/converted", None),
    ]
    for method, path, body in endpoints:
        for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": f"Basic {TOKEN}"}):
            reply = client.request(method, path, json=body, headers=headers)
            assert reply.status_code == 401, (path, reply.text)
            assert reply.headers["www-authenticate"] == "Bearer"
            assert reply.headers["cache-control"] == "no-store"
            assert TOKEN not in reply.text
    assert client.get(f"{CODE}/scans/scan-1", params={"token": TOKEN}).status_code == 401
    assert client.get(f"/api/v1/jobs/{MAPPING_JOB}").status_code == 200
    assert client.get(f"/api/v1/specs/{UPLOADED}").status_code == 200
    assert [row["source"] for row in client.get("/api/v1/specs").json()["items"]] == ["upload"]
    assert [row["source"] for row in client.get("/api/v1/specs", headers=AUTH).json()["items"]] == ["upload", "generated"]


def test_bearer_and_dashboard_session_authorize_downloads(monkeypatch):
    monkeypatch.setenv("SADE_CODE_SCAN_API_TOKEN", TOKEN)
    monkeypatch.setattr(db, "connect", lambda: nullcontext(FakeConnection()))
    client = TestClient(app, base_url="https://sade.test")
    artifact = f"{CODE}/scans/scan-1/artifacts/code_flow"
    assert client.get(artifact, headers=AUTH).json() == {"edges": []}
    assert client.get(f"/api/v1/jobs/{CODE_JOB}", headers=AUTH).json()["status"] == "done"
    assert client.get(f"{CODE}/auth").json() == {"required": True, "authenticated": False}
    assert client.post(f"{CODE}/auth").status_code == 401
    session = client.post(f"{CODE}/auth", headers=AUTH)
    assert session.status_code == 204
    cookie = session.headers["set-cookie"]
    assert TOKEN not in cookie and all(attr in cookie.lower() for attr in ("secure", "httponly", "samesite=strict"))
    assert client.get(f"{CODE}/auth").json() == {"required": True, "authenticated": True}
    assert client.get(artifact).json() == {"edges": []}
    assert client.get(artifact, headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.delete(f"{CODE}/auth").status_code == 204
    assert client.get(artifact).status_code == 401
    assert client.post(f"{CODE}/auth", headers=AUTH).status_code == 204
    monkeypatch.setenv("SADE_CODE_SCAN_API_TOKEN", "b" * 43)
    assert client.get(artifact).status_code == 401
    assert client.get(artifact, headers=AUTH).status_code == 401


def test_queued_scan_uses_bearer_or_same_origin_cookie_and_cookie_expires(monkeypatch):
    monkeypatch.setenv("SADE_CODE_SCAN_API_TOKEN", TOKEN)
    monkeypatch.setattr(db, "connect", lambda: nullcontext(FakeConnection()))
    monkeypatch.setattr(code_sources, "_repository_access", lambda *args: ("https://github.com/acme", ""))
    monkeypatch.setattr(code_sources.jobs, "enqueue", lambda *args, **kwargs: CODE_JOB)
    client = TestClient(app, base_url="https://sade.test:8444")
    scan_url = f"{CODE}/{uuid4()}/scans"
    body = {"repo": "acme/app", "branch": "main"}
    success = client.post(scan_url, json=body, headers=AUTH)
    assert success.status_code == 202
    assert success.json()["job_id"] == str(CODE_JOB)
    assert success.headers["cache-control"] == "no-store"
    assert client.post(f"{CODE}/auth", headers=AUTH).status_code == 204
    assert client.post(scan_url, json=body, headers={"Sec-Fetch-Site": "same-site"}).status_code == 403
    assert client.post(scan_url, json=body, headers={"Origin": "https://other.sade.test"}).status_code == 403
    assert client.post(scan_url, json=body, headers={"Origin": "https://sade.test:8444"}).status_code == 202
    expires_at = int(code_scan_auth.time.time()) + code_scan_auth.SESSION_SECONDS + 1
    monkeypatch.setattr(code_scan_auth.time, "time", lambda: expires_at)
    assert client.post(scan_url, json=body).status_code == 401


def test_only_empty_configuration_enables_local_unauthenticated_mode(monkeypatch):
    monkeypatch.setattr(db, "connect", lambda: nullcontext(FakeConnection()))
    client = TestClient(app)
    monkeypatch.delenv("SADE_CODE_SCAN_API_TOKEN", raising=False)
    assert client.get(f"{CODE}/auth").json() == {"required": False, "authenticated": True}
    assert client.get(f"{CODE}/scans/scan-1/artifacts/code_flow").status_code == 200
    monkeypatch.setenv("SADE_CODE_SCAN_API_TOKEN", "typo")
    assert client.get(f"{CODE}/scans/scan-1/artifacts/code_flow").status_code == 503
    assert client.get(f"/api/v1/jobs/{CODE_JOB}").status_code == 503


def test_workflow_scan_accepts_either_ci_artifact_type_and_preserves_legacy_scan_id(monkeypatch):
    monkeypatch.setenv("SADE_CODE_SCAN_API_TOKEN", TOKEN)
    monkeypatch.setattr(db, "connect", lambda: nullcontext(FakeConnection()))
    monkeypatch.setattr(code_sources, "_repository_access", lambda *args: ("https://github.com/acme", ""))
    enqueued = []

    def enqueue(conn, kind, payload, **options):
        enqueued.append((payload, options["dedupe_key"]))
        return CODE_JOB

    monkeypatch.setattr(code_sources.jobs, "enqueue", enqueue)
    client = TestClient(app, base_url="https://sade.test")
    source_id = uuid4()
    scan_url = f"{CODE}/{source_id}/scans"
    commit, release_key = "a" * 40, "b" * 64
    body = {"repo": "acme/app", "branch": "main", "commit": commit}
    deployment = {"deploy_id": 8, "release_key": release_key}

    for invalid in (deployment, {**deployment, "ci_id": 7, "ci_index_id": 7}, {**deployment, "ci_index_id": 0}):
        assert client.post(scan_url, json={**body, "workflow_artifacts": invalid}, headers=AUTH).status_code == 422

    legacy, indexed = ({**deployment, field: 7} for field in ("ci_id", "ci_index_id"))
    first = client.post(scan_url, json={**body, "workflow_artifacts": legacy}, headers=AUTH)
    second = client.post(scan_url, json={**body, "workflow_artifacts": indexed}, headers=AUTH)
    assert first.status_code == second.status_code == 202
    legacy_id = str(uuid5(NAMESPACE_URL, json.dumps([str(source_id), "acme/app", "main", commit, 7, 8, release_key])))
    assert first.json()["scan_id"] == legacy_id
    assert (indexed_id := second.json()["scan_id"]) != legacy_id
    assert [(payload["workflow_artifacts"], key) for payload, key in enqueued] == [
        (legacy, f"code_scan:{legacy_id}"), (indexed, f"code_scan:{indexed_id}")]
    unpinned = client.post(scan_url, json={"repo": "acme/app", "branch": "main", "workflow_artifacts": indexed}, headers=AUTH)
    assert unpinned.status_code == 422
