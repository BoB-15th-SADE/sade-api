"""Directory discovery registers each selected OpenAPI under its edited service name."""

import json

from sade_backend import code_sources


DIRECTORY = "https://specs.example.com/spec/"


def test_directory_preview_and_import_preserve_original_titles(client, conn, monkeypatch):
    files = {
        "cart.json": json.dumps({"openapi": "3.1.0", "info": {"title": "Cart API", "version": "1"},
                                  "paths": {}}).encode(),
        "customer.json": json.dumps({"openapi": "3.1.0", "info": {"title": "Customer API", "version": "1"},
                                      "paths": {}}).encode(),
    }
    monkeypatch.setattr(code_sources, "discover_spec_directory", lambda url: sorted(files))
    monkeypatch.setattr(code_sources, "fetch_directory_spec", lambda url, name: files[name])
    before_jobs = {row[0] for row in conn.execute("SELECT id FROM ops.jobs")}
    rows = []
    try:
        preview = client.post("/api/v1/specs/directories/preview", json={"url": DIRECTORY})
        assert preview.status_code == 200, preview.text
        assert preview.json() == {"items": [
            {"filename": "cart.json", "service": "cart"},
            {"filename": "customer.json", "service": "customer"},
        ]}
        request = {"url": DIRECTORY, "items": [
            {"filename": "cart.json", "service": "basket"},
            {"filename": "customer.json", "service": "customer"},
        ]}
        imported = client.post("/api/v1/specs/directories", json=request)
        assert imported.status_code == 202, imported.text
        items = imported.json()["items"]
        assert [(item["filename"], item["service"], item["status"]) for item in items] == [
            ("cart.json", "basket", "queued"), ("customer.json", "customer", "queued")]
        rows = [item["spec_id"] for item in items]
        registered = {item["service"]: item for item in client.get("/api/v1/specs").json()["items"]}
        assert registered["basket"]["original_filename"] == "cart.json"
        assert registered["customer"]["original_filename"] == "customer.json"
        assert conn.execute("SELECT service,payload->'info'->>'title',original_bytes "
                            "FROM staging.openapi_spec WHERE id=%s", (rows[0],)).fetchone() == (
                                "basket", "Cart API", files["cart.json"])
        assert client.get(f"/api/v1/specs/{rows[0]}").content == files["cart.json"]
        assert conn.execute("SELECT count(*) FROM ops.jobs WHERE kind='spec_convert' AND id=ANY(%s)",
                            ([item["job_id"] for item in items],)).fetchone()[0] == 2

        again = client.post("/api/v1/specs/directories", json=request)
        assert again.status_code == 202
        assert [item["status"] for item in again.json()["items"]] == ["skipped", "skipped"]
        assert client.post("/api/v1/specs/directories", json={"url": DIRECTORY, "items": [
            {"filename": "cart.json", "service": "same"},
            {"filename": "customer.json", "service": "same"}]}).status_code == 422
        assert client.post("/api/v1/specs/directories", json={"url": DIRECTORY, "items": [
            {"filename": "secret.json", "service": "secret"}]}).status_code == 422
    finally:
        if rows:
            conn.execute("DELETE FROM staging.openapi_spec WHERE id=ANY(%s)", (rows,))
        new_jobs = [row[0] for row in conn.execute("SELECT id FROM ops.jobs") if row[0] not in before_jobs]
        conn.execute("DELETE FROM ops.jobs WHERE id=ANY(%s)", (new_jobs,))


def test_invalid_file_does_not_prevent_other_directory_imports(client, conn, monkeypatch):
    valid = b'{"openapi":"3.1.0","info":{"title":"Cart API","version":"1"},"paths":{}}'
    files = {"broken.json": b"not json", "cart.json": valid}
    monkeypatch.setattr(code_sources, "discover_spec_directory", lambda url: sorted(files))
    monkeypatch.setattr(code_sources, "fetch_directory_spec", lambda url, name: files[name])
    before_jobs = {row[0] for row in conn.execute("SELECT id FROM ops.jobs")}
    request = {"url": DIRECTORY, "items": [
        {"filename": "broken.json", "service": "broken"},
        {"filename": "cart.json", "service": "cart"},
    ]}
    try:
        response = client.post("/api/v1/specs/directories", json=request)
        assert response.status_code == 202
        failed, queued = response.json()["items"]
        assert failed["status"] == "failed"
        assert failed["error"] == "Invalid UTF-8 OpenAPI JSON"
        assert queued["status"] == "queued"
        assert conn.execute("SELECT original_bytes FROM staging.openapi_spec WHERE id=%s",
                            (queued["spec_id"],)).fetchone()[0] == valid
    finally:
        if 'queued' in locals():
            conn.execute("DELETE FROM staging.openapi_spec WHERE id=%s", (queued["spec_id"],))
        new_jobs = [row[0] for row in conn.execute("SELECT id FROM ops.jobs") if row[0] not in before_jobs]
        conn.execute("DELETE FROM ops.jobs WHERE id=ANY(%s)", (new_jobs,))


def test_url_import_uses_address_filename_in_spec_list(client, conn, monkeypatch):
    raw = b'{"openapi":"3.1.0","info":{"title":"Cart API","version":"1"},"paths":{}}'
    monkeypatch.setattr(code_sources, "fetch_spec", lambda url: raw)
    before_jobs = {row[0] for row in conn.execute("SELECT id FROM ops.jobs")}
    spec_id = None
    try:
        result = client.post("/api/v1/specs/from-url", json={
            "service": "url-import-test", "url": "https://specs.example.com/cart%20api.json"})
        assert result.status_code == 202, result.text
        spec_id = result.json()["spec_id"]
        item = next(item for item in client.get("/api/v1/specs").json()["items"]
                    if item["spec_id"] == spec_id)
        assert item["original_filename"] == "cart api.json"
        assert item["import_method"] == "url"
    finally:
        if spec_id:
            conn.execute("DELETE FROM staging.openapi_spec WHERE id=%s", (spec_id,))
        new_jobs = [row[0] for row in conn.execute("SELECT id FROM ops.jobs") if row[0] not in before_jobs]
        conn.execute("DELETE FROM ops.jobs WHERE id=ANY(%s)", (new_jobs,))
