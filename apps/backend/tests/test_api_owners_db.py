"""Confirmed owners are mutable while a mapping run remains immutable."""

import os
from pathlib import Path
from uuid import uuid4

import pytest

from sade_backend import api_ref
from sade_backend.dev.fake_results import api, fake_services, insert_run

pytestmark = pytest.mark.skipif(not os.environ.get("SADE_TEST_DATABASE_URL"), reason="SADE_TEST_DATABASE_URL is not set")


def test_owner_change_conflict_and_restore_codeowners(client, conn):
    run_id = f"owners-{uuid4().hex[:8]}"
    item = api("order-service", "GET", "/owner-test", status="not_in_spec", sources="code")
    item["sade.code"]["owner_candidates"] = [
        {"handle": "@team/code", "source_file": ".github/CODEOWNERS", "pattern": "*", "line": 1}]
    key = item["sade.api_key"]
    ref = api_ref.encode(key)
    previous = conn.execute("SELECT run_id FROM result.run WHERE is_latest").fetchone()
    try:
        with conn.transaction():
            insert_run(conn, run_id, [item], fake_services(), latest=True)
            conn.execute("INSERT INTO ops.api_owners (api_key,owners,source) VALUES (%s,%s,'codeowners')",
                         (key, ["@team/code"]))

        url = f"/api/v1/apis/{ref}"
        assert client.get(url).json()["owner_assignment"]["owners"] == ["@team/code"]
        body = {"run_id": run_id, "base_version": 1, "mode": "manual", "owners": ["@person"]}
        changed = client.put(url + "/owners", json=body)
        assert changed.status_code == 200 and changed.json()["source"] == "manual"
        assert client.get(url).json()["owner_assignment"]["owners"] == ["@person"]
        assert client.put(url + "/owners", json=body).status_code == 409
        assert client.put(url + "/owners", json={**body, "run_id": "old", "base_version": 2}).status_code == 409
        assert client.put(url + "/owners", json={**body, "base_version": 2, "owners": ["bad handle"]}).status_code == 422

        restored = client.put(url + "/owners", json={"run_id": run_id, "base_version": 2,
                                                      "mode": "codeowners", "owners": []})
        assert restored.status_code == 200
        assert restored.json()["owners"] == ["@team/code"]
        assert restored.json()["source"] == "codeowners"
    finally:
        with conn.transaction():
            conn.execute("DELETE FROM ops.api_owners WHERE api_key=%s", (key,))
            conn.execute("DELETE FROM result.run WHERE run_id=%s", (run_id,))
            if previous:
                conn.execute("UPDATE result.run SET is_latest=true WHERE run_id=%s", (previous[0],))


def test_restore_uses_last_api_editor_when_codeowners_is_empty(client, conn):
    run_id = f"owners-{uuid4().hex[:8]}"
    item = api("order-service", "GET", "/owner-last-editor", status="not_in_spec", sources="code")
    item["sade.code"]["owner_candidates"] = []
    item["sade.code"]["last_change"] = {
        "author_login": "bob", "commit": "b" * 40, "at": "2024-11-10T00:00:00Z"}
    key = item["sade.api_key"]
    ref = api_ref.encode(key)
    previous = conn.execute("SELECT run_id FROM result.run WHERE is_latest").fetchone()
    try:
        with conn.transaction():
            insert_run(conn, run_id, [item], fake_services(), latest=True)
            conn.execute("INSERT INTO ops.api_owners (api_key,owners,source) VALUES (%s,%s,'manual')",
                         (key, ["@person"]))
        response = client.put(f"/api/v1/apis/{ref}/owners", json={
            "run_id": run_id, "base_version": 1, "mode": "automatic", "owners": []})
        assert response.status_code == 200
        assert response.json()["owners"] == ["@bob"]
        assert response.json()["source"] == "last_editor"
    finally:
        with conn.transaction():
            conn.execute("DELETE FROM ops.api_owners WHERE api_key=%s", (key,))
            conn.execute("DELETE FROM result.run WHERE run_id=%s", (run_id,))
            if previous:
                conn.execute("UPDATE result.run SET is_latest=true WHERE run_id=%s", (previous[0],))


def test_migration_backfills_existing_empty_codeowners_assignment(conn):
    run_id = f"owners-{uuid4().hex[:8]}"
    item = api("order-service", "GET", "/owner-backfill", status="not_in_spec", sources="code")
    item["sade.code"]["owner_candidates"] = []
    item["sade.code"]["last_change"] = {
        "author_login": "bob", "commit": "b" * 40, "at": "2024-11-10T00:00:00Z"}
    key = item["sade.api_key"]
    previous = conn.execute("SELECT run_id FROM result.run WHERE is_latest").fetchone()
    migration = Path(__file__).resolve().parents[3] / "db/postgres/migrations/202611301000_api_owner_last_editor.sql"
    try:
        with conn.transaction():
            insert_run(conn, run_id, [item], fake_services(), latest=True)
            conn.execute("INSERT INTO ops.api_owners (api_key,owners,source) VALUES (%s,'{}','codeowners')", (key,))
            conn.execute(migration.read_text(encoding="utf-8"))
        assert conn.execute("SELECT owners,source FROM ops.api_owners WHERE api_key=%s", (key,)).fetchone() == (
            ["@bob"], "last_editor")
    finally:
        with conn.transaction():
            conn.execute("DELETE FROM ops.api_owners WHERE api_key=%s", (key,))
            conn.execute("DELETE FROM result.run WHERE run_id=%s", (run_id,))
            if previous:
                conn.execute("UPDATE result.run SET is_latest=true WHERE run_id=%s", (previous[0],))
