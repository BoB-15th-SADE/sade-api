from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from sade_backend.dev.fake_results import insert_run


def test_status_shows_analysis_from_input_preparation_through_mapping(client, conn):
    job = conn.execute("""INSERT INTO ops.jobs(kind, created_by)
        VALUES ('sensitive_classify', 'issue27-test') RETURNING id""").fetchone()[0]
    try:
        assert client.get("/api/v1/status").json()["analysis"] == {"state": "queued", "started_at": None}
        started = datetime.now(timezone.utc)
        conn.execute("""UPDATE ops.jobs SET kind='mapping', status='running', started_at=%s,
            lease_until=now() + interval '5 minutes' WHERE id=%s""", (started, job))
        activity = client.get("/api/v1/status").json()["analysis"]
        assert activity["state"] == "running"
        assert datetime.fromisoformat(activity["started_at"]) == started

        conn.execute("UPDATE ops.jobs SET lease_until=now() - interval '1 second' WHERE id=%s", (job,))
        assert client.get("/api/v1/status").json()["analysis"] == {"state": "queued", "started_at": None}
        conn.execute("UPDATE ops.jobs SET status='failed', finished_at=now(), error='Error: mapping failed' WHERE id=%s", (job,))
        status = client.get("/api/v1/status").json()
        assert status["analysis"] is None
        assert status["analysis_failure"]["reason"] == "unknown"
    finally:
        conn.execute("DELETE FROM ops.jobs WHERE id=%s", (job,))


def test_retry_queues_once_for_stale_inputs_after_preparation(client, conn):
    run_id = "issue27-retry"
    previous = conn.execute("SELECT run_id FROM result.run WHERE is_latest").fetchone()
    version = conn.execute("SELECT max(version) FROM ops.settings").fetchone()[0]
    existing_jobs = [row[0] for row in conn.execute("SELECT id FROM ops.jobs WHERE kind='mapping'")]
    with conn.transaction():
        insert_run(conn, run_id, [], [], latest=True, settings_version=version)
    try:
        retry = "/api/v1/analysis/retry"
        assert client.post(retry).status_code == 204
        assert client.get("/api/v1/status").json()["analysis"] is None
        conn.execute("UPDATE result.run SET settings_version='0' WHERE run_id=%s", (run_id,))
        pending = conn.execute("""INSERT INTO ops.jobs(kind, created_by)
            VALUES ('spec_convert', 'issue27-test') RETURNING id""").fetchone()[0]
        assert client.get("/api/v1/status").json()["results_stale"] is True
        assert client.post(retry).status_code == 204
        assert conn.execute("SELECT count(*) FROM ops.jobs WHERE kind='mapping' AND id <> ALL(%s::uuid[])", (existing_jobs,)).fetchone()[0] == 0
        conn.execute("DELETE FROM ops.jobs WHERE id=%s", (pending,))

        with ThreadPoolExecutor(max_workers=2) as pool:
            assert list(pool.map(lambda _: client.post(retry).status_code, range(2))) == [204, 204]
        rows = conn.execute("""SELECT status, dedupe_key FROM ops.jobs
            WHERE kind='mapping' AND id <> ALL(%s::uuid[])""", (existing_jobs,)).fetchall()
        assert rows == [("queued", "mapping:main")]
    finally:
        conn.execute("DELETE FROM ops.jobs WHERE created_by='issue27-test' OR (kind='mapping' AND id <> ALL(%s::uuid[]))", (existing_jobs,))
        with conn.transaction():
            conn.execute("DELETE FROM result.run WHERE run_id=%s", (run_id,))
            if previous:
                conn.execute("UPDATE result.run SET is_latest=true WHERE run_id=%s", previous)
