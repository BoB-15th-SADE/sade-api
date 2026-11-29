import pytest
from psycopg.types.json import Jsonb

from sade_backend.api import logs
from sade_common import settings


def test_retention_days_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("SADE_DATABASE_URL", "postgresql://unused")
    monkeypatch.delenv("SADE_LOG_RETENTION_DAYS", raising=False)
    assert settings.load().log_retention_days == 30
    monkeypatch.setenv("SADE_LOG_RETENTION_DAYS", "14")
    assert settings.load().log_retention_days == 14
    for bad in ("0", "3651"):
        monkeypatch.setenv("SADE_LOG_RETENTION_DAYS", bad)
        with pytest.raises(RuntimeError):
            settings.load()


@pytest.mark.parametrize("engine, days", [
    ("MergeTree ORDER BY x TTL toDateTime(`@timestamp`) + toIntervalDay(30) SETTINGS index_granularity = 8192", 30),
    ("TTL toDateTime(`@timestamp`) + INTERVAL 14 DAY", 14),
])
def test_ttl_days_are_read_from_either_spelling(engine, days):
    m = logs.TTL_DAYS.search(engine)
    assert int(m.group(1) or m.group(2)) == days


def test_inputs_log_show_the_newest_finished_row(conn, client):
    conn.execute("DELETE FROM staging.log_inventory")
    assert client.get("/api/v1/inputs/log/inventory").json()["payload"] is None

    def add(job, status):
        ref = Jsonb({"window": {"from": "2026-11-08T00:00:00Z", "to": "2026-11-08T01:00:00Z"}})
        inv = conn.execute("INSERT INTO staging.log_inventory (source_ref, status, payload) VALUES (%s, %s, %s) RETURNING id",
                           (ref, status, Jsonb({"sade.job_id": job, "sade.apis": []}))).fetchone()[0]
        conn.execute("INSERT INTO staging.log_flow (source_ref, parent_id, status, payload) VALUES (%s, %s, %s, %s)",
                     (ref, inv, status, Jsonb({"sade.job_id": job, "sade.calls": []})))
        return inv

    done = add("log-20261108-001", "done")
    add("log-20261108-002", "running")
    inventory = client.get("/api/v1/inputs/log/inventory").json()
    flow = client.get("/api/v1/inputs/log/flow").json()
    assert inventory["id"] == str(done) and inventory["payload"]["sade.job_id"] == "log-20261108-001"
    assert inventory["source_ref"]["window"]["from"] == "2026-11-08T00:00:00Z"
    assert flow["payload"]["sade.job_id"] == "log-20261108-001"
    # the dev-v2 status reads the same table
    assert client.get("/api/v1/status").json()["inputs"]["log"]["connected"] is True
    conn.execute("DELETE FROM staging.log_inventory")
