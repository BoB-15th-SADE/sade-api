"""Deleting stored log rows (one CSV upload, or one input's rows), the CSV upload list and whether the log analysis is
out of date (services/log_store.py, /api/logs/csv/uploads, /api/logs/stored/{source}, /status freshness).
No database or ClickHouse: both are stand-ins that record what they were asked. All values are made up."""
import datetime as dt
import urllib.error

import pytest
from fastapi.testclient import TestClient

from sade_backend.api import logs
from sade_backend.main import app
from sade_backend.services import log_store

CFG = object()


class _Result:
    def __init__(self, rows):
        self.rows = rows

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows


class _Conn:
    """PostgreSQL stand-in: answers by the start of the statement, records every statement."""

    def __init__(self, answers=None):
        self.answers = answers or {}
        self.seen: list[tuple[str, object]] = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def cursor(self, **_):
        return self

    def execute(self, sql, params=()):
        self.seen.append((sql, params))
        for start, rows in self.answers.items():
            if start in sql:
                return _Result(rows)
        return _Result([])


class _House:
    def __init__(self, counts=None, fail=False):
        self.counts = counts or {}
        self.queries: list[tuple[str, object]] = []
        self.statements: list[tuple[str, object, int]] = []
        self.fail = fail

    def query(self, sql, params=None, **_):
        if self.fail:
            raise urllib.error.URLError("down")
        self.queries.append((sql, params))
        if sql == log_store.FRESH_SQL:
            return [self.counts]
        return [{"n": 7}]

    def execute(self, sql, params=None, timeout=30, **_):
        self.statements.append((sql, params, timeout))


@pytest.fixture
def house(monkeypatch):
    h = _House()
    monkeypatch.setattr(log_store.clickhouse, "query", h.query)
    monkeypatch.setattr(log_store.clickhouse, "execute", h.execute)
    log_store.forget_cache()
    return h


def test_clickhouse_time_is_utc_with_milliseconds():
    kst = dt.timezone(dt.timedelta(hours=9))
    assert log_store.ch_time(dt.datetime(2026, 11, 9, 18, 30, 1, 234567, tzinfo=kst)) == "2026-11-09 09:30:01.234"
    assert log_store.ch_time(None) == "1970-01-01 00:00:00.000"


def test_deleting_csv_rows_includes_rows_stored_before_log_source_and_waits_for_the_mutation(house):
    conn = _Conn()
    out = log_store.delete_source(conn, "csv", CFG)
    assert out == {"source": "csv", "rows_deleted": 7}
    [(sql, params, timeout)] = house.statements
    assert sql == "ALTER TABLE logs DELETE WHERE `log.source` IN ('csv', '') SETTINGS mutations_sync = 2"
    assert params is None and timeout == log_store.DELETE_TIMEOUT
    assert any("INSERT INTO ops.log_deletion" in s and p == ("csv", 7) for s, p in conn.seen)
    assert any("UPDATE ops.log_csv_upload SET deleted_at" in s for s, _ in conn.seen)


def test_deleting_one_stream_source_touches_only_its_rows(house):
    log_store.delete_source(_Conn(), "kafka", CFG)
    assert house.statements[0][0] == "ALTER TABLE logs DELETE WHERE `log.source` = 'kafka' SETTINGS mutations_sync = 2"
    with pytest.raises(log_store.StoreError):
        log_store.delete_source(_Conn(), "everything", CFG)


def test_cancelling_an_upload_deletes_the_csv_rows_of_its_span_by_parameters(house):
    conn = _Conn({"SELECT since, until, deleted_at": [("2026-11-09 01:00:00.000", "2026-11-09 01:00:05.000", None)]})
    assert log_store.delete_upload(conn, 3, CFG) == {"upload_id": 3, "rows_deleted": 7}
    [(sql, params, _)] = house.statements
    assert "`log.source` = 'csv'" in sql and "{since:DateTime64(3)}" in sql and "{until:DateTime64(3)}" in sql
    assert params == {"since": "2026-11-09 01:00:00.000", "until": "2026-11-09 01:00:05.000"}
    assert any("INSERT INTO ops.log_deletion" in s and p == (3, 7) for s, p in conn.seen)


def test_an_upload_is_cancelled_once(house):
    done = _Conn({"SELECT since, until, deleted_at": [("a", "b", dt.datetime.now(dt.timezone.utc))]})
    with pytest.raises(log_store.StoreError, match="already"):
        log_store.delete_upload(done, 3, CFG)
    with pytest.raises(log_store.StoreError, match="No such"):
        log_store.delete_upload(_Conn(), 4, CFG)
    assert house.statements == []


def _fresh(last, deletions, counts, house):
    house.counts = counts
    answers = {"to_regclass": [(True,)], "FROM staging.log_inventory": [(last,)] if last else [],
               "FROM ops.log_deletion": [deletions]}
    return log_store.freshness(_Conn(answers), CFG)


def test_rows_after_the_analysis_make_it_out_of_date(house):
    last = dt.datetime(2026, 11, 9, 1, 0, tzinfo=dt.timezone.utc)
    out = _fresh(last, (0, 0), {"total": 30, "since": 12, "no_service": 3}, house)
    assert out == {"last_analysis_at": last.isoformat(), "rows_since_analysis": 12, "deletions_since_analysis": 0,
                   "rows_deleted_since_analysis": 0, "unknown_service_rows": 3, "stored_rows": 30, "out_of_date": True}
    assert house.queries[-1][1] == {"after": "2026-11-09 01:00:00.000"}


def test_a_deletion_after_the_analysis_makes_it_out_of_date(house):
    last = dt.datetime(2026, 11, 9, 1, 0, tzinfo=dt.timezone.utc)
    out = _fresh(last, (1, 40), {"total": 9, "since": 0, "no_service": 0}, house)
    assert out["out_of_date"] and out["rows_deleted_since_analysis"] == 40


def test_deleting_the_last_row_marks_the_previous_analysis_out_of_date(house):
    last = dt.datetime(2026, 11, 9, 1, 0, tzinfo=dt.timezone.utc)
    out = _fresh(last, (1, 40), {"total": 0, "since": 0, "no_service": 0}, house)
    assert out["out_of_date"] is True and out["stored_rows"] == 0


def test_before_the_first_analysis_only_stored_rows_count(house):
    assert _fresh(None, (2, 9), {"total": 0, "since": 0, "no_service": 0}, house)["out_of_date"] is False
    log_store.forget_cache()
    out = _fresh(None, (0, 0), {"total": 5, "since": 5, "no_service": 0}, house)
    assert out["out_of_date"] is True and house.queries[-1][1] == {"after": "1970-01-01 00:00:00.000"}


def test_clickhouse_down_leaves_the_counts_unknown(monkeypatch):
    down = _House(fail=True)
    monkeypatch.setattr(log_store.clickhouse, "query", down.query)
    log_store.forget_cache()
    out = log_store.freshness(_Conn({"to_regclass": [(True,)]}), CFG)
    assert out["rows_since_analysis"] is None and out["unknown_service_rows"] is None and out["out_of_date"] is False


# ── routes ──

@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("SADE_DATABASE_URL", "postgresql://unused@127.0.0.1:1/unused_test")
    conn = _Conn({"FROM ops.log_csv_upload ORDER BY": [
        (5, "gw.csv", 10, 8, False, dt.datetime(2026, 11, 9, tzinfo=dt.timezone.utc), None, None, 1, 1, 0, 0, "s5", "u5"),
        (4, "old.csv", 3, 3, True, dt.datetime(2026, 11, 8, tzinfo=dt.timezone.utc), None, None, None, None, None, None, "s4", "u4")],
        "FROM ops.log_csv_upload WHERE deleted_at IS NULL": [(2, 11)]})
    monkeypatch.setattr(logs.db, "connect", lambda *a, **k: conn)
    c = TestClient(app)
    c.conn = conn
    return c


def test_stored_rows_are_deleted_only_with_the_source_repeated(client, monkeypatch):
    calls = []
    monkeypatch.setattr(log_store, "delete_source", lambda conn, source, cfg: calls.append(source) or {"source": source, "rows_deleted": 2})
    assert client.delete("/api/logs/stored/kafka").status_code == 400
    assert client.delete("/api/logs/stored/kafka?confirm=syslog").status_code == 400
    assert client.delete("/api/logs/stored/all?confirm=all").status_code == 404
    res = client.delete("/api/logs/stored/kafka?confirm=kafka")
    assert res.status_code == 200 and res.json() == {"source": "kafka", "rows_deleted": 2} and calls == ["kafka"]
    assert any(sql.strip() == f"NOTIFY {logs.NOTIFY_CHANNEL}" for sql, _ in client.conn.seen)


def test_clickhouse_down_deletes_nothing_and_says_so(client, monkeypatch):
    def down(*_a, **_k):
        raise urllib.error.URLError("down")
    monkeypatch.setattr(log_store, "delete_source", down)
    res = client.delete("/api/logs/stored/syslog?confirm=syslog")
    assert res.status_code == 502 and "nothing was deleted" in res.json()["error"]


def test_upload_list_and_cancel(client, monkeypatch):
    monkeypatch.setattr(log_store.clickhouse, "query", lambda sql, params, **_k: [{"name": "gw", "rows": "8"}]
                        if params == {"since": "s5", "until": "u5"} else [])
    res = client.get("/api/logs/csv/uploads").json()
    assert res["uploads"][0] == {"id": 5, "file_name": "gw.csv", "rows_in_file": 10, "rows_stored": 8, "time_mapped": False,
                                 "created_at": "2026-11-09T00:00:00+00:00", "deleted_at": None, "deleted_rows": None,
                                 "rows_already_sent": 1, "rows_empty": 1, "older_than_retention": 0, "rows_unconfirmed": 0,
                                 "services": [{"name": "gw", "rows": 8}]}
    # an upload stored before the counts were kept: unknown, not 0
    assert res["uploads"][1]["rows_already_sent"] is None and res["uploads"][1]["rows_empty"] is None
    assert res["summary"] == {"files": 2, "rows_stored": 11}

    def cancel(conn, upload_id, cfg):
        if upload_id == 9:
            raise log_store.StoreError("No such upload.")
        if upload_id == 6:
            raise log_store.StoreError("This upload was already cancelled.")
        return {"upload_id": upload_id, "rows_deleted": 8}
    monkeypatch.setattr(log_store, "delete_upload", cancel)
    assert client.delete("/api/logs/csv/uploads/5").json() == {"upload_id": 5, "rows_deleted": 8}
    assert any(sql.strip() == f"NOTIFY {logs.NOTIFY_CHANNEL}" for sql, _ in client.conn.seen)
    assert client.delete("/api/logs/csv/uploads/9").status_code == 404
    assert client.delete("/api/logs/csv/uploads/6").status_code == 409
