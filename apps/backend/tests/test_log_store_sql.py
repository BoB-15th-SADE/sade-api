"""The upload count (api/logs.py NEW_LINES), the deletions and the freshness query on a real ClickHouse.

Skipped unless SADE_TEST_CLICKHOUSE_URL is set, e.g. against a running stack:
  SADE_TEST_CLICKHOUSE_URL=http://clickhouse:8123 CLICKHOUSE_USER=sade CLICKHOUSE_PASSWORD=... uv run pytest tests/test_log_store_sql.py
A database sade_storetest_<pid> is made from db/clickhouse/migrations and dropped afterwards. All values are made up.
"""
import dataclasses
import json
import os
import pathlib
import re
import time

import pytest

from sade_backend.api import logs
from sade_backend.services import log_store
from sade_common import clickhouse, settings

URL = os.environ.get("SADE_TEST_CLICKHOUSE_URL")
pytestmark = pytest.mark.skipif(not URL, reason="SADE_TEST_CLICKHOUSE_URL is not set")
MIGRATIONS = pathlib.Path(__file__).parents[3] / "db" / "clickhouse" / "migrations"
DB = f"sade_storetest_{os.getpid()}"


@pytest.fixture
def house():
    env = {"SADE_DATABASE_URL": "postgresql://unused@localhost/unused", "SADE_CLICKHOUSE_URL": URL, "CLICKHOUSE_DB": DB}
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    server = dataclasses.replace(settings.load(), clickhouse_db="default")
    clickhouse.execute(f"DROP DATABASE IF EXISTS {DB}", cfg=server)
    clickhouse.execute(f"CREATE DATABASE {DB}", cfg=server)
    try:
        for path in sorted(MIGRATIONS.glob("*.sql")):
            text = "\n".join(line for line in path.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("--"))
            # Include the log_api_daily views so the fixture never touches the application database.
            for statement in re.sub(r"\bsade\.(log\w*)", rf"{DB}.\1", text).split(";"):
                if statement.strip():
                    clickhouse.execute(statement)
        yield settings.load()
    finally:
        clickhouse.execute(f"DROP DATABASE IF EXISTS {DB}", cfg=server)
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _now() -> str:
    return clickhouse.query("SELECT toString(now64(3)) AS now")[0]["now"]


def _insert(rows: list[dict]) -> None:
    """As vector inserts them: ingested_at and keep_rank are the table's defaults (the storage time)."""
    clickhouse.execute("INSERT INTO logs FORMAT JSONEachRow\n" + "\n".join(json.dumps(r) for r in rows))
    time.sleep(0.01)


def _new(since: str) -> int:
    return int(clickhouse.query(logs.NEW_LINES, {"since": since})[0]["n"])


LINE = {"log.source": "csv", "service.name": "order", "url.path": "/orders", "content_hash": "h1"}


def test_large_file_counts_match_original_for_cross_source_and_repeated_rows(house):
    stamp = _now()
    old = {**LINE, "@timestamp": stamp}
    repeated = {**old, "content_hash": "new"}
    _insert([{**old, "log.source": "syslog"}])
    since = _now()
    _insert([old, repeated, repeated, {**old, "log.source": "kafka", "content_hash": "other"}])
    assert _new(since) == 1
    assert int(clickhouse.query(logs._LARGE_NEW, {"since": since})[0]["n"]) == 1
    # A background merge can fold the cross-source duplicate into its original.
    # Compare both arrived queries on the same snapshot.
    standard, large = (sql.split(" SETTINGS ")[0] for sql in (logs.ARRIVED_LINES, logs._LARGE_ARRIVED))
    counts = clickhouse.query(f"SELECT ({standard}) AS orig, ({large}) AS grouped", {"since": since})[0]
    assert counts["orig"] == counts["grouped"]


def test_a_file_with_times_sent_again_adds_nothing(house):
    timed = {**LINE, "@timestamp": "2026-11-09 01:00:00.000"}
    since = _now()
    _insert([timed])
    assert _new(since) == 1
    since = _now()
    _insert([timed])
    assert _new(since) == 0


def test_a_file_without_times_sent_again_is_stored_again_and_counted_so(house):
    """The storage time becomes @timestamp, so the same line is a new row: counted as stored, not as already stored."""
    since = _now()
    _insert([LINE])
    assert _new(since) == 1
    since = _now()
    _insert([LINE])
    assert _new(since) == 1
    assert int(clickhouse.query("SELECT count() AS n FROM logs FINAL")[0]["n"]) == 2


def test_cancelling_an_upload_deletes_only_its_csv_rows(house):
    _insert([{**LINE, "content_hash": "before", "@timestamp": "2026-11-09 00:00:00.000"}])
    since = _now()
    _insert([{**LINE, "content_hash": "mine", "@timestamp": "2026-11-09 00:00:01.000"},
             {"log.source": "kafka", "service.name": "order", "url.path": "/k", "content_hash": "k1"}])
    until = _now()
    _insert([{**LINE, "content_hash": "after", "@timestamp": "2026-11-09 00:00:02.000"}])
    params = {"since": since, "until": until}
    clickhouse.execute(log_store.DELETE.format(where=log_store.UPLOAD_WHERE), params, timeout=60)
    left = {r["content_hash"] for r in clickhouse.query("SELECT content_hash FROM logs FINAL")}
    assert left == {"before", "after", "k1"}


def test_deleting_a_source_leaves_the_others(house):
    _insert([{**LINE, "log.source": "", "content_hash": "old-csv"}, {**LINE, "content_hash": "csv"},
             {"log.source": "syslog", "host.name": "web-1", "content_hash": "s1"}])
    clickhouse.execute(log_store.DELETE.format(where=log_store.SOURCE_WHERE["csv"]), None, timeout=60)
    assert [r["content_hash"] for r in clickhouse.query("SELECT content_hash FROM logs FINAL")] == ["s1"]


def test_freshness_counts_rows_after_the_analysis_and_rows_without_a_service(house):
    _insert([{**LINE, "content_hash": "a"}])
    after = _now()
    _insert([{**LINE, "content_hash": "b"},
             {"log.source": "kafka", "url.path": "/x", "content_hash": "c"},  # no service.name, no host.name
             {"log.source": "kafka", "url.path": "/y", "network.direction": "egress", "content_hash": "d"}])
    row = clickhouse.query(log_store.FRESH_SQL, {"after": after})[0]
    assert (int(row["total"]), int(row["since"]), int(row["no_service"])) == (4, 3, 1)
