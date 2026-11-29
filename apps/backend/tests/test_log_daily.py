"""Daily rollup keeps distinct calls and IPs without changing raw-log analysis."""

import pytest

from sade_backend.services import log_daily
from sade_common import settings


def test_retention_setting_is_independent_of_raw_logs(monkeypatch):
    monkeypatch.setenv("SADE_DATABASE_URL", "postgresql://unused")
    monkeypatch.delenv("SADE_LOG_DAILY_RETENTION_DAYS", raising=False)
    assert settings.load().log_retention_days == 30
    assert settings.load().log_daily_retention_days == 400
    monkeypatch.setenv("SADE_LOG_DAILY_RETENTION_DAYS", "730")
    assert settings.load().log_daily_retention_days == 730
    assert settings.load().log_retention_days == 30
    for bad in ("0", "3651"):
        monkeypatch.setenv("SADE_LOG_DAILY_RETENTION_DAYS", bad)
        with pytest.raises(RuntimeError):
            settings.load()


def test_rollup_uses_replay_safe_ids_and_does_not_mutate_raw_logs():
    sql = log_daily.select()
    assert "uniqExactState(sipHash64" in sql and "`span.id`" in sql and "`trace.id`" in sql and "content_hash" in sql
    assert "`network.direction` != 'egress'" in sql
    assert "source_ips" in sql and "`network.forwarded_ip`" in sql
    assert "FROM logs" in sql and "ALTER TABLE logs" not in sql
    assert "{id}" in sql and "status_code" in sql
    assert "sum(status_calls) AS calls" in log_daily.READABLE_VIEW


def test_existing_volume_backfills_once_and_retries_after_interruption(monkeypatch):
    calls = []
    done = False

    def execute(sql, **_):
        nonlocal done
        calls.append(sql)
        if sql == "INSERT INTO log_api_daily_backfill_done VALUES (1)":
            done = True

    def query(sql, **_):
        assert sql == "SELECT count() AS n FROM log_api_daily_backfill_done"
        return [{"n": int(done)}]

    monkeypatch.setattr(log_daily.clickhouse, "execute", execute)
    monkeypatch.setattr(log_daily.clickhouse, "query", query)
    log_daily.ensure(object())
    assert any("INSERT INTO log_api_daily_states" in sql and "FROM logs FINAL" in sql for sql in calls)
    calls.clear()
    log_daily.ensure(object())
    assert not any(sql.startswith("INSERT") for sql in calls)


def test_daily_ttl_changes_without_touching_raw_ttl(monkeypatch):
    class Cfg:
        clickhouse_db = "sade"
        log_daily_retention_days = 730

    commands = []
    monkeypatch.setattr(log_daily.clickhouse, "query", lambda *_, **__: [{"engine_full": "TTL day + INTERVAL 400 DAY"}])
    monkeypatch.setattr(log_daily.clickhouse, "execute", lambda sql, **_: commands.append(sql))
    assert log_daily.apply_retention(Cfg) == 730
    assert commands == ["ALTER TABLE log_api_daily_states MODIFY TTL day + INTERVAL 730 DAY"]
