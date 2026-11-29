"""Run against a disposable ClickHouse test service with SADE_TEST_CLICKHOUSE_URL set."""

import os
from uuid import uuid4

import pytest

from sade_backend.services import log_daily
from sade_common import clickhouse
from sade_common.settings import Settings


@pytest.mark.skipif(not os.getenv("SADE_TEST_CLICKHOUSE_URL"), reason="no disposable ClickHouse test service")
def test_replay_and_raw_deletion_leave_daily_counts():
    base = Settings(database_url="postgresql://unused",
                    clickhouse_url=os.environ["SADE_TEST_CLICKHOUSE_URL"],
                    clickhouse_db="default",
                    clickhouse_user=os.getenv("SADE_TEST_CLICKHOUSE_USER", "default"),
                    clickhouse_password=os.getenv("SADE_TEST_CLICKHOUSE_PASSWORD", ""))
    database = "sade_daily_test_" + uuid4().hex[:12]
    clickhouse.execute(f"CREATE DATABASE {database}", cfg=base)
    cfg = Settings(**{**vars(base), "clickhouse_db": database})
    try:
        clickhouse.execute("""CREATE TABLE logs (
          `@timestamp` DateTime64(3, 'UTC'), `service.name` String, `host.name` String DEFAULT '',
          `http.request.method` String, `url.path` String, `http.request.id` String DEFAULT '',
          `trace.id` String DEFAULT '', `span.id` String DEFAULT '',
          `network.direction` String DEFAULT '',
          `http.response.status_code` UInt16, `client.ip` String DEFAULT '',
          `network.forwarded_ip` String DEFAULT '', content_hash String DEFAULT '',
          event_id UUID DEFAULT generateUUIDv4()
        ) ENGINE = ReplacingMergeTree ORDER BY (`service.name`, `@timestamp`, content_hash)""", cfg=cfg)
        log_daily.ensure(cfg)
        row = "('2026-11-10 10:00:00', 'orders', 'GET', '/orders/123', 'req-1', 200, '203.0.113.1', 'line-1')"
        insert = ("INSERT INTO logs (`@timestamp`, `service.name`, `http.request.method`, `url.path`, "
                  "`http.request.id`, `http.response.status_code`, `client.ip`, content_hash) VALUES " + row)
        clickhouse.execute(insert, cfg=cfg)
        clickhouse.execute(insert, cfg=cfg)  # same export replayed
        daily = clickhouse.query("SELECT calls, status_counts, distinct_source_ips FROM log_api_daily", cfg=cfg)[0]
        assert int(daily["calls"]) == 1
        assert int(daily["status_counts"]["200"]) == 1
        assert int(daily["distinct_source_ips"]) == 1
        # One user request can contain two distinct calls to the same API.
        span_rows = ("INSERT INTO logs (`@timestamp`, `service.name`, `http.request.method`, `url.path`, "
                     "`http.request.id`, `trace.id`, `span.id`, `network.direction`, "
                     "`http.response.status_code`, content_hash) VALUES "
                     "('2026-11-10 10:00:01', 'media', 'GET', '/medias/7', 'shared-req', 'trace-1', 'span-1', 'ingress', 200, 'span-line-1'), "
                     "('2026-11-10 10:00:02', 'media', 'GET', '/medias/12', 'shared-req', 'trace-1', 'span-2', 'ingress', 200, 'span-line-2'), "
                     "('2026-11-10 10:00:03', 'product', 'GET', '/medias/7', 'shared-req', 'trace-1', 'span-3', 'egress', 200, 'outbound-line')")
        clickhouse.execute(span_rows, cfg=cfg)
        media = clickhouse.query("SELECT calls FROM log_api_daily WHERE service = 'media'", cfg=cfg)
        assert len(media) == 1 and int(media[0]["calls"]) == 2
        assert int(clickhouse.query("SELECT count() AS n FROM log_api_daily WHERE service = 'product'", cfg=cfg)[0]["n"]) == 0
        clickhouse.execute(insert.replace("/orders/123", "/users/alice@example.test")
                           .replace("req-1", "req-2").replace("line-1", "line-2"), cfg=cfg)
        paths = {row["path_template"] for row in clickhouse.query("SELECT path_template FROM log_api_daily", cfg=cfg)}
        assert paths == {"/orders/{id}", "/users/{id}", "/medias/{id}"}
        clickhouse.execute("ALTER TABLE logs DELETE WHERE `service.name` = 'orders' SETTINGS mutations_sync = 2", cfg=cfg)
        assert int(clickhouse.query("SELECT count() AS n FROM logs FINAL WHERE `service.name` = 'orders'", cfg=cfg)[0]["n"]) == 0
        assert {int(row["calls"]) for row in clickhouse.query("SELECT calls FROM log_api_daily", cfg=cfg)} == {1, 2}
        assert log_daily.period_counts(
            {"from": "2026-11-10T00:00:00Z", "to": "2026-11-11T00:00:00Z"}, {"media"}, cfg=cfg,
        ) == {"media:GET:/medias/{}": {
            "day": {"2026-11-10": 2}, "week": {"2026-W46": 2}, "month": {"2026-11": 2},
        }}
    finally:
        clickhouse.execute(f"DROP DATABASE {database} SYNC", cfg=base)
