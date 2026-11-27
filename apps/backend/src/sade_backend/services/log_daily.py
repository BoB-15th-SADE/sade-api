"""Long-lived, deduplicated daily API usage independent of the raw-log TTL."""

import json
import re
from datetime import UTC, date, datetime, time, timedelta

from sade_common import clickhouse
from sade_common.paths import make_path_key

TABLE = """CREATE TABLE IF NOT EXISTS log_api_daily_states (
  day Date,
  service LowCardinality(String),
  method LowCardinality(String),
  path_template String,
  status_code UInt16,
  call_ids AggregateFunction(uniqExact, UInt64),
  source_ips AggregateFunction(uniqExact, UInt64)
) ENGINE = AggregatingMergeTree
PARTITION BY toYYYYMM(day)
ORDER BY (day, service, method, path_template, status_code)
TTL day + INTERVAL 400 DAY"""

# A materialized view sees inserted blocks before ReplacingMergeTree deduplicates them. Aggregate states merge
# unique span identities (or line hashes where no span exists), so a replay does not inflate daily counts.
PATH_TEMPLATE = """arrayStringConcat(arrayMap(segment -> if(
  match(segment, '^[0-9]+$') OR
  match(segment, '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') OR
  match(segment, '^[0-9a-fA-F]{16,}$') OR
  (length(segment) >= 24 AND match(segment, '^[A-Za-z0-9_-]+$') AND match(segment, '[0-9]')) OR
  match(segment, '^[^/@ ]+@[^/@ ]+[.][A-Za-z]{2,}$') OR
  positionCaseInsensitive(segment, '%40') > 0 OR
  (length(segment) >= 6 AND match(segment, '^[0-9][0-9._:-]*[0-9]$')),
  '{id}', segment), splitByChar('/', `url.path`)), '/')"""


def select(source: str = "logs") -> str:
    return f"""SELECT
  toDate(`@timestamp`) AS day,
  if(`service.name` != '', `service.name`, `host.name`) AS service,
  `http.request.method` AS method,
  {PATH_TEMPLATE} AS path_template,
  `http.response.status_code` AS status_code,
  uniqExactState(sipHash64(if(`span.id` != '', concat('span:', `trace.id`, ':', `span.id`),
    if(content_hash != '', concat('hash:', content_hash), concat('event:', toString(event_id)))))) AS call_ids,
  uniqExactStateIf(sipHash64(if(`network.forwarded_ip` != '', `network.forwarded_ip`, `client.ip`)),
    isIPv4String(if(`network.forwarded_ip` != '', `network.forwarded_ip`, `client.ip`)) OR
    isIPv6String(if(`network.forwarded_ip` != '', `network.forwarded_ip`, `client.ip`))) AS source_ips
FROM {source}
WHERE service != '' AND `network.direction` != 'egress'
  AND method IN ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS')
  AND startsWith(`url.path`, '/')
GROUP BY day, service, method, path_template, status_code"""


MATERIALIZED_VIEW = f"CREATE MATERIALIZED VIEW IF NOT EXISTS log_api_daily_mv TO log_api_daily_states AS {select()}"

# This view is the human-readable one-row-per-API/day table. The state table keeps distinct IPs and replay-safe
# call IDs, while this view reports total calls and counts by response status.
READABLE_VIEW = """CREATE VIEW IF NOT EXISTS log_api_daily AS
SELECT day, service, method, path_template,
       sum(status_calls) AS calls,
       mapFromArrays(groupArray(toString(status_code)), groupArray(status_calls)) AS status_counts,
       uniqExactMerge(all_source_ips) AS distinct_source_ips
FROM (
  SELECT day, service, method, path_template, status_code,
         uniqExactMerge(call_ids) AS status_calls,
         uniqExactMergeState(source_ips) AS all_source_ips
  FROM log_api_daily_states
  GROUP BY day, service, method, path_template, status_code
)
GROUP BY day, service, method, path_template"""

BACKFILL_MARKER = "CREATE TABLE IF NOT EXISTS log_api_daily_backfill_done (version UInt8) ENGINE = TinyLog"
TTL_DAYS = re.compile(r"(?:INTERVAL (\d+) DAY|toIntervalDay\((\d+)\))")
PERIOD_ROW_LIMIT = 100_000


def period_counts(window: dict, services: set[str], *, cfg=None) -> dict:
    """Read deduplicated daily records and aggregate them by UTC calendar month and ISO week."""
    if not services:
        return {}
    start, end = (datetime.fromisoformat(window[key]) for key in ("from", "to"))
    if start.tzinfo is None or end.tzinfo is None or start >= end:
        raise ValueError("Invalid log window")
    start, end = start.astimezone(UTC), end.astimezone(UTC)
    end_day = end.date() + timedelta(days=int(end.time() != time.min))
    rows = clickhouse.query(
        "SELECT day, service, method, path_template, calls FROM log_api_daily"
        " WHERE day >= {start:Date} AND day < {end:Date}"
        " AND has(JSONExtract({services:String}, 'Array(String)'), service)"
        " LIMIT {limit:UInt32}",
        {"start": start.date().isoformat(), "end": end_day.isoformat(),
         "services": json.dumps(sorted(services)), "limit": PERIOD_ROW_LIMIT + 1},
        timeout=3, cfg=cfg,
    )
    if len(rows) > PERIOD_ROW_LIMIT:
        raise ValueError("Daily evidence exceeds the read limit")
    counts: dict = {}
    for row in rows:
        day = date.fromisoformat(row["day"])
        week = day.isocalendar()
        calls = int(row["calls"])
        if calls < 0:
            raise ValueError("Invalid daily call count")
        path = make_path_key(row["path_template"], "observed")
        key = f"{row['service']}:{row['method']}:{path}"
        periods = counts.setdefault(key, {"day": {}, "week": {}, "month": {}})
        for period, bucket in (("day", day.isoformat()), ("week", f"{week.year}-W{week.week:02}"),
                               ("month", f"{day.year}-{day.month:02}")):
            periods[period][bucket] = periods[period].get(bucket, 0) + calls
    return counts


def ensure(cfg) -> None:
    """Create on existing volumes too; backfill once, safely repeating after an interrupted startup."""
    for sql in (TABLE, MATERIALIZED_VIEW, READABLE_VIEW, BACKFILL_MARKER):
        clickhouse.execute(sql, cfg=cfg)
    done = clickhouse.query("SELECT count() AS n FROM log_api_daily_backfill_done", cfg=cfg)[0]["n"]
    if not int(done):
        clickhouse.execute(f"INSERT INTO log_api_daily_states {select('logs FINAL')}", cfg=cfg, timeout=600)
        clickhouse.execute("INSERT INTO log_api_daily_backfill_done VALUES (1)", cfg=cfg)


def apply_retention(cfg) -> int:
    rows = clickhouse.query("SELECT engine_full FROM system.tables WHERE database = {db:String}"
                            " AND name = 'log_api_daily_states'", {"db": cfg.clickhouse_db}, cfg=cfg)
    current = TTL_DAYS.search(rows[0]["engine_full"]) if rows else None
    days = int(cfg.log_daily_retention_days)
    if not current or int(current.group(1) or current.group(2)) != days:
        clickhouse.execute(f"ALTER TABLE log_api_daily_states MODIFY TTL day + INTERVAL {days} DAY", cfg=cfg)
    return days
