-- The source logs have a 30-day TTL. Aggregate states stay 400 days by default.
-- Backend startup also creates these objects on existing ClickHouse volumes and applies the configured TTL.
CREATE TABLE IF NOT EXISTS sade.log_api_daily_states (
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
TTL day + INTERVAL 400 DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS sade.log_api_daily_mv TO sade.log_api_daily_states AS
SELECT
  toDate(`@timestamp`) AS day,
  if(`service.name` != '', `service.name`, `host.name`) AS service,
  `http.request.method` AS method,
  arrayStringConcat(arrayMap(segment -> if(
    match(segment, '^[0-9]+$') OR
    match(segment, '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') OR
    match(segment, '^[0-9a-fA-F]{16,}$') OR
    (length(segment) >= 24 AND match(segment, '^[A-Za-z0-9_-]+$') AND match(segment, '[0-9]')) OR
    match(segment, '^[^/@ ]+@[^/@ ]+[.][A-Za-z]{2,}$') OR
    positionCaseInsensitive(segment, '%40') > 0 OR
    (length(segment) >= 6 AND match(segment, '^[0-9][0-9._:-]*[0-9]$')),
    '{id}', segment), splitByChar('/', `url.path`)), '/') AS path_template,
  `http.response.status_code` AS status_code,
  uniqExactState(sipHash64(if(`span.id` != '', concat('span:', `trace.id`, ':', `span.id`),
    if(content_hash != '', concat('hash:', content_hash), concat('event:', toString(event_id)))))) AS call_ids,
  uniqExactStateIf(sipHash64(if(`network.forwarded_ip` != '', `network.forwarded_ip`, `client.ip`)),
    isIPv4String(if(`network.forwarded_ip` != '', `network.forwarded_ip`, `client.ip`)) OR
    isIPv6String(if(`network.forwarded_ip` != '', `network.forwarded_ip`, `client.ip`))) AS source_ips
FROM sade.logs
WHERE service != '' AND `network.direction` != 'egress'
  AND method IN ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS')
  AND startsWith(`url.path`, '/')
GROUP BY day, service, method, path_template, status_code;

CREATE VIEW IF NOT EXISTS sade.log_api_daily AS
SELECT day, service, method, path_template,
       sum(status_calls) AS calls,
       mapFromArrays(groupArray(toString(status_code)), groupArray(status_calls)) AS status_counts,
       uniqExactMerge(all_source_ips) AS distinct_source_ips
FROM (
  SELECT day, service, method, path_template, status_code,
         uniqExactMerge(call_ids) AS status_calls,
         uniqExactMergeState(source_ips) AS all_source_ips
  FROM sade.log_api_daily_states
  GROUP BY day, service, method, path_template, status_code
)
GROUP BY day, service, method, path_template;
