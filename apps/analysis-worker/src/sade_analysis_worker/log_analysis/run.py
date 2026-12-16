"""One analysis run: aggregate every masked log in ClickHouse and store both documents in PostgreSQL."""
import logging
import os

from psycopg.types.json import Jsonb

from sade_common import clickhouse, log_services
from sade_analysis_worker.log_analysis import access_observations, aggregate, incremental, priority_evidence

log = logging.getLogger("sade_analysis_worker.log_analysis")
KEEP = 10
# Every analysis query reads all stored logs (FINAL, joins): the 30 s default of clickhouse.query is too short for
# millions of rows, so they get the helper INSERTs' 600 s.
TIMEOUT = int(os.getenv("SADE_LOG_ANALYSIS_TIMEOUT", "600"))


def query(sql: str, params: dict | None = None) -> list[dict]:
    return clickhouse.query(sql, params, timeout=TIMEOUT)

# Rows are stored as they were logged, whatever CSV, syslog or Kafka they came from.
# One request can be logged up to three times: by the service itself, by a gateway in front of it
# (service.type = gateway, destination.address = upstream) and by a caller (network.direction = egress,
# destination.address = callee). Every row is first read as "which service's API did this row see":
#   own log      → service.name (host.name when the service column is empty)
#   gateway log  → the upstream in destination.address when service.type says gateway (or service.type is empty and
#                  the destination is another service that writes logs), or the service behind it that logged the
#                  same span (FRONTS)
#   outbound log → the callee in destination.address (database calls are not HTTP APIs)
# The same request is then counted once, request by request (INVENTORY `mode`):
#   own log rows always count;
#   a gateway or caller row is dropped when a closer log of the same service has that request: the same
#   http.request.id, the same trace.id, or a closer row whose parent.id is this row's span.id. A row with no match
#   counts (e.g. the server that writes no log of its own), so nothing is lost by preferring one kind of log;
#   only when the closer log carries no IDs at all, or the row itself has none, the request cannot be matched and
#   aggregate.choose_rows falls back to a guess by service ("guess").
# Within one kind of log, rows with the same http.request.id are one request. A log line stored twice through the same
# input (the same CSV again, a Kafka message read again) is one row: sade.logs is a ReplacingMergeTree on
# content_hash, read with FINAL (db/clickhouse/migrations/202611091200_logs_dedupe.sql). content_hash holds the whole
# original line (sade.line) since 11-09, so a Kafka message and its CSV export are two rows: send one period through
# one input only. A gateway path prefix seen on matched requests (/api/orders/1 at the gateway,
# /orders/1 in the service's log) is removed from the gateway's other rows (aggregate.gateway_prefixes).
DB_PORTS = ", ".join(str(p) for p in sorted(aggregate.DB_PORTS))
GATEWAY_TYPES = ", ".join(f"'{t}'" for t in aggregate.GATEWAY_TYPES)


def _svc(alias: str = "") -> str:
    """Name from the log, then a saved rule, then host.name; strip a pod suffix (shared with the backend)."""
    return log_services.service_expr(alias)


def _dest(alias: str = "") -> str:
    """destination.address as a host: no scheme, user, port or path (normalize does the same on the way in since
    11-09; older rows still have them), and a Kubernetes service name without its namespace and cluster domain
    (orders.default.svc.cluster.local → orders)."""
    p = f"{alias}." if alias else ""
    raw = f"replaceRegexpOne(replaceRegexpOne({p}`destination.address`, '^[A-Za-z][A-Za-z0-9+.-]*://', ''), '^[^/@]*@', '')"
    host = f"if(countSubstrings({raw}, ':') > 1, {raw}, replaceRegexpOne({raw}, '[:/].*$', ''))"
    return f"replaceRegexpOne({host}, '[.][a-z0-9-]+[.]svc([.]cluster[.]local)?[.]?$', '')"


SVC, SVC_L, DEST, DEST_L = _svc(), _svc("l"), _dest(), _dest("l")
# Services that write logs, and those whose own logs say they are a database (service.type postgresql, redis, ...).
KNOWN = f"SELECT DISTINCT {SVC} FROM logs FINAL WHERE {SVC} != ''"
DB_SERVICES = f"SELECT DISTINCT {SVC} FROM logs FINAL WHERE match(lower(`service.type`), '{aggregate.DB_NAME_RE}')"
# A proxy in front of a service that logged the same request with the same span (Envoy/Istio, B3 shared spans):
# received-request rows of two or more services share (trace.id, span.id). The service that handled the request
# (f_back) is, in order:
#   1. the only one of them that made calls below that span (rows whose parent.id is the span);
#   2. else the only one that was seen behind another of them in step 1 elsewhere (a request it answered alone);
#   3. else the only one that is not a gateway (service.type gateway, proxy, ... or a gateway word in its name).
# The others only passed it on (f_front). Without this, every proxy row is a second "first request", a parent of the
# service's calls and the owner of the service's API under its own name. Undecided groups are left as they are.
GATEWAY_NAME_RE = "(^|[^a-z])(gateway|gw|ingress|proxy|envoy|nginx|haproxy|traefik|kong|apisix|lb)([^a-z]|$)"
_SHARED = f"""(
  SELECT s.f_trace AS f_trace, s.f_span AS f_span, s.svcs AS svcs, arrayIntersect(s.svcs, c.kids) AS handlers
  FROM (SELECT `trace.id` AS f_trace, `span.id` AS f_span, groupUniqArray({SVC}) AS svcs FROM logs FINAL
        WHERE `network.direction` != 'egress' AND `trace.id` != '' AND `span.id` != '' AND {SVC} != ''
        GROUP BY f_trace, f_span HAVING length(svcs) > 1) AS s
  LEFT JOIN (SELECT `trace.id` AS c_trace, `parent.id` AS c_parent, groupUniqArray({SVC}) AS kids FROM logs FINAL
        WHERE `trace.id` != '' AND `parent.id` != '' AND {SVC} != '' GROUP BY c_trace, c_parent) AS c
  ON s.f_trace = c.c_trace AND s.f_span = c.c_parent)"""
FRONTS_QUERY = f"""
WITH (SELECT groupUniqArray((f, handlers[1])) FROM {_SHARED} ARRAY JOIN arrayFilter(x -> x != handlers[1], svcs) AS f
      WHERE length(handlers) = 1) AS learned,
     (SELECT groupUniqArray({SVC}) FROM logs FINAL WHERE lower(`service.type`) IN ({GATEWAY_TYPES})
        OR match(lower({SVC}), '{GATEWAY_NAME_RE}')) AS gateways
SELECT f_trace, f_span, f_front, back AS f_back FROM (
  SELECT f_trace, f_span, svcs,
         arrayFilter(y -> arrayExists(x -> x != y AND has(learned, (x, y)), svcs), svcs) AS seen_behind,
         arrayFilter(y -> NOT has(gateways, y), svcs) AS not_gateways,
         multiIf(length(handlers) = 1, handlers[1], length(seen_behind) = 1, seen_behind[1],
                 length(not_gateways) = 1, not_gateways[1], '') AS back
  FROM {_SHARED})
ARRAY JOIN arrayFilter(x -> x != back, svcs) AS f_front
WHERE back != ''"""
# An upstream given as an IP address (nginx upstream_addr 10.0.3.7:8080) is named after the service that logged the
# same request (http.request.id) with a path the forwarded path ends with (the gateway may add a prefix). Only an
# address that maps to one service is named. A request id that every hop forwards (Envoy x-request-id) does not
# name it after a service called further down: those have other paths.
IP_NAMES_QUERY = f"""
SELECT ip, any(named) AS svc FROM (
  SELECT a.ip AS ip, b.svc AS named
  FROM (SELECT {DEST} AS ip, {SVC} AS asvc, `http.request.id` AS rid, `url.path` AS apath FROM logs FINAL
        WHERE rid != '' AND (isIPv4String(ip) OR isIPv6String(ip))) AS a
  INNER JOIN (SELECT {SVC} AS svc, `http.request.id` AS rid, `url.path` AS bpath FROM logs FINAL
        WHERE `network.direction` != 'egress' AND rid != '' AND svc != '' AND bpath != '') AS b
  ON a.rid = b.rid
  WHERE b.svc != a.asvc AND endsWith(a.apath, b.bpath))
GROUP BY ip HAVING uniqExact(named) = 1"""
# Both are computed once per run into small tables (refresh): every query below joins them, and as subqueries they
# were evaluated again in each of them (more than ten scans of sade.logs per run, and again on every path_counts call).
HELPER_TABLES = {
    "log_fronts": ("f_trace String, f_span String, f_front String, f_back String", FRONTS_QUERY),
    "log_ip_names": ("ip String, svc String", IP_NAMES_QUERY),
}


RULE_TABLE = """CREATE TABLE IF NOT EXISTS ops.log_service_name_rule (
    position integer PRIMARY KEY, kind text NOT NULL CHECK (kind IN ('host', 'ip_range', 'path_prefix')),
    pattern text NOT NULL, service text NOT NULL, UNIQUE (kind, pattern))"""


def resolved_service_sql(rules: list[tuple[str, str, str]]) -> str:
    """The first matching rule wins; quote DB values before embedding them in a ClickHouse UDF."""
    def literal(value: str) -> str:
        return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"

    expr = "host"
    for kind, pattern, service in reversed(rules):
        if kind == "host":
            condition = f"host = {literal(pattern)}"
        elif kind == "ip_range":
            condition = (f"if(isIPv4String(ip) OR isIPv6String(ip), "
                         f"isIPAddressInRange(ip, {literal(pattern)}), 0)")
        elif kind == "path_prefix":
            condition = ("startsWith(path, '/')" if pattern == "/" else
                         f"(path = {literal(pattern)} OR startsWith(path, {literal(pattern + '/')}))")
        else:
            raise ValueError("Unknown service-name rule kind")
        expr = f"if({condition}, {literal(service)}, {expr})"
    return ("CREATE OR REPLACE FUNCTION sade_resolved_service AS (service, host, ip, path, direction) -> "
            f"if(service != '', service, if(direction = 'egress', host, {expr}))")


def refresh(conn=None, *, ingress_only=False) -> None:
    """Rebuild the helper tables from sade.logs. Run before the queries below (run() does)."""
    rules = []
    if conn is not None:
        conn.execute(RULE_TABLE)
        rules = conn.execute("SELECT kind, pattern, service FROM ops.log_service_name_rule ORDER BY position").fetchall()
    clickhouse.execute(resolved_service_sql(rules))
    for name, (columns, query) in HELPER_TABLES.items():
        clickhouse.execute(f"CREATE TABLE IF NOT EXISTS {name} ({columns}) ENGINE = MergeTree ORDER BY tuple()")
        clickhouse.execute(f"TRUNCATE TABLE {name}")
        # A validated ingress snapshot has no spans or destinations to join.
        # Still clear any old helper rows for independent path_counts readers.
        if not ingress_only:
            clickhouse.execute(f"INSERT INTO {name} {query}", timeout=TIMEOUT)


ROW_SOURCE = (f"logs AS l FINAL"
              f" LEFT JOIN log_fronts AS fr ON l.`trace.id` = fr.f_trace AND l.`span.id` = fr.f_span AND {SVC_L} = fr.f_front"
              f" LEFT JOIN log_ip_names AS ipn ON {DEST_L} = ipn.ip")
# One row per stored log line with what it says, for both log_inventory and log_flow: the same gateway rule in both.
def _base_sql(route_fields: str = "") -> str:
    return f"""
SELECT
  {SVC_L} AS svc,
  l.`host.name` AS host,
  {DEST_L} AS dest0,
  if(ipn.svc != '', ipn.svc, dest0) AS dest,
  l.`destination.port` AS dport,
  l.`network.direction` = 'egress' AS egress,
  lower(l.`service.type`) AS stype,
  l.`event.category` AS category,
  fr.f_back AS front_of,
  front_of != '' AS is_front,
  /* A received request is a forwarding log (gateway, proxy) when:
     - it shares its span with the service behind it (FRONTS), or
     - it names where it was passed on (nginx upstream_addr, a gateway's route target, another service than itself)
       and service.type says it is a gateway; or service.type is empty and the destination is another service that
       writes logs, or the row's service has a gateway's name (nginx, kong, ...) and the destination is a plain
       service name (no dots, not an address). An empty service.type with a domain (the virtual host
       shop.example.com) is the service's own log: reading it as a gateway put a whole service's API under its
       domain name. */
  NOT egress AND (front_of != '' OR (dest != '' AND dest != svc AND (stype IN ({GATEWAY_TYPES})
      OR (stype = '' AND (dest IN ({KNOWN}) OR (match(lower(svc), '{GATEWAY_NAME_RE}') AND position(dest, '.') = 0
          AND NOT isIPv4String(dest) AND NOT isIPv6String(dest))))))) AS gw,
  /* A gateway or proxy (service.type gateway, ..., or a gateway's name with no service.type) that passed the request
     nowhere answered it itself: its web pages, static files, redirects, error answers (503, 429) and probes. These rows
     are not the APIs of a service; aggregate.gateway_answered keeps them apart (mapping_rules.md 4장). */
  NOT egress AND NOT gw AND dest = '' AND (stype IN ({GATEWAY_TYPES})
      OR (stype = '' AND match(lower(svc), '{GATEWAY_NAME_RE}'))) AS answered,
  if(front_of != '', front_of, dest) AS upstream,
  /* A database call is not an HTTP API: a database port, event.category = database, or a service whose own logs say
     it is a database. A database word in the name is not used here: such a row with a method and a path is an HTTP
     call (`pg-api` is a payment gateway), and one without them is no API anyway (COMPLETE). */
  egress AND (dport IN ({DB_PORTS}) OR positionCaseInsensitive(l.`event.category`, 'database') > 0
      OR dest IN ({DB_SERVICES})) AS db_call,
  multiIf(db_call, '', egress, dest, gw, upstream, svc) AS api_service,
  multiIf(egress, 3, gw, 2, 1) AS observer,
  l.`http.request.method` AS method, l.`url.path` AS path, l.`url.query.names` AS qnames,
  {route_fields}
  toString(l.`http.response.status_code`) AS status,
  l.`http.request.id` AS rid, l.`@timestamp` AS ts,
  if(l.`network.forwarded_ip` != '', l.`network.forwarded_ip`, l.`client.ip`) AS ip,
  l.`trace.id` AS trace_id, l.`span.id` AS span_id, l.`parent.id` AS parent_id,
  l.`sade.detections` AS det,
  l.`http.request.body.content` AS req_body, l.`http.response.body.content` AS res_body,
  l.`sade.priority_evidence` AS priority_metadata, toString(l.event_id) AS event_id, l.`log.source` AS log_source
FROM {ROW_SOURCE}
"""


BASE = _base_sql()
# An API needs a service, an HTTP method and a path that starts with "/". `CONNECT host:443`, `*` (OPTIONS *) and
# made-up methods sent by scanners are not APIs.
HTTP_METHODS = "'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'"
COMPLETE = f"api_service != '' AND method IN ({HTTP_METHODS}) AND startsWith(path, '/')"
# Inventory excludes a request with no service. Retain only its method/path template
# as a blocker for an absence judgment, never as a call to any particular service.
UNASSIGNED_LIMIT = 1000
UNASSIGNED_ROUTES = f"""
SELECT DISTINCT l.`http.request.method` AS method, l.`url.path` AS path
FROM logs AS l FINAL
WHERE l.`service.name` = '' AND l.`network.direction` != 'egress'
  AND method IN ({HTTP_METHODS}) AND startsWith(path, '/')
LIMIT {UNASSIGNED_LIMIT + 1}
"""
WINDOW = "SELECT count() AS n, toString(min(`@timestamp`)) AS first, toString(max(`@timestamp`)) AS last FROM logs FINAL"
MAX_BODY_SHAPES = 10
MAX_WRITERS = 20
_INGRESS_GUARD = incremental.guard_sql(HTTP_METHODS, GATEWAY_TYPES, GATEWAY_NAME_RE, MAX_WRITERS)
_INGRESS_LARGE_GUARD = incremental.guard_sql(HTTP_METHODS, GATEWAY_TYPES, GATEWAY_NAME_RE, MAX_WRITERS,
                                             spill_ids=True)
_INGRESS = incremental.Checkpoint()
ACCESS_COLUMN_READY = """
SELECT count() = 1 AS ready FROM system.columns
WHERE database = currentDatabase() AND table = 'logs' AND name = 'sade.access_event'
"""
AUTH_COLUMN_READY = """
SELECT count() = 1 AS ready FROM system.columns
WHERE database = currentDatabase() AND table = 'logs' AND name = 'sade.auth'
"""
ACCESS_EVENTS = f"""
SELECT `sade.access_event` AS metadata, `http.request.id` AS rid,
       `http.request.method` AS method, `url.path` AS path,
       `http.response.status_code` AS status, `client.ip` AS peer_ip,
       toString(toUnixTimestamp64Milli(`@timestamp`)) AS observed_ms
FROM logs FINAL
WHERE `sade.access_event` != '' AND `http.request.method` IN ({HTTP_METHODS}, 'TRACE')
  AND startsWith(`url.path`, '/')
"""
HAS_ID = "(rid != '' OR trace_id != '' OR parent_id != '')"


def _matched(kinds: str) -> str:
    """The row's request is also in a closer log of the same service (observer in `kinds`)."""
    closer = f"FROM b WHERE observer IN ({kinds})"
    return (f"((rid != '' AND (api_service, rid) IN (SELECT api_service, rid {closer} AND rid != ''))"
            f" OR (trace_id != '' AND (api_service, trace_id) IN (SELECT api_service, trace_id {closer} AND trace_id != ''))"
            f" OR (span_id != '' AND (api_service, span_id) IN (SELECT api_service, parent_id {closer} AND parent_id != '')))")


# The route the service itself matched (http.route; normalize keeps {name} templates and turns :name into {name}) is the
# API path of its own rows: /api/news/{slug} for /api/news/hello-world, so a value the ID rules cannot tell from a
# word still makes one API. Not on a 404 or 405 answer (a not-found handler's catch-all route), not on gateway or
# caller rows (the route is the callee's). Rows without a route keep url.path and its generalization.
OWN_ROUTE = "if(observer = 1 AND route != '' AND status NOT IN ('404', '405'), route, path)"
BASE_ROUTES = _base_sql("l.`http.route` AS route, l.`url.path` AS raw_path,")


def inventory_sql(scope: str = "true", include_priority: bool = False, routes: bool = False, access: bool = False,
                  auth: bool = False) -> str:
    """One row per API path, status, kind of log and mode; aggregate.choose_rows settles the "guess" rows.
    `scope` narrows the rows returned (path_counts asks for one service, method, path pattern and window); which
    rows are the same request is still decided over all stored rows, so the narrowed counts match the Inventory.
    `routes`: sade.logs has http.route (ROUTE_COLUMNS_READY), so a service's own rows use it as their path.
    `auth`: sade.logs has sade.auth (AUTH_COLUMN_READY): rows whose request carried credentials or did not, counted
    per row (uploaded proxy logs say it; other inputs leave it empty and count neither)."""
    fields = "l.`http.route` AS route, l.`url.path` AS raw_path," if routes else ""
    deployment = "l.`deployment.environment.name`" if routes else "''"
    # A proxy's environment belongs to the proxy, even if it names the target service.
    fields += f"""if(observer = 1 AND NOT answered AND l.`service.name` != '',
                     {deployment}, '') AS usage_environment,"""
    base = _base_sql(fields)
    evidence = ""
    if include_priority:
        access_event = "l.`sade.access_event`" if access else "''"
        auth_seen = "l.`sade.auth`" if auth else "''"
        # Both labels and priority metadata come from this physical log row. A gateway or caller's
        # environment must not be inherited by the target API. Conflicting labels stay unknown.
        base = _base_sql(fields + f"""
            {deployment} AS deployment_label, {access_event} AS access_context, {auth_seen} AS auth_seen,
            JSONExtractString(access_context, 'environment') AS access_label,
            JSONExtractString(access_context, 'service') AS access_service,
            if(observer = 1 AND NOT answered AND l.`service.name` != '' AND svc = api_service AND (
                access_context = '' OR (JSONExtractString(access_context, 'role') = 'app'
                AND (access_service = api_service OR access_service = l.`service.name`) AND access_label != ''
                AND (deployment_label = '' OR deployment_label = access_label))),
                if(access_context = '', deployment_label, access_label), '') AS priority_environment,""")
        evidence = (", groupArray((priority_metadata, event_id, log_source, toString(ts), ip, priority_environment)) AS priority_events"
                    ", countIf(auth_seen = 'credential') AS auth_credential, countIf(auth_seen = 'none') AS auth_none")
    # A conflicting operator-declared app/gateway context invalidates this aggregate's assignment.
    env_column = ("if(countIf(priority_environment != usage_environment) > 0, '', usage_environment)"
                  if include_priority and access else "usage_environment")
    rows = (f"SELECT * REPLACE ({OWN_ROUTE} AS path) FROM (SELECT * FROM ({base}) WHERE {COMPLETE})"
            if routes else f"SELECT *, path AS raw_path FROM ({base}) WHERE {COMPLETE}")
    return f"""
WITH b AS ({rows}),
kinds AS (
  SELECT api_service,
         countIf(observer = 1) > 0 AS own, countIf(observer = 1 AND {HAS_ID}) > 0 AS own_ids,
         countIf(observer = 2) > 0 AS gwy, countIf(observer = 2 AND {HAS_ID}) > 0 AS gwy_ids
  FROM b GROUP BY api_service)
SELECT api_service AS service, method, path, status, observer AS observed, mode, answered AS gateway_answered, {env_column} AS environment,
       /* Rows of one request: the same http.request.id and the same path as logged. The path matters once a route
          groups many paths: a request counter that starts again with the process (Fastify req-1, req-2, ...)
          gives two requests the same ID. */
       countIf(rid = '') + uniqExactIf((rid, raw_path), rid != '') AS calls,
       toString(min(ts)) AS first_seen, toString(max(ts)) AS last_seen,
       /* each label of a line's sade.detections counts once (implementation_guide.md 4장), from the rows counted here */
       sumMap(det, arrayMap(x -> toUInt64(1), det)) AS labels,
       /* source IPs (forwarded_ip, else client.ip), valid addresses only; the `drop` rows are returned for these:
          a gateway's copy of a request carries the user's IP (aggregate.client_ips) */
       groupUniqArrayIf(ip, isIPv4String(ip) OR isIPv6String(ip)) AS ips,
       /* the machines that logged these rows, without a pod suffix: one request host (api.internal) logged by two
          services goes to both (mapping/hosts.py) */
       groupUniqArrayIf({MAX_WRITERS})(replaceRegexpOne(host, '{log_services.POD_SUFFIX}', ''), host != '') AS writers,
       arraySlice(arraySort(arrayDistinct(arrayFlatten(groupArray(qnames)))), 1, 50) AS query_names,
       /* masked bodies (keys kept, values replaced by <string>, <integer>...): a few shapes give the field names */
       groupUniqArrayIf({MAX_BODY_SHAPES})(req_body, startsWith(req_body, '{{') OR startsWith(req_body, '[')) AS req_bodies,
       groupUniqArrayIf({MAX_BODY_SHAPES})(res_body, startsWith(res_body, '{{') OR startsWith(res_body, '[')) AS res_bodies{evidence}
FROM (
  SELECT b.*, multiIf(
      observer = 1, 'count',
      observer = 2 AND NOT own, 'count',
      observer = 3 AND NOT own AND NOT gwy, 'count',
      observer = 2 AND own_ids AND (rid != '' OR trace_id != '' OR span_id != ''),
        if({_matched('1')}, 'drop', 'count'),
      observer = 3 AND (NOT own OR own_ids) AND (NOT gwy OR gwy_ids) AND (rid != '' OR trace_id != '' OR span_id != ''),
        if({_matched('1, 2')}, 'drop', 'count'),
      'guess') AS mode
  FROM b LEFT JOIN kinds USING (api_service))
WHERE {scope}
GROUP BY service, method, path, status, observed, mode, gateway_answered, usage_environment
"""


INVENTORY = inventory_sql(include_priority=True)
INVENTORY_ROUTES = inventory_sql(include_priority=True, routes=True)

# Compare only the server's own template and build identity. Raw paths and gateway/egress copies do not qualify.
ROUTE_COLUMNS_READY = """
SELECT count() = 3 AS ready FROM system.columns
WHERE database = currentDatabase() AND table = 'logs'
  AND name IN ('http.route', 'service.version', 'deployment.environment.name')
"""


def routes_ready() -> bool:
    return bool(int(query(ROUTE_COLUMNS_READY)[0]["ready"]))


# The newest route observations kept. One more is read to tell that some were left out (sade.route_observations_truncated).
ROUTE_OBSERVATIONS_MAX = 10000
_ROUTE_BASE = _base_sql("""l.`service.name` AS reported_service, l.`http.route` AS route_template,
  l.`service.version` AS deployment_version, l.`deployment.environment.name` AS deployment_environment,""")
ROUTE_OBSERVATIONS = f"""
SELECT reported_service AS service, method, route_template AS path, deployment_version AS version,
       deployment_environment AS environment, count() AS log_entries,
       toString(min(ts)) AS first_seen, toString(max(ts)) AS last_seen
FROM ({_ROUTE_BASE})
WHERE observer = 1 AND reported_service != '' AND method IN ({HTTP_METHODS}, 'TRACE')
  AND {incremental.ROUTE_FILTER}
GROUP BY reported_service, method, route_template, deployment_version, deployment_environment
ORDER BY last_seen DESC, reported_service, method, route_template, deployment_version, deployment_environment
LIMIT {ROUTE_OBSERVATIONS_MAX + 1}
"""


# The same request at the gateway and in the service's own log, with different paths: the gateway's prefix.
def _pairs_by(column: str) -> str:
    return (f"SELECT g.api_service AS service, g.path AS gateway_path, o.path AS own_path"
            f" FROM (SELECT api_service, path, {column} FROM b WHERE observer = 2 AND {column} != '') AS g"
            f" INNER JOIN (SELECT api_service, path, {column} FROM b WHERE observer = 1 AND {column} != '') AS o"
            f" ON g.api_service = o.api_service AND g.{column} = o.{column}"
            f" WHERE g.path != o.path")


def pairs_sql(scope: str = "true") -> str:
    """One row per service and prefix the pairs show ('' for pairs that show none), with the pair seen most as its
    example and every pair counted: aggregate.gateway_prefixes reads the same prefix from that example and weighs it
    against all of the service's pairs. Before, the 5000 most common raw pairs were read and the rest dropped, so a
    service with many paths could lose its prefix."""
    return f"""
WITH b AS (SELECT * FROM ({BASE}) WHERE {COMPLETE})
SELECT service, pair.1 AS gateway_path, pair.2 AS own_path, n
FROM (
  SELECT service, prefix, argMax((gateway_path, own_path), c) AS pair, sum(c) AS n
  FROM (
    SELECT service, gateway_path, own_path, count() AS c,
           if(startsWith(own_path, '/') AND length(gateway_path) > length(own_path) AND endsWith(gateway_path, own_path),
              substring(gateway_path, 1, length(gateway_path) - length(own_path)), '') AS cut,
           if(startsWith(cut, '/') AND NOT endsWith(cut, '/'), cut, '') AS prefix
    FROM ({_pairs_by('rid')} UNION ALL {_pairs_by('trace_id')})
    WHERE {scope}
    GROUP BY service, gateway_path, own_path)
  GROUP BY service, prefix)
ORDER BY n DESC
"""


PAIRS = pairs_sql()
# The same pairs for one service (path_counts).
PAIRS_FOR_SERVICE = pairs_sql("service = {service:String}")
# ── log_flow ──
# Read from the same rows as log_inventory (BASE), so a row is a gateway row in both or in neither (11-09; before,
# Flow only read service.type = gateway and rewrote such a row's service.name to the upstream, so the gateway itself
# vanished and nginx with another service.type drew clients -> nginx and clients -> order side by side):
#   - a gateway (or a proxy that shares its span with the service behind it) keeps its name and gets one line
#     gateway -> upstream per request it passed on (GATEWAY_LINES);
#   - behind a gateway, suppress traced backend copies and reconcile untraced ingress against forwarding counts;
#   - a row with no service.name is read as host.name's, without a pod suffix;
#   - a proxy row is neither the parent nor the child of a trace line.
ROWS = f"({BASE})"
BEHIND_GATEWAY = f"SELECT DISTINCT upstream FROM {ROWS} WHERE gw AND upstream != ''"
HOSTS = f"""
SELECT svc AS service, groupUniqArray(host) AS hosts
FROM {ROWS} WHERE svc != '' GROUP BY service
"""
# service.type values per service: a database's own logs make it a database node (aggregate.db_services).
SERVICE_TYPES = f"""
SELECT svc AS service, groupUniqArray(stype) AS types
FROM {ROWS} WHERE svc != '' AND stype != '' GROUP BY service
"""
# http: the calls carried a method or a path, so a database word in the name does not make them a database
# (`pg-api` is a payment gateway). aggregate.destination_type reads the name only for calls without them.
EGRESS = f"""
SELECT svc AS src, dest AS dst, dport AS port, count() AS n,
       max(positionCaseInsensitive(category, 'database') > 0) AS db_hint, max(method != '' OR path != '') AS http
FROM {ROWS} WHERE egress AND src != '' AND dst != '' GROUP BY src, dst, port
"""
# One call per child span: with shared spans the caller's and the callee's rows of a call have the same span.id.
SPANS = f"""
SELECT parent.svc AS src, child.svc AS dst,
       uniqExactIf(child.span_id, child.span_id != '') + countIf(child.span_id = '') AS n
FROM {ROWS} AS child
INNER JOIN {ROWS} AS parent ON child.parent_id = parent.span_id AND child.trace_id = parent.trace_id
WHERE child.parent_id != '' AND child.trace_id != '' AND src != '' AND dst != '' AND src != dst
  AND NOT parent.is_front AND NOT child.is_front
GROUP BY src, dst
"""
GATEWAY_LINES = f"""
SELECT svc AS src, upstream AS dst, count() AS n,
       uniqExactIf((trace_id, span_id), is_front AND trace_id != '' AND span_id != '') AS paired_traced
FROM {ROWS} WHERE gw AND src != '' AND dst != '' AND src != dst GROUP BY src, dst
"""
# Requests a service received: rows with a path. An application log line that only carries a trace (kept by the
# Kafka/syslog mapping for trace lines) is not a request, so it is not a first request either.
# has_parent: the caller is in the logs, as the row of the parent span or as a row of the same trace that called or
# passed on to this service (a caller that logs no span). A parent nobody logged (a browser or a mobile app that sends
# traceparent, issue #169) leaves it a first request from outside, so Public Clients -> gateway stays.
ENTRIES = f"""
SELECT svc, ip,
       parent_id != '' AND ((trace_id, parent_id) IN (SELECT `trace.id`, `span.id` FROM logs FINAL WHERE `span.id` != '')
         OR (trace_id, svc) IN (SELECT trace_id, api_service FROM {ROWS} WHERE observer IN (2, 3) AND trace_id != ''))
         AS has_parent,
       trace_id != '' AS has_trace,
       NOT gw AND has_trace AND svc IN ({BEHIND_GATEWAY}) AS behind_gateway,
       behind_gateway AND (trace_id, svc) IN
           (SELECT trace_id, upstream FROM {ROWS} WHERE gw AND trace_id != '') AS forwarded,
       count() AS n
FROM {ROWS} WHERE NOT egress AND svc != '' AND path != ''
GROUP BY svc, ip, has_parent, has_trace, behind_gateway, forwarded
"""


def next_job_id(conn) -> str:
    day = conn.execute("SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYYMMDD')").fetchone()[0]
    # Highest number of the day, not the row count: old runs are deleted (KEEP), so counting would repeat numbers.
    last = conn.execute("SELECT max(split_part(payload->>'sade.job_id', '-', 3)::int) FROM staging.log_inventory"
                        " WHERE payload->>'sade.job_id' LIKE %s", (f"log-{day}-%",)).fetchone()[0]
    return f"log-{day}-{(last or 0) + 1:03d}"


def run(conn) -> str | None:
    """Return the new job_id, or None when no logs have ever been analyzed."""
    window_row = query(WINDOW)[0]
    has_logs = int(window_row["n"]) > 0
    if not has_logs:
        _INGRESS.snapshot = None
        previous = conn.execute("SELECT EXISTS (SELECT 1 FROM staging.log_inventory WHERE status = 'done')").fetchone()[0]
        if not previous:
            log.info("no logs in ClickHouse, nothing to analyze")
            return None
        now = aggregate.iso_seconds(conn.execute(
            "SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')").fetchone()[0])
        window = {"from": now, "to": now}
    else:
        window = {"from": aggregate.iso_utc(window_row["first"]), "to": aggregate.iso_utc(window_row["last"])}
    routes = routes_ready()
    access = bool(has_logs and int(query(ACCESS_COLUMN_READY)[0]["ready"]))
    auth = bool(has_logs and int(query(AUTH_COLUMN_READY)[0]["ready"]))
    snapshot = None
    if routes and access and auth and os.getenv("SADE_LOG_INCREMENTAL") == "1":
        n = int(window_row["n"])
        guard = _INGRESS_LARGE_GUARD if n > incremental.IN_MEMORY_ROWS else _INGRESS_GUARD
        snapshot = _INGRESS.collect(query, guard, n)
    else:
        _INGRESS.snapshot = None
    if snapshot:
        refresh(conn, ingress_only=True)
        raw_rows, answered = snapshot.inventory_rows(), []
        # A replacement between WINDOW and the guard can preserve the row count.
        # Both bounds and deployment observations must describe the validated rows.
        window = {"from": aggregate.iso_utc(min(r["first_seen"] for r in raw_rows)),
                  "to": aggregate.iso_utc(max(r["last_seen"] for r in raw_rows))}
        route_observations = snapshot.route_observations()
    else:
        refresh(conn)
        raw_rows, answered = aggregate.split_gateway_answered(query(inventory_sql(
            include_priority=True, routes=routes, access=access, auth=auth)))
        route_observations = query(ROUTE_OBSERVATIONS) if routes else []
    observations_truncated = len(route_observations) > ROUTE_OBSERVATIONS_MAX
    if observations_truncated:
        log.warning("more than %d route observations; the oldest are left out", ROUTE_OBSERVATIONS_MAX)
        route_observations = route_observations[:ROUTE_OBSERVATIONS_MAX]
    access_events = query(ACCESS_EVENTS) if access and not snapshot else []
    unassigned = query(UNASSIGNED_ROUTES) if has_logs and not snapshot else []
    prefixes = {} if snapshot else aggregate.gateway_prefixes(query(PAIRS))
    inv_rows = aggregate.choose_rows(raw_rows, prefixes)
    # ID positions counted over the rows the Inventory counts (path_counts learns them from the same rows).
    rules = aggregate.learn_id_rules((r["service"], r["method"], aggregate.path_template(r["path"])) for r in inv_rows)
    ips = aggregate.client_ips(raw_rows, prefixes, rules)
    if snapshot:
        hosts, service_types, entries = snapshot.flow_rows()
        flow_parts, proxies = [hosts, [], []], []
    else:
        entries = query(ENTRIES)
        for row in entries:
            row["has_parent"], row["has_trace"] = bool(int(row["has_parent"])), bool(int(row["has_trace"]))
        flow_parts = [query(q) for q in (HOSTS, EGRESS, SPANS)]
        proxies, service_types = query(GATEWAY_LINES), query(SERVICE_TYPES)
    with conn.transaction():
        job_id = next_job_id(conn)
        inventory = aggregate.inventory(job_id, window, inv_rows, aggregate.label_rows(inv_rows), ips, rules)
        if not routes:
            inventory.pop("sade.environment_usage_version", None)  # legacy storage cannot record the label
        if unassigned:
            paths = {(r["method"], aggregate.path_template(r["path"])) for r in unassigned[:UNASSIGNED_LIMIT]}
            inventory["sade.unassigned_routes"] = [{"method": m, "path_template": p} for m, p in sorted(paths)]
            if len(unassigned) > UNASSIGNED_LIMIT:
                inventory["sade.unassigned_routes_truncated"] = True
        if answered:
            inventory["sade.gateway_answered"] = aggregate.gateway_answered(answered)
        if route_observations:
            inventory["sade.route_observations"] = [
                {**row, "log_entries": int(row["log_entries"]), "first_seen": aggregate.iso_seconds(row["first_seen"]),
                 "last_seen": aggregate.iso_seconds(row["last_seen"])} for row in route_observations
            ]
        if observations_truncated:
            inventory["sade.route_observations_truncated"] = True
        priority_evidence.attach(inventory, raw_rows, prefixes, rules, ips)
        if access_events:
            access_observations.attach(inventory, access_events, rules)
        flow = aggregate.flow(job_id, window, *flow_parts, entries, proxies, service_types)
        # staging rows (postgres_tables.md 2장): payload as the spec file, source_ref = the window read.
        # job_id stays empty until ops.jobs exists; the run is still started by NOTIFY.
        ref = Jsonb({"window": window})
        inv_id = conn.execute(
            "INSERT INTO staging.log_inventory (source_ref, status, payload) VALUES (%s, 'done', %s) RETURNING id",
            (ref, Jsonb(inventory))).fetchone()[0]
        conn.execute("INSERT INTO staging.log_flow (source_ref, parent_id, status, payload) VALUES (%s, %s, 'done', %s)",
                     (ref, inv_id, Jsonb(flow)))
        # Keep the newest KEEP runs (postgres_tables.md 2장 초기값); log_flow rows go with their parent.
        conn.execute("DELETE FROM staging.log_inventory WHERE id NOT IN"
                     " (SELECT id FROM staging.log_inventory ORDER BY created_at DESC, id DESC LIMIT %s)", (KEEP,))
    log.info("%s: %d APIs, %d calls", job_id, len(inventory["sade.apis"]), len(flow["sade.calls"]))
    return job_id
