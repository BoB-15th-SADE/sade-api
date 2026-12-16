"""Bounded, process-local checkpoints for simple application ingress logs.

FINAL still has to be validated on each run: late arrivals, replacements, TTL
and a request logged twice all make a timestamp alone an unsafe checkpoint.
Only the newer suffix is grouped. Never persist raw lines or request IDs.
"""
import json
import logging
from dataclasses import dataclass
from http.client import HTTPException
from urllib.error import URLError

from sade_analysis_worker.log_analysis import priority_evidence
from sade_common.log_services import POD_SUFFIX

log = logging.getLogger("sade_analysis_worker.log_analysis")
MAX_GROUPS = 4096
MAX_CHECKPOINT_BYTES = 16 * 1024 * 1024
# uniqExact maintains one hash set per ID column. A single such set cannot
# spill to disk. Beyond this window, check the two keys separately instead.
IN_MEMORY_ROWS = 4_000_000
# The priority summary keeps 20 examples. A real 21st event also preserves
# examples_truncated, even if the newest event is already among the samples.
EXAMPLES = 21
_MASK = (1 << 64) - 1
_SERVICE = f"replaceRegexpOne(`service.name`, '{POD_SUFFIX}', '')"
# Include the logical identity and ALL inputs of both the compressed groups
# and their eligibility test. In particular content_hash excludes evidence.
_DIGEST = """sipHash64(event_id, content_hash, `@timestamp`, `service.name`, `service.type`,
  `network.direction`, `destination.address`, `trace.id`, `span.id`, `parent.id`,
  `http.request.id`, `http.request.method`, `url.path`, `http.route`, `http.response.status_code`,
  `deployment.environment.name`, `service.version`, `host.name`, `client.ip`, `network.forwarded_ip`,
  `log.source`, `sade.priority_evidence`, `sade.detections`, `sade.auth`, `sade.access_event`,
  `url.query.names`, `http.request.body.content`, `http.response.body.content`)"""


def guard_sql(methods, gateways, gateway_pattern, writers, *, spill_ids=False):
    """Each row must count once and belong to exactly one named HTTP service."""
    identity = """uniqExact(event_id) = count()
       AND uniqExactIf(`http.request.id`, `http.request.id` != '') = countIf(`http.request.id` != '')
       AND"""
    if spill_ids:
        identity = """sum(sipHash64(event_id)) AS event_digest,
       countIf(`http.request.id` != '') AS request_n,
       sumIf(sipHash64(`http.request.id`), `http.request.id` != '') AS request_digest,"""
    return f"""
WITH toUnixTimestamp64Milli(`@timestamp`) AS ms, ms <= {{cutoff:Int64}} AS old,
     {_DIGEST} AS fingerprint, {_SERVICE} AS svc
SELECT count() AS n, max(ms) AS high_ms, sum(fingerprint) AS digest,
       countIf(old) AS old_n, sumIf(fingerprint, old) AS old_digest,
       {identity}
       uniqUpTo({writers})(`host.name`) <= {writers}
       AND countIf(`service.name` = '' OR svc = '' OR `network.direction` != 'ingress'
           OR lower(`service.type`) IN ({gateways})
           OR (`service.type` = '' AND match(lower(svc), '{gateway_pattern}'))
           OR `destination.address` != '' OR `trace.id` != '' OR `span.id` != '' OR `parent.id` != ''
           OR `http.request.method` NOT IN ({methods}) OR NOT startsWith(`url.path`, '/')
           OR `sade.access_event` != '' OR notEmpty(`url.query.names`)
           OR `http.request.body.content` != '' OR `http.response.body.content` != '') = 0 AS eligible
FROM logs FINAL
SETTINGS max_threads = 4
"""


def _unique_ids(query, check):
    """Spill the actual keys, never use an approximate distinct count.

    Each pass must match the count and checksum observed by the guard.
    Compare real IDs for uniqueness, including across old/new timestamps.
    """
    for column, where, n, digest in (
            ("event_id", "", int(check["n"]), int(check["event_digest"])),
            ("`http.request.id`", "WHERE `http.request.id` != ''", int(check["request_n"]), int(check["request_digest"]))):
        if not n:
            continue
        row = query(f"""
SELECT count() AS distinct_n, max(copies) AS largest, sum(sipHash64(id_value)) AS digest
FROM (SELECT {column} AS id_value, count() AS copies FROM logs FINAL {where} GROUP BY id_value)
SETTINGS max_threads = 4, max_bytes_before_external_group_by = 268435456,
         group_by_overflow_mode = 'throw'
""")[0]
        if int(row["largest"]) != 1 or int(row["distinct_n"]) != n or int(row["digest"]) != digest:
            return False
        log.info("incremental inventory checked %d distinct %s values", n, column)
    return True


# Shared with the full route query. The checkpoint guard already requires
# own-service rows with a reported service and a supported HTTP method.
ROUTE_FILTER = """length(route_template) BETWEEN 1 AND 512
  AND match(route_template, '^/[A-Za-z0-9._~/{}-]*$')
  AND match(deployment_version, '^[A-Za-z0-9][A-Za-z0-9_.+~-]{0,199}$')
  AND match(deployment_environment, '^[A-Za-z0-9][A-Za-z0-9_.+~-]{0,199}$')
  AND status NOT IN ('404', '405')"""

# Each group has identical evidence and one observer. The newest qualifying
# timestamp must survive sampling, even if an arbitrary groupArray omits it.
GROUP_SQL = f"""
WITH toUnixTimestamp64Milli(`@timestamp`) AS ms, toString(`http.response.status_code`) AS status,
     `http.route` AS route_template, `service.version` AS deployment_version,
     `deployment.environment.name` AS deployment_environment, ({ROUTE_FILTER}) AS observe_route
SELECT {_SERVICE} AS service, `http.request.method` AS method, status,
       if(route_template != '' AND status NOT IN ('404', '405'), route_template, `url.path`) AS path,
       deployment_environment AS environment,
       if(observe_route, `service.name`, '') AS route_service,
       if(observe_route, deployment_version, '') AS route_version,
       if(`network.forwarded_ip` != '', `network.forwarded_ip`, `client.ip`) AS ip,
       isIPv4String(ip) OR isIPv6String(ip) AS valid_ip,
       `host.name` AS host, replaceRegexpOne(`host.name`, '{POD_SUFFIX}', '') AS writer,
       lower(`service.type`) AS stype, `sade.detections` AS det, `sade.auth` AS auth_seen,
       `sade.priority_evidence` AS metadata, `log.source` AS log_source,
       count() AS calls, sum({_DIGEST}) AS digest,
       toString(min(`@timestamp`)) AS first_seen, toString(max(`@timestamp`)) AS last_seen,
       groupArray({EXAMPLES})((toString(event_id), toString(`@timestamp`))) AS samples,
       argMax(toString(event_id), `@timestamp`) AS newest
FROM logs FINAL
WHERE ms > {{cutoff:Int64}} AND ms <= {{high:Int64}}
GROUP BY service, method, status, path, environment, route_service, route_version,
         ip, host, stype, det, auth_seen, metadata, log_source
SETTINGS max_threads = 4, max_rows_to_group_by = {MAX_GROUPS}, group_by_overflow_mode = 'throw',
         max_result_bytes = {MAX_CHECKPOINT_BYTES}, result_overflow_mode = 'throw'
"""


def _merge(previous, delta):
    groups = previous.copy()
    for row in delta:
        key = tuple(row[k] for k in ("service", "method", "status", "path", "environment", "route_service", "route_version",
                                      "ip", "host", "stype", "auth_seen", "metadata", "log_source")) + (tuple(row["det"]),)
        if key in groups:
            old = groups[key]
            # Every new timestamp is strictly later than the cached prefix.
            row = {**row, "first_seen": old["first_seen"], "calls": int(old["calls"]) + int(row["calls"]),
                   "samples": (old["samples"] + row["samples"])[:EXAMPLES]}
        groups[key] = row
    return groups


def _inventory_row(group):
    n = int(group["calls"])
    samples = dict(group["samples"])
    samples[group["newest"]] = group["last_seen"]
    row = {k: group[k] for k in ("service", "method", "path", "status", "environment", "first_seen", "last_seen")}
    return {
        **row, "calls": n, "mode": "count", "observed": 1, "labels": [group["det"], [n] * len(group["det"])],
        "ips": [group["ip"]] if int(group["valid_ip"]) else [],
        "writers": [group["writer"]] if group["host"] else [],
        "auth_credential": n if group["auth_seen"] == "credential" else 0,
        "auth_none": n if group["auth_seen"] == "none" else 0,
        "priority_events": [(group["metadata"], event_id, group["log_source"], ts, group["ip"], group["environment"])
                            for event_id, ts in samples.items()],
        # All omitted events have exactly the same facts, scope and source IP.
        "priority_weights": {group["newest"]: n - len(samples) + 1},
    }


@dataclass(frozen=True)
class Snapshot:
    high_ms: int
    n: int
    digest: int
    groups: dict

    def inventory_rows(self):
        return [_inventory_row(row) for row in self.groups.values()]

    def route_observations(self):
        """Only validated groups may contribute to this snapshot's deployment counts."""
        routes = {}
        for row in self.groups.values():
            if not row["route_service"]:
                continue
            # A qualifying route is always the effective path. Keep the original
            # reported service, including any pod suffix stripped for inventory.
            key = (row["route_service"], row["method"], row["path"], row["route_version"], row["environment"])
            route = routes.setdefault(key, {
                "service": row["route_service"], "method": row["method"], "path": row["path"],
                "version": row["route_version"], "environment": row["environment"], "log_entries": 0,
                "first_seen": row["first_seen"], "last_seen": row["last_seen"]})
            route["log_entries"] += int(row["calls"])
            route["first_seen"] = min(route["first_seen"], row["first_seen"])
            route["last_seen"] = max(route["last_seen"], row["last_seen"])
        # Same tie-break as ROUTE_OBSERVATIONS (last_seen DESC, then the group key).
        return sorted((routes[k] for k in sorted(routes)), key=lambda r: r["last_seen"], reverse=True)

    def flow_rows(self):
        hosts, types, entries = {}, {}, []
        for row in self.groups.values():
            service = row["service"]
            hosts.setdefault(service, set()).add(row["host"])
            if row["stype"]:
                types.setdefault(service, set()).add(row["stype"])
            entries.append({"svc": service, "ip": row["ip"], "n": int(row["calls"]),
                            "has_parent": False, "has_trace": False})
        return ([{"service": svc, "hosts": sorted(values)} for svc, values in hosts.items()],
                [{"service": svc, "types": sorted(values)} for svc, values in types.items()], entries)


class Checkpoint:
    def __init__(self):
        self.snapshot = None

    def collect(self, query, guard, n):
        try:
            self.snapshot = self._read(query, guard, n)
        except (URLError, HTTPException, ConnectionError, TimeoutError, ValueError, KeyError, IndexError) as exc:
            # Older schemas, a query cap or an interrupted response must never
            # turn a partial result into an authoritative inventory.
            log.warning("incremental inventory unavailable (%s), using full analysis", type(exc).__name__)
            self.snapshot = None
        if self.snapshot is None:
            log.info("incremental inventory unavailable for current window")
        return self.snapshot

    def _read(self, query, guard, n):
        previous = self.snapshot
        floor = -(1 << 63)
        check = query(guard, {"cutoff": previous.high_ms if previous else floor})[0]
        if not int(check["eligible"]) or int(check["n"]) != n:
            return None
        if "event_digest" in check and not _unique_ids(query, check):
            return None
        if previous and (int(check["old_n"]), int(check["old_digest"])) != (previous.n, previous.digest):
            previous = None  # deletion, correction, late arrival or timestamp tie
        high, digest = int(check["high_ms"]), int(check["digest"])
        reused = previous.n if previous else 0
        if reused == n:
            log.info("incremental inventory reuse: reused=%d processed=0", n)
            return previous
        delta = query(GROUP_SQL, {"cutoff": previous.high_ms if previous else floor, "high": high})
        # Validate that both reads saw the same suffix, including any replacement.
        if (sum(int(r["calls"]) for r in delta) + reused != n or
                (sum(int(r["digest"]) for r in delta) + (previous.digest if previous else 0)) & _MASK != digest):
            return None
        groups = _merge(previous.groups if previous else {}, delta)
        # Per-query caps cannot bound the accumulated footprint of many small appends.
        if len(groups) > MAX_GROUPS or sum(len(json.dumps(row)) for row in groups.values()) > MAX_CHECKPOINT_BYTES:
            return None
        # The mapper can use individual sensitive examples for an environment
        # join. Only compress those when changing the sample order cannot change
        # the observation or its environment, even after path normalization.
        profiles = {(r["metadata"], r["environment"]) for r in groups.values()}
        if len(profiles) > 1 and any(priority_evidence.event(meta)[0]["sensitive"] for meta, _ in profiles):
            return None
        log.info("incremental inventory %s: reused=%d processed=%d groups=%d",
                 "append" if previous else "cold", reused, n - reused, len(groups))
        return Snapshot(high, n, digest, groups)
