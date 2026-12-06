"""`count_calls_by_path` over ClickHouse `sade.logs` (implementation_guide.md 4장, role 4's function).

Written by the mapper (5번) so it can read logs from staging; kept here, under the contract's name and
arguments, for role 4 to take over. The mapper calls it only when fixed and parameter paths overlap.

    count_calls_by_path(service=..., method=..., path_key=..., exact_paths=[...], window={"from", "to"})
    -> {"exact": {path: Stats}, "other": Stats},  Stats = {"calls", "status_counts", "first_seen", "last_seen"}

An exact path may keep `{}` where its declared route takes any value (`/sites/{}/stats`, _counted_as).

Rows and counts are log_inventory's (log_analysis/run.py `inventory_sql`): the same request found in a service's own
log, a gateway's and a caller's is counted once, and a gateway prefix learned for the service is removed, so these
numbers add up to the Inventory's. ClickHouse narrows the paths with a pattern built from `path_key`; the exact
`make_path_key(path, "observed") == path_key` check is done here, on the path as the Inventory reads it: ID positions
counted over the service's rows (aggregate.learn_id_rules, /customers/cus_NffrFeUfNV2Hib → /customers/{id}) are
learned again from the same rows (SERVICE_ROWS), so an API the Inventory collapsed is not counted 0. Values go in
as query parameters. Any failure raises: the mapper ends the run as retryable and does not guess.
"""

from typing import Any, Callable, Mapping, Sequence

from sade_common.paths import PARAM, make_path_key

from .aggregate import (api_template, choose_rows, gateway_prefixes, iso_seconds, learn_id_rules, path_template,
                        split_gateway_answered)
from .run import PAIRS_FOR_SERVICE, ROUTE_COLUMNS_READY, inventory_sql, query as run_query

_COUNTS_SCOPE = ("api_service = {service:String} AND method = {method:String} AND match(path, {pattern:String})"
                 " AND ts >= parseDateTime64BestEffort({window_from:String}, 3)"
                 " AND ts < parseDateTime64BestEffort({window_to:String}, 3) + INTERVAL 1 SECOND")
_SERVICE_SCOPE = "api_service = {service:String} AND method = {method:String}"
# (without http.route, with it): the Inventory reads a service's own route as the path when sade.logs has the column.
COUNTS = {routes: inventory_sql(_COUNTS_SCOPE, routes=routes) for routes in (False, True)}
# Every row of the service and method, whatever the window: the ID positions are counted over all of them, as the
# Inventory counts them over all stored rows.
SERVICE_ROWS = {routes: inventory_sql(_SERVICE_SCOPE, routes=routes) for routes in (False, True)}

Query = Callable[..., list[dict]]


def _literal(char: str) -> str:
    # No backslashes: ClickHouse unescapes them in parameter values. `[c]` matches c itself; the few
    # characters that cannot sit in a class become `.`, which only widens the pre-filter.
    if char.isalnum() or char in "-_~%,;=@!'&":
        return char
    return "." if char in "]^\\" else f"[{char}]"


def path_pattern(path_key: str, prefix: str = "") -> str:
    """RE2 pattern for paths that may have `path_key` (a superset; the exact check is make_path_key). With a gateway
    prefix, the gateway's own spelling (/api/orders/1 for /orders/1) matches too."""
    segments = ["[^/?]+" if segment == PARAM else "".join(_literal(c) for c in segment) for segment in path_key.split("/")]
    lead = "(" + "".join(_literal(c) for c in prefix) + ")?" if prefix else ""
    return "^" + lead + "/".join(segments).rstrip("/") + "/?([?].*)?$"


def _empty() -> dict[str, Any]:
    return {"calls": 0, "status_counts": {}, "first_seen": None, "last_seen": None}


def _add(stats: dict[str, Any], row: Mapping[str, Any]) -> None:
    calls = int(row["calls"])
    stats["calls"] += calls
    if row["status"] not in ("", "0"):
        stats["status_counts"][row["status"]] = stats["status_counts"].get(row["status"], 0) + calls
    first, last = iso_seconds(row["first_seen"]), iso_seconds(row["last_seen"])
    stats["first_seen"] = min(stats["first_seen"] or first, first)
    stats["last_seen"] = max(stats["last_seen"] or last, last)


def _counted_as(path: str, exact: Mapping[str, Any], ignore_case: bool = False) -> str | None:
    """The given path a raw path counts for: equal to it, or equal at every segment that is not `{}` (any value,
    `/sites/{}/stats`). With several, the one whose first fixed segment comes earliest: a fixed segment wins over a
    parameter, as routers choose. `ignore_case`: the service's paths ignore case (the mapper's setting)."""
    if path in exact:
        return path
    fold = str.lower if ignore_case else str
    segments = fold(path).split("/")
    found = [(tuple(part == PARAM for part in parts), key) for key in exact
             for parts in [fold(key).split("/")]
             if len(parts) == len(segments) and all(a == PARAM or a == b for a, b in zip(parts, segments))]
    return min(found)[1] if found else None


def count_calls_by_path(
    *,
    service: str,
    method: str,
    path_key: str,
    exact_paths: Sequence[str],
    window: Mapping[str, Any],
    query: Query = run_query,
    ignore_case: bool = False,
) -> dict[str, Any]:
    if not window.get("from") or not window.get("to"):
        raise ValueError("window needs from and to")
    routes = bool(int(query(ROUTE_COLUMNS_READY, {})[0]["ready"]))
    prefix = gateway_prefixes(query(PAIRS_FOR_SERVICE, {"service": service})).get(service, "")
    prefixes = {service: prefix} if prefix else {}
    # Rows a gateway answered itself are not in the Inventory's APIs (aggregate.split_gateway_answered).
    every = choose_rows(split_gateway_answered(query(SERVICE_ROWS[routes], {"service": service, "method": method}))[0],
                        prefixes)
    rules = learn_id_rules((r["service"], r["method"], path_template(r["path"])) for r in every)
    rows = query(
        COUNTS[routes],
        {"service": service, "method": method, "pattern": path_pattern(path_key, prefix),
         "window_from": window["from"], "window_to": window["to"]},
    )
    exact = {path: _empty() for path in exact_paths}
    other = _empty()
    for row in choose_rows(split_gateway_answered(rows)[0], prefixes):
        path = row["path"].split("?", 1)[0]
        # The Inventory's template ({id} where a value or a counted ID position is); for paths without counted
        # positions this is the same key as make_path_key(path).
        if make_path_key(api_template(service, method, path, rules), "observed") != path_key:
            continue
        bare = path.rstrip("/") or "/"  # the key has no trailing slash, so `/reports/2024/` counts as `/reports/2024`
        key = _counted_as(bare, exact, ignore_case)
        _add(exact[key] if key is not None else other, row)
    for stats in (*exact.values(), other):
        stats["status_counts"] = dict(sorted(stats["status_counts"].items()))
    return {"exact": exact, "other": other}
