"""Turn trusted gateway/app observations into API-level reachability evidence."""
import ipaddress
import json
import re
from collections import defaultdict
from itertools import chain

from . import aggregate

FIELD = "sade.access_observations"
_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
_REQUEST_ID = re.compile(r"[!-~]{1,128}")
_NO_ID = re.compile(r"(?i)(?:-+|0+|null|nil|none|undefined|n/?a)")
_ROUTE = re.compile(r"/[A-Za-z0-9._~/:{}-]{0,511}")
_PARAMETER = re.compile(r"(?::[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})")
MAX_COMPLETION_SKEW_MS = 60_000


def _ip(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address):
        if address.scope_id is not None:
            return None
        address = address.ipv4_mapped or address
    if address.is_unspecified or address.is_multicast or address == ipaddress.IPv4Address("255.255.255.255"):
        return None
    return str(address)


def _route_matches(route: object, path: str) -> bool:
    if not isinstance(route, str) or not _ROUTE.fullmatch(route):
        return False
    declared, observed = route.split("/"), path.split("/")
    return len(declared) == len(observed) and all(
        expected == actual or (actual and _PARAMETER.fullmatch(expected))
        for expected, actual in zip(declared, observed)
    )


def _request_groups(requests):
    for group in requests.values():
        if any(item[2]["role"] == "gateway" and item[2].get("allow_path_rewrite") is True for item in group):
            yield group
        else:
            by_path = defaultdict(list)
            for item in group:
                by_path[item[5]].append(item)
            yield from by_path.values()


def attach(inventory: dict, rows: list[dict], rules: aggregate.IdRules) -> None:
    """Use exact request identity before aggregating. Keep only safe, reclassifiable observations."""
    apis = {api["sade.api_key"]: api for api in inventory["sade.apis"]}
    requests = defaultdict(list)
    independent = []
    for row in rows:
        try:
            event = json.loads(row["metadata"])
        except (TypeError, ValueError, RecursionError):
            continue
        if not isinstance(event, dict):
            continue
        environment, service = event.get("environment"), event.get("service")
        role = event.get("role")
        if (not all(isinstance(value, str) and _NAME.fullmatch(value) for value in (environment, service))
                or role not in ("gateway", "app")):
            continue
        method, path = row["method"], row["path"]
        key = aggregate.api_key(service, method, aggregate.api_template(service, method, path, rules))
        status = row["status"]
        if type(status) is not int or not 100 <= status <= 599:
            status = None
        route = event.get("route")
        if role == "app" and status not in (None, 404) and event.get("route_matched") is True and _route_matches(route, path):
            # Inventory uses the application's matched route for paths such as /news/hello.
            template = "/".join("{}" if _PARAMETER.fullmatch(segment) else segment for segment in route.split("/"))
            route_key = aggregate.api_key(service, method, template)
            if route_key in apis:
                key = route_key
        # Older opt-in PoC records used the gateway's directly observed peer. A current explicit null stays unknown.
        address = (_ip(event.get("source_ip", row["peer_ip"])) if role == "gateway" else
                   _ip(event.get("source_ip")) if event.get("csv_attested") is True else None)
        timestamp = str(row.get("observed_ms", ""))
        observation_ms = int(timestamp) if re.fullmatch(r"[0-9]{1,15}", timestamp) else None
        item = (key, environment, event, status, address, path, observation_ms)
        request_id = row["rid"]
        if isinstance(request_id, str) and _REQUEST_ID.fullmatch(request_id) and not _NO_ID.fullmatch(request_id):
            requests[environment, service, request_id, method].append(item)
        else:
            independent.append([item])

    observed = defaultdict(set)

    def add(item, outcome, response_from, ip, api_key=None):
        key, environment, _, status, _, _, _ = item
        key = api_key if api_key is not None else key
        if key in apis:
            observed[key].add((environment, ip, outcome, response_from, status))

    def app_reached(item, *, rewritten=False):
        event = item[2]
        if item[3] in (None, 404, 405) or event.get("route_matched") is not True:
            return False
        if rewritten or "route" in event:
            return _route_matches(event.get("route"), item[5])
        return True

    for group in chain(_request_groups(requests), independent):
        edges = [item for item in group if item[2]["role"] == "gateway"]
        apps = [item for item in group if item[2]["role"] == "app"]
        if not edges:
            for item in apps:
                add(item, "reached" if app_reached(item) else "unknown",
                    "app" if item[3] is not None else "unknown", item[4])
            continue
        ambiguous = len(edges) > 1 or len(apps) > 1
        app = apps[0] if len(apps) == 1 else None
        linked = False
        for edge in edges:
            _, _, event, status, ip, path, observed_ms = edge
            rewritten = app is not None and app[5] != path
            if app is not None and (rewritten or observed_ms is not None or app[6] is not None):
                if observed_ms is None or app[6] is None or abs(app[6] - observed_ms) > MAX_COMPLETION_SKEW_MS:
                    add(edge, "unknown", "unknown", None)
                    continue
            if ambiguous or event.get("target_conflict") is True or (apps and event.get("no_upstream") is True):
                add(edge, "unknown", "unknown", None)
                continue
            if event.get("no_upstream") is True and event.get("target") is False and status in (403, 404):
                add(edge, "gateway_blocked", "gateway", ip)
                continue
            upstream = event.get("upstream_status")
            # A single upstream HTTP status with an observed target can establish delivery for this
            # profile. Proxy-generated 5xx and route misses do not establish API reachability.
            upstream_reached = (event.get("target") is True and type(upstream) is int and
                                200 <= upstream < 500 and upstream not in (404, 405))
            if app and app_reached(app, rewritten=rewritten):
                responder = "app" if status == app[3] and (upstream is None or upstream == app[3]) else "unknown"
                add(edge, "reached", responder, ip, api_key=app[0])
                linked = True
            elif not rewritten and upstream_reached and (not app or app[3] == upstream):
                add(edge, "reached", "app" if status == upstream else "unknown", ip)
            else:
                add(edge, "unknown", "unknown", ip)
        if not linked:
            for item in apps:
                add(item, "reached" if app_reached(item) else "unknown",
                    "app" if item[3] is not None else "unknown", item[4])

    for key, values in observed.items():
        apis[key][FIELD] = [
            dict(environment=environment, ip=ip, outcome=outcome, response_from=responder, status=status)
            for environment, ip, outcome, responder, status in sorted(
                values, key=lambda value: (value[0], value[1] or "", value[2], value[3], value[4] or 0))
        ]
