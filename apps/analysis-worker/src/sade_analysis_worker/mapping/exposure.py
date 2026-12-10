"""External exposure per API (mapping_rules.md chapter 11)."""

import ipaddress
from typing import Any, Iterable, Mapping

from sade_common.paths import make_path_key

from .model import Json, MappingInputs
from .names import ServiceNames
from .paths import GatewayRoute, _key_matches_route, _route_path_match

DEFAULT_INTERNAL = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10")
EXPOSURE_FROM_ORDER = ("log_ip", "log_service", "code_route", "settings_gateway")
EXPOSED = {"public", "partner"}
MAX_HOPS = 8  # gateway rules in one chain, the same limit as the code scan (routing_ir.MAX_HOPS)

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _networks(cidrs: Iterable[str]) -> list[Network]:
    found = []
    for cidr in cidrs:
        try:
            found.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue
    return found


def _ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _in(ip, networks: list[Network]) -> bool:
    return any(ip.version == n.version and ip in n for n in networks)

def _text(value):
    return value if isinstance(value, str) and 0 < len(value) <= 512 and value == value.strip() and value.isprintable() else None


def _match(rule, method):
    match = rule.get("match")
    if not isinstance(match, dict) or not _text(match.get("path")) or not match["path"].startswith("/"):
        return False
    methods = match.get("methods")
    return isinstance(methods, list) and bool(methods) and ("*" in methods or method in methods)


def _overlaps(match, path):
    if path.endswith("/**"):
        prefix = path[:-3] or "/"
        pattern = match["path"]
        return pattern.startswith(prefix.rstrip("/") + "/") or _key_matches_route(make_path_key(prefix, "declared"), match) is True
    return _key_matches_route(make_path_key(path, "declared"), match) is True


def _rank(match):
    segments = [s for s in make_path_key(match["path"], "declared").split("/") if s]
    return (len(segments), sum(s != "{}" for s in segments),
            match.get("kind") in ("exact", "template"), "*" not in match["methods"])


def _same_boundary(left, right):
    a, b = _text(left.get("environment")), _text(right.get("environment"))
    if a and b and a != b:
        return False
    a, b = _text(left.get("host")), _text(right.get("host"))
    return not a or not b or a.lower() == b.lower() or any(c in a + b for c in "{*$")


def _literal_host(host: str | None) -> bool:
    return host is not None and not any(c in "{*$/?#" or c.isspace() for c in host)


class ExposureJudge:
    def __init__(
        self,
        inputs: MappingInputs,
        names: ServiceNames,
        routes: list[GatewayRoute],
        gateways: set[str],
        open_ended_routes: bool,
        settings_routes: list[GatewayRoute],
        *,
        fronted: set[str] = frozenset(),
        foreign: set[str] = frozenset(),
    ):
        """fronted: services a gateway in the code is in front of (scanned with it, or a route's target).
        foreign: services scanned from code with no gateway in front; no gateway route speaks for them."""
        settings = inputs.settings
        self.inputs = inputs
        self.names = names
        self.routes = routes
        self.settings_routes = settings_routes
        self.gateways = gateways
        self.open_ended_routes = open_ended_routes
        self.fronted, self.foreign = fronted, foreign
        self.internal = _networks(settings.get("internal_networks") or DEFAULT_INTERNAL)
        self.partner = _networks(p.get("cidr") for p in settings.get("partner_ips") or [] if p.get("cidr"))
        self.client_ips: dict[str, set[str]] = {}
        clients = (inputs.log_flow or {}).get("sade.clients") or []
        self.estimated_origins = set()
        for client in clients:
            if client.get("estimated_count") and client["estimated_count"] == client.get("count"):
                self.estimated_origins.add(names.group(client["to"]))
                continue
            self.client_ips.setdefault(names.group(client["to"]), set()).update(client.get("ips") or [])
        self.has_clients = bool(self.client_ips)
        # services the logs saw a gateway call: they are reached through it
        self.behind_gateway = {names.group(call["to"]) for call in (inputs.log_flow or {}).get("sade.calls") or []
                               if call.get("to_type") == "service" and names.group(call.get("from") or "") in gateways}
        self._outside: dict[tuple, bool | None] = {}       # _from_outside per (route, methods, path key, chain)

    # ---- observed: exposure ------------------------------------------------------------------

    def classify(self, ips: Iterable[str]) -> str:
        parsed = [ip for ip in (_ip(value) for value in ips) if ip is not None]
        if not parsed:
            return "unknown"
        partner = False
        for ip in parsed:
            if _in(ip, self.partner):
                partner = True
            elif not _in(ip, self.internal):
                return "public"
        return "partner" if partner else "internal"

    def _service_ips(self, group: str, method: str, path_key: str) -> set[str]:
        """Fallback while per-API IPs are missing: IPs of Clients calls to this service, plus IPs of
        Clients calls to a gateway whose route reaches this API."""
        ips = set(self.client_ips.get(group, ()))
        for route in self.routes:
            if route.target == group and route.gateway in self.client_ips and route.reaches(method, path_key) is True:
                ips |= self.client_ips[route.gateway]
        return ips


    def _log_scope(self, entry, log_indices):
        seen = set()
        partners = {}
        for row, ambiguous in entry.priority_logs:
            index = log_indices.get(id(row))
            observations = row.get("sade.access_observations")
            if ambiguous or index is None or not isinstance(observations, list):
                continue
            for offset, observation in enumerate(observations):
                if not isinstance(observation, dict):
                    continue
                outcome = observation.get("outcome")
                response_from = observation.get("response_from")
                if outcome not in ("reached", "gateway_blocked", "unknown") or response_from not in ("app", "gateway", "unknown"):
                    continue
                environment = _text(observation.get("environment"))
                raw_ip = observation.get("ip")
                ip = _ip(raw_ip) if isinstance(raw_ip, str) and "%" not in raw_ip else None
                confirmed = (outcome == "reached" and environment is not None and ip is not None
                             and str(ip) == raw_ip and self.inputs.settings_version is not None)
                scope = "unknown"
                if confirmed:
                    if environment not in partners:
                        partners[environment] = _networks(p["cidr"] for p in self.inputs.settings.get("partner_ips") or []
                            if p.get("cidr") and p.get("environment") in (None, environment))
                    scope = ("partner" if _in(ip, partners[environment]) else
                             "internal" if _in(ip, self.internal) else "public")
                status = observation.get("status")
                status = status if type(status) is int and 100 <= status <= 599 else None
                identity = (scope, environment, outcome, response_from, status)
                if identity in seen:
                    continue
                seen.add(identity)
                yield {"scope": scope, "environment": environment, "source": "log",
                       "host": None, "disposition": {"reached": "forward", "gateway_blocked": "blocked", "unknown": "unknown"}[outcome],
                       "reason": "api_reached" if confirmed else "gateway_blocked" if outcome == "gateway_blocked" else "api_access_unverified",
                       "state": "confirmed" if confirmed else "unresolved",
                       "input_ref": self.inputs.log_input_ref or "log:" + str((self.inputs.log_inventory or {}).get("sade.job_id") or "unknown"),
                       "pointer": f"/sade.apis/{index}/sade.access_observations/{offset}",
                       "response_from": response_from, "status": status}

    def _gateway_scope(self, entry, path_template):
        if not path_template:
            return
        for route in self.routes:
            if route.target != entry.group:
                continue
            raw = (route.edge.get("route") or {}).get("access_scope_evidence")
            if not isinstance(raw, list) or not raw:
                continue
            candidates = route.outside_paths(entry.method, entry.path_key, path_template)
            known = [(i, r) for i, r in enumerate(raw) if isinstance(r, dict)
                     and r.get("scope") in ("public", "partner", "internal", "unknown")
                     and r.get("disposition") in ("forward", "blocked", "local", "overridden")
                     and _text(r.get("reason")) and _match(r, entry.method)]
            matched = [(i, r) for i, r in known if any(_overlaps(r["match"], p) for p in candidates)]
            for i, rule in matched:
                environment, host = _text(rule.get("environment")), _text(rule.get("host"))
                host_independent = (rule.get("host") is None and rule.get("host_independent") is True)
                disposition = rule["disposition"]
                covers = _route_path_match(rule["match"])
                forward_paths = [p for p in candidates if covers and "**" not in p and covers(make_path_key(p, "declared"))]
                masked = any(other["disposition"] != "forward"
                             and _same_boundary(rule, other)
                             and _rank(other["match"]) >= _rank(rule["match"])
                             and any(_overlaps(other["match"], p) for p in forward_paths)
                             for _, other in matched)
                location = rule.get("source")
                if not (isinstance(location, dict) and _text(location.get("file"))
                        and type(location.get("line")) is int and location["line"] > 0):
                    location = None
                confirmed = (
                    disposition == "forward" and not masked and bool(forward_paths)
                    and route.edge.get("resolution") == "resolved" and route.edge.get("basis") == "route_rule"
                    and entry.method != "*" and location is not None and environment is not None
                    and (_literal_host(host) or host_independent) and rule["scope"] != "unknown"
                )
                yield {"scope": rule["scope"], "environment": environment, "source": "code",
                       "host": host, "disposition": disposition,
                       "reason": "overridden_by_gateway_rule" if disposition == "forward" and masked else rule["reason"],
                       "state": "confirmed" if confirmed else "candidate" if disposition == "forward" else "unresolved",
                       "input_ref": route.input_ref,
                       "pointer": f"/edges/{route.index}/route/access_scope_evidence/{i}" if route.index is not None else None,
                       **({"host_independent": True} if host_independent else {}),
                       **({"location": {"file": location["file"], "line": location["line"]}} if location else {})}

    def access_scope(self, entry, path_template, log_indices):
        evidence = [*self._gateway_scope(entry, path_template), *self._log_scope(entry, log_indices)]
        environments = {r["environment"] for r in evidence if r["state"] == "confirmed"}
        environment = next(iter(environments)) if len(environments) == 1 else None
        for row in evidence:
            row["selected"] = row["state"] == "confirmed" and row["environment"] == environment
        scopes = {r["scope"] for r in evidence if r["selected"]}
        scope = next((s for s in ("public", "partner", "internal") if s in scopes), "unknown")
        return {"sade.access_scope": scope, "sade.access_scope_evidence": evidence,
                "sade.external_access_unconfirmed": scope not in EXPOSED}

    # ---- configured: reachable ---------------------------------------------------------------

    def _from_outside(self, route: GatewayRoute, methods: frozenset | None, path_key: str, chain: tuple[str, ...]) -> bool | None:
        key = (id(route), methods, path_key, chain)
        if key not in self._outside:
            self._outside[key] = self._walk_outside(route, methods, path_key, chain)
        return self._outside[key]

    def _walk_outside(self, route: GatewayRoute, methods: frozenset | None, path_key: str, chain: tuple[str, ...]) -> bool | None:
        """Does a request from outside get through `route` to path_key? Walks back through the gateways in
        front of route.gateway, like the code scan's exposure: the methods narrow at every rule (None = any), at most
        MAX_HOPS rules in a chain, a rule with unread conditions (header, client address, ...) is not proof, a loop or
        a cut chain is not known. A gateway nothing forwards to is where requests come in; one that sits behind
        gateways none of which forward this request is not shown to be reachable (not known)."""
        own = (((route.edge.get("route") or {}).get("match")) or {}).get("methods")
        if own and "*" not in own:
            allowed = {str(item).upper() for item in own}
            methods = frozenset(allowed) if methods is None else methods & allowed
            if not methods:
                return False                 # no method of the API passes every rule of this chain
        reached = route.reaches("*", path_key)
        if reached is not True:
            return reached
        if route.conditions:
            return None
        upstream = [r for r in self.routes if r.target == route.gateway]
        if not upstream:
            # nothing forwards to this gateway: it is an entry, as reachable as the code scan judged it (not judged: not known)
            return (route.edge.get("route") or {}).get("edge")
        if route.gateway in chain or len(chain) >= MAX_HOPS:
            return None                      # loops back, or longer than MAX_HOPS rules: where it starts is not known
        keys = route.gateway_keys("*", path_key)
        if keys is None:
            return None
        if any(self._from_outside(r, methods, key, chain + (route.gateway,)) is True for key in keys for r in upstream):
            return True
        return None                          # the gateways in front take no such request: not shown to be reachable

    def _code_reachable(self, group: str, method: str, path_key: str) -> tuple[bool | None, bool]:
        """(code basis, uncertain). uncertain = a route with an unknown target or an unreadable
        condition might reach this API, so no other basis may say it is unreachable."""
        if not self.gateways or group in self.gateways or group in self.foreign:
            return None, False  # no material (no gateway for this service, or the gateway's own API)
        methods = None if method in ("*", None) else frozenset({str(method).upper()})
        results = [self._from_outside(route, methods, path_key, (group,)) for route in self.routes if route.target == group]
        if any(r is True for r in results):
            return True, False
        if self.open_ended_routes or any(r is None for r in results):
            return None, True
        return False, False

    def _settings_reachable(self, group: str, method: str, path_key: str) -> bool | None:
        """Settings `gateway_rules` mean the same as code routes, written by people. Only the services
        a rule names are judged; other services get no settings basis."""
        named = {route.target for route in self.settings_routes}
        if group not in named or group in self.gateways:
            return None
        return any(route.reaches(method, path_key) is True for route in self.settings_routes if route.target == group)

    # ---- result ------------------------------------------------------------------------------

    def judge(
        self,
        group: str,
        method: str,
        path_key: str,
        *,
        calls: int,
        client_ips: set[str] | None,
    ) -> Json:
        used = set()
        if client_ips is not None:
            exposure = self.classify(client_ips)
            used.add("log_ip")
        elif calls > 0:
            # observed basis only for APIs that were called; reachable covers the rest
            exposure = self.classify(self._service_ips(group, method, path_key))
            if exposure != "unknown":
                used.add("log_service")
        else:
            exposure = "unknown"

        code, uncertain = self._code_reachable(group, method, path_key)
        if code is not None or uncertain:  # considered, whatever the answer
            used.add("code_route")
        settings = self._settings_reachable(group, method, path_key)
        if settings is not None:
            used.add("settings_gateway")
        values = [v for v in (code, settings) if v is not None]
        if True in values:
            reachable = True
        elif uncertain or not values:
            reachable = None  # "not reachable" needs every way in ruled out
        else:
            reachable = False

        if not self.gateways or not self.has_clients or group in self.foreign:
            bypass = None
        elif group in self.gateways:
            bypass = False  # the gateway itself
        elif group in self.client_ips:
            bypass = True  # clients called the service directly
        elif group in self.estimated_origins:
            bypass = None  # unmatched ingress counts do not identify a direct caller
        elif group in self.behind_gateway or group in self.fronted:
            bypass = False  # the logs saw the gateway call it, or a gateway in the code is in front of it
        else:
            bypass = None  # nothing shows a gateway in front of it: unknown, not "through the gateway"

        return {
            "sade.exposure": exposure,
            "sade.reachable": reachable,
            "sade.gateway_bypass": bypass,
            "sade.external": external(exposure, reachable),
            "sade.exposure_from": [name for name in EXPOSURE_FROM_ORDER if name in used],
        }


def code_way_in(code_api: Mapping[str, Any] | None) -> bool:
    """The code scan's multi-hop judgement (edge -> gateway -> ... -> service): one way in through a gateway reachable
    from outside with no condition the scan does not read (code_inventory apis[].exposure.urls)."""
    urls = ((code_api or {}).get("exposure") or {}).get("urls") or []
    return any(u.get("edge") is True and not u.get("conditions") for u in urls)


def external(exposure: str, reachable: bool | None) -> str:
    """The one exposure answer for screens and filters (v1.4): none only when both bases say so."""
    if exposure in EXPOSED or reachable is True:
        return "public"
    if exposure == "internal" and reachable is False:
        return "none"
    return "unknown"
