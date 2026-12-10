"""Matching log paths to declared paths and rewriting gateway paths (mapping_rules.md chapters 3 and 4)."""

from dataclasses import dataclass
import os
import re
from typing import Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import urlsplit

from sade_common.paths import PARAM, is_value_segment, make_path_key


CASE_INSENSITIVE_ENV = "SADE_PATH_CASE_INSENSITIVE_SERVICES"


def case_insensitive_groups(group: Callable[[str], str], value: str | None = None) -> "frozenset[str] | None":
    """Service groups whose paths ignore case, from the worker's environment (comma separated names, `*` = all).

    Empty by default: case counts, as before. None means every service.
    """
    names = [name.strip() for name in (os.environ.get(CASE_INSENSITIVE_ENV, "") if value is None else value).split(",")]
    if "*" in names:
        return None
    return frozenset(group(name) for name in names if name)


LAST_PARAM_TAIL_ENV = "SADE_PATH_LAST_PARAM_MATCHES_REST"


def last_param_takes_rest() -> bool:
    """Whether a declared `{}` in the last position also takes longer log paths (`/files/{}` and `/files/a/b`).
    Off by default: one `{name}` is one segment in Spring and OpenAPI."""
    return os.environ.get(LAST_PARAM_TAIL_ENV, "").strip().lower() in ("1", "true", "yes", "on")


def declared_match(observed_key: str, declared_key: str, ignore_case: bool = False, tail: bool = False, *,
                   next_catch_all: str | None = None, next_file_route: bool = False,
                   counted: bool = False, prefix_handler: bool = False) -> tuple[int, ...] | None:
    """How a log key meets a declared key: None when it does not, else the positions where a declared `{}` took a
    plain log segment (`iphone-15` for `{slug}`). An empty tuple is the 11-06 rule alone: log `{}` meets declared
    `{}` or a value-looking fixed segment, anything else is equal. With `tail`, a last declared `{}` also takes
    the log segments after it, and those positions are listed too.

    A declared key with no fixed segment (`/{}`, `/{}/{}`) never takes a plain segment: such a route would swallow
    probes like `/admin` or `/actuator`, which must stay log-only (Shadow).

    `counted`: the log key has positions that became `{}` only by their number of values (log_analysis
    learn_id_rules: `/admin/users`, `/admin/orders`, ... under one leading path). Such a `{}` may hide a declared
    word (`/admin/users`), so it meets any fixed declared segment too; the calls are then split by exact path.
    """
    observed, declared = observed_key.split("/"), declared_key.split("/")
    if prefix_handler:
        if declared_key == "/":
            return ()
        if len(observed) < len(declared):
            return None
        observed = observed[:len(declared)]
    if next_catch_all in ("optional", "required") and declared[-1] == PARAM:
        # A file-system catch-all has a known arity, including at the root.
        parts = [] if observed_key == "/" else observed[1:]
        prefix = declared[1:-1]
        if len(parts) < len(prefix) + int(next_catch_all == "required"):
            return None
        taken = []
        for i, (value, pattern) in enumerate(zip(parts, prefix), start=1):
            if value == pattern or (ignore_case and value.lower() == pattern.lower()):
                continue
            if pattern == PARAM and value:
                taken.append(i)
            elif value != PARAM or not (counted or is_value_segment(pattern)):
                return None
        return tuple(taken + [len(prefix) + 1])
    if len(observed) != len(declared) and not (tail and len(observed) > len(declared) and declared[-1] == PARAM):
        return None
    taken = []
    for i, (o, d) in enumerate(zip(observed, declared)):
        if o == d or (ignore_case and o.lower() == d.lower()):
            continue
        if o == PARAM and (counted or is_value_segment(d)):
            continue
        if d == PARAM and o:
            taken.append(i)
            continue
        return None
    taken.extend(range(len(declared), len(observed)))
    if taken and not next_file_route and not has_fixed_segment(declared):
        return None
    return tuple(taken)


def has_fixed_segment(segments: Sequence[str]) -> bool:
    """Whether a declared path has a segment other than `{}` (the leading empty one does not count)."""
    return any(s and s != PARAM for s in segments)


def match_rank(taken: tuple[int, ...]) -> tuple:
    """Order for declared keys that need a `{}` to take a plain segment: fewer such positions first, then fixed
    segments further left (`/a/b/{}` before `/a/{}/c`), the way a router tries fixed paths before parameters."""
    return len(taken), tuple(-i for i in taken)


def server_path(url: str) -> str:
    """Path part of an OpenAPI `servers[].url`, without the trailing slash (`http://h:8080/shop/` -> `/shop`)."""
    path = urlsplit(url).path if "://" in url else url
    return path.rstrip("/")


def join_path(prefix: str, path: str) -> str:
    if not prefix:
        return path
    if path.startswith("/"):
        return prefix + path
    return f"{prefix}/{path}"


Rewrite = Callable[[str], str]


@dataclass(frozen=True)
class _Rule:
    service: str
    match: Callable[[str, str], bool]
    rewrite: Rewrite
    length: int
    coverage_route: "GatewayRoute | None" = None
    source: str | None = None  # route edges: the gateway service that forwards; settings rules name none


def _replace_prefix(old: str, new: str) -> Rewrite:
    def rewrite(path: str) -> str:
        rest = path[len(old):]
        if new.endswith("/") and rest.startswith("/"):
            rest = rest[1:]
        result = new + rest
        return result or "/"

    return rewrite


def _segment_prefix(prefix: str) -> Callable[[str], bool]:
    base = prefix.rstrip("/")
    return lambda path: path == prefix or path == base or path.startswith(base + "/")


def _template_match(template: str, tail: bool) -> Callable[[str], bool]:
    declared = make_path_key(template, "declared").split("/")

    def match(path: str) -> bool:
        raw = path.split("/")
        if len(raw) < len(declared) or (len(raw) > len(declared) and not tail):
            return False
        return all(d == PARAM or r == d for r, d in zip(raw, declared))

    return match


def _route_path_match(match: Mapping[str, Any]) -> Callable[[str], bool] | None:
    kind, target = match.get("kind"), match.get("path")
    if not isinstance(target, str):
        return None
    if kind == "exact":
        return lambda path: path == target
    if kind == "prefix":
        return lambda path: path.startswith(target)
    if kind == "segment_prefix":
        return _segment_prefix(target)
    if kind == "template":
        return _template_match(target, bool(match.get("tail")))
    return None


def _route_rewrite(rewrite: Mapping[str, Any] | None) -> Rewrite | None:
    if not rewrite:
        return None
    kind = rewrite.get("kind")
    if kind == "identity":
        return lambda path: path
    if kind == "set_path" and isinstance(rewrite.get("path"), str):
        return lambda path: rewrite["path"]
    if kind == "replace_prefix" and isinstance(rewrite.get("from"), str) and isinstance(rewrite.get("to"), str):
        old = rewrite["from"]
        inner = _replace_prefix(old, rewrite["to"])
        return lambda path: inner(path) if path.startswith(old) else path
    return None


class LogPathRewriter:
    """Turns a log path seen in front of a gateway into the service's own path (chapter 4).

    Settings `gateway_rules` (people) are tried before code_flow `route` edges (code scan).
    Within one kind the longest matching prefix wins, then input order.
    """

    def __init__(self, settings_rules: list[_Rule], route_rules: list[_Rule]):
        self._groups = [settings_rules, route_rules]

    @classmethod
    def build(cls, settings: Mapping[str, Any], code_flow: Mapping[str, Any] | None, group: Callable[[str], str]) -> "LogPathRewriter":
        settings_rules = []
        for reverse in settings_gateway_routes(settings, group):
            route = reverse.edge["route"]
            prefix, target = route["match"]["path"], route["rewrite"]["to"]
            if not prefix or target is None:
                continue
            settings_rules.append(
                _Rule(reverse.target, lambda method, path, m=_segment_prefix(prefix): m(path),
                        _replace_prefix(prefix.rstrip("/"), target), len(prefix), reverse)
            )

        route_rules = []
        nodes = (code_flow or {}).get("nodes") or {}
        for edge in (code_flow or {}).get("edges") or []:
            if edge.get("kind") != "route" or not edge.get("to"):
                continue
            target = nodes.get(edge["to"]) or {}
            route = edge.get("route") or {}
            match = route.get("match")
            if target.get("kind") != "service" or not match:
                continue
            path_match = _route_path_match(match)
            rewrite = _route_rewrite(route.get("rewrite"))
            if path_match is None or rewrite is None:
                continue
            methods = match.get("methods")

            def matcher(method, path, pm=path_match, methods=methods):
                if methods and "*" not in methods and method not in methods:
                    return False
                return pm(path)

            source = nodes.get(edge.get("from")) or {}
            source_group = group(source["name"]) if source.get("kind") == "service" and source.get("name") else None
            reverse = GatewayRoute(source_group, group(target["name"]), edge) if source_group else None
            if (edge.get("resolution") != "resolved" or not reverse or reverse.host or reverse.conditions
                    or route.get("rewrite", {}).get("kind") == "set_path"):
                reverse = None
            route_rules.append(_Rule(group(target["name"]), matcher, rewrite, len(match.get("path") or ""),
                                     reverse, source_group))
        return cls(settings_rules, route_rules)

    def candidates(self, service_group: str, method: str, path: str) -> list[Rewrite]:
        """Rewrites to try for a log path, in priority order (one per rule kind at most)."""
        found = []
        for rules in self._groups:
            matching = [r for r in rules if r.service == service_group and r.match(method, path)]
            if matching:
                best = max(matching, key=lambda r: r.length)  # max keeps the first on ties
                found.append(best.rewrite)
        return found

    def coverage_rule(self, source: str, method: str, path: str) -> _Rule | None:
        """Use unambiguous forwarding rules for gateway coverage."""
        candidates = [r for rules in self._groups for r in rules
                      if r.service != source and r.source in (None, source) and r.match(method, path)]
        if len(candidates) == 1 and candidates[0].coverage_route:
            return candidates[0]
        return None

    def forwards(self, source_group: str, method: str, path: str) -> list[tuple[str, Rewrite, str]]:
        """(target service, rewrite, `settings` | `route`) for a log path that another service recorded on the way
        (a gateway or BFF), in priority order (one per rule kind at most). A code route counts only when this
        service is the route's gateway; a settings rule names no gateway, so any other service may have passed it.
        """
        found = []
        for kind, rules in zip(("settings", "route"), self._groups):
            matching = [r for r in rules if r.service != source_group and (kind == "settings" or r.source == source_group)
                        and r.match(method, path)]
            if matching:
                best = max(matching, key=lambda r: r.length)
                found.append((best.service, best.rewrite, kind))
        return found


def _segments_match(path: list[str], pattern: list[str], *, tail: bool, last_is_prefix: bool = False) -> bool:
    """Segment by segment, where `{}` on either side matches any one segment."""
    if len(path) < len(pattern) or (len(path) > len(pattern) and not tail):
        return False
    for i, (p, q) in enumerate(zip(path, pattern)):
        if p == PARAM or q == PARAM or p == q:
            continue
        if last_is_prefix and i == len(pattern) - 1 and p.startswith(q):
            continue
        return False
    return True


def _key_matches_route(path_key: str, match: Mapping[str, Any]) -> bool | None:
    """Can a gateway path shaped like `path_key` (`{}` = any value) meet the route's path condition?"""
    kind, target = match.get("kind"), match.get("path")
    if not isinstance(target, str):
        return None
    path = path_key.split("/")
    if kind == "exact":
        return _segments_match(path, make_path_key(target, "declared").split("/"), tail=False)
    if kind == "template":
        return _segments_match(path, make_path_key(target, "declared").split("/"), tail=bool(match.get("tail")))
    if kind == "segment_prefix":
        return _segments_match(path, target.rstrip("/").split("/"), tail=True)
    if kind == "prefix":
        return _segments_match(path, target.split("/"), tail=True, last_is_prefix=True)
    return None


def _gateway_paths(path_key: str, rewrite: Mapping[str, Any] | None) -> list[str] | None:
    """Gateway-side paths whose rewrite gives `path_key`. [] = this rewrite never gives it, None = unknown."""
    kind = (rewrite or {}).get("kind")
    if kind == "identity":
        return [path_key]
    if kind == "set_path" and isinstance(rewrite.get("path"), str):
        return ["*"] if make_path_key(rewrite["path"], "declared") == path_key else []
    if kind == "replace_prefix" and isinstance(rewrite.get("from"), str) and isinstance(rewrite.get("to"), str):
        old, new = rewrite["from"], rewrite["to"]
        found = [] if path_key.startswith(old) else [path_key]  # untouched paths
        if path_key.startswith(new):
            rest = path_key[len(new):]
            found.append(old + rest)
            if new.endswith("/"):
                found.append(f"{old}/{rest}")
        if path_key == "/":
            found.append(old)
        return found
    return None


@dataclass(frozen=True)
class GatewayRoute:
    """A code_flow `route` edge to a service, used backwards: which service APIs can it reach?"""

    gateway: str  # service group sending the route
    target: str  # service group receiving it
    edge: Mapping[str, Any]
    input_ref: str | None = None
    index: int | None = None

    def reaches(self, method: str, path_key: str) -> bool | None:
        """True / False, or None when the route has no usable match or rewrite."""
        route = self.edge.get("route") or {}
        match = route.get("match")
        if not match:
            return None
        methods = match.get("methods")
        if methods and "*" not in methods and method != "*" and method not in methods:
            return False
        gateway_paths = _gateway_paths(path_key, route.get("rewrite"))
        if gateway_paths is None:
            return None
        results = [True if p == "*" else _key_matches_route(p, match) for p in gateway_paths]
        if any(r is True for r in results):
            return True
        return None if any(r is None for r in results) else False

    def gateway_keys(self, method: str, path_key: str) -> list[str] | None:
        """Path keys at the gateway that this route forwards to `path_key` ([] = none). None = not known
        (a set_path route that takes a prefix: no single gateway path to follow further back)."""
        if self.reaches(method, path_key) is not True:
            return []
        route = self.edge.get("route") or {}
        match = route.get("match") or {}
        found = []
        for path in _gateway_paths(path_key, route.get("rewrite")) or []:
            if path == "*":
                if match.get("kind") not in ("exact", "template") or not isinstance(match.get("path"), str):
                    return None
                path = make_path_key(match["path"], "declared")
            if _key_matches_route(path, match) is True and path not in found:
                found.append(path)
        return found

    @property
    def host(self) -> str | None:
        return ((self.edge.get("route") or {}).get("match") or {}).get("host")

    @property
    def conditions(self) -> list[str]:
        """Conditions the code scan read but did not model (header, remoteaddr, ...): who the route takes."""
        return list((self.edge.get("route") or {}).get("conditions") or [])

    def outside_paths(self, method: str, path_key: str, path_template: str) -> list[str]:
        """Gateway-side paths of an API this route reaches, written like the API's own template
        (`/payments/{paymentId}` behind `/pay/` prefix -> `/pay/payments/{paymentId}`)."""
        if self.reaches(method, path_key) is not True:
            return []
        route = self.edge.get("route") or {}
        match, rewrite = route.get("match") or {}, route.get("rewrite") or {}
        if rewrite.get("kind") == "set_path":
            # every gateway path the condition takes ends here; a prefix cannot be written as one path
            target = match.get("path")
            if not isinstance(target, str):
                return []
            if match.get("kind") == "segment_prefix" or (match.get("kind") == "prefix" and target.endswith("/")):
                return [target.rstrip("/") + "/**"]
            if match.get("kind") == "prefix":
                return [target + "**"]
            return [target]
        found = []
        for path in _gateway_paths(path_template, rewrite) or []:
            if _key_matches_route(make_path_key(path, "declared"), match) is True and path not in found:
                found.append(path)
        return found


def gateway_routes(code_flow: Mapping[str, Any] | None, group: Callable[[str], str], *,
                   input_ref: str | None = None) -> tuple[list[GatewayRoute], set[str], bool]:
    """(routes to a known service, gateway service groups, whether some route has no known target).

    A gateway is a service that sends at least one code `route` edge, resolved or not.
    """
    nodes = (code_flow or {}).get("nodes") or {}
    routes, gateways, open_ended = [], set(), False
    for index, edge in enumerate((code_flow or {}).get("edges") or []):
        source = nodes.get(edge.get("from")) or {}
        if edge.get("kind") != "route" or source.get("kind") != "service":
            continue
        gateways.add(group(source["name"]))
        target = nodes.get(edge.get("to")) or {}
        if edge.get("resolution") == "unresolved" or target.get("kind") != "service":
            open_ended = True
            continue
        routes.append(GatewayRoute(group(source["name"]), group(target["name"]), edge, input_ref, index))
    return routes, gateways, open_ended


def settings_gateway_routes(settings: Mapping[str, Any], group: Callable[[str], str]) -> list[GatewayRoute]:
    """Settings `gateway_rules` as routes (segment prefix, then prefix rewrite), the same rule
    LogPathRewriter applies forwards. The gateway service is not named in settings."""
    routes = []
    for rule in settings.get("gateway_rules") or []:
        prefix, target = rule.get("prefix"), rule.get("rewrite_to")
        if not prefix or target is None or not rule.get("service"):
            continue
        edge = {"route": {"match": {"kind": "segment_prefix", "path": prefix}, "rewrite": {"kind": "replace_prefix", "from": prefix.rstrip("/"), "to": target}}}
        routes.append(GatewayRoute("", group(rule["service"]), edge))
    return routes


def log_shaped_path(log_key: str, rewrite: Rewrite, declared_key: str, ignore_case: bool = False) -> str | None:
    """The log-side path whose rewrite is the declared path, or None if it cannot be told.

    Each `{}` of the log key gets a marker, the rewrite runs on that, and the markers are read back
    from where they land in the declared key. Example: log `/api/users/{}`, rewrite `/api/users` ->
    `/users`, declared `/users/0` gives `/api/users/0`. A marker on a declared `{}` stays `{}` (any value):
    log `/sites/{}/{}` and declared `/sites/{}/stats` give `/sites/{}/stats`.
    """
    segments = log_key.split("/")
    markers = {f"__sade_{i}__": i for i, segment in enumerate(segments) if segment == PARAM}
    probe = [next(m for m, j in markers.items() if j == i) if segment == PARAM else segment for i, segment in enumerate(segments)]
    rewritten, declared = rewrite("/".join(probe)).split("/"), declared_key.split("/")
    if len(rewritten) != len(declared):
        return None
    values: dict[int, str] = {}
    for r, d in zip(rewritten, declared):
        if r in markers:
            values[markers[r]] = d
        elif r != d and not (ignore_case and r.lower() == d.lower()):
            return None
    if len(values) != len(markers):
        return None
    return "/".join(values.get(i, segment) for i, segment in enumerate(segments))


def split_candidates(observed_key: str, keys: Sequence[str]) -> tuple[list[str], str | None]:
    """Sort declared keys that one log key matched into (fixed, general).

    fixed: a fixed segment where the log has `{}` (`/reports/2024`, or `/sites/{}/stats` for log `/sites/{}/{}`)
    -> counted by path, a declared `{}` taking any value (path_counts).
    general: `{}` wherever the log has `{}` -> takes the other calls. At most one, since it equals the log key.
    """
    positions = [i for i, segment in enumerate(observed_key.split("/")) if segment == PARAM]
    fixed, general = [], None
    for key in keys:
        segments = key.split("/")
        if all(segments[i] == PARAM for i in positions):
            general = general or key
        else:
            fixed.append(key)
    return fixed, general


_PREFIX_HOLE = re.compile(r"\{\?([^/{}?]*)\}")


def code_path_key(path: str, api: Mapping[str, Any]) -> str:
    """make_path_key, keeping a FastAPI prefix hole `{?NAME}` (fastapi.md F-API-18) whole: its `?` is no query."""
    if api["code"].get("language") != "python" or "{?" not in path:
        return make_path_key(path, "declared")
    names = []
    key = make_path_key(_PREFIX_HOLE.sub(lambda m: names.append(m[1]) or f"\x00{len(names) - 1}\x00", path), "declared")
    return re.sub("\x00(\\d+)\x00", lambda m: "{?" + names[int(m[1])] + "}", key)
