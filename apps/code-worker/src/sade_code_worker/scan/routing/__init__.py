"""Gateway routing beyond the Spring configuration readers of the analyzer: nginx, Kong, Kubernetes Ingress and
HTTPRoute, Spring Cloud Gateway RouteLocatorBuilder code and a sade-routing.yml declaration; the deployment catalog
(compose ports, Kubernetes Services); and, per Inventory API, the outside URLs that reach it with
EXPOSED / INTERNAL_ONLY / UNKNOWN.

Spring Cloud Gateway and Zuul routes written in application*.yml / *.properties stay with the analyzer's own readers
(_gateway_edges, _zuul_edges); they still count here when walking a request back to its outside entry.
Everything is read from files: declarations, not proof of traffic.
"""

import re

from sade_code_worker.scan.routing.gateway_routes import extract_route_map
from sade_code_worker.scan.routing.routing_ir import exposure

CONFIG_FILE = re.compile(r"\.(?:ya?ml|properties)$")
ROUTE_KEYS = ("env", "stage", "host", "host_pattern", "listen", "tls", "ingress_class", "route_id")
SKIPPED_LIMIT = 50


def _drop_nulls(value):
    """The contract reads a null as an unresolved declaration that needs an issue; an absent optional key says the same here."""
    if isinstance(value, dict):
        return {key: _drop_nulls(child) for key, child in value.items() if child is not None}
    if isinstance(value, list):
        return [_drop_nulls(child) for child in value]
    return value


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", text).strip("_")


def _route_edge(rule: dict, nodes: dict[str, dict]) -> dict:
    """One route-map rule as a code_flow route edge between a gateway service node and its target."""
    first = rule["evidence"][0]
    evidence = [{"file": e["file"], "line": e["line"] if isinstance(e.get("line"), int) and e["line"] >= 1 else None}
                for e in rule["evidence"]]
    gateway = str(rule["from_service"])
    from_id = next((node_id for node_id, node in nodes.items() if node["kind"] == "service" and node["name"] == gateway), None)
    if from_id is None:
        from_id = "service_gateway_" + _slug(gateway)
        nodes.setdefault(from_id, {"kind": "service", "name": gateway, "evidence": evidence[:1]})
    target = rule.get("target_service")
    to_id, resolution, basis = None, "unresolved", None
    if target:
        services = [node_id for node_id, node in nodes.items()
                    if node["kind"] == "service" and str(node["name"]).lower() == str(target).lower()]
        if len(services) == 1:
            to_id, resolution, basis = services[0], "candidate", "service_name"
        else:
            to_id = "http_route_" + _slug(str(target))
            nodes.setdefault(to_id, {"kind": "http_endpoint", "scheme": "http", "host": str(target), "port": None,
                                     "evidence": evidence[:1]})
            resolution, basis = "resolved", "route_rule"
    match = rule.get("match") or {}
    kind = next((k for k in ("exact", "prefix", "segment_prefix", "template") if k in match), None)
    match_value = None
    if kind:
        match_value = {"kind": kind, "path": match[kind], "methods": match.get("methods") or ["*"]}
        if match.get("tail"):
            match_value["tail"] = True          # a template that also takes whatever follows it
        if first.get("host") or first.get("host_pattern"):
            match_value["host"] = first.get("host") or first.get("host_pattern")
    change = rule.get("rewrite")
    if not change:
        rewrite = {"kind": "identity"}
    elif "path" in change:
        rewrite = {"kind": "set_path", "path": change["path"]}
    else:
        rewrite = {"kind": "replace_prefix", "from": change["replace_prefix"], "to": change["with"]}
    route = {"match": match_value, "rewrite": rewrite, "payload_passthrough": rule.get("payload_passthrough"),
             "gateway_kind": first["kind"], **{key: first[key] for key in ROUTE_KEYS if key in first}}
    edge = {"from": from_id, "to": to_id, "kind": "route", "resolution": resolution, "evidence": evidence, "route": route}
    if basis:
        edge["basis"] = basis
    return edge


def analyze_routing(files: dict[str, str], apis: list[dict], repo_label: str, nodes: dict[str, dict],
                    edges: list[dict], issues: list[dict], declaration: str | None = None,
                    extra: dict | None = None) -> dict:
    """Add route edges for gateways the analyzer does not read, set apis[i]["exposure"], and return the routing facts
    for code_flow.json (gateways, skipped rules, reachability, catalog, declaration)."""
    operations = [{"id": str(index), "service": api["service"]["name"], "method": api["method"], "path": api["path"],
                   "source": {"file": api["code"]["file"], "line": api["code"]["line"]}}
                  for index, api in enumerate(apis) if api["method"] and api["path"]]
    route_map = extract_route_map(files, {"operations": operations}, repo_label,
                                  {"routing_declaration_text": declaration} if declaration is not None else None)
    if extra:      # rules a language analyzer read from code (Express proxy middleware): same shape, same handling
        route_map["rules"] = [*route_map["rules"], *extra.get("rules", [])]
        route_map["skipped"] = [*(route_map.get("skipped") or []), *extra.get("skipped", [])]
    for rule in route_map["rules"]:
        first = rule["evidence"][0]
        if first["kind"] in ("spring-cloud-gateway", "zuul") and CONFIG_FILE.search(first["file"]):
            continue               # the analyzer's _gateway_edges / _zuul_edges already wrote it
        edges.append(_route_edge(rule, nodes))
    for op_id, value in exposure(route_map, operations).items():
        apis[int(op_id)]["exposure"] = _drop_nulls(value)
    skipped = route_map.get("skipped") or []
    for item in skipped[:SKIPPED_LIMIT]:
        issues.append({"code": "GATEWAY_RULE_SKIPPED", "at": "/routing/skipped",
                       "detail": f"{item['kind']} rule at {item['file']}:{item['line']}: {item['reason']}"})
    if route_map.get("not_read"):
        issues.append({"code": "GATEWAY_NOT_READ", "at": "/routing",
                       "detail": "Gateway configuration found but not read: " + ", ".join(route_map["not_read"])})
    for item in route_map.get("reachability") or []:
        if item["status"] in ("NO_MATCHING_OPERATION", "NO_FORWARD_RULE"):
            issues.append({"code": "GATEWAY_ROUTE_DEAD", "at": "/routing/reachability",
                           "detail": f"{item['from_service']} {item['path']} -> {' -> '.join(map(str, item['hops']))}: "
                                     f"{item['status']} (forwarded path {item['forwarded_path']})"})
    return _drop_nulls({key: route_map[key] for key in ("gateways", "skipped", "not_read", "reachability", "catalog", "declaration",
                                            "service_aliases")
            if route_map.get(key)})
