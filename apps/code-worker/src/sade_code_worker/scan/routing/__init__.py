"""Gateway routing beyond the Spring configuration readers of the analyzer: nginx, Kong, Kubernetes Ingress and
HTTPRoute, Spring Cloud Gateway RouteLocatorBuilder code and a sade-routing.yml declaration; the deployment catalog
(compose ports, Kubernetes Services); and, per Inventory API, the outside URLs that reach it with
EXPOSED / INTERNAL_ONLY / UNKNOWN.

Spring Cloud Gateway and Zuul routes written in application*.yml / *.properties stay with the analyzer's own readers
(_gateway_edges, _zuul_edges); they still count here when walking a request back to its outside entry.
Everything is read from files: declarations, not proof of traffic.
"""

import hashlib
import json
import re

from sade_code_worker.scan.compose_config import analyze_compose
from sade_code_worker.scan.routing.gateway_routes import extract_route_map
from sade_code_worker.scan.routing.routing_ir import edge_of, exposure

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


def flow_rewrite(change: dict | None) -> dict:
    if not change:
        return {"kind": "identity"}
    if "path" in change:
        return {"kind": "set_path", "path": change["path"]}
    return {"kind": "replace_prefix", "from": change["replace_prefix"], "to": change["with"]}


def _route_edge(rule: dict, nodes: dict[str, dict], route_map: dict) -> dict:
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
    endpoint = rule.get("target_endpoint")
    if endpoint:
        identity = json.dumps([endpoint["scheme"], endpoint["host"], endpoint["port"]], separators=(",", ":"))
        to_id = "http_route_" + hashlib.sha256(identity.encode()).hexdigest()[:24]
        nodes.setdefault(to_id, {"kind": "http_endpoint", **endpoint, "evidence": evidence[:1]})
        resolution, basis = "resolved", "route_rule"
    elif target:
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
    route = {"match": match_value, "rewrite": flow_rewrite(rule.get("rewrite")), "payload_passthrough": rule.get("payload_passthrough"),
             "gateway_kind": first["kind"], **{key: first[key] for key in ROUTE_KEYS if key in first},
             **({"conditions": rule["conditions"]} if rule.get("conditions") else {})}
    if rule.get('service_target'):
        route['service_target'] = rule['service_target']
    if match_value:
        edge_scope, why = edge_of(gateway, rule, route_map["gateways"], route_map["catalog"])
        scope = "unknown"
        if first["kind"] == "nginx" and basis == "service_name" and rule.get("target_confirmed") and edge_scope is not None:
            scope = "public" if edge_scope else "internal"
            basis, resolution = "route_rule", "resolved"
        host = first.get("host") or first.get("host_pattern") or first.get("host_unresolved")
        forward = {"scope": scope, "environment": first.get("env"), "host": host,
                   "host_independent": bool(first.get("host_independent")),
                   "disposition": "blocked" if first.get("denied") else "forward",
                   "reason": "gateway deny all" if first.get("denied") else why if first["kind"] == "nginx" else "forwarding candidate",
                   "match": match_value, "source": evidence[0]}
        if first.get("access_controls"):
            forward["controls"] = first["access_controls"]
        if first.get("local_response"):
            status = first["local_response"]
            forward.update(disposition="blocked" if status in ("403", "404") else "local",
                           reason=f"gateway return {status}" if status.isdigit() else "handled by gateway")
        records = [forward]
        for excluded in [*rule.get("shadowed", ()), *first.get("peer_stops", ())]:
            kind = "exact" if "exact" in excluded else "prefix"
            status = excluded.get("status")
            overridden = excluded.get("overridden")
            records.append({"scope": "unknown", "environment": first.get("env"), "host": excluded.get("host", host),
                            "disposition": "blocked" if status else "overridden" if overridden else "local",
                            "reason": f"gateway return {status}" if status else
                                      "more specific forwarding rule" if overridden else "handled by gateway",
                            "match": {"kind": kind, "path": excluded[kind], "methods": ["*"]},
                            "source": {"file": excluded["file"], "line": excluded["line"]}})
        route["access_scope_evidence"] = records
    edge = {"from": from_id, "to": to_id, "kind": "route", "resolution": resolution, "evidence": evidence, "route": route}
    if basis:
        edge["basis"] = basis
    return edge


def _entry_edges(route_map: dict, nodes: dict, edges: list, written: dict) -> None:
    """route.edge on the rules of a gateway no route forwards to (where requests come in): is it reachable from
    outside, by the same judgement as the exposure of the APIs (edge_of). Not known: left out, like the exposure's."""
    routes = [(index, edge) for index, edge in enumerate(edges) if edge["kind"] == "route"]
    forwarded = {edge["to"] for _, edge in routes}
    for _, edge in routes:
        if edge["from"] in forwarded:
            continue
        gateway = str(nodes[edge["from"]]["name"])
        rule = written.get(id(edge)) or next(        # the analyzer's own Spring routes: the rule of the same route id
            (r for r in route_map["rules"] if str(r["from_service"]) == gateway
             and r["evidence"][0].get("route_id") == edge["route"].get("route_id")), {"evidence": [{}]})
        reachable, _ = edge_of(gateway, rule, route_map.get("gateways") or [], route_map.get("catalog") or [])
        if reachable is not None:
            edge["route"]["edge"] = reachable


def analyze_routing(files: dict[str, str], apis: list[dict], repo_label: str, nodes: dict[str, dict],
                    edges: list[dict], issues: list[dict], declaration: str | None = None,
                    extra: dict | None = None, code_routes=None, local_ports: dict | None = None) -> dict:
    """Add route edges for gateways the analyzer does not read, set apis[i]["exposure"], and return the routing facts
    for code_flow.json (gateways, skipped rules, reachability, catalog, declaration). code_routes: the language
    adapter's reader of gateway route declarations in code (see extract_route_map). local_ports: port -> service of
    servers a language adapter read the listening port of (the uvicorn --port), for a gateway target on localhost."""
    operations = [{"id": str(index), "service": api["service"]["name"], "method": api["method"], "path": api["path"],
                   "source": {"file": api["code"]["file"], "line": api["code"]["line"]}}
                  for index, api in enumerate(apis) if api["method"] and api["path"]]
    route_map = extract_route_map(files, {"operations": operations, **({"local_ports": local_ports} if local_ports
                                                                     else {})}, repo_label,
                                  {"routing_declaration_text": declaration} if declaration is not None else None,
                                  code_routes=code_routes)
    compose = analyze_compose(files)
    if extra:      # rules a language analyzer read from code (Express proxy middleware): same shape, same handling
        from sade_code_worker.scan.routing.proxy_targets import service_target
        for rule in extra.get('rules') or []:
            if rule.get('target_endpoint'):
                rule['service_target'] = service_target(rule, extra, compose)
                # A transport host (including a package name) is not proof of a logical service.
                rule['target_service'] = (rule['service_target'].get('service')
                                          if rule['service_target']['resolution'] == 'resolved' else None)
        route_map["rules"] = [*route_map["rules"], *extra.get("rules", [])]
        route_map["skipped"] = [*(route_map.get("skipped") or []), *extra.get("skipped", [])]
    for rule in route_map["rules"]:
        source = rule["evidence"][0]
        if source["kind"] != "nginx":
            continue
        gateway, target = rule["from_service"], rule.get("target_service")
        rule["target_confirmed"] = bool(target and (
            compose.host_candidates(gateway, target) == {target}
            or any(row.get("kind") == "declared" and row.get("name") == target and row.get("service") == target
                   for row in route_map["catalog"])))
    written = {}
    for rule in route_map["rules"]:
        first = rule["evidence"][0]
        if first["kind"] in ("spring-cloud-gateway", "zuul") and CONFIG_FILE.search(first["file"]):
            continue               # the analyzer's _gateway_edges / _zuul_edges already wrote it
        edges.append(_route_edge(rule, nodes, route_map))
        written[id(edges[-1])] = rule
    if extra:
        from sade_code_worker.scan.routing.proxy_receivers import enrich_receivers
        enrich_receivers(apis, nodes, edges, extra, compose)
        # A confirmed proxy receiver has forwarding evidence, not a direct target_api on the transport edge.
        confirmed = {f"/edges/{index}/target_api": f"/edges/{index}/http_call/forwarding"
                     for index, edge in enumerate(edges) if "target_api" not in edge
                     and (edge.get("http_call") or {}).get("forwarding", {}).get("resolution") == "resolved"}
        for issue in issues:
            if issue["code"] == "TARGET_API_UNRESOLVED" and issue["at"] in confirmed:
                issue["at"] = confirmed[issue["at"]]
    _entry_edges(route_map, nodes, edges, written)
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
    facts = _drop_nulls({key: route_map[key] for key in ("gateways", "skipped", "not_read", "reachability", "catalog", "declaration",
                                            "service_aliases")
            if route_map.get(key)})
    facts["source"] = "request" if declaration is not None else "repository" if route_map.get("declaration") else "automatic"
    return facts
