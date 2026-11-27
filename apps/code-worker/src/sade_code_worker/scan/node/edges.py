"""code_flow nodes and edges of Node.js services, from the FlowTracer's sinks (same shapes as the Spring analyzer)."""

import re

from sade_code_worker.scan.node.databases import DatabaseFinder
from sade_code_worker.scan.node.flows import FlowTracer, http_target

GRAPH_SCOPE = ("Calls declared in source from API handlers, resolved by static evaluation of the JavaScript / "
               "TypeScript sources (imports, Nest constructor injection, class methods, callbacks). Not runtime proof.")


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", value).strip("_")


def build_flows(adapter, starts, services, files, nodes, edges, issues, service_node_id) -> dict:
    """starts: (entry api {service, method, path}, handler FuncV, service name). Returns call_graph."""
    by_name = {settings.name: (directory, settings) for directory, settings in services.items()}
    roots = sorted(services, key=len, reverse=True)

    def service_of(path: str) -> str:
        owner = next((root for root in roots if root == "." or path.startswith(root + "/")), None)
        return services[owner].name if owner is not None else next(iter(by_name), "service")

    tracer = FlowTracer(adapter)
    for entry, func, service, wrapper, hooks in starts:
        if func is not None:
            tracer.trace(entry, func, service, wrapper, hooks)
    tracer.orphan_sites(files, service_of)
    issues.extend(tracer.result.issues)

    databases: dict[str, list] = {}
    reported: set = set()
    unresolved: dict = {}       # (directory, library) -> [DATABASE_UNRESOLVED issue, unresolved edge count]
    for entry, sink, site, via, service in tracer.result.edges:
        directory, settings = by_name.get(service, (".", None))
        service_id = service_node_id(directory, service)
        nodes.setdefault(service_id, {"kind": "service", "name": service, "evidence": [site]})
        base = {"from": service_id, "evidence": [site], "via": via}
        if entry:
            # the code_flow contract's api reference is {method, path}; the service is the edge's `from` node
            base["entry_api"] = {"method": entry["method"], "path": entry["path"]}
        if sink.kind == "http":
            scheme, host, port, path = http_target(sink.url)
            edge = {**base, "to": None, "kind": "http_call", "resolution": "unresolved",
                    "http_call": {"method": sink.method, "path": path if sink.path_known else None,
                                  "library": sink.library}}
            if host:
                target = "http_" + _slug(f"{directory}_{scheme}_{host}_{port or ''}")
                nodes.setdefault(target, {"kind": "http_endpoint", "scheme": scheme, "host": host, "port": port,
                                          "evidence": [site]})
                edge.update(to=target, resolution="resolved", basis="code_reference")
            edges.append(edge)
            if not host:
                issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": f"/edges/{len(edges) - 1}",
                               "detail": f"{sink.library} request destination unresolved at {site['file']}:{site['line']}"
                                         + (f": {sink.unresolved}" if sink.unresolved else "")})
        else:
            if directory not in databases:
                env = settings.env if settings is not None else {}
                databases[directory] = DatabaseFinder(adapter, files, env).find(directory)
            family = {"drizzle": {"drizzle", "postgres", "pg", "mysql2"}}.get(sink.library, {sink.library})
            found = [database for database in databases[directory] if database.library in family]
            targets = [database for database in found if database.node is not None]
            detail = {"operation": sink.operation,
                      "tables": [{"name": sink.table}] if sink.table else None,
                      "repository_call": {"type_name": sink.receiver or sink.library, "method_name": sink.call or "call"}}
            if sink.entity:
                detail["entity_type"] = sink.entity
            if sink.query:
                detail["query"] = {"language": "sql", "statement": sink.query[:4000]}
            if not targets:
                edges.append({**base, "to": None, "kind": "database_access", "resolution": "unresolved", "database": detail})
                key = (directory, sink.library)
                if key not in unresolved:
                    problems = "; ".join(database.problem for database in found if database.problem)
                    issue = {"code": "DATABASE_UNRESOLVED", "at": "/nodes",
                             "detail": f"{sink.library} datasource destination unresolved for {service}"
                                       + (f": {problems}" if problems else "")}
                    issues.append(issue)
                    unresolved[key] = [issue, 0]
                unresolved[key][1] += 1
            else:
                resolution = "resolved" if len(targets) == 1 else "candidate"
                if len(targets) > 1 and (directory, sink.library, "candidate") not in reported:
                    reported.add((directory, sink.library, "candidate"))
                    issues.append({"code": "DATABASE_CANDIDATE", "at": "/nodes",
                                   "detail": f"Multiple {sink.library} datasource destinations for {service}"})
                for database in targets:
                    node = database.node
                    target = "database_" + _slug(f"{directory}_{node['system']}_{node['host'] or ''}_{node['name'] or ''}")
                    nodes.setdefault(target, node)
                    edges.append({**base, "to": target, "kind": "database_access", "resolution": resolution,
                                  "basis": "configured_address", "evidence": [site, database.evidence],
                                  "database": detail})
        if not entry:
            issues.append({"code": "ENTRY_API_UNRESOLVED", "at": f"/edges/{len(edges) - 1}",
                           "detail": f"No API handler path confirmed for call at {site['file']}:{site['line']}"})
    for issue, count in unresolved.values():
        # every database_access edge of this datasource stays unresolved for this one reason: said here once, with
        # the count. Each such edge still gets its own EDGE_UNRESOLVED from the artifact builder (code_flow contract:
        # a destination-less edge needs an issue at /edges/{index})
        issue["detail"] += f" ({count} database_access edge{'s' if count != 1 else ''} without a destination)"
    result = tracer.result
    return {"scope": GRAPH_SCOPE, "functions": result.functions,
            "edges": [{"from": a, "to": b, "line": line} for a, b, line in sorted(result.graph_edges)],
            "truncated": False}, tracer
