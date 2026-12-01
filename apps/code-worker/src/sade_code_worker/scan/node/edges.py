"""code_flow nodes and edges of Node.js services, from the FlowTracer's sinks (same shapes as the Spring analyzer)."""

import re
from hashlib import sha256

from sade_code_worker.scan.database_deployments import compose_deployment
from sade_code_worker.scan.node.databases import Database, DatabaseFinder, _node
from sade_code_worker.scan.node.flows import FlowTracer, http_target

GRAPH_SCOPE = ("Calls declared in source from API handlers, resolved by static evaluation of the JavaScript / "
               "TypeScript sources (imports, Nest constructor injection, class methods, callbacks). Not runtime proof.")


# client libraries that name their database system by themselves
UNADDRESSED_SYSTEMS = {"mongoose": "mongodb", "mongodb": "mongodb"}


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", value).strip("_")


def next_package(adapter, directory: str) -> bool:
    """The service directory is a Next.js app (`next` in its package.json)."""
    data = adapter.ix.packages.get(directory)
    return isinstance(data, dict) and any("next" in (data.get(key) or {}) for key in ("dependencies", "devDependencies"))


class _DatabaseFlowTracer(FlowTracer):
    def sink(self, call, value, ctx):
        sink = super().sink(call, value, ctx)
        if sink is not None and sink.kind == "db":
            root = self.library_root(value)
            sink.connection_creator = root[2] if root else None
        return sink


def _deployed_database(database, settings, facts):
    deployment = compose_deployment(settings)
    if not deployment or not database.connection_id:
        return database
    fact = facts.get((settings.name, *deployment, database.connection_id))
    if fact is None:
        return database
    values, evidence = fact
    configured = database.node or {}
    if any(configured.get(a) is not None and values[b] is not None and configured[a] != values[b]
           for a, b in (("system", "system"), ("host", "host"), ("port", "port"), ("name", "database"))):
        return Database(database.library, None, database.evidence, "Source and deployment connection fields conflict",
                        database.connection_id)
    node = _node(values["system"], values["host"], values["port"], values["database"], evidence)
    if node:
        node["evidence"].append(database.evidence)
    return Database(database.library, node, evidence, "Partial deployment database facts",
                    database.connection_id, partial=any(value is None for value in values.values()))


def build_flows(adapter, starts, services, files, nodes, edges, issues, service_node_id, deployment_databases=None) -> dict:
    """starts: (entry api {service, method, path}, handler FuncV, service name). Returns call_graph."""
    by_name = {settings.name: (directory, settings) for directory, settings in services.items()}
    roots = sorted(services, key=len, reverse=True)

    def service_of(path: str) -> str:
        owner = next((root for root in roots if root == "." or path.startswith(root + "/")), None)
        return services[owner].name if owner is not None else next(iter(by_name), "service")

    tracer = _DatabaseFlowTracer(adapter)
    # A handler can serve a literal collection route and another mount which supplies parent parameters.
    params_by_handler = {}
    for entry, func, service, _, _, framework in starts:
        if framework == "express" and func is not None:
            params_by_handler.setdefault((service, func.file.rel, func.node.id), set()).update(
                re.findall(r"\{(\w+)\}", entry["path"]))
    for entry, func, service, wrapper, hooks, framework in starts:
        if func is not None:
            absent = ()
            if framework == "express" and re.fullmatch(r"/[\w./-]*", entry["path"]):
                absent = params_by_handler[(service, func.file.rel, func.node.id)]
            tracer.trace(entry, func, service, wrapper, hooks, absent)
    tracer.orphan_sites(files, service_of)
    # Function diagnostics refer to source locations shared by all API callers.
    seen_issues = set()
    for issue in tracer.result.issues:
        key = (issue["code"], issue["at"], issue["detail"])
        if key not in seen_issues:
            seen_issues.add(key)
            issues.append(issue)

    databases: dict[str, tuple] = {}
    reported: set = set()
    unresolved: dict = {}       # (directory, library) -> [DATABASE_UNRESOLVED issue, unresolved edge count]
    for entry, sink, site, via, service in tracer.result.edges:
        directory, settings = by_name.get(service, (".", None))
        service_id = service_node_id(directory, service)
        nodes.setdefault(service_id, {"kind": "service", "name": service, "evidence": [site]})
        base = {"from": service_id, "evidence": [site], "via": via}
        if sink.entry_origin:
            base["entry_origin"] = sink.entry_origin
        if sink.conditional:
            base["conditional_call"] = True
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
                finder = DatabaseFinder(adapter, files, env)
                databases[directory] = (finder, finder.find(directory))
            finder, available = databases[directory]
            family = {"drizzle": {"drizzle", "postgres", "pg", "mysql2"}}.get(sink.library, {sink.library})
            direct = finder.for_creator(getattr(sink, "connection_creator", None))
            found = [direct] if direct and direct.library in family else [db for db in available if db.library in family]
            if len(found) == 1:
                database = found[0]
                # A constructor reused with different argument values does not
                # identify one deployment connection by source location alone.
                if not any(db.connection_id == database.connection_id and db != database for db in available):
                    found = [_deployed_database(database, settings, deployment_databases or {})]
            targets = [database for database in found if database.node is not None]
            detail = {"operation": sink.operation,
                      "tables": [{"name": sink.table}] if sink.table else None,
                      "repository_call": {"type_name": sink.receiver or sink.library, "method_name": sink.call or "call"}}
            if sink.entity:
                detail["entity_type"] = sink.entity
            if sink.query:
                detail["query"] = {"language": "sql", "statement": sink.query[:4000]}
            system = UNADDRESSED_SYSTEMS.get(sink.library)
            if not targets and system and next_package(adapter, directory):
                # Next.js: the client library fixes the database system (mongoose -> MongoDB) while the address
                # lives in an env file outside the source. One node per service and system, address unknown, so
                # the collections each API reaches stay on the graph; a candidate, never a guessed host or name.
                target = "database_" + _slug(f"{directory}_{system}_address_unknown")
                connection = found[0].evidence if len(found) == 1 else site
                nodes.setdefault(target, {"kind": "database", "system": system, "name": None, "host": None,
                                          "port": None, "evidence": [connection]})
                edges.append({**base, "to": target, "kind": "database_access", "resolution": "candidate",
                              "basis": "code_reference", "evidence": [site, connection], "database": detail})
                if (directory, sink.library, "unaddressed") not in reported:
                    reported.add((directory, sink.library, "unaddressed"))
                    problems = "; ".join(database.problem for database in found if database.problem)
                    issues.append({"code": "DATABASE_CANDIDATE", "at": "/nodes",
                                   "detail": f"{sink.library} datasource of {service}: {system} from the client library, "
                                             f"host and database name not in the scanned deployment settings"
                                             + (f" ({problems})" if problems else "")})
            elif not targets:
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
                resolution = "resolved" if len(found) == 1 and not targets[0].partial else "candidate"
                if resolution == "candidate" and (directory, sink.library, "candidate") not in reported:
                    reported.add((directory, sink.library, "candidate"))
                    issues.append({"code": "DATABASE_CANDIDATE", "at": "/nodes",
                                   "detail": f"Partial or ambiguous {sink.library} datasource destination for {service}"})
                for database in targets:
                    node = database.node
                    identity = (directory, database.connection_id, node["system"], node["host"], node["port"], node["name"])
                    target = "database_" + sha256(repr(identity).encode()).hexdigest()[:24]
                    nodes.setdefault(target, node)
                    edges.append({**base, "to": target, "kind": "database_access", "resolution": resolution,
                                  "basis": "configured_address", "evidence": [site, database.evidence],
                                  "database": detail})
        if not entry and not sink.entry_origin:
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
