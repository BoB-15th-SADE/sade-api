"""Node.js (built-in http), Express and NestJS: the Node side of CodeScan, producing the same Analysis as Spring.

Pipeline per scan: detect backend packages -> deployment settings (service names, NODE_ENV, process.env) ->
static engine (scan/node/engine, tree-sitter + symbolic evaluation, nothing executed) -> application scope
(NestJS module graph, Express mounts) -> API rows / DTOs / issues -> outbound HTTP and database edges, privacy flows.
"""

import re
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from sade_code_worker.node_sources import extensionless_entries
from sade_code_worker.scan.compose_config import ComposeIndex
from sade_code_worker.scan.node import convert
from sade_code_worker.scan.request_versions import distinct_versions
from sade_code_worker.scan.node.detect import NodePackage, node_packages
from sade_code_worker.scan.node.settings import ServiceSettings, resolve_services
from sade_code_worker.scan.model import Analysis

ENGINE_TIMEOUT_SECONDS = 600
SOURCE = re.compile(r"\.(?:[cm]?js|[cm]?ts|[jt]sx|json|ya?ml|prisma)$|(?:^|/)\.env(?:\..+)?$")


@dataclass
class NodeScan:
    analysis: Analysis
    packages: list[NodePackage]
    services: dict[str, ServiceSettings]           # package / project directory -> settings
    report: dict = field(default_factory=dict, repr=False)
    gateway: dict = field(default_factory=dict)    # Express proxy middleware as routing rules {rules, skipped}
    ledger: object = field(default=None, repr=False)   # shared-IR facts (scan/ir)


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", value).strip("_")


def service_node_id(directory: str, name: str) -> str:
    return "service_" + _slug(directory + "_" + name)


def _materialize(files: dict[str, str], root: Path, entry_files: set[str]) -> None:
    """The engine reads a folder: write the snapshot's Node-relevant files (text unchanged, so lines stay valid)."""
    for path, text in files.items():
        if path not in entry_files and not SOURCE.search(path) and PurePosixPath(path).name not in {"Dockerfile"}:
            continue
        target = root / PurePosixPath(path)
        if root not in target.resolve().parents:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="")


@contextmanager
def _engine(files: dict[str, str], services: dict[str, ServiceSettings], next_apps: set[str], dependency_data=None):
    """The static engine over a folder holding the snapshot's files; the folder lives while the caller reads."""
    from sade_code_worker.scan.node.engine.node_adapter import NodeAdapter
    from sade_code_worker.scan.node.engine.next_auth import nextauth_v4_version
    from sade_code_worker.scan.node.express_version import package_versions, versions as express_versions
    limit = sys.getrecursionlimit()
    with tempfile.TemporaryDirectory(prefix="sade-node-") as folder:
        root = Path(folder).resolve()
        entry_files = extensionless_entries(files)
        _materialize(files, root, entry_files)
        config = {"service_roots": {directory: settings.name for directory, settings in services.items()},
                  "nextjs": bool(next_apps), "next_app_roots": next_apps, "source_startup": True, "entry_files": entry_files,
                  "analysis_timeout_seconds": ENGINE_TIMEOUT_SECONDS, "express_versions": express_versions(files)}
        if next_apps:
            config["nextauth_versions"] = package_versions(files, "next-auth", nextauth_v4_version)
        adapter = NodeAdapter(root, config)
        from sade_code_worker.scan.ir import NODE, enabled
        if enabled(*NODE):
            from sade_code_worker.scan.ir.facts import Ledger
            adapter.ir = Ledger()
        adapter.ev.routing_controller_versions = package_versions(
            files, 'routing-controllers', lambda value: value if isinstance(value, str) else None)
        adapter.ev.dependency_data = dependency_data or {}
        from sade_code_worker.scan.node.databases import CONNECTION_MODULES
        adapter.ev.connection_modules = CONNECTION_MODULES
        env_values: dict[str, dict] = {}
        for directory, settings in services.items():
            package = adapter.ix.package_of(directory + "/x.js" if directory != "." else "x.js")
            current = {key: value for key, value in settings.env.items()}
            if package in env_values:          # Nest monorepo projects sharing one package.json: keep what agrees
                current = {key: value for key, value in env_values[package].items() if current.get(key) == value}
            env_values[package] = current
        adapter.ev.env_values = env_values
        from sade_code_worker.scan.node.settings import _parse_env
        adapter.ev.dotenv_sources = {path: _parse_env(path, source) for path, source in files.items()
                                     if PurePosixPath(path).name.startswith('.env')}
        if any(b"registerAs" in f.src or b"ConfigService" in f.src for f in adapter.ix.files.values()):
            from sade_code_worker.scan.node.nest_config import ConfigLookup
            adapter.ev.config_lookup = ConfigLookup(adapter)
        report = adapter.scan()
        sys.setrecursionlimit(max(limit, 8000))
        try:
            from sade_code_worker.scan.node.nest_modules import controller_classes
            yield adapter, report, adapter.applications, controller_classes(adapter)
        finally:
            sys.setrecursionlimit(limit)


def analyze_node(files: dict[str, str], compose: ComposeIndex, *, scan_root: str | None = None,
                 requested_profiles: dict[str, list[str]] | None = None,
                 packages: list[NodePackage] | None = None, sensitive_rules: dict | None = None,
                 taken_names: set[str] | frozenset = frozenset(), deployment_databases: dict | None = None,
                 dependency_data: dict | None = None, compiler_reports: dict | None = None) -> NodeScan:
    packages = node_packages(files, scan_root) if packages is None else packages
    services = resolve_services(packages, files, compose, requested_profiles, scan_root, taken_names)
    inventory_issues: list[dict] = []
    flow_issues: list[dict] = list(compose.issues)
    for package in packages:
        for framework, evidence in sorted(package.unsupported.items()):
            inventory_issues.append({"code": "FRAMEWORK_UNSUPPORTED", "at": "/apis",
                                     "detail": f"{framework} is a dependency of {package.manifest_file} "
                                               f"({evidence['file']}:{evidence['line']}); its APIs are not listed"})
    supported = [package for package in packages if package.frameworks]
    if not supported:
        return NodeScan(Analysis([], {}, {}, [], inventory_issues, flow_issues), packages, services)
    next_apps = {p.directory for p in supported if "nextjs" in p.frameworks}
    with _engine(files, services, next_apps, dependency_data) as (adapter, report, applications, controllers):
        if compiler_reports:
            from sade_code_worker.scan.node.compiler import CompilerCalls
            adapter.compiler_calls = CompilerCalls(adapter, services, compiler_reports, flow_issues)
        return _analyze(files, packages, supported, services, adapter, report, applications, controllers,
                        inventory_issues, flow_issues, sensitive_rules, deployment_databases)


def _dangling_refs(apis: list[dict], definitions: dict, issues: list[dict]) -> None:
    """A reference to a schema the scan did not find (a JSON Schema $id it could not read, a name another tool
    registers) is an unresolved type with an issue, never a reference to nothing."""
    def walk(value, at):
        if isinstance(value, dict):
            ref = value.get("$ref")
            if isinstance(ref, str) and ref.removeprefix("#/$defs/") not in definitions:
                value.clear()
                value["state"] = "unresolved"
                issues.append({"code": "TYPE_UNRESOLVED", "at": at,
                               "detail": f"Schema reference {ref.removeprefix('#/$defs/')[:120]} is not a schema the scan read"})
                return
            for key, child in value.items():
                walk(child, f"{at}/{str(key).replace('~', '~0').replace('/', '~1')}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(child, f"{at}/{index}")
    for index, api in enumerate(apis):
        walk(api["fields"], f"/apis/{index}/fields")
    for name, schema in definitions.items():
        walk(schema, "/$defs/" + name.replace("~", "~0").replace("/", "~1"))


def _registered_operations(operations):
    """Group proven mutually exclusive startup variants for the Inventory projection."""
    groups = {}
    for index, op in enumerate(operations):
        registration = op.get("registration") or {}
        handoff = registration.get("handoff")
        if op.get("framework") != "fastify" or not handoff or not op.get("method") or not op.get("path"):
            continue
        key = (op["service"], op["method"], op["path"], tuple(sorted(handoff.items())))
        modes = groups.setdefault(key, {})
        modes.setdefault(registration["mode"], []).append(index)
    omitted, alternatives = set(), {}
    for modes in groups.values():
        if len(modes.get("normal", [])) != 1 or len(modes.get("standby", [])) != 1:
            continue
        normal, standby = modes["normal"][0], modes["standby"][0]
        omitted.add(standby)
        alternatives[normal] = operations[standby]
    for index, op in enumerate(operations):
        if index not in omitted:
            if index in alternatives:
                standby = alternatives[index]
                alternate = {**standby["registration"], "route": standby["source"], "handler": standby["handler"],
                             "responses": convert.response_rows(standby.get("responses")) or None,
                             "response_evidence": convert.response_evidence_rows(standby.get("response_evidence", []))}
                evidence = [{**record, "conditions": [f"startup: {variant['registration']['mode']}",
                                                       *record.get("conditions", [])]}
                            for variant in (op, standby) for record in variant.get("response_evidence", [])]
                yield {**op, "registration": {**op["registration"], "alternates": [alternate]},
                       "response_evidence": evidence,
                       "openapi_security": (op.get("openapi_security")
                                            if op.get("openapi_security") == standby.get("openapi_security") else None)}
            else:
                yield op


def _analyze(files, packages, supported, services, adapter, report, applications, controllers,
             inventory_issues, flow_issues, sensitive_rules, deployment_databases) -> NodeScan:
    if any("node-http" in package.frameworks for package in supported):
        from sade_code_worker.scan.node import node_http
        roots = sorted(services, key=len, reverse=True)

        def service_of(path: str) -> str:
            owner = next((root for root in roots if root == "." or path.startswith(root + "/")), ".")
            return services[owner].name if owner in services else PurePosixPath(owner).name
        http_dirs = {package.directory for package in supported if "node-http" in package.frameworks}
        http_files = {path: text for path, text in files.items()
                      if any(directory == "." or path.startswith(directory + "/") for directory in http_dirs)}
        http_ops, http_issues = node_http.extract(http_files, service_of)
        report["operations"].extend(http_ops)
        inventory_issues.extend(http_issues)
    if any("fastify" in package.frameworks for package in supported):
        from sade_code_worker.scan.node.fastify import fastify_operations
        before = dict(adapter.ev.exceeded)
        fastify_ops, fastify_issues = fastify_operations(adapter, files, supported)
        report["operations"].extend(fastify_ops)
        inventory_issues.extend(fastify_issues)
        # the reader turns a value it cannot compute into "unknown", the evaluation limit included: say it was reached
        hit = [kind for kind, count in sorted(adapter.ev.exceeded.items()) if count > before.get(kind, 0)]
        if hit:
            limits = {"deadline": f"the scan deadline ({ENGINE_TIMEOUT_SECONDS}s, evaluation stops at 70%)",
                      "steps": "the step budget of an analysis unit"}
            inventory_issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                                     "detail": "Fastify registrations were read until " + " and ".join(limits[kind] for kind in hit)
                                               + " ran out: routes registered past that point are not listed"})
    language_of = {path: ("typescript" if re.search(r"\.[cm]?tsx?$", path) else "javascript") for path in files}
    by_name = {settings.name: settings for settings in services.values()}

    apis: list[dict] = []
    metas: list[dict] = []
    eligible: list[bool] = []
    starts: list[tuple] = []                     # (entry api, handler function, service) for flows and privacy
    wrappers: dict = {}                          # API index -> route wrapper handler (flows only)
    hooks: dict = {}                             # API index -> route hook functions (flows only)
    request_paths: dict = {}                     # API index -> code on its request path besides the handler (privacy)
    reported: set = set()
    shared: dict = {}                            # (code, detail) -> (issue, API indexes): see the loop
    nest_scope = _nest_scope(applications, controllers, inventory_issues)
    for op in _registered_operations(report["operations"]):
        notes = {item.get("code") for item in op.get("diagnostics") or []}
        where = f"{op['source']['file']}:{op['source']['line']}"
        if "ROUTER_MOUNT_NOT_FOUND" in notes or "APP_BINDING_ASSUMED" in notes:
            key = ("mount", op.get("handler"), op["source"]["file"])
            code = "CONTROLLER_NOT_IN_APPLICATION" if "ROUTER_MOUNT_NOT_FOUND" in notes else "APPLICATION_SCAN_UNRESOLVED"
            if key not in reported:
                reported.add(key)
                inventory_issues.append({"code": code, "at": "/apis",
                                         "detail": f"Routes of the router at {where} are not mounted by any application "
                                                   f"the scan reads; they are not listed"})
            continue
        conditions: list[str] = []
        if op.get("framework") == "nestjs" and nest_scope is not None:
            controller = (op.get("nest") or {}).get("controller")
            verdict = nest_scope.get((op["source"]["file"], controller))
            if verdict is None:
                named = [value for (file, name), value in nest_scope.items() if name == controller]
                verdict = named[0] if len(named) == 1 else None
            if verdict is None or verdict == "excluded":
                continue
            conditions = op.get("application_conditions", verdict)
        api, meta, issues = convert.convert_operation(op, op["service"], language_of.get(op["source"]["file"], "javascript"))
        if op.get("framework") in ("express", "nestjs", "nextjs"):
            sites = [*op.get("registration_sites", ())]
            sites.extend({**evidence, "rule": "mount"} for evidence in reversed(op.get("mounted_by", ())))
            sites.append({**op["source"], "rule": "declaration"})
            handler = adapter.handler_funcs.get(op["id"])
            if handler is not None:
                sites.append(handler.file.evidence(handler.node, "handler"))
            api["code"]["registration_chain"] = [
                {"kind": site["rule"], "file": site["file"], "line": site["line"],
                 **({"condition": site["condition"]} if site.get("condition") else {})}
                for site in sites
            ]
        if "registration" in op:
            api["code"]["registration"] = op["registration"]
        index = len(apis)
        apis.append(api)
        metas.append(meta)
        if api["method"] and api["path"]:
            starts.append(({"service": op["service"], "method": api["method"], "path": api["path"]},
                           adapter.handler_funcs.get(op.get("id")), op["service"], index))
            if op.get("id") in adapter.wrapper_funcs:
                wrappers[index] = adapter.wrapper_funcs[op["id"]]
            if op.get("id") in adapter.hook_funcs:
                hooks[index] = adapter.hook_funcs[op["id"]]
            from sade_code_worker.scan.node.privacy import request_path
            # files a route goes through to its registration (plugins); None when the reader did not record it
            through = {site[0] for site in op["registration_site"]} | {op["source"]["file"]} if op.get("registration_site") else None
            request_paths[index] = (request_path(adapter, op), op.get("framework"), op["service"], through)
        eligible.append(bool(api["path"]) and "{" not in (op.get("raw_path") or ""))
        for issue in issues:
            if issue.pop("shared", False):
                # the same wrapper line decides it for every API that goes through it: one issue, with the count
                key = (issue["code"], issue["detail"])
                if key in shared:
                    shared[key][1].append(index)
                    continue
                entry = {**issue, "at": f"/apis/{index}" + issue["at"]}
                shared[key] = (entry, [index])
                inventory_issues.append(entry)
                continue
            inventory_issues.append({**issue, "at": f"/apis/{index}" + issue["at"]})
        if conditions:
            inventory_issues.append({"code": "API_CONDITIONAL", "at": f"/apis/{index}",
                                     "detail": "Activation depends on runtime configuration: " + "; ".join(conditions)})
    for entry, indexes in shared.values():
        if len(indexes) > 1:
            entry["detail"] = (entry["detail"] + f" (applies to {len(indexes)} APIs: /apis/"
                               + ", /apis/".join(str(index) for index in indexes[:20])
                               + (", …" if len(indexes) > 20 else "") + ")")[:2000]
    inventory_issues.extend(convert.global_issues(report))
    from sade_code_worker.scan.node.library import library_apis
    declared = {(api["service"]["name"], api["method"], api["path"]) for api in apis}
    if getattr(adapter, "ir", None) is not None:      # Fastify and Next.js: their listed rows, transcribed (stage 6)
        from sade_code_worker.scan.ir.listed import record_listed_route
        for api in apis:
            if api["code"].get("framework") in ("fastify", "nextjs"):
                record_listed_route(adapter.ir, api, "listed")
    for api in library_apis(adapter, report, packages, files, language_of, inventory_issues):
        if (api["service"]["name"], api["method"], api["path"]) in declared:
            continue                     # a handler declared on the same route wins, as for Spring
        apis.append(api)
        if getattr(adapter, "ir", None) is not None:
            from sade_code_worker.scan.node.ir_facts import record_library_route
            record_library_route(adapter.ir, api)
        metas.append({"parameters_required": []})
        eligible.append(False)

    seen_apis: dict = {}
    for index, api in enumerate(apis):                # like Spring: same service, method and path twice
        if api["method"] is None or api["path"] is None:
            continue
        identity = (api["service"]["name"], api["method"], api["path"])
        previous = seen_apis.setdefault(identity, [])
        conflict = next((i for i in previous if not distinct_versions([apis[i], api])), None)
        if conflict is not None:
            inventory_issues.append({"code": "API_DUPLICATE", "at": f"/apis/{index}",
                                     "detail": f"{api['code']['file']}:{api['code']['line']} conflicts with /apis/{conflict}"})
        previous.append(index)
    definitions, constraints, sources = {}, {}, {}
    for name, schema in (report.get("components") or {}).items():
        definitions[name] = convert.type_node(schema)
        if isinstance(schema, dict):
            if kept := convert.constraints(schema):
                constraints[name] = kept
            evidence = schema.get("x-sade-evidence")
            if isinstance(evidence, list) and evidence and isinstance(evidence[0], dict) and evidence[0].get("file"):
                sources[name] = {"file": evidence[0]["file"], "line": evidence[0].get("line")}

    _dangling_refs(apis, definitions, inventory_issues)
    nodes: dict[str, dict] = {}
    for directory, settings in services.items():
        rows = [api for api in apis if api["service"]["name"] == settings.name]
        if not rows:
            continue
        evidence = [settings.name_source] if settings.name_source and settings.name_source.get("file") else             [{"file": rows[0]["code"]["file"], "line": rows[0]["code"]["line"]}]
        node = nodes.setdefault(service_node_id(directory, settings.name),
                                {"kind": "service", "name": settings.name, "evidence": evidence})
        if settings.other_names:
            node.setdefault("aliases", settings.other_names)
        if settings.name_taken is not None:
            inventory_issues.append({"code": "SERVICE_NAME_FALLBACK", "at": "/apis",
                                     "detail": f"Another service of the scan is already named {settings.name_taken}; "
                                               f"using the folder path {settings.name} for the service in {directory}"})
        elif settings.name_source is None:
            inventory_issues.append({"code": "SERVICE_NAME_FALLBACK", "at": "/apis",
                                     "detail": f"Using folder name for service in {directory}"})
    profiles = {directory: {"service": settings.name, "framework": "node",
                            **({"requested_profiles": [settings.node_env]}
                               if settings.env.get("NODE_ENV", (None, {}))[1].get("origin") == "scan_request" else {}),
                            "profiles": [settings.node_env] if settings.node_env else [], "unknown": False,
                            "sources": settings.node_env_sources}
                for directory, settings in services.items() if settings.name in by_name}
    from sade_code_worker.scan.node.edges import build_flows
    edges: list[dict] = []
    call_graph, tracer = build_flows(adapter, [(entry, func, service, wrappers.get(index), hooks.get(index, ()),
                                                apis[index]["code"]["framework"])
                                               for entry, func, service, index in starts],
                                     services, files, nodes, edges, flow_issues, service_node_id, deployment_databases)
    ledger = getattr(adapter, "ir", None)
    if ledger is not None:
        from sade_code_worker.scan.node.ir_facts import record_call, record_services
        record_services(ledger, services)
        for _, sink, site, _, service in tracer.result.edges:
            if sink.kind == "http":
                record_call(ledger, sink, site, service)
    from sade_code_worker.scan.node.privacy import HOOK_READS_URL, HOOK_URL_PERSONAL, NodePrivacy, async_throws, nest_paths, \
        service_paths, sink_sites, database_systems, fill_drizzle_systems
    # database call sites without a destination: the kind their connection code names, for the privacy sinks only
    addressless = {(edge["evidence"][0].get("file"), edge["evidence"][0].get("line")) for edge in edges
                   if edge["kind"] == "database_access" and edge.get("to") is None and edge.get("evidence")}
    systems = database_systems(tracer, adapter, services, files, addressless) if addressless else {}
    privacy = NodePrivacy(tracer, sink_sites(edges, nodes, systems), definitions, sensitive_rules,
                          async_throws(packages, files))
    everywhere = service_paths(files, adapter.service_of)
    nest_wide = nest_paths(adapter) if any(api["code"].get("framework") == "nestjs" for api in apis) else {}
    # a plugin file no route is registered through: where it is registered is not seen, so its hooks count everywhere
    registered = set().union(*(paths[3] for paths in request_paths.values() if paths[3]))
    drizzle_kinds: dict = {}
    for entry, func, start_service, index in starts:
        (functions, reasons), framework, service, through = request_paths.get(index, (([], set()), None, None, None))
        reasons = reasons | everywhere.get((service, framework), set())
        if framework == "nestjs":
            for key, (wide, why) in nest_wide.items():
                route = apis[index]["path"] or ""
                if key == service or isinstance(key, tuple) and key[0] == service and (
                        route == key[1] or route.startswith(key[1] + "/")):
                    functions, reasons = wide + list(functions), reasons | why
        instance = ((apis[index]["code"].get("registration") or {}).get("instance") or {})
        for key, scoped in everywhere.items():
            # what one Fastify instance's options turn on: its routes (all when the API's instance is not known)
            if len(key) == 5 and key[:2] == (service, framework) and (
                    not instance or (instance.get("file"), instance.get("line")) == key[3:]):
                reasons = reasons | scoped
            if len(key) == 3 and key[:2] == (service, framework) and (
                    through is None or key[2] in through or key[2] not in registered):
                reasons = reasons | scoped
        if HOOK_READS_URL in reasons:   # a hook that reads only the URL: partial when the URL carries a personal value
            reasons = reasons - {HOOK_READS_URL} | ({HOOK_URL_PERSONAL} if privacy.url_personal(apis[index], func) else set())
        apis[index]["code"]["privacy_taint"] = privacy.run(entry, func, apis[index], (functions, reasons))
        fill_drizzle_systems(apis[index]["code"]["privacy_taint"]["findings"], start_service, adapter, services, files,
                             drizzle_kinds)
    analysis = Analysis(apis, definitions, nodes, edges, inventory_issues, flow_issues,
                        openapi_meta=metas, openapi_constraints=constraints, definition_sources=sources,
                        api_history_eligible=eligible, call_graph=call_graph, privacy_flows=privacy.output(),
                        active_profiles=profiles)
    from sade_code_worker.scan.node.gateway import listener_facts, proxy_rules
    rules, skipped = proxy_rules(adapter, services, packages)
    gateway = {"rules": rules, "skipped": skipped, "listeners": listener_facts(adapter),
               "container_services": {s.name: s.compose.key for s in services.values() if s.compose is not None}}
    from sade_code_worker.scan.routing.proxy_receivers import transport_key
    from sade_code_worker.scan.node.gateway import _native_method_blocks, _selected_entries, _straight_startup
    gateway['http_transports'] = [
        {'key': transport_key(nodes[e['from']]['name'], e),
         'endpoint': {k: nodes[e['to']][k] for k in ('scheme', 'host', 'port')}}
        for e in edges if e['kind'] == 'http_call' and e.get('to') in nodes
        and nodes[e['to']]['kind'] == 'http_endpoint']
    apps = {}
    # A second active app remains ambiguous even when its port/startup condition is unresolved.
    for router, _, _, _, _, entry, _ in adapter.ev.listen_sites:
        entries = _selected_entries(adapter, router)
        if len(entries) == 1 and entry in entries:
            service = adapter.service_of(router.site or router.file.rel)
            apps.setdefault(service, set()).add(router.key)
    gateway['app_counts'] = {service: len(keys) for service, keys in apps.items()}
    selected_apps = set().union(*apps.values()) if apps else set()
    gateway['receiver_registrations'] = set()
    registrations = {}
    method_blocks = {}
    for router in adapter.ev.routers.values():
        if router.framework != 'express' or router.key not in selected_apps:
            continue
        service = adapter.service_of(router.site or router.file.rel)
        entries = _selected_entries(adapter, router)
        opaque = router.key in adapter.ev.modified_dispatch_apps
        blocked_methods = set()
        for event in router.events:
            if event['kind'] not in {'route', 'use'}:
                continue
            file, node = event['file'], event['node']
            if event['kind'] == 'route' and not isinstance(event.get('method'), str):
                continue
            method = '*' if event['kind'] == 'use' else event['method'].upper()
            key = (service, file.rel, node.start_point[0] + 1, method)
            entry = event.get('startup_entry')
            registrations.setdefault(key, []).append(not opaque and not event['conditions'] and len(entries) == 1
                and entry in entries and _straight_startup(adapter, file, node, entry, event.get('startup_calls', ())))
            method_blocks.setdefault(key, set()).update(blocked_methods)
            if event['kind'] == 'use':
                blocks = _native_method_blocks(adapter, event)
                if blocks is None:
                    opaque = True
                else:
                    blocked_methods.update(blocks)
    gateway['receiver_registrations'] = {key for key, proofs in registrations.items() if all(proofs)}
    gateway['receiver_method_blocks'] = method_blocks
    return NodeScan(analysis, packages, services, report, gateway, ledger)


def _nest_scope(applications, controllers, issues) -> dict | None:
    """(file, controller class) -> [] (registered), [conditions] (registered when they hold) or "excluded".
    None when the scan has no NestJS application entry point at all (then every controller is reported)."""
    if not controllers:
        return None
    verdicts: dict = {}
    for file, name in sorted(controllers):
        reached = [app.controllers[(file, name)] for app in applications if (file, name) in app.controllers]
        if reached:
            verdicts[(file, name)] = min(reached, key=len)
            continue
        incomplete = [app for app in applications if not app.complete]
        if incomplete:
            # the part of the module graph not read may register it: listed, marked uncertain, never dropped
            problems = "; ".join(p for app in incomplete for p in app.problems[:3])
            issues.append({"code": "APPLICATION_SCAN_UNRESOLVED", "at": "/apis",
                           "detail": f"Module graph of {', '.join(app.root_file for app in incomplete)} is not fully "
                                     f"static ({problems}); {file} ({name}) is listed with its module composition uncertain"})
            verdicts[(file, name)] = [f"module composition uncertain: {problems}"]
            continue
        else:
            roots = ", ".join(f"{app.root_file}:{app.root_line}" for app in applications) or "no NestFactory.create found"
            issues.append({"code": "CONTROLLER_NOT_IN_APPLICATION", "at": "/apis",
                           "detail": f"No NestJS application module reaches {file} ({name}); candidates: {roots}"})
        verdicts[(file, name)] = "excluded"
    return verdicts
