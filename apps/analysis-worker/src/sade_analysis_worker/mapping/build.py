"""Entry point: team-schema inputs in, result_inventory and result_flow out. No DB, no network."""

import dataclasses

from ..log_analysis.aggregate import is_probe, is_static
from .addresses import AddressBuilder
from .deployments import DeploymentEvidence
from .deployment_state import annotate_state
from .exposure import ExposureJudge
from .flow import FlowBuilder
from .hosts import ENTRY_KEY, with_entry_hosts
from .inventory import Entry, InventoryBuilder, api_doc_page, only_not_found_or_method_not_allowed
from .links import ApiIndex
from .model import CountCallsByPath, Json, MappingInputs, OriginAddressSink
from .names import ServiceNames
from .paths import LogPathRewriter, declared_match, gateway_routes, settings_gateway_routes
from .scopes import bind_deployment_services, scope_collisions


def _observation_reason(entry: Entry, api: Json, routes, methods) -> str | None:
    if entry.codes or entry.spec or not entry.has_log or api.get("sade.external_target"):
        return None
    if any(scope["deployed"] is True for scope in api.get("sade.deployment_evidence", ())):
        return None
    usages = [usage for usage in (entry.usage, *entry.forwarded.values()) if usage.calls]
    if entry.method in ("GET", "HEAD"):
        for route in routes:
            path = route["path"].rstrip("/")
            if entry.path_key.rstrip("/") == path or (
                route["kind"] == "static_mount" and entry.path_key.startswith(path + "/")
            ):
                return route["kind"]
        if api_doc_page(entry.path_key) and any(u.status_counts.get("200", 0) for u in usages):
            return "framework_doc"
    missed = usages and all(only_not_found_or_method_not_allowed(u.calls, u.status_counts) for u in usages)
    if missed and any(u.status_counts.get("405") for u in usages):
        # A 405 alone does not tell us which resource handled the request.
        candidates = methods.get(entry.path_key)
        if candidates is None:
            matches = [verbs for path, verbs in methods.items() if declared_match(entry.path_key, path) is not None]
            candidates = matches[0] if len(matches) == 1 else None
        if candidates and candidates.isdisjoint((entry.method, "ANY", "*")):
            return "unsupported_method"
    if usages and all(sum(u.status_counts.values()) == u.calls and
                      is_probe({"sade.path_template": api["sade.path_template"], "sade.status_counts": u.status_counts})
                      for u in usages):
        return "scanner_probe"
    if is_static(api):
        return "static_file"
    if missed:
        return "only_404_405"
    return None


def _external_targets(inputs: MappingInputs, names: ServiceNames) -> set[str]:
    """log_inventory service names that are outside targets, not services (mapping_rules.md 2장, #154).

    log_analysis names a caller's outbound call after its destination (`customer` calling `identity` gives an API
    row of `identity`), while log_flow calls a destination that writes no logs `external`. Such a name is an
    outside target when ALL hold: it writes no logs (not in log_flow `sade.services`, never a caller), no code or
    spec has it, log_flow never called it as a service but did call it external, and settings `address_services`
    do not name it. Similar names are never read as the same.
    """
    log_flow = inputs.log_flow or {}
    calls = log_flow.get("sade.calls") or []
    writers = {names.group(s["sade.service"]) for s in log_flow.get("sade.services") or []}
    writers |= {names.group(c["from"]) for c in calls if c.get("from") not in (None, "clients")}
    as_service = {names.group(c["to"]) for c in calls if c.get("to_type") == "service"}
    as_external = {c["to"] for c in calls if c.get("to_type") == "external"}
    mapped = {a["address"] for a in inputs.settings.get("address_services") or []}
    found = set()
    for api in (inputs.log_inventory or {}).get("sade.apis") or []:
        name = api["sade.service"]
        group = names.group(name)
        if (name in as_external and name not in mapped and group not in writers | as_service
                and not names.has(group, "code") and not names.has(group, "spec")):
            found.add(group)
    return found


def _service_names(inputs: MappingInputs) -> tuple[ServiceNames, set[str]]:
    """Service names, and the log_inventory names that are outside targets (not added as services)."""
    names = ServiceNames(inputs.settings)
    for code in inputs.codes():
        inventory = code.code_inventory or {}
        owned = {api["service"]["name"] for api in inventory.get("apis") or []}
        nodes = (code.code_flow or {}).get("nodes") or {}
        owned.update(node["name"] for node in nodes.values() if node.get("kind") == "service")
        names.add_all(owned, "code")
    names.add_all((upload.service for upload in inputs.spec_uploads), "spec")
    external = _external_targets(inputs, names)
    names.add_all((api["sade.service"] for api in (inputs.log_inventory or {}).get("sade.apis") or []
                   if names.group(api["sade.service"]) not in external), "log")
    log_flow = inputs.log_flow or {}
    names.add_all((s["sade.service"] for s in log_flow.get("sade.services") or []), "log")
    hosts = log_flow.get(ENTRY_KEY) or {}
    for call in log_flow.get("sade.calls") or []:
        if call.get("from") != "clients":
            names.add(call["from"], "log")
        if call.get("to_type") == "service" and call["to"] not in hosts:
            names.add(call["to"], "log")
    return names, external


def _with_aliases(inputs: MappingInputs, extra: list[Json]) -> MappingInputs:
    if not extra:
        return inputs
    settings = {**inputs.settings, "service_aliases": [*(inputs.settings.get("service_aliases") or []), *extra]}
    return dataclasses.replace(inputs, settings=settings)


def _code_aliases(inputs: MappingInputs, blocked: set[str] | frozenset[str] = frozenset()) -> tuple[list[Json], dict]:
    """Names a code scan read for one of its services (Compose key, container_name, OTEL_SERVICE_NAME, app name):
    a spec or log under such a name is that service. A name two code services claim and names in a person's merge
    rule are left alone. APIs that look alike are never a reason to merge: they stay a suggestion
    (`sade.alias_suggestions`).

    A name that is itself another code service (a service renamed because that name was taken, decision 8) cannot
    take the whole log service: like equally named services of two scans (scopes.py), a log of that name is matched
    per API to the one of the two whose code declares its method and path. Returned second, name -> both services."""
    settled = {name for a in inputs.settings.get("service_aliases") or [] for name in (a["alias"], a["service"])}
    services, claims = set(), {}
    for code in inputs.codes():
        for node in ((code.code_flow or {}).get("nodes") or {}).values():
            if node.get("kind") != "service":
                continue
            services.add(node["name"])
            for other in node.get("aliases") or []:
                claims.setdefault(other["name"], {}).setdefault(node["name"], other["kind"])
    found, contested = [], {}
    for alias, owners in sorted(claims.items()):
        if len(owners) != 1 or alias in settled or alias in blocked:
            continue
        (service, kind), = owners.items()
        if service in settled:
            continue
        if alias in services:
            contested[alias] = [alias, service]
        else:
            found.append({"alias": alias, "service": service, "kind": kind})
    return found, contested


def build_results(inputs: MappingInputs, count_calls_by_path: CountCallsByPath | None = None,
                  *, origin_address_sink: OriginAddressSink | None = None) -> tuple[Json, Json]:
    """Returns (result_inventory, result_flow) as dicts.

    `count_calls_by_path` is only called when one log API matches several declared APIs
    (`/reports/2024` and `/reports/{year}`). If it fails, MappingRetryableError is raised and nothing
    is returned: the caller must not save a partial result.
    The same inputs always give the same output, list order included.
    `origin_address_sink` receives classified address counts outside the graph JSON.
    Discard its run-local rows if building fails; no database writes belong in this callback.
    """
    inputs = bind_deployment_services(inputs)
    inputs, _ = with_entry_hosts(inputs)
    inputs, collisions, blocked_aliases = scope_collisions(inputs)
    declared, contested = _code_aliases(inputs, blocked_aliases)
    inputs = _with_aliases(inputs, [{"alias": a["alias"], "service": a["service"]} for a in declared])
    names, external = _service_names(inputs)
    rewrites = [LogPathRewriter.build(inputs.settings, code.code_flow, names.group) for code in inputs.codes()]
    rewriter = LogPathRewriter.build(inputs.settings, None, names.group)
    rewriter._groups[1] = [rule for item in rewrites for rule in item._groups[1]]
    routes, gateways, open_ended = [], set(), False
    fronted, scanned = set(), set()   # services a gateway in the code fronts; services of every code scan
    for code in inputs.codes():
        flow_ref = code.code_flow_input_ref or "code_flow:" + str(((code.code_flow or {}).get("scan") or {}).get("id") or "unknown")
        found, sources, uncertain = gateway_routes(code.code_flow, names.group, input_ref=flow_ref)
        routes.extend(found)
        gateways.update(sources)
        open_ended |= uncertain
        services = {names.group(api["service"]["name"]) for api in (code.code_inventory or {}).get("apis") or []}
        services.update(names.group(node["name"]) for node in ((code.code_flow or {}).get("nodes") or {}).values()
                        if node.get("kind") == "service")
        scanned |= services
        if sources:
            fronted |= services
    fronted.update(route.target for route in routes)
    settings_routes = settings_gateway_routes(inputs.settings, names.group)
    # A service scanned from code with no gateway, that no gateway route names, belongs to another deployment:
    # another scan's gateway says nothing about it.
    exposure = ExposureJudge(inputs, names, routes, gateways, open_ended, settings_routes,
                             fronted=fronted, foreign=scanned - fronted)
    addresses = AddressBuilder(inputs, names, routes, settings_routes)
    flow = FlowBuilder(inputs, names, origin_address_sink=origin_address_sink)
    builder = InventoryBuilder(inputs, names, rewriter, count_calls_by_path, flow.db_node_id, exposure, addresses,
                               external_targets=external,
                               scoped_names={**contested, **{item["name"]: [scope["service"] for scope in item["scopes"]]
                                                             for item in collisions}})
    log_indices = {id(row): i for i, row in enumerate((inputs.log_inventory or {}).get("sade.apis") or [])}
    inventory = builder.build()
    if collisions:
        inventory["sade.service_name_collisions"] = collisions
        for warning in collisions:
            affected = {warning["name"], *(scope["service"] for scope in warning["scopes"])}
            for service in inventory["sade.services"]:
                if service["sade.service"] in affected:
                    service.setdefault("sade.service_name_collisions", []).append(warning)
    merged: dict[str, list[Json]] = {}
    for item in declared:
        if names.written(item["alias"], "spec") or names.written(item["alias"], "log"):
            merged.setdefault(names.display(item["service"]), []).append(
                {"alias": item["alias"], "source": "code", "kind": item["kind"]})
    for service in inventory["sade.services"]:
        if service["sade.service"] in merged:
            service["sade.auto_aliases"] = merged[service["sade.service"]]
    from .priority import normalize_priority
    from .priority_v4 import index_api_edges
    api_edges = index_api_edges(inputs, names)
    official_paths = {(e.group, e.path_key) for e in builder.entries.values() if e.spec}
    non_api_routes = {}
    for code in inputs.codes():
        for node in (code.code_flow or {}).get("nodes", {}).values():
            if node.get("kind") == "service" and node.get("non_api_routes"):
                non_api_routes.setdefault(names.group(node["name"]), []).extend(node["non_api_routes"])
    deployments = DeploymentEvidence(inputs)
    methods = {}
    for api in inventory["sade.apis"]:
        entry = builder.entries[api["sade.api_key"]]
        deployments.attach(api, entry)
        if entry.codes or entry.spec or entry.deployment_template:
            methods.setdefault(entry.group, {}).setdefault(entry.path_key, set()).add(entry.method)
    for (service, env), registered in deployments.routes.items():
        if not deployments.scopes[service][env].get("deployment_ref"):
            continue
        for method, path in registered:
            methods.setdefault(names.group(service), {}).setdefault(path, set()).add(method)
    for api in inventory["sade.apis"]:
        entry = builder.entries[api["sade.api_key"]]
        reason = _observation_reason(entry, api, non_api_routes.get(entry.group, ()), methods.get(entry.group, {}))
        if reason:
            api["sade.observation_reason"] = reason
            api["sade.status"] = "unknown"
        if api.get("sade.external_target"):
            kind = "external_target"
        elif reason:
            kind = "observation"
        elif api.get("sade.gateway_probe"):
            kind = "gateway_probe"
        else:
            kind = "api"
        api["sade.row_kind"] = kind
        usage = api["sade.usage"]
        if (entry.spec and not entry.codes and not entry.deployment_template and
                not any(scope["deployed"] is True for scope in api.get("sade.deployment_evidence", ())) and
                only_not_found_or_method_not_allowed(usage["calls"], usage["status_counts"])):
            usage["reason"] = "route_not_found"
        deployments.gateway_usage(api, entry, builder)
        annotate_state(api)
        api.update(exposure.access_scope(entry, api.get("sade.path_template"), log_indices))
        api["sade.priority"] = normalize_priority(entry, api, inputs, exposure, log_indices=log_indices,
            api_edges=api_edges, official_path=(entry.group, entry.path_key) in official_paths)
    result_flow = flow.build(inventory, ApiIndex(builder.entries.values(), inventory["sade.apis"]))
    if collisions:
        result_flow["sade.service_name_collisions"] = collisions
    return inventory, result_flow
