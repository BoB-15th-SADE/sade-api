"""Entry point: team-schema inputs in, result_inventory and result_flow out. No DB, no network."""

from .addresses import AddressBuilder
from .exposure import ExposureJudge
from .flow import FlowBuilder
from .inventory import InventoryBuilder
from .links import ApiIndex
from .model import CountCallsByPath, Json, MappingInputs, OriginAddressSink
from .names import ServiceNames
from .paths import LogPathRewriter, gateway_routes, settings_gateway_routes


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
    owners = {}
    for code in inputs.codes():
        inventory = code.code_inventory or {}
        owned = {api["service"]["name"] for api in inventory.get("apis") or []}
        nodes = (code.code_flow or {}).get("nodes") or {}
        owned.update(node["name"] for node in nodes.values() if node.get("kind") == "service")
        # API ownership across two selected scan contexts is ambiguous under the
        # current name/alias contract. Do not fabricate repository namespaces.
        for service in owned:
            if service in owners:
                raise ValueError(f"Ambiguous service ownership: {service}")
            owners[service] = True
        names.add_all(owned, "code")
        names.add_all((n["name"] for n in ((code.code_flow or {}).get("nodes") or {}).values() if n.get("kind") == "service"), "code")
    names.add_all((upload.service for upload in inputs.spec_uploads), "spec")
    external = _external_targets(inputs, names)
    names.add_all((api["sade.service"] for api in (inputs.log_inventory or {}).get("sade.apis") or []
                   if names.group(api["sade.service"]) not in external), "log")
    log_flow = inputs.log_flow or {}
    names.add_all((s["sade.service"] for s in log_flow.get("sade.services") or []), "log")
    for call in log_flow.get("sade.calls") or []:
        if call.get("from") != "clients":
            names.add(call["from"], "log")
        if call.get("to_type") == "service":
            names.add(call["to"], "log")
    return names, external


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
    names, external = _service_names(inputs)
    rewrites = [LogPathRewriter.build(inputs.settings, code.code_flow, names.group) for code in inputs.codes()]
    rewriter = LogPathRewriter.build(inputs.settings, None, names.group)
    rewriter._groups[1] = [rule for item in rewrites for rule in item._groups[1]]
    routes, gateways, open_ended = [], set(), False
    for code in inputs.codes():
        flow_ref = code.code_flow_input_ref or "code_flow:" + str(((code.code_flow or {}).get("scan") or {}).get("id") or "unknown")
        found, sources, uncertain = gateway_routes(code.code_flow, names.group, input_ref=flow_ref)
        routes.extend(found)
        gateways.update(sources)
        open_ended |= uncertain
    settings_routes = settings_gateway_routes(inputs.settings, names.group)
    exposure = ExposureJudge(inputs, names, routes, gateways, open_ended, settings_routes)
    addresses = AddressBuilder(inputs, names, routes, settings_routes)
    flow = FlowBuilder(inputs, names, origin_address_sink=origin_address_sink)
    builder = InventoryBuilder(inputs, names, rewriter, count_calls_by_path, flow.db_node_id, exposure, addresses,
                               external_targets=external)
    log_indices = {id(row): i for i, row in enumerate((inputs.log_inventory or {}).get("sade.apis") or [])}
    inventory = builder.build()
    from .priority import normalize_priority
    for api in inventory["sade.apis"]:
        entry = builder.entries[api["sade.api_key"]]
        api.update(exposure.access_scope(entry, api.get("sade.path_template"), log_indices))
        api["sade.priority"] = normalize_priority(entry, api, inputs, exposure, log_indices=log_indices)
    return inventory, flow.build(inventory, ApiIndex(builder.entries.values(), inventory["sade.apis"]))
