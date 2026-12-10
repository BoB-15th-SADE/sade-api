"""Keep equally named services from different code scans distinct during mapping."""

import copy
import dataclasses
import hashlib
import json
import re
from collections import Counter, defaultdict

from .model import MappingInputs


def _owned(code: MappingInputs) -> set[str]:
    names = {api["service"]["name"] for api in (code.code_inventory or {}).get("apis") or []
             if isinstance(api.get("service"), dict) and api["service"].get("name")}
    names.update(node["name"] for node in ((code.code_flow or {}).get("nodes") or {}).values()
                 if node.get("kind") == "service" and node.get("name"))
    return names


def _scope(code: MappingInputs, index: int) -> tuple[str, str, dict]:
    repo = (code.code_inventory or {}).get("repo") or (code.code_flow or {}).get("repo") or {}
    scan = (code.code_inventory or {}).get("scan") or (code.code_flow or {}).get("scan") or {}
    identity = repo.get("url") or repo.get("name") or scan.get("id") or code.code_input_ref or f"bundle-{index}"
    root = repo.get("scan_root") or ""
    key = json.dumps([identity, root], sort_keys=True)
    label = str(repo.get("name") or scan.get("id") or f"scan-{index}")
    if root:
        label += "/" + str(root)
    return key, label, repo


def _slug(value: str, limit: int) -> str:
    return (re.sub(r"[^a-z0-9_.-]+", "-", value.lower()).strip(".-_") or "service")[:limit]


def scope_collisions(inputs: MappingInputs) -> tuple[MappingInputs, list[dict], set[str]]:
    """Scope only cross-scan name collisions; preserve original source documents and references.

    The same spelling alone cannot assign a whole log service to one repository, so a log of that name is matched per
    API instead (InventoryBuilder._find): to the one repository whose code declares the method and path, and to none
    when several do.
    """
    codes = inputs.codes()
    if len(codes) < 2:
        return inputs, [], set()
    owned = [_owned(code) for code in codes]
    owners = defaultdict(list)
    for index, names in enumerate(owned):
        for name in names:
            owners[name].append(index)
    collisions = {name for name, indexes in owners.items() if len(indexes) > 1}
    if not collisions:
        return inputs, [], set()

    scopes = [_scope(code, index) for index, code in enumerate(codes)]
    # The selected main run contains one scan per repository scope. Synthetic or
    # legacy bundles without a distinct scope still need a deterministic identity.
    counts = defaultdict(int)
    for key, _, _ in scopes:
        counts[key] += 1
    used = set().union(*owned)
    replacements = []
    warnings = defaultdict(list)
    for index, code in enumerate(codes):
        key, label, repo = scopes[index]
        if counts[key] > 1:
            scan = (code.code_inventory or {}).get("scan") or (code.code_flow or {}).get("scan") or {}
            key += ":" + str(scan.get("id") or index)
        rename = {}
        for name in sorted(owned[index] & collisions):
            stem = f"{_slug(name, 26)}--{_slug(label, 16)}"
            digest = hashlib.sha256(key.encode()).hexdigest()
            candidate = f"{stem}-{digest[:10]}"
            if candidate in used:
                candidate = f"{stem}-{digest[:16]}"
            used.add(candidate)
            rename[name] = candidate
            warnings[name].append({"service": candidate, "repository": label,
                                   "scan_root": repo.get("scan_root")})
        if not rename:
            replacements.append(code)
            continue

        replacements.append(rename_services(code, rename))

    notes = [{"name": name, "scopes": sorted(scopes, key=lambda item: item["service"]),
              "log_matching": "per_api"}
             for name, scopes in sorted(warnings.items())]
    return dataclasses.replace(inputs, code_bundles=tuple(replacements)), notes, collisions


def rename_services(code: MappingInputs, rename: dict[str, str]) -> MappingInputs:
    """Rewrite only the selected scan context; original artifact pointers keep their indices."""
    inventory = copy.deepcopy(code.code_inventory) if code.code_inventory else None
    if inventory:
        for api in inventory.get("apis") or []:
            service = api.get("service") or {}
            if service.get("name") in rename:
                service["name"] = rename[service["name"]]
        for item in inventory.get("build_evidence") or []:
            if item.get("service") in rename:
                item["service"] = rename[item["service"]]

    flow = copy.deepcopy(code.code_flow) if code.code_flow else None
    if flow:
        for node in (flow.get("nodes") or {}).values():
            if node.get("kind") == "service" and node.get("name") in rename:
                node["name"] = rename[node["name"]]
        for edge in flow.get("edges") or []:
            entry = edge.get("entry_api") or {}
            if entry.get("service") in rename:
                entry["service"] = rename[entry["service"]]
            forwarding = (edge.get("http_call") or {}).get("forwarding") or {}
            if forwarding.get("service") in rename:
                forwarding["service"] = rename[forwarding["service"]]
            for hop in forwarding.get("hops") or []:
                for key in ("gateway", "target"):
                    if hop.get(key) in rename:
                        hop[key] = rename[hop[key]]
        for function in (flow.get("call_graph") or {}).get("functions") or []:
            for entry in function.get("entry_apis") or []:
                if entry.get("service") in rename:
                    entry["service"] = rename[entry["service"]]
        for item in (flow.get("privacy_flows") or {}).get("flows") or []:
            entry = item.get("entry_api") or {}
            if entry.get("service") in rename:
                entry["service"] = rename[entry["service"]]

    specs = copy.deepcopy(code.generated_specs)
    for doc in specs:
        info = doc.get("info") or {}
        if info.get("title") in rename:
            info["title"] = rename[info["title"]]
    sensitive = copy.deepcopy(code.code_sensitive)
    if sensitive is not None:
        for item in sensitive:
            if item.get("service") in rename:
                item["service"] = rename[item["service"]]
    return dataclasses.replace(code, code_inventory=inventory, code_flow=flow,
                               generated_specs=specs, code_sensitive=sensitive)


def bind_deployment_services(inputs: MappingInputs) -> MappingInputs:
    """An operator binding names both a specific input artifact and its original service."""
    scopes = inputs.settings.get("deployment_scopes") or []
    if not scopes:
        return inputs
    bound = []
    for code in inputs.codes():
        targets = defaultdict(set)
        if code.code_input_ref:
            for scope in scopes:
                if scope.get("code_input_ref") == code.code_input_ref and scope.get("code_service"):
                    targets[scope["code_service"]].add(scope["service"])
        owned = _owned(code)
        aliases = {source: next(iter(names)) for source, names in targets.items()
                   if source in owned and len(names) == 1 and names.isdisjoint(owned)}
        # Two different components cannot silently become one service inside a scan.
        counts = Counter(aliases.values())
        rename = {source: target for source, target in aliases.items() if counts[target] == 1}
        if rename:
            code = dataclasses.replace(rename_services(code, rename),
                                       original_services={target: source for source, target in rename.items()})
        bound.append(code)
    return dataclasses.replace(inputs, code_bundles=tuple(bound))
