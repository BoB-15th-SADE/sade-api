"""Shadow comparison: the routes the shared path calculator computes from the ledger against the analyzers' routes.

Never changes the analysis. Each run leaves a report (the latest ones in REPORTS, a warning in the log when the two
disagree): (service, method, path) of every adapter in the ledger, with location and code.access carried through.
Calls are no longer compared: since stage 9 the IR is their only linker (ir/output.py), the analyzers' edges are unlinked.
stage5_links (every Call linked under the common rule) is what the output step writes; services the ledger does not
describe (another language) are read from the merged analysis.
"""

import json
import logging
import re
from collections import deque

from . import paths, policy
from .links import Target, link_calls, targets_from
from .values import resolve

LOG = logging.getLogger(__name__)
REPORTS: deque = deque(maxlen=20)


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", value).strip("_")


def computed_apis(ledger) -> list[dict]:
    """The listed APIs of the ledger's routes, in the inventory's shape (service, method, path, code)."""
    found, seen = [], set()
    root_paths: dict[tuple, list] = {}          # (service, app key; "": every app) -> FastAPI root_path values
    for mount in ledger.mounts:
        text = resolve(mount.path, ledger.settings(mount.service)).text if mount.kind == "root-path" else None
        if text and text.strip("/"):
            root_paths.setdefault((mount.service, mount.child), []).append({"path": text, "source": mount.source})
    for item in paths.compute(ledger):
        route = item.route
        if not item.listed or item.raw is None and route.syntax not in policy.LISTS_UNRESOLVED_PATHS:
            continue
        if item.raw is not None and not all(policy.accepts(route.syntax, pattern, item.raw, route.method)
                                            for pattern in item.filters):
            continue
        for template in policy.templates(route.syntax, item.raw) if item.raw is not None else [None]:
            key = (item.service, route.method, template, route.location.file, route.location.line)
            if key in seen:
                continue
            seen.add(key)
            auth = item.auth
            root_path = root_paths.get((item.service, item.routers[0]), []) + root_paths.get((item.service, ""), [])
            found.append({**({"root_path": root_path} if root_path else {}),"service": {"name": item.service}, "method": route.method, "path": template,
                          "full_path": policy.templates(route.syntax, item.full)[:1] or [None] if item.full else [None],
                          "request_conditions": route.request_conditions,
                          "code": {**({"match_kind": route.match_kind} if route.match_kind else {}),
                                   "file": route.location.file, "line": route.location.line,
                                   "framework": route.framework,
                                   "access": auth.get(template, "unrecorded") if auth is not None else "unrecorded"}})
    return found


def _other_targets(analysis, compose, covered: set[str]) -> list[Target]:
    found: dict[str, Target] = {}
    frameworks: dict[str, set] = {}
    for api in analysis.apis:
        frameworks.setdefault(api["service"]["name"], set()).add(policy.framework_of(api))
    for node_id, node in analysis.nodes.items():
        if node["kind"] == "service" and node["name"] not in covered:
            named = frameworks.get(node["name"], set())
            found[node_id] = Target(node["name"], {str(node["name"]).lower()},
                                    framework=next(iter(named)) if len(named) == 1 else None)
    for key, service in (compose.services.items() if compose is not None else ()):
        if service.build_context is None or service.profiles:
            continue
        matches = [node_id for node_id in found if node_id.startswith("service_" + _slug(service.build_context + "_"))]
        if len(matches) == 1:
            found[matches[0]].hosts.add(key.lower())
            found[matches[0]].compose = found[matches[0]].compose or key
            found[matches[0]].composes.add(key)
            if service.ports and not found[matches[0]].ports:
                found[matches[0]].ports = {internal for _, internal in service.ports}
    return list(found.values())


def link_targets(ledger, analysis, compose) -> list[Target]:
    """The services a call may name: the adapters' (targets_from) and the others of the scan (_other_targets), each
    also named by every Compose service that builds its folder and no other service's (the old linker's build-folder
    rule, linking.py; services of every language counted): two Compose services building one folder both name it."""
    targets = targets_from(ledger) + _other_targets(analysis, compose, {item.service for item in ledger.configs})
    by_name = {target.name: target for target in targets}
    services = {node_id: node["name"] for node_id, node in analysis.nodes.items() if node["kind"] == "service"}
    for node in analysis.nodes.values():
        if node["kind"] == "service" and node["name"] in by_name:
            by_name[node["name"]].aliases.update(alias["name"] for alias in node.get("aliases") or ()
                                                 if isinstance(alias, dict) and isinstance(alias.get("name"), str))
    for key, service in sorted(compose.services.items()) if compose is not None else ():
        if service.build_context is None or service.profiles:
            continue
        matches = [node_id for node_id in services if node_id.startswith("service_" + _slug(service.build_context + "_"))]
        target = by_name.get(services[matches[0]]) if len(matches) == 1 else None
        if target is None:
            continue
        target.hosts.add(key.lower())
        if service.ports and not target.ports:
            target.ports = {internal for _, internal in service.ports}
        # main: a Spring service keeps the Spring analyzer's own deployment (compose, composes): a Spring caller
        # names it by that rule, never by the build folder (two Compose services building one Spring module leave
        # its calls at the address, and its own property-key calls unread); any other caller reaches it by the
        # build folder (built)
        if target.framework == "spring":
            target.built.add(key)
            continue
        target.compose = target.compose or key
        target.composes.add(key)
    return targets


def _routes(ledger, analysis, frameworks, ir_apis) -> list[str]:
    def keyed(apis):
        """(service, method, path) -> {(file, line): (access, auth_evidence)}: a path can be declared twice."""
        found: dict = {}
        for api in apis:
            code = api["code"]
            judgement = code.get("access")
            if not (isinstance(judgement, dict) and set(judgement) == {"access", "auth_evidence"}):
                judgement = {"access": code.get("access"), "auth_evidence": code.get("auth_evidence")}
            found.setdefault((api["service"]["name"], api["method"], api["path"]), {})[
                (code["file"], code["line"])] = judgement
        return found
    legacy = keyed([api for api in analysis.apis if policy.framework_of(api) in frameworks])
    ir = keyed(ir_apis)
    diffs = ["route missing: " + " ".join(map(str, key)) for key in sorted(set(legacy) - set(ir), key=str)]
    diffs += ["route extra: " + " ".join(map(str, key)) for key in sorted(set(ir) - set(legacy), key=str)]
    for key in sorted(set(legacy) & set(ir), key=str):
        old, new = legacy[key], ir[key]
        if set(old) != set(new):
            diffs.append(f"route location: {' '.join(map(str, key))} legacy={sorted(old, key=str)} "
                         f"ir={sorted(new, key=str)}")
        elif any(old[where] != new[where] for where in old):
            diffs.append(f"route auth: {' '.join(map(str, key))} changed")
    return diffs


def stage5_links(ledger, analysis, compose, frameworks=None, ir_apis=None, merged: bool = False) -> list:
    """Every Call linked under the common rule (policy.COMMON_RULE); the output switch (output.py) uses the same.
    merged: the scan merged languages (links._named)."""
    if frameworks is None:
        frameworks, ir_apis = sorted(ledger.frameworks), computed_apis(ledger)
    calls = sorted(ledger.calls.values(), key=lambda call: call.id)
    targets = link_targets(ledger, analysis, compose)
    apis = [api for api in analysis.apis if policy.framework_of(api) not in frameworks] + ir_apis
    return link_calls(calls, targets, apis, ledger.settings, common=policy.COMMON_RULE, compose=compose,
                      merged=merged)


def compare(ledger, analysis, compose=None) -> dict:
    frameworks = sorted(ledger.frameworks)
    ir_apis = computed_apis(ledger)
    diffs = _routes(ledger, analysis, frameworks, ir_apis)
    report = {"frameworks": frameworks, "routes": len(ir_apis), "calls": len(ledger.calls),
              "unresolved_calls": sum(1 for item in ledger.calls.values() if item.status.state != "resolved"),
              "kept_calls_the_existing_path_drops": sorted(f"{item.service} {item.location.file}:{item.location.line}"
                                                           for item in ledger.calls.values()
                                                           if item.id.endswith(":dropped")),
              "diffs": diffs}
    REPORTS.append(report)
    if diffs:
        LOG.warning("shared-IR shadow differs from the existing output: %s", json.dumps(report, ensure_ascii=False))
    return report


def run(analysis, compose, *ledgers) -> dict | None:
    """Merge the adapters' ledgers and compare; a failure is logged, never raised into the scan."""
    from .facts import Ledger
    merged = Ledger()
    for ledger in ledgers:
        if ledger is not None:
            merged.extend(ledger)
    try:
        return compare(merged, analysis, compose)
    except Exception:                                   # noqa: BLE001
        LOG.exception("shared-IR shadow comparison failed")
        return None
