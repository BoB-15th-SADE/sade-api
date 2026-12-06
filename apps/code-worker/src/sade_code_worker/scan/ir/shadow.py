"""Shadow comparison: what the shared calculators compute from the ledger against what the existing path wrote.

Never changes the analysis. Each run leaves a report (the latest ones in REPORTS, a warning in the log when the two
disagree):
  routes  (service, method, path) of every adapter in the ledger, with location and code.access carried through
  calls   per HTTP call site: the request path, the service it reaches and target_api
Services the ledger does not describe yet (another language) are read from the merged analysis, as linking.py does.
"""

import json
import logging
import re
from collections import deque

from sade_code_worker.scan.api_matching import match_target_api

from . import paths, policy
from .links import Target, call_url, link_calls, request_path, targets_from

LOG = logging.getLogger(__name__)
REPORTS: deque = deque(maxlen=20)


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", value).strip("_")


def computed_apis(ledger) -> list[dict]:
    """The listed APIs of the ledger's routes, in the inventory's shape (service, method, path, code)."""
    found, seen = [], set()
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
            found.append({"service": {"name": item.service}, "method": route.method, "path": template,
                          "full_path": policy.templates(route.syntax, item.full)[:1] or [None] if item.full else [None],
                          "request_conditions": route.request_conditions,
                          "code": {"file": route.location.file, "line": route.location.line,
                                   "framework": route.framework,
                                   "access": auth.get(template, "unrecorded") if auth is not None else "unrecorded"}})
    return found


def _other_targets(analysis, compose, covered: set[str]) -> list[Target]:
    found: dict[str, Target] = {}
    for node_id, node in analysis.nodes.items():
        if node["kind"] == "service" and node["name"] not in covered:
            found[node_id] = Target(node["name"], {str(node["name"]).lower()})
    for key, service in (compose.services.items() if compose is not None else ()):
        if service.build_context is None or service.profiles:
            continue
        matches = [node_id for node_id in found if node_id.startswith("service_" + _slug(service.build_context + "_"))]
        if len(matches) == 1:
            found[matches[0]].hosts.add(key.lower())
            if service.ports and not found[matches[0]].ports:
                found[matches[0]].ports = {internal for _, internal in service.ports}
    return list(found.values())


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


def _row(*values) -> str:
    return json.dumps(list(values), ensure_ascii=False)


def _node_calls(ledger, analysis, compose, frameworks, ir_apis) -> tuple[list[str], int]:
    """Node.js calls: URL, the service linking.py reaches and target_api, recomputed by the link calculator."""
    covered = {item.service for item in ledger.configs if item.key == "language" and item.value == "node"}
    calls = sorted((call for call in ledger.calls.values() if call.framework == "node"), key=lambda call: call.id)
    targets = targets_from(ledger) + _other_targets(analysis, compose, {item.service for item in ledger.configs})
    apis = [api for api in analysis.apis if policy.framework_of(api) not in frameworks] + ir_apis
    links = link_calls(calls, targets, apis, ledger.settings)
    nodes = analysis.nodes
    old = set()
    for edge in analysis.edges:
        service = (nodes.get(edge.get("from")) or {}).get("name")
        if edge.get("kind") != "http_call" or not edge.get("evidence") or service not in covered:
            continue
        site, target = edge["evidence"][0], nodes.get(edge.get("to")) or {}
        old.add(_row(service, site.get("file"), site.get("line"), edge["http_call"].get("method"), target.get("kind"),
                     target.get("name") if target.get("kind") == "service" else target.get("host"),
                     edge["http_call"].get("path"), edge.get("target_api")))
    new = {_row(link.call.service, link.call.location.file, link.call.location.line, link.call.method,
                "service" if link.service else "http_endpoint" if link.host else None, link.service or link.host,
                link.path if link.url is not None else None, link.target_api) for link in links}
    return ["call missing: " + item for item in sorted(old - new)] + \
        ["call extra: " + item for item in sorted(new - old)], len(new)


def _spring_calls(ledger, analysis, ir_apis) -> tuple[list[str], int]:
    """Spring calls: the request path from the Call's fragments, and target_api found by the full request path
    (context-path included) among the APIs of the service the existing linker chose. Which service a host names is
    still the Spring linker's rule (network-scoped Compose aliases, server.port, OpenFeign names): stage 5."""
    covered = {item.service for item in ledger.configs if item.key == "language" and item.value == "spring"}
    nodes = analysis.nodes
    by_site: dict = {}
    old = set()
    for edge in analysis.edges:
        service = (nodes.get(edge.get("from")) or {}).get("name")
        if edge.get("kind") != "http_call" or not edge.get("evidence") or service not in covered:
            continue
        site, target = edge["evidence"][0], nodes.get(edge.get("to")) or {}
        name = target.get("name") if target.get("kind") == "service" else None
        key = (service, site.get("file"), site.get("line"), edge["http_call"].get("method"))
        by_site.setdefault(key, set()).add((name, edge.get("basis")))
        old.add(_row(*key, edge["http_call"].get("path"), name, edge.get("target_api") if name else None))
    full = {}
    for api in ir_apis:
        full.setdefault(api["service"]["name"], []).append(
            {**api, "path": api["full_path"][0] if api.get("full_path") else api["path"], "service_path": api["path"]})
    new = set()
    for call in (call for call in ledger.calls.values() if call.framework == "spring"):
        if call.id.endswith(":dropped"):
            continue                                   # a call the existing analyzer drops: counted, not compared
        url, _ = call_url(call, ledger.settings(call.service))
        path = request_path(call, url)
        key = (call.service, call.location.file, call.location.line, call.method)
        for name, basis in by_site.get(key, {(None, None)}):
            target_api = None
            # an OpenFeign name= the load balancer resolves is a candidate service only: no API is chosen for it
            if name is not None and path is not None and basis != "service_name":
                candidates = full.get(name, [])
                found, _ = match_target_api(call.method, path, candidates, name,
                                            [api.get("request_conditions") or {} for api in candidates])
                if found is not None:
                    declared = next(api for api in full[name] if api["method"] == found["method"]
                                    and api["path"] == found["path"])
                    target_api = {"method": found["method"], "path": declared["service_path"]}
            new.add(_row(*key, path, name, target_api))
    return ["call missing: " + item for item in sorted(old - new)] + \
        ["call extra: " + item for item in sorted(new - old)], len(new)


def compare(ledger, analysis, compose=None) -> dict:
    frameworks = sorted(ledger.frameworks)
    ir_apis = computed_apis(ledger)
    diffs = _routes(ledger, analysis, frameworks, ir_apis)
    node_diffs, node_count = _node_calls(ledger, analysis, compose, frameworks, ir_apis)
    spring_diffs, spring_count = _spring_calls(ledger, analysis, ir_apis)
    diffs += node_diffs + spring_diffs
    report = {"frameworks": frameworks, "routes": len(ir_apis), "calls": node_count + spring_count,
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
