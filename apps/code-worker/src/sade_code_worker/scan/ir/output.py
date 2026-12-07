"""Stage 7: the shared IR writes a language's HTTP call links and privacy HTTP sinks into the output.

One flag per language (SADE_IR_OUTPUT_NODE, _SPRING, _PHP): "1"/"true"/"on" switches it, "0"/"false"/"off" keeps the
existing path, unset takes ir.DEFAULTS. A switched language's adapters record even when SADE_IR_SHADOW is off.

For each HTTP call site of a switched language (caller service, file, line, method) whose links (common rule,
policy.COMMON_RULE) differ from the existing edges, the one existing edge is rewritten in place:
  service    to the service node of that name, target_api from the link (TARGET_API_UNRESOLVED when none matched)
  host       to the http_endpoint node of that address (kept or made again), no target_api
  ambiguous  like host, with SERVICE_TARGET_AMBIGUOUS, as linking.py words it
A call the existing path drops (bug candidate 1, Call id ":dropped", one per start byte and entry API) gets a new edge
of its own from its caller's service node, with the entry API and internal path the analyzer saw;
HTTP_CLIENT_UNRESOLVED when no destination is known. A host link that carries a reason the service of that name is not
linked (the caller has no deployment information) says so with SERVICE_TARGET_UNVERIFIED and the candidate services.
Existing edges carry only a line: a site whose other links and edges are not one each (several requests) cannot be
paired, is left as it is and listed in OUTPUT_REPORTS["not_applied"] with that reason. Privacy HTTP sinks of the switched language take the filled values
(sinks.proposed), in privacy_flows and in the API rows' privacy_taint alike; sinks not filled keep theirs. Routes are
not touched: they are the same on both paths.
"""

import logging
import re
from collections import deque

from . import LANGUAGES, switched

LOG = logging.getLogger(__name__)
CALL_LANGUAGE = {"node": "node", "spring": "spring", "php": "php"}     # Call.framework -> output flag
OUTPUT_REPORTS: deque = deque(maxlen=20)


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", value).strip("_")


def _endpoint(nodes: dict, link, evidence, folder: str) -> str:
    """The http_endpoint node the existing analyzers would name: http_<caller folder>_<scheme>_<host>_<port>, one per
    caller folder and address (node/edges.py, php, spring_boot/analyzer.py)."""
    scheme = (link.url or "").split("://", 1)[0] if link.url and "://" in link.url else "http"
    node_id = "http_" + _slug(f"{folder}_{scheme}_{link.host}_{link.port or ''}")
    node = nodes.setdefault(node_id, {"kind": "http_endpoint", "scheme": scheme, "host": link.host, "port": link.port,
                                      "evidence": []})
    if evidence and evidence not in node["evidence"]:
        node["evidence"].append(evidence)
    return node_id


def _rewrite(analysis, index: int, edge: dict, link, folder: str = "") -> bool:
    nodes, issues = analysis.nodes, analysis.flow_issues
    if link.service:
        named = [node_id for node_id, node in nodes.items() if node["kind"] == "service" and node["name"] == link.service]
        if len(named) != 1:
            return False
        to = named[0]
    elif link.host:
        to = _endpoint(nodes, link, (edge.get("evidence") or [None])[0], folder)
    else:
        return False
    at = f"/edges/{index}"
    # the edge now has a destination: the old link's issues and the analyzer's "destination unresolved" go
    issues[:] = [issue for issue in issues if not (issue.get("at") in (at, at + "/target_api") and issue.get("code") in
                                                   STALE_ISSUES)]
    edge["to"], edge["resolution"] = to, "resolved"
    edge.pop("target_api", None)
    edge.pop("target_candidates", None)
    if not link.service and edge.get("basis") in LINK_BASES:
        # an address only: the old linker's name or API match basis does not hold (code_flow: those are candidates)
        edge["basis"] = _address_basis(link.call)
    if link.service:
        edge["basis"] = link.basis or "configured_address"
        if edge["basis"] in ("service_name", "api_match"):
            edge["resolution"] = "candidate"          # code_flow contract: a name or API match is only a candidate
        if link.target_api:
            edge["target_api"] = link.target_api
        elif link.reasons:
            issues.append({"code": "TARGET_API_UNRESOLVED", "at": at + "/target_api", "detail": link.reasons[-1]})
    elif link.ambiguous:
        issues.append({"code": "SERVICE_TARGET_AMBIGUOUS", "at": at,
                       "detail": "Multiple services match the HTTP address host " + str(link.host)})
    elif link.reasons:
        issues.append({"code": "SERVICE_TARGET_UNVERIFIED", "at": at, "detail": "; ".join(link.reasons)})
    return True


STALE_ISSUES = ("SERVICE_TARGET_AMBIGUOUS", "SERVICE_TARGET_UNVERIFIED", "TARGET_API_UNRESOLVED",
                "HTTP_CLIENT_UNRESOLVED", "EDGE_UNRESOLVED")
LINK_BASES = ("service_name", "api_match")


def _address_basis(call) -> str:
    from .facts import ConfigRef, EnvRef
    return "configured_address" if any(isinstance(part, (ConfigRef, EnvRef)) for part in call.url) else "code_reference"


def _add(analysis, link, folder: str = "") -> bool:
    """A new edge for a call the existing analyzer drops: from the caller's service node, as the analyzer would write
    it (entry_api and via when it knew them), then linked like any rewritten edge."""
    call, nodes = link.call, analysis.nodes
    callers = [node_id for node_id, node in nodes.items() if node["kind"] == "service" and node["name"] == call.service]
    if len(callers) != 1:
        return False
    where = call.location
    edge = {"from": callers[0], "to": None, "kind": "http_call", "resolution": "unresolved",
            "evidence": [{"file": where.file, "line": where.line}], "via": list(call.via or []),
            "http_call": {"method": call.method, "path": link.path if call.path_known else None,
                          **({"library": call.library} if call.library else {})}}
    if call.entry_api:
        edge["entry_api"] = call.entry_api
    analysis.edges.append(edge)
    index = len(analysis.edges) - 1
    if (link.service or link.host) and _rewrite(analysis, index, edge, link, folder):
        if not link.service:
            edge["basis"] = _address_basis(call)
        return True
    analysis.flow_issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": f"/edges/{index}",
                                 "detail": f"{call.library or 'HTTP'} request destination unresolved at {where.file}:"
                                           f"{where.line}" + (f": {link.reasons[-1]}" if link.reasons else "")})
    return True


def apply(analysis, compose, *ledgers) -> dict | None:
    """Rewrite the switched languages' call edges and privacy sinks; a failure leaves the analysis as it was."""
    languages = {language for language in LANGUAGES if switched(language)}
    if not languages:
        return None
    import copy
    from .facts import Ledger
    from .shadow import _legacy_rows, _link_rows, stage5_links
    merged = Ledger()
    for ledger in ledgers:
        if ledger is not None:
            merged.extend(ledger)
    saved = copy.deepcopy((analysis.nodes, analysis.edges, analysis.flow_issues, analysis.privacy_flows,
                           analysis.apis))
    report = {"languages": sorted(languages), "rewritten": [], "added": [], "not_applied": [], "sinks": []}
    try:
        links = [link for link in stage5_links(merged, analysis, compose)
                 if CALL_LANGUAGE.get(link.call.framework) in languages]
        legacy = _legacy_rows(analysis)
        by_key: dict[tuple, list] = {}
        for link in links:
            where = link.call.location
            by_key.setdefault((link.call.service, where.file, where.line, link.call.method), []).append(link)
        nodes = analysis.nodes
        folders = {item.service: str(item.value) for item in merged.configs
                   if item.key in ("directory", "module") and item.value is not None}
        for key, found in sorted(by_key.items(), key=lambda item: str(item[0])):
            label = " ".join(map(str, key))
            folder = folders.get(key[0], "")
            # a dropped call has no existing edge: each one (start byte, entry API) gets its own new edge
            dropped = sorted((link for link in found if link.call.id.endswith(":dropped")), key=lambda link: link.call.id)
            kept = [link for link in found if not link.call.id.endswith(":dropped")]
            edges = [(index, edge) for index, edge in enumerate(analysis.edges)
                     if edge.get("kind") == "http_call" and edge.get("evidence")
                     and ((nodes.get(edge.get("from")) or {}).get("name"), edge["evidence"][0].get("file"),
                          edge["evidence"][0].get("line"), edge["http_call"].get("method")) == key]
            if kept and _link_rows(kept)[key] == legacy.get(key, set()):
                if len(edges) == 1 and len(kept) == 1 and not kept[0].ambiguous:
                    # the old linker's link, which may still have called the address ambiguous (decision 1: an OTel
                    # name is no address): the IR's answer holds, that issue goes (in place: the others keep order)
                    at = f"/edges/{edges[0][0]}"
                    analysis.flow_issues[:] = [issue for issue in analysis.flow_issues if not (
                        issue.get("at") == at and issue.get("code") == "SERVICE_TARGET_AMBIGUOUS")]
            elif kept:
                if len(edges) == 1 and len(kept) == 1 and _rewrite(analysis, *edges[0], kept[0], folder):
                    report["rewritten"].append(label)
                else:                                   # existing edges carry only a line: no pairing, left as they are
                    report["not_applied"].append(f"{label} (edges {len(edges)}, links {len(kept)}"
                                                 + ("; several calls on one line cannot be paired by line)"
                                                    if len(edges) > 1 or len(kept) > 1 else ")"))
            for link in dropped:
                site = f"{label} @{link.call.location.start_byte}"
                (report["added"] if _add(analysis, link, folder) else report["not_applied"]).append(site)
        referenced = {edge.get("to") for edge in analysis.edges}
        for node_id in [key for key, node in nodes.items() if node["kind"] == "http_endpoint" and key not in referenced]:
            del nodes[node_id]
        report["sinks"] = _sinks(analysis, links)
    except Exception:                                   # noqa: BLE001 - the existing output stays
        analysis.nodes, analysis.edges, analysis.flow_issues, analysis.privacy_flows, analysis.apis = saved
        LOG.exception("shared-IR output switch failed; the existing output is kept")
        report["failed"] = True
    OUTPUT_REPORTS.append(report)
    return report


def _sinks(analysis, links) -> list[str]:
    """The filled sink values, written wherever the same sink is shown: the flow's privacy_flows and each API row's
    privacy_taint findings (one analyzer shares the object, another copies it)."""
    from .sinks import proposed
    by_site: dict = {}
    by_line: dict = {}
    for link in links:
        where = link.call.location
        if where.start_byte is not None:
            by_site.setdefault((where.file, where.start_byte), []).append(link)
            by_line.setdefault((where.file, where.line), set()).add(where.start_byte)
    sinks = [flow.get("sink") or {} for flow in (analysis.privacy_flows or {}).get("flows") or []]
    for api in analysis.apis:
        sinks += [finding.get("sink") or {} for finding in
                  ((api.get("code") or {}).get("privacy_taint") or {}).get("findings") or []]
    changed = set()
    for sink in sinks:
        where = (sink.get("file"), sink.get("line"))
        if sink.get("kind") != "http" or len(by_line.get(where, ())) != 1:
            continue
        after, _ = proposed(by_site[(where[0], next(iter(by_line[where])))])
        if after is None:
            continue                                    # not filled: the sink keeps its values
        before = {key: sink.get(key) for key in ("target", "method", "path")}
        sink.update(after)
        if "path" not in after and after.get("target", before["target"]) != before["target"]:
            sink.pop("path", None)                      # the old path named the old target's API: unknown now
        if {key: sink.get(key) for key in ("target", "method", "path")} != before:
            changed.add(f"{where[0]}:{where[1]}")
    return sorted(changed)
