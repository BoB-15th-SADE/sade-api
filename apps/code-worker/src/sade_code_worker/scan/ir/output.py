"""Stage 7: the shared IR writes a language's HTTP call links and privacy HTTP sinks into the output.

One flag per language (SADE_IR_OUTPUT_NODE, _SPRING, _PHP): "1"/"true"/"on" switches it, "0"/"false"/"off" keeps the
existing path, unset takes ir.DEFAULTS. A switched language's adapters record even when SADE_IR_SHADOW is off.

For each HTTP call site of a switched language (caller service, file, line, method) whose links (common rule,
policy.COMMON_RULE) differ from the existing edges, the one existing edge is rewritten in place:
  service    to the service node of that name, target_api from the link (TARGET_API_UNRESOLVED when none matched)
  host       to the http_endpoint node of that address (kept or made again), no target_api
  ambiguous  like host, with SERVICE_TARGET_AMBIGUOUS, as linking.py words it
A site whose links and edges are not one each (a call the existing path drops, several requests) is left as it is and
listed in OUTPUT_REPORTS["not_applied"]. Privacy HTTP sinks of the switched language take the filled values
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


def _endpoint(nodes: dict, link, evidence) -> str:
    for node_id, node in nodes.items():
        if node["kind"] == "http_endpoint" and node.get("host") == link.host and node.get("port") == link.port:
            return node_id
    scheme = (link.url or "").split("://", 1)[0] if link.url and "://" in link.url else "http"
    node_id = "http_" + _slug(f"ir_{scheme}_{link.host}_{link.port or ''}")
    nodes[node_id] = {"kind": "http_endpoint", "scheme": scheme, "host": link.host, "port": link.port,
                      "evidence": [evidence] if evidence else []}
    return node_id


def _rewrite(analysis, index: int, edge: dict, link) -> bool:
    nodes, issues = analysis.nodes, analysis.flow_issues
    if link.service:
        named = [node_id for node_id, node in nodes.items() if node["kind"] == "service" and node["name"] == link.service]
        if len(named) != 1:
            return False
        to = named[0]
    elif link.host:
        to = _endpoint(nodes, link, (edge.get("evidence") or [None])[0])
    else:
        return False
    at = f"/edges/{index}"
    issues[:] = [issue for issue in issues if not (issue.get("at") in (at, at + "/target_api") and issue.get("code") in
                                                   ("SERVICE_TARGET_AMBIGUOUS", "TARGET_API_UNRESOLVED"))]
    edge["to"], edge["resolution"] = to, "resolved"
    edge.pop("target_api", None)
    if link.service:
        edge["basis"] = link.basis or "configured_address"
        if link.target_api:
            edge["target_api"] = link.target_api
        elif link.reasons:
            issues.append({"code": "TARGET_API_UNRESOLVED", "at": at + "/target_api", "detail": link.reasons[-1]})
    elif link.ambiguous:
        issues.append({"code": "SERVICE_TARGET_AMBIGUOUS", "at": at,
                       "detail": "Multiple services match the HTTP address host " + str(link.host)})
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
    report = {"languages": sorted(languages), "rewritten": [], "not_applied": [], "sinks": []}
    try:
        links = [link for link in stage5_links(merged, analysis, compose)
                 if CALL_LANGUAGE.get(link.call.framework) in languages]
        legacy, rows = _legacy_rows(analysis), _link_rows(links)
        by_key: dict[tuple, list] = {}
        for link in links:
            where = link.call.location
            by_key.setdefault((link.call.service, where.file, where.line, link.call.method), []).append(link)
        nodes = analysis.nodes
        for key, found in sorted(by_key.items(), key=lambda item: str(item[0])):
            if rows[key] == legacy.get(key, set()):
                continue
            edges = [(index, edge) for index, edge in enumerate(analysis.edges)
                     if edge.get("kind") == "http_call" and edge.get("evidence")
                     and ((nodes.get(edge.get("from")) or {}).get("name"), edge["evidence"][0].get("file"),
                          edge["evidence"][0].get("line"), edge["http_call"].get("method")) == key]
            label = " ".join(map(str, key))
            if len(edges) == 1 and len(found) == 1 and _rewrite(analysis, *edges[0], found[0]):
                report["rewritten"].append(label)
            else:
                report["not_applied"].append(f"{label} (edges {len(edges)}, links {len(found)})")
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
        if {key: sink.get(key) for key in ("target", "method", "path")} != before:
            changed.add(f"{where[0]}:{where[1]}")
    return sorted(changed)
