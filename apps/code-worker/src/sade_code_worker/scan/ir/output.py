"""The shared IR writes every HTTP call link and privacy HTTP sink into the output (stage 7; the only linker since
stage 9, the old per-language linkers are gone).

The analyzers write each HTTP call edge unlinked: from the caller's service node, with via, entry_api, evidence and
http_call, to the http_endpoint node of the address they read (or to null). For each call site (caller service, file,
line, method), the site's link (common rule, policy.COMMON_RULE) is written into each of its edges:
  service    to the service node of that name, target_api from the link (TARGET_API_UNRESOLVED when none matched).
             resolution "resolved" for an address, "candidate" for an OpenFeign name or a property key (code_flow
             contract); a Spring call to a Spring service carries the target's Compose line in its evidence
  host       to the http_endpoint node of that address (the analyzer's, else made again), no target_api
  ambiguous  like host, with SERVICE_TARGET_AMBIGUOUS
A site whose calls send several requests takes, per edge, the link of the same address and path. A call the analyzer
drops (bug candidate 1, Call id ":dropped") gets a new edge from its caller's service node, with the entry API and
internal path the analyzer saw; HTTP_CLIENT_UNRESOLVED when no destination is known. Any other site is left as the
analyzer wrote it and listed in OUTPUT_REPORTS["not_applied"].

What the output kept from the old linkers' order of work (linking.py named any service of the scan by name or Compose
key, then the IR took that link back): an address the old rule names one service by (link_calls common "node",
replay) keeps basis configured_address, and says why it is not linked with SERVICE_TARGET_UNVERIFIED when the link
has reasons (decision 5). A Spring-only scan never ran that rule (replay=False).
Privacy HTTP sinks take the filled values (sinks.proposed), in privacy_flows and in the API rows' privacy_taint alike;
sinks not filled keep the analyzer's. Routes are not touched.
"""

import dataclasses
import logging
import re
from collections import deque

LOG = logging.getLogger(__name__)
OUTPUT_REPORTS: deque = deque(maxlen=20)


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", value).strip("_")


def _endpoint(nodes: dict, link, evidence, folder: str) -> str:
    """The http_endpoint node the analyzers name: http_<caller folder>_<scheme>_<host>_<port>, one per caller folder and
    address (node/edges.py, php, spring_boot/analyzer.py)."""
    scheme = (link.url or "").split("://", 1)[0] if link.url and "://" in link.url else "http"
    node_id = "http_" + _slug(f"{folder}_{scheme}_{link.host}_{link.port or ''}")
    node = nodes.setdefault(node_id, {"kind": "http_endpoint", "scheme": scheme, "host": link.host, "port": link.port,
                                      "evidence": []})
    if evidence and evidence not in node["evidence"]:
        node["evidence"].append(evidence)
    return node_id


def _write(analysis, index: int, edge: dict, link, context) -> bool:
    nodes, issues = analysis.nodes, analysis.flow_issues
    at = f"/edges/{index}"
    if link.service:
        named = [node_id for node_id, node in nodes.items() if node["kind"] == "service" and node["name"] == link.service]
        if len(named) != 1:
            return False
        edge["to"] = named[0]
        edge["basis"] = link.basis or "configured_address"
        edge["resolution"] = "resolved" if edge["basis"] == "configured_address" else "candidate"
        edge.pop("target_api", None)
        source = context.compose_line(link)
        if source and source not in edge["evidence"]:
            edge["evidence"].append(source)
        if link.target_api:
            edge["target_api"] = link.target_api
        elif link.reasons and link.basis != "service_name":     # a name the load balancer resolves: no API chosen
            issues.append({"code": "TARGET_API_UNRESOLVED", "at": at + "/target_api", "detail": link.reasons[-1]})
        return True
    if not link.host:
        return False
    current = nodes.get(edge.get("to")) or {}
    named = context.replay.get(link.call.id)
    if named or not (current.get("kind") == "http_endpoint" and current.get("host") == link.host
                     and current.get("port") == link.port):
        edge["to"] = _endpoint(nodes, link, (edge.get("evidence") or [None])[0], context.folders.get(link.call.service, ""))
    edge["resolution"] = "resolved"
    edge.pop("target_api", None)
    if named:
        edge["basis"] = "configured_address"
    if link.ambiguous:
        issues.append({"code": "SERVICE_TARGET_AMBIGUOUS", "at": at,
                       "detail": "Multiple services match the HTTP address host " + str(link.host)})
    elif named and link.reasons:
        issues.append({"code": "SERVICE_TARGET_UNVERIFIED", "at": at, "detail": "; ".join(link.reasons)})
    return True


def _add(analysis, link, context) -> bool:
    """A new edge for a call the analyzer drops: from the caller's service node, as the analyzer would write it
    (entry_api and via when it knew them), then linked like any other edge."""
    from .facts import ConfigRef, EnvRef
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
    if (link.service or link.host) and _write(analysis, index, edge, link, context):
        if not link.service:
            configured = any(isinstance(part, (ConfigRef, EnvRef)) for part in call.url)
            edge["basis"] = "configured_address" if configured else "code_reference"
        return True
    analysis.flow_issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": f"/edges/{index}",
                                 "detail": f"{call.library or 'HTTP'} request destination unresolved at {where.file}:"
                                           f"{where.line}" + (f": {link.reasons[-1]}" if link.reasons else "")})
    return True


@dataclasses.dataclass
class _Context:
    folders: dict          # service -> source folder (the http_endpoint node id)
    replay: dict           # Call id -> the service the old name rule links it to (None: none)
    other: set             # Node.js and PHP services (the rest are the Spring analyzer's)
    compose_of: dict       # service -> the Compose service key that runs it
    compose: object

    def compose_line(self, link) -> dict | None:
        """The Spring linker's evidence: a Spring call reaching a Spring service by its address or property names the
        target's Compose service."""
        if link.call.framework != "spring" or link.service in self.other or link.basis == "service_name":
            return None
        service = (self.compose.services if self.compose is not None else {}).get(self.compose_of.get(link.service))
        return {"file": service.file, "line": service.line} if service is not None else None


def _replay(merged, analysis, compose) -> dict:
    """The name rule the old linker (linking.py) applied after the analyzers: every service name and Compose key of the
    scan, the caller itself only when nothing else matches."""
    from . import policy
    from .links import link_calls, targets_from
    from .shadow import _other_targets, computed_apis
    frameworks = sorted(merged.frameworks)
    targets = [dataclasses.replace(target, framework=None) for target in
               targets_from(merged) + _other_targets(analysis, compose, {item.service for item in merged.configs})]
    apis = [api for api in analysis.apis if policy.framework_of(api) not in frameworks] + computed_apis(merged)
    calls = sorted(merged.calls.values(), key=lambda call: call.id)
    return {link.call.id: link.service for link in link_calls(calls, targets, apis, merged.settings)}


def _same_request(edge: dict, found: list, nodes: dict):
    """The link of an edge at a site that sends several requests: the one of the same address and path."""
    target = nodes.get(edge.get("to")) or {}
    host, port = (target.get("host"), target.get("port")) if target.get("kind") == "http_endpoint" else (None, None)
    same = [link for link in found if (link.host, link.port, link.path) == (host, port, edge["http_call"].get("path"))]
    return same[0] if len(same) == 1 else None


def apply(analysis, compose, *ledgers, replay: bool = True) -> dict | None:
    """Write the call edges' links and the privacy sinks; a failure leaves the analysis as the analyzers wrote it.
    replay: the scan merged its languages (or is PHP alone), where the old linker named services after the analyzers."""
    import copy
    from .facts import Ledger
    from .links import targets_from
    from .shadow import _other_targets, stage5_links
    merged = Ledger()
    for ledger in ledgers:
        if ledger is not None:
            merged.extend(ledger)
    saved = copy.deepcopy((analysis.nodes, analysis.edges, analysis.flow_issues, analysis.privacy_flows,
                           analysis.apis))
    report = {"rewritten": [], "added": [], "not_applied": [], "sinks": []}
    try:
        links = stage5_links(merged, analysis, compose)
        nodes = analysis.nodes
        context = _Context(
            folders={item.service: str(item.value) for item in merged.configs
                     if item.key in ("directory", "module") and item.value is not None},
            replay=_replay(merged, analysis, compose) if replay else {},
            other={item.service for item in merged.configs if item.key == "language" and item.value in ("node", "php")},
            compose_of={target.name: target.compose for target in targets_from(merged) + _other_targets(
                analysis, compose, {item.service for item in merged.configs}) if target.compose},
            compose=compose)
        by_key: dict[tuple, list] = {}
        for link in links:
            where = link.call.location
            by_key.setdefault((link.call.service, where.file, where.line, link.call.method), []).append(link)
        by_site: dict[tuple, list] = {}
        for index, edge in enumerate(analysis.edges):
            if edge.get("kind") == "http_call" and edge.get("evidence"):
                by_site.setdefault(((nodes.get(edge.get("from")) or {}).get("name"), edge["evidence"][0].get("file"),
                                    edge["evidence"][0].get("line"), edge["http_call"].get("method")), []).append(
                    (index, edge))
        sites = [(key, found, [(index, edge, found[0] if len(found) == 1 else _same_request(edge, found, nodes))
                               for index, edge in by_site.get(key, [])])
                 for key, found in sorted(by_key.items(), key=lambda item: str(item[0]))]
        # the old name rule linked these edges and dropped the address nodes only they used; a node the output takes
        # back is made again after the others (its place and evidence in the output)
        old = {id(edge) for _, _, paired in sites for _, edge, link in paired
               if link is not None and context.replay.get(link.call.id) and (link.service or link.host)}
        if old:
            used = {edge.get("to") for edge in analysis.edges if id(edge) not in old}
            for node_id in {edge.get("to") for edge in analysis.edges if id(edge) in old} - used:
                if (nodes.get(node_id) or {}).get("kind") == "http_endpoint":
                    del nodes[node_id]
        for key, found, paired in sites:
            label = " ".join(map(str, key))
            if not paired:
                if len(found) == 1 and found[0].call.id.endswith(":dropped") and _add(analysis, found[0], context):
                    report["added"].append(label)
                else:
                    report["not_applied"].append(f"{label} (edges 0, links {len(found)})")
                continue
            written = 0
            for index, edge, link in paired:
                written += bool(link is not None and _write(analysis, index, edge, link, context))
            if written == len(paired):
                report["rewritten"].append(label)
            elif any(link.service or link.host for link in found):
                report["not_applied"].append(f"{label} (edges {len(paired)}, links {len(found)}, written {written})")
        if any(edge.get("to") is not None and edge["to"] not in nodes for edge in analysis.edges):
            raise ValueError("an edge lost its address node")        # the analyzers' output is kept
        referenced = {edge.get("to") for edge in analysis.edges}
        for node_id in [key for key, node in nodes.items() if node["kind"] == "http_endpoint" and key not in referenced]:
            del nodes[node_id]
        report["sinks"] = _sinks(analysis, links)
    except Exception:                                   # noqa: BLE001 - the analyzers' output stays
        analysis.nodes, analysis.edges, analysis.flow_issues, analysis.privacy_flows, analysis.apis = saved
        LOG.exception("shared-IR output failed; the call edges stay unlinked")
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
        if before["target"] is None and "target" in sink:   # the analyzers write target right after path: keep that order
            sink.update({key: sink.pop(key) for key in list(sink) if key not in ("kind", "method", "path", "target")})
        if {key: sink.get(key) for key in ("target", "method", "path")} != before:
            changed.add(f"{where[0]}:{where[1]}")
    return sorted(changed)
