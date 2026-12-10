"""The shared IR writes every HTTP call link and privacy HTTP sink into the output (stage 7; the only linker since
stage 9, the old per-language linkers are gone).

The analyzers write each HTTP call edge unlinked: from the caller's service node, with via, entry_api, evidence and
http_call, to the http_endpoint node of the address they read (or to null). For each call site (caller service, file,
line, method), the site's link (common rule, policy.COMMON_RULE) is written into each of its edges:
  service    to the service node of that name, target_api from the link (TARGET_API_UNRESOLVED when none matched).
             resolution "resolved" for an address, "candidate" for an OpenFeign name or a property key (code_flow
             contract); a Spring call to a Spring service carries the target's Compose line in its evidence
  host       to the http_endpoint node of that address (the analyzer's, else made again), no target_api
  ambiguous  like host, with SERVICE_TARGET_AMBIGUOUS; without an address (an OpenFeign name or a property key two
             services match) the edge stays unresolved with the old Spring linker's SERVICE_TARGET_AMBIGUOUS, and a
             property key's services (caller in Compose) as target_candidates
A site whose calls send several requests takes, per edge, the link of the same address and path; an edge no link
pairs that way (existing edges carry only a line) is left as the analyzer wrote it, with that reason. A call the
analyzer drops (bug candidate 1, Call id ":dropped", one per start byte and entry API) gets a new edge of its own from
its caller's service node, with the entry API and internal path the analyzer saw; HTTP_CLIENT_UNRESOLVED when no
destination is known. Any other site is left as the analyzer wrote it and listed in OUTPUT_REPORTS["not_applied"].

What the output kept from the old linkers' order of work (linking.py named any service of the scan by name or Compose
key, then the IR took that link back): an address the old rule names one service by (link_calls common "node",
replay) keeps basis configured_address, and says why it is not linked with SERVICE_TARGET_UNVERIFIED when the link
has reasons (decision 5). A Spring-only scan never ran that rule (replay=False).
A host that names a service of the scan the common rule does not reach (a service name, a Compose key on another
network: links._unreached) keeps its address and says so with SERVICE_TARGET_UNVERIFIED in any scan (review of #134).
Issues go where the output had them before the old linkers were removed (_place): a site the old linker linked as the
IR does at the old linker's place (the Spring analyzer's, among its route issues by edge, Ledger.linked_at; the old name
rule's right after the analyzers, by edge), a site the IR linked otherwise or a dropped call after those, by site.
Privacy HTTP sinks take the filled values (sinks.proposed), in privacy_flows and in the API rows' privacy_taint alike;
sinks not filled keep the analyzer's. Routes are not touched.
"""

import dataclasses
import logging
import re
from collections import deque

from . import IR_EMITTED
from .links import ROOT_PATH_UNCONFIRMED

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


def _write(analysis, index: int, edge: dict, link, context, issues: list) -> bool:
    """Link one edge; its issues go to issues (placed later, _place)."""
    nodes = analysis.nodes
    at = f"/edges/{index}"
    if link.service:
        named = [node_id for node_id, node in nodes.items() if node["kind"] == "service" and node["name"] == link.service]
        if len(named) > 1 and link.basis == "service_name":     # an OpenFeign name two services carry
            issues.append({"code": "SERVICE_TARGET_AMBIGUOUS", "at": at,
                           "detail": "Multiple services match the declared service name"})
            return True
        if len(named) != 1:
            return False
        edge["to"] = named[0]
        edge["basis"] = link.basis or "configured_address"
        edge["resolution"] = "resolved" if edge["basis"] == "configured_address" else "candidate"
        edge.pop("target_api", None)
        edge.pop("target_candidates", None)
        source = context.compose_line(link)
        if source and source not in edge["evidence"]:
            edge["evidence"].append(source)
        if context.strict(link):
            _strict(edge, link, at, issues)
            return True
        if link.target_api:
            edge["target_api"] = link.target_api
        elif link.reasons and link.basis != "service_name":     # a name the load balancer resolves: no API chosen
            issues.append({"code": "TARGET_API_UNRESOLVED", "at": at + "/target_api", "detail": link.reasons[-1]})
        return True
    if not link.host:
        return _ambiguous(nodes, at, edge, link, context, issues)
    if link.ambiguous and (link.call.framework in IR_EMITTED or context.python & set(link.candidates)):
        # decision G6-1: two services the host names are no address; the edge lists them and reaches neither
        edge["to"], edge["resolution"] = None, "unresolved"
        edge.pop("target_api", None)
        edge["target_candidates"] = [{"to": node_id} for node_id in sorted(
            node_id for node_id, node in nodes.items() if node["kind"] == "service" and node["name"] in link.candidates)]
        issues.append({"code": "SERVICE_TARGET_AMBIGUOUS", "at": at,
                       "detail": f"Multiple services match the HTTP address host {link.host}: "
                                 + ", ".join(link.candidates)})
        return True
    current = nodes.get(edge.get("to")) or {}
    named = context.replay.get(link.call.id)
    if named or not (current.get("kind") == "http_endpoint" and current.get("host") == link.host
                     and current.get("port") == link.port):
        edge["to"] = _endpoint(nodes, link, (edge.get("evidence") or [None])[0], context.folders.get(link.call.service, ""))
    edge["resolution"] = "resolved"
    edge.pop("target_api", None)
    edge.pop("target_candidates", None)
    if named:
        edge["basis"] = "configured_address"
    elif edge.get("basis") in ("service_name", "api_match"):
        edge["basis"] = _address_basis(link.call)   # an address only: a name or API match basis does not hold
    if link.ambiguous:
        issues.append({"code": "SERVICE_TARGET_AMBIGUOUS", "at": at,
                       "detail": "Multiple services match the HTTP address host " + str(link.host)})
    elif (named or link.unverified) and link.reasons:
        issues.append({"code": "SERVICE_TARGET_UNVERIFIED", "at": at, "detail": "; ".join(link.reasons)})
    return True


def _strict(edge: dict, link, at: str, issues: list) -> None:
    """Decision G6-1: a link is resolved only when the service, its port and one API all match. An address that names
    the service but no API (or only by its default port) is a candidate for the service, never for another API.
    A path that matches an API only with a --root-path prefix no proxy is shown to strip is no evidence for that API
    (fastapi.md F-API-19): the edge is a candidate for the service, without target_api."""
    root = next((reason for reason in link.reasons if reason.startswith(ROOT_PATH_UNCONFIRMED)), None)
    if link.target_api and root is None:
        edge["target_api"] = link.target_api
    else:
        edge["resolution"] = "candidate"
        reasons = [reason for reason in link.reasons if not reason.startswith("no port of ")]
        issues.append({"code": "TARGET_API_UNRESOLVED", "at": at,
                       "detail": root or (reasons[-1] if reasons else "No API of the service matches the request")})
    port = next((reason for reason in link.reasons if reason.startswith("no port of ")), None)
    if port:
        edge["resolution"] = "candidate"
        issues.append({"code": "SERVICE_TARGET_UNVERIFIED", "at": at, "detail": port})


def _ambiguous(nodes: dict, at: str, edge: dict, link, context, issues: list) -> bool:
    """The old Spring linker's answer to a call without an address whose OpenFeign name or property key two services
    match: the edge stays unresolved; a property key (read only for a caller in Compose) lists the services."""
    if not link.ambiguous or link.ambiguous_by is None:
        return False
    if link.ambiguous_by == "service_name":
        issues.append({"code": "SERVICE_TARGET_AMBIGUOUS", "at": at,
                       "detail": "Multiple services match the declared service name"})
        return True
    if context.compose_of.get(link.call.service) is None:
        return False
    issues.append({"code": "SERVICE_TARGET_AMBIGUOUS", "at": at,
                   "detail": "Multiple services match the declared HTTP address or property"})
    # shortcut: sorted node ids, where the old linker followed a set of Compose keys (no stable order to keep)
    edge["target_candidates"] = [{"to": node_id} for node_id in sorted(
        node_id for node_id, node in nodes.items() if node["kind"] == "service" and node["name"] in link.candidates)]
    return True


def _port_said(link) -> str:
    """The port the address reaches: written, or the scheme's default the linker compared (links._port_ok)."""
    if link.port:
        return f":{link.port}"
    return f" (port not given, default {443 if (link.url or '').startswith('https:') else 80})"


def _address_basis(call) -> str:
    from .facts import ConfigRef, EnvRef
    return "configured_address" if any(isinstance(part, (ConfigRef, EnvRef)) for part in call.url) else "code_reference"


def _add(analysis, link, context, issues: list) -> bool:
    """A new edge for a call the analyzer drops: from the caller's service node, as the analyzer would write it
    (entry_api and via when it knew them), then linked like any other edge."""
    call, nodes = link.call, analysis.nodes
    callers = [node_id for node_id, node in nodes.items() if node["kind"] == "service" and node["name"] == call.service]
    if len(callers) != 1:
        return False
    where = call.location
    edge = {"from": callers[0], "to": None, "kind": "http_call", "resolution": "unresolved",
            "evidence": [{"file": where.file, "line": where.line}], "via": list(call.via or []),
            "http_call": {"method": call.method, "path": link.path if call.path_known else None,
                          **({"library": call.library} if call.library else {})}}
    if call.conditional:
        edge["conditional_call"] = True
    for location in call.evidence:
        item = {"file": location.file, "line": location.line}
        if item not in edge["evidence"]:
            edge["evidence"].append(item)
    if call.entry_api:
        edge["entry_api"] = call.entry_api
        if call.after_response:
            edge["after_response"] = True
    if call.framework in IR_EMITTED and not edge["via"]:
        del edge["via"]                                  # the classifier's contract: via has at least one item
    analysis.edges.append(edge)
    index = len(analysis.edges) - 1
    if (link.service or link.host) and _write(analysis, index, edge, link, context, issues):
        if not link.service and call.framework in IR_EMITTED:
            # decision G2 option A: an address alone is no service link; the Mapper draws it as that address
            edge.pop("basis", None)
            if not link.ambiguous:                      # an ambiguous target has its own issue
                issues.append({"code": "SERVICE_TARGET_UNVERIFIED", "at": f"/edges/{index}",
                               "detail": "; ".join(link.reasons)
                               or f"no service of this scan answers at {link.host}" + _port_said(link)})
        elif not link.service:
            edge["basis"] = _address_basis(call)
        return True
    issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": f"/edges/{index}",
                   "detail": f"{call.library or 'HTTP'} request destination unresolved at {where.file}:"
                             f"{where.line}" + (f": {link.reasons[-1]}" if link.reasons else "")})
    return True


@dataclasses.dataclass
class _Context:
    folders: dict          # service -> source folder (the http_endpoint node id)
    replay: dict           # Call id -> the service the old name rule links it to (None: none)
    other: set             # Node.js, PHP, Python and Rust services (the rest are the Spring analyzer's)
    compose_of: dict       # service -> the Compose service key that runs it
    compose: object
    python: set = dataclasses.field(default_factory=set)       # FastAPI services

    def strict(self, link) -> bool:
        """The FastAPI target rule (G6-1) applies: a FastAPI or Rust call, or a call reaching a FastAPI service."""
        return link.call.framework in IR_EMITTED or link.service in self.python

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
    from .links import link_calls
    from .shadow import computed_apis, link_targets
    frameworks = sorted(merged.frameworks)
    targets = [dataclasses.replace(target, framework=None) for target in link_targets(merged, analysis, compose)]
    apis = [api for api in analysis.apis if policy.framework_of(api) not in frameworks] + computed_apis(merged)
    calls = sorted((call for call in merged.calls.values() if call.framework not in IR_EMITTED),
                   key=lambda call: call.id)
    return {link.call.id: link.service for link in link_calls(calls, targets, apis, merged.settings)}


def _same_request(edge: dict, found: list, nodes: dict):
    """The link of an edge at a site that sends several requests: the one of the same address and path."""
    target = nodes.get(edge.get("to")) or {}
    host, port = (target.get("host"), target.get("port")) if target.get("kind") == "http_endpoint" else (None, None)
    same = [link for link in found if (link.host, link.port, link.path) == (host, port, edge["http_call"].get("path"))]
    return same[0] if len(same) == 1 else None


def _place(found: list, context) -> str:
    """Where the output had a site's issues while the old linkers ran first and the IR rewrote only the sites it linked
    otherwise: "spring" (the old Spring linker's place), "name_rule" (the old name rule's, linking.py), "after"."""
    for link in found:
        if link.ambiguous and link.host:
            return "after"                       # the old linkers left an ambiguous address at that address
        named = context.replay.get(link.call.id)
        if link.call.service in context.other or link.service in context.other:
            if named != link.service:
                return "after"                   # the old name rule linked a Node.js / PHP call (or one to them) otherwise
        elif named and not link.service:
            return "after"                       # a Spring call the old name rule linked, the IR leaves at its address
    link = found[0]
    return "name_rule" if link.call.service in context.other or link.service in context.other else "spring"


def _edge_of(issue: dict) -> int | None:
    match = re.match(r"/edges/(\d+)", issue.get("at") or "")
    return int(match.group(1)) if match else None


def _put(issues: list, placed: dict, spring_at: tuple | None) -> None:
    """Each site's issues at its place (_place): the old Spring linker's among the route issues it wrote in the same pass
    over the edges, the old name rule's right after the analyzers' issues, both by edge; the rest after, by site."""
    spring = sorted(placed["spring"], key=_edge_of)
    if spring and spring_at is not None:
        start, end = spring_at
        merged, pending = [], deque(spring)
        for issue in issues[start:end]:
            at = _edge_of(issue)
            while pending and at is not None and _edge_of(pending[0]) < at:
                merged.append(pending.popleft())
            merged.append(issue)
        issues[start:end] = merged + list(pending)
        spring = []
    issues.extend(sorted(spring + placed["name_rule"], key=_edge_of))
    issues.extend(placed["after"])


def apply(analysis, compose, *ledgers, replay: bool = True) -> dict | None:
    """Write the call edges' links and the privacy sinks; a failure leaves the analysis as the analyzers wrote it,
    with SERVICE_LINKING_FAILED (the code_flow scan is then partial).
    replay: the scan merged its languages (or is PHP alone), where the old linker named services after the analyzers."""
    import copy
    from .facts import Ledger
    from .shadow import link_targets, stage5_links
    merged = Ledger()
    for ledger in ledgers:
        if ledger is not None:
            merged.extend(ledger)
    saved = copy.deepcopy((analysis.nodes, analysis.edges, analysis.flow_issues, analysis.privacy_flows,
                           analysis.apis))
    report = {"rewritten": [], "added": [], "not_applied": [], "sinks": []}
    try:
        links = stage5_links(merged, analysis, compose, merged=replay)
        nodes = analysis.nodes
        context = _Context(
            folders={item.service: str(item.value) for item in merged.configs
                     if item.key in ("directory", "module") and item.value is not None},
            replay=_replay(merged, analysis, compose) if replay else {},
            other={item.service for item in merged.configs
                   if item.key == "language" and item.value in ("node", "php", "python", "rust")},
            compose_of={target.name: target.compose for target in link_targets(merged, analysis, compose)
                        if target.compose},
            compose=compose,
            python={item.service for item in merged.configs if item.key == "language" and item.value == "python"})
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
        sites = []
        for key, found in sorted(by_key.items(), key=lambda item: str(item[0])):
            # a dropped call has no edge of its own: each one (start byte, entry API) gets a new edge, in Call id order
            # so does a FastAPI or Rust call: the IR writes its edge (decision G6)
            dropped = sorted((link for link in found if link.call.id.endswith(":dropped")
                              or link.call.framework in IR_EMITTED), key=lambda link: link.call.id)
            kept = [link for link in found if not (link.call.id.endswith(":dropped")
                                                   or link.call.framework in IR_EMITTED)]
            sites.append((key, kept, dropped, [] if not kept else [
                (index, edge, kept[0] if len(kept) == 1 else _same_request(edge, kept, nodes))
                for index, edge in by_site.get(key, [])]))
        # the old name rule linked these edges and dropped the address nodes only they used; a node the output takes
        # back is made again after the others (its place and evidence in the output)
        old = {id(edge) for _, _, _, paired in sites for _, edge, link in paired
               if link is not None and context.replay.get(link.call.id) and (link.service or link.host)}
        if old:
            used = {edge.get("to") for edge in analysis.edges if id(edge) not in old}
            for node_id in {edge.get("to") for edge in analysis.edges if id(edge) in old} - used:
                if (nodes.get(node_id) or {}).get("kind") == "http_endpoint":
                    del nodes[node_id]
        placed: dict[str, list] = {"spring": [], "name_rule": [], "after": []}
        for key, kept, dropped, paired in sites:
            label = " ".join(map(str, key))
            issues: list = []
            if kept and not paired:
                report["not_applied"].append(f"{label} (edges 0, links {len(kept)})")
            elif paired:
                written = 0
                for index, edge, link in paired:
                    written += bool(link is not None and _write(analysis, index, edge, link, context, issues))
                placed[_place(kept, context)] += issues
                if written == len(paired):
                    report["rewritten"].append(label)
                elif any(link.service or link.host for link in kept):
                    report["not_applied"].append(
                        f"{label} (edges {len(paired)}, links {len(kept)}, written {written}"
                        + ("; several calls on one line cannot be paired by line)" if len(kept) > 1 else ")"))
            for link in dropped:
                issues = []
                site = f"{label} @{link.call.location.start_byte}"
                (report["added"] if _add(analysis, link, context, issues) else report["not_applied"]).append(site)
                placed["after"] += issues
        if any(edge.get("to") is not None and edge["to"] not in nodes for edge in analysis.edges):
            raise ValueError("an edge lost its address node")        # the analyzers' output is kept
        _put(analysis.flow_issues, placed,
             next((ledger.linked_at for ledger in ledgers if getattr(ledger, "linked_at", None)), None))
        referenced = {edge.get("to") for edge in analysis.edges}
        for node_id in [key for key, node in nodes.items() if node["kind"] == "http_endpoint" and key not in referenced]:
            del nodes[node_id]
        report["sinks"] = _sinks(analysis, links)
    except Exception as error:                          # noqa: BLE001 - the analyzers' output stays
        analysis.nodes, analysis.edges, analysis.flow_issues, analysis.privacy_flows, analysis.apis = saved
        LOG.exception("shared-IR output failed; the call edges stay unlinked")
        # the only linker since stage 9: say the edges are unlinked (an issue makes the code_flow scan partial)
        analysis.flow_issues.append({"code": "SERVICE_LINKING_FAILED", "at": "/edges",
                                     "detail": f"Service linking failed ({type(error).__name__}); HTTP call edges are "
                                               "left unlinked as the analyzers wrote them"})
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
        # a sink naming its call's start byte (the Python engine) needs no line: several calls on one line stay apart
        start = sink.get("start_byte") if (where[0], sink.get("start_byte")) in by_site else             next(iter(by_line[where])) if len(by_line.get(where, ())) == 1 else None
        if sink.get("kind") != "http" or start is None:
            continue
        candidates = by_site[(where[0], start)]
        if any(not (link.service or link.host) for link in candidates):
            continue                                    # another invocation's unresolved address cannot borrow a target
        after, _ = proposed(candidates)
        if after is None:
            continue                                    # not filled: the sink keeps its values
        before = {key: sink.get(key) for key in ("target", "method", "path")}
        sink.update(after)
        if "path" not in after and after.get("target", before["target"]) != before["target"]:
            sink.pop("path", None)                      # the old path named the old target's API: unknown now
        if before["target"] is None and "target" in sink:   # the analyzers write target right after path: keep that order
            sink.update({key: sink.pop(key) for key in list(sink) if key not in ("kind", "method", "path", "target")})
        if {key: sink.get(key) for key in ("target", "method", "path")} != before:
            changed.add(f"{where[0]}:{where[1]}")
    return sorted(changed)
