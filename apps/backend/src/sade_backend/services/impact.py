"""Impact of one API: who calls it, what it calls, which tables and outside services it reaches.

Built from the run's flow graph (result.flow) alone, with no model call. A step follows an API only through the
API-to-API calls an edge carries (`apis`) and the APIs a database edge lists (`by_api`), so another API of the same
service does not leak in. Edges that carry no API (a client edge, a log-only external call) are listed apart: they
belong to the service, and the API may or may not take part.
"""
from collections import defaultdict, deque
from typing import Any

from sade_backend.services import flow as flows
from sade_backend.services.framework_checks import LABELS
from sade_common.paths import make_path_key

MAX_DEPTH = 3


def _api_label(api_key: str | None) -> tuple[str | None, str | None]:
    """api_key is service:METHOD:/path; returns (method, path)."""
    if not api_key:
        return None, None
    parts = api_key.split(":", 2)
    return (parts[1], parts[2]) if len(parts) == 3 else (None, api_key)


def _names(labels) -> list[str]:
    return list(dict.fromkeys(LABELS.get(str(x).lower(), str(x)) for x in labels))


def _evidence(edge: dict[str, Any], estimated: bool = False) -> dict[str, Any]:
    return {"observed": bool(edge.get("observed")), "count": int(edge.get("count") or 0),
            "code": edge.get("code"), "estimated": estimated}


def _unresolved_by_api(graph: flows.Graph, kind: str, field: str) -> dict[str, list[dict[str, Any]]]:
    by_api = defaultdict(list)
    for row in graph.unresolved:
        if row.get("kind") != kind or not row["from"].startswith("svc:"):
            continue
        service = row["from"].removeprefix("svc:")
        for evidence in row.get(field) or []:
            method, path = evidence.get("method"), evidence.get("path")
            key = evidence.get("api_key")
            if "api_key" not in evidence and method and path:
                # Older runs only stored the service and declared route.
                key = f"{service}:{method.upper()}:{make_path_key(path, 'declared')}"
            if key:
                by_api[key].append(evidence)
    return by_api


def impact(graph: flows.Graph, api_key: str, service: str) -> dict[str, Any]:
    nodes = {n["id"]: n for n in graph.nodes}
    home = "svc:" + service
    label = lambda node_id: (nodes.get(node_id) or {}).get("label") or node_id  # noqa: E731
    kind = lambda node_id: (nodes.get(node_id) or {}).get("type") or "service"  # noqa: E731

    # Upstream: callers of this API, then their callers, through edges that carry the call.
    upstream, seen = [], {api_key}
    queue = deque([(api_key, 0)])
    while queue:
        key, depth = queue.popleft()
        if depth == MAX_DEPTH:
            continue
        for e in graph.edges:
            if e.get("kind") == "database":
                continue
            for call in e.get("apis") or []:
                if call.get("to_api") != key:
                    continue
                method, path = _api_label(call.get("from_api"))
                upstream.append({"edge": e["id"], "depth": depth + 1, "key": call.get("from_api") or "node:" + e["source"], "parent": key,
                                 "node": label(e["source"]), "node_kind": kind(e["source"]),
                                 "api_key": call.get("from_api"), "method": method, "path": path,
                                 "via": e.get("kind"), "request_labels": _names(call.get("request_labels") or []),
                                 "response_labels": _names(call.get("response_labels") or []),
                                 "evidence": _evidence(e, call.get("estimated", False))})
                if call.get("from_api") and call["from_api"] not in seen:
                    seen.add(call["from_api"])
                    queue.append((call["from_api"], depth + 1))
                elif not call.get("from_api") and e["source"] not in seen and depth + 1 < MAX_DEPTH:
                    # A gateway route names no calling API: who reaches the gateway is the next step up.
                    seen.add(e["source"])
                    for g in graph.edges:
                        if g.get("target") == e["source"] and not g.get("apis") and g.get("kind") != "database":
                            upstream.append({"edge": g["id"], "depth": depth + 2, "key": "node:" + g["source"], "parent": "node:" + e["source"],
                                             "node": label(g["source"]), "node_kind": kind(g["source"]),
                                             "api_key": None, "method": None, "path": None, "via": g.get("kind"),
                                             "request_labels": [], "response_labels": [], "evidence": _evidence(g)})

    # Downstream: what this API calls, and what those call; tables reached by any API on the way.
    unresolved_by_api = _unresolved_by_api(graph, "database", "evidence")
    http_by_api = _unresolved_by_api(graph, "http", "http_evidence")
    unresolved_http_calls = []
    downstream, tables, unresolved_databases, seen = [], [], [], {api_key}
    queue = deque([(api_key, service, 0)])
    while queue:
        key, svc, depth = queue.popleft()
        if evidence := http_by_api.get(key):
            unresolved_http_calls.append({"parent": key, "count": sum(row["count"] for row in evidence),
                                          "evidence": evidence})
        if evidence := unresolved_by_api.get(key):
            unresolved_databases.append({"parent": key, "count": sum(row["count"] for row in evidence),
                                         "evidence": evidence})
        source = "svc:" + svc
        for e in graph.edges:
            if e.get("source") != source:
                continue
            if e.get("kind") == "database":
                for t in e.get("tables") or []:
                    if key in (t.get("by_api") or []):
                        tables.append({"edge": e["id"], "depth": depth + 1, "parent": key, "store": label(e["target"]), "table": t.get("name"),
                                       "schema": t.get("schema"), "operation": t.get("operation"),
                                       "api_key": key, "labels": _names(e.get("labels") or []),
                                       "evidence": _evidence(e, bool(e.get("labels_estimated")))})
                continue
            if depth == MAX_DEPTH:
                continue
            for call in e.get("apis") or []:
                if call.get("from_api") != key:
                    continue
                method, path = _api_label(call.get("to_api"))
                downstream.append({"edge": e["id"], "depth": depth + 1, "key": call.get("to_api") or "node:" + e["target"], "parent": key,
                                   "node": label(e["target"]), "node_kind": kind(e["target"]),
                                   "api_key": call.get("to_api"), "method": method, "path": path,
                                   "via": e.get("kind"), "request_labels": _names(call.get("request_labels") or []),
                                   "response_labels": _names(call.get("response_labels") or []),
                                   "evidence": _evidence(e, call.get("estimated", False))})
                nxt = call.get("to_api")
                if nxt and nxt not in seen and kind(e["target"]) == "service":
                    seen.add(nxt)
                    queue.append((nxt, nxt.split(":", 1)[0], depth + 1))

    # The service's own edges that name no API: the API may or may not take part.
    service_level = []
    for e in graph.edges:
        if e.get("apis") or e.get("kind") == "database" and e.get("tables"):
            continue
        if e.get("target") == home:
            service_level.append({"edge": e["id"], "direction": "in", "node": label(e["source"]), "node_kind": kind(e["source"]),
                                  "via": e.get("kind"), "evidence": _evidence(e)})
        elif e.get("source") == home:
            service_level.append({"edge": e["id"], "direction": "out", "node": label(e["target"]), "node_kind": kind(e["target"]),
                                  "via": e.get("kind"), "evidence": _evidence(e)})

    reached = [s for s in downstream if s["node_kind"] == "external"]
    sensitive = _names({x for s in [*upstream, *downstream] for x in s["request_labels"] + s["response_labels"]}
                       | {x for t in tables for x in t["labels"]})
    return {"flow_available": bool(graph.nodes), "upstream": upstream, "downstream": downstream, "tables": tables,
            "unresolved_databases": unresolved_databases, "service_level": service_level,
            **({"unresolved_http_calls": unresolved_http_calls} if unresolved_http_calls else {}),
            "external_count": len({s["node"] for s in reached}),
            "sensitive": sensitive}
