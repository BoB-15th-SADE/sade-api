"""Flow graph work that needs no database: layer filter, size limit, explore (api.md 3장 /flow, /flow/explore).

The input is a result.flow payload (result_flow.json): `nodes`, `edges`, `unresolved`, `layers`.
"""

from collections import deque
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from typing import Any

from sade_backend.models import SOURCE_NAMES

# api.md 1장 크기 제한 (초기값)
MAX_NODES = 2000
MAX_EDGES = 5000


@dataclass
class Graph:
    nodes: list[dict[str, Any]]
    edges: list[dict[str, Any]]
    unresolved: list[dict[str, Any]] = field(default_factory=list)
    layers: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    truncated: bool = False
    service_name_collisions: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_payload(cls, payload: dict[str, Any] | None) -> "Graph":
        payload = payload or {}
        return cls(
            nodes=list(payload.get("nodes") or []),
            edges=list(payload.get("edges") or []),
            unresolved=list(payload.get("unresolved") or []),
            layers=dict(payload.get("layers") or {}),
            service_name_collisions=list(payload.get("sade.service_name_collisions") or []),
        )

    def node_ids(self) -> set[str]:
        return {n["id"] for n in self.nodes}

    def response(self) -> dict[str, Any]:
        """/flow body: every layer present, each listing only ids still in the graph."""
        node_ids, edge_ids = self.node_ids(), {e["id"] for e in self.edges}
        layers = {}
        for name in SOURCE_NAMES:
            layer = self.layers.get(name) or {}
            layers[name] = {
                "nodes": [i for i in layer.get("nodes") or [] if i in node_ids],
                "edges": [i for i in layer.get("edges") or [] if i in edge_ids],
            }
        response = {
            "nodes": self.nodes,
            "edges": self.edges,
            "unresolved": self.unresolved,
            "layers": layers,
            "truncated": self.truncated,
        }
        if self.service_name_collisions:
            response["service_name_collisions"] = self.service_name_collisions
        return response


def filter_layers(graph: Graph, layers: Collection[str]) -> Graph:
    """Keep the nodes and edges listed in any of `layers` (union). Empty `layers` keeps everything.

    Both ends of a kept edge stay, even if a layer list forgot one. `unresolved` is code evidence, so it stays
    only with the code layer, and only for start nodes still in the graph.
    """
    if not layers:
        return graph
    node_ids: set[str] = set()
    edge_ids: set[str] = set()
    for name in layers:
        layer = graph.layers.get(name) or {}
        node_ids.update(layer.get("nodes") or [])
        edge_ids.update(layer.get("edges") or [])
    edges = [e for e in graph.edges if e["id"] in edge_ids]
    for e in edges:
        node_ids.update((e["source"], e["target"]))
    nodes = [n for n in graph.nodes if n["id"] in node_ids]
    kept = {n["id"] for n in nodes}
    edges = [e for e in edges if e["source"] in kept and e["target"] in kept]
    unresolved = [u for u in graph.unresolved if "code" in layers and u.get("from") in kept]
    return Graph(nodes=nodes, edges=edges, unresolved=unresolved, layers=graph.layers, truncated=graph.truncated,
                 service_name_collisions=graph.service_name_collisions)


def truncate(
    graph: Graph, *, max_nodes: int = MAX_NODES, max_edges: int = MAX_EDGES, keep: Iterable[str] = ()
) -> Graph:
    """Cut the graph to the size limit. Never leaves an edge without both of its nodes.

    Order of what stays:
      1. nodes in `keep` (the explore focus)
      2. edges by `count` (log calls) high to low, then edge id; an edge comes with its two nodes and is skipped
         when they do not fit
      3. remaining nodes by the summed `count` of their edges high to low, then node id
    Edges whose ends are not nodes of the graph are dropped (bad input, not counted as truncation).
    """
    by_id = {n["id"]: n for n in graph.nodes}
    edges = [e for e in graph.edges if e["source"] in by_id and e["target"] in by_id]
    if len(by_id) <= max_nodes and len(edges) <= max_edges:
        return Graph(nodes=graph.nodes, edges=edges, unresolved=graph.unresolved, layers=graph.layers,
                     truncated=graph.truncated, service_name_collisions=graph.service_name_collisions)

    chosen: dict[str, None] = {}  # insertion-ordered set
    for node_id in keep:
        if node_id in by_id and len(chosen) < max_nodes:
            chosen[node_id] = None
    kept_edges = []
    for e in sorted(edges, key=lambda e: (-int(e.get("count") or 0), e["id"])):
        if len(kept_edges) >= max_edges:
            break
        new = {e["source"], e["target"]} - chosen.keys()
        if len(chosen) + len(new) > max_nodes:
            continue
        for node_id in (e["source"], e["target"]):
            chosen.setdefault(node_id, None)
        kept_edges.append(e)

    weight: dict[str, int] = {}
    for e in edges:
        for node_id in (e["source"], e["target"]):
            weight[node_id] = weight.get(node_id, 0) + int(e.get("count") or 0)
    for node_id in sorted(by_id.keys() - chosen.keys(), key=lambda i: (-weight.get(i, 0), i)):
        if len(chosen) >= max_nodes:
            break
        chosen[node_id] = None

    nodes = [n for n in graph.nodes if n["id"] in chosen]
    kept_ids = {e["id"] for e in kept_edges}
    return Graph(
        nodes=nodes,
        edges=[e for e in edges if e["id"] in kept_ids],  # original order
        unresolved=[u for u in graph.unresolved if u.get("from") in chosen],
        layers=graph.layers,
        truncated=True,
        service_name_collisions=graph.service_name_collisions,
    )


def _walk(graph: Graph, focus: str, depth: int, *, downstream: bool) -> tuple[set[str], set[str]]:
    """Breadth-first walk along edge direction (or against it), up to `depth` steps.

    Returns the nodes reached and every edge walked. Each node is expanded once, so cycles end.
    """
    step: dict[str, list[dict[str, Any]]] = {}
    for e in graph.edges:
        start = e["source"] if downstream else e["target"]
        step.setdefault(start, []).append(e)
    reached = {focus}
    walked: set[str] = set()
    queue = deque([(focus, 0)])
    while queue:
        node_id, dist = queue.popleft()
        if dist == depth:
            continue
        for e in step.get(node_id, ()):
            walked.add(e["id"])
            nxt = e["target"] if downstream else e["source"]
            if nxt not in reached:
                reached.add(nxt)
                queue.append((nxt, dist + 1))
    return reached, walked


def explore(graph: Graph, focus: str, *, direction: str, depth: int) -> Graph:
    """The part of `graph` reached from `focus`.

    `both` is the upstream walk plus the downstream walk, done separately. The walk never turns around, so a
    sibling (another caller of a node `focus` calls) does not come in.
    Raises KeyError when `focus` is not a node of the graph.
    """
    if focus not in graph.node_ids():
        raise KeyError(focus)
    nodes: set[str] = set()
    edges: set[str] = set()
    if direction in ("downstream", "both"):
        reached, walked = _walk(graph, focus, depth, downstream=True)
        nodes |= reached
        edges |= walked
    if direction in ("upstream", "both"):
        reached, walked = _walk(graph, focus, depth, downstream=False)
        nodes |= reached
        edges |= walked
    return Graph(
        nodes=[n for n in graph.nodes if n["id"] in nodes],
        edges=[e for e in graph.edges if e["id"] in edges],
        unresolved=[u for u in graph.unresolved if u.get("from") in nodes],
        layers=graph.layers,
        service_name_collisions=graph.service_name_collisions,
    )
