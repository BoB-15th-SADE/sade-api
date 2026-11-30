// Which drawn nodes and lines a highlight lights up: a request's path, the attack paths, or one
// node and its neighbours.
import type { FlowView } from './view';
import type { TraceItem } from '../api/types';

// A trace record without a recorded path cannot select or highlight graph nodes.
export const hasTracePath = (trace: Pick<TraceItem, 'path'>) => trace.path.length > 0;

export interface Highlight {
  nodes: Set<string>;
  edges: Set<string>;
  // Path node ids that the current graph does not have (layer turned off, beyond the explore depth).
  missing: string[];
}

export function tracePath(path: readonly string[], view: FlowView): Highlight {
  const between = new Map<string, string[]>();
  for (const e of view.edges) {
    const key = `${e.source}\n${e.target}`;
    between.set(key, [...(between.get(key) ?? []), e.id]);
  }
  const drawn = new Set(view.nodes.map(n => n.id));
  const nodes = new Set(path.filter(id => drawn.has(id)));
  const edges = new Set<string>();
  const missing = new Set(path.filter(id => !drawn.has(id)));
  // Each step lights every line between its two ends (every kind). A step with a missing end is
  // skipped. Loops simply light the same line again.
  for (let i = 0; i + 1 < path.length; i++) {
    const from = path[i]!;
    const to = path[i + 1]!;
    if (!drawn.has(from) || !drawn.has(to) || from === to) continue;
    for (const id of between.get(`${from}\n${to}`) ?? []) edges.add(id);
  }
  return { nodes, edges, missing: [...missing] };
}

// Flow-level paths on the drawn view: the drawn nodes and edges that are on them.
// Nodes and FlowEdge ids to light, before they are matched to the drawn view.
export interface PathSet {
  nodes: Set<string>;
  edges: Set<string>;
}

export function pathsOnView(paths: PathSet, view: FlowView): Highlight {
  const nodes = new Set(view.nodes.filter(n => paths.nodes.has(n.id)).map(n => n.id));
  const edges = new Set(view.edges.filter(e => e.parts.some(p => paths.edges.has(p.id))).map(e => e.id));
  return { nodes, edges, missing: [] };
}

// A request's stable key for the address bar: trace id, else request id, else its time.
export const traceKey = (t: { trace_id: string | null; request_id: string | null; timestamp: string }) =>
  t.trace_id ?? t.request_id ?? t.timestamp;

// A node and what it is directly connected to: itself, its neighbours and the lines between. The
// canvas lights this for the node under the mouse, the same way it lights any other highlight.
export function neighbourhood(id: string, view: FlowView): Highlight {
  const nodes = new Set([id]);
  const edges = new Set<string>();
  for (const e of view.edges) {
    if (e.source !== id && e.target !== id) continue;
    edges.add(e.id);
    nodes.add(e.source);
    nodes.add(e.target);
  }
  return { nodes, edges, missing: [] };
}
