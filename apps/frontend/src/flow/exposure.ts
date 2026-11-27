// Potential attack paths in a Flow graph. Works on the graph as drawn (after the layer filter), never
// on names.
import type { FlowEdge, FlowNode } from '../api/types';
import { externalOrigin } from './grouping';

export interface PathSet {
  nodes: Set<string>;
  // FlowEdge ids.
  edges: Set<string>;
}

interface Graph {
  nodes: readonly FlowNode[];
  edges: readonly FlowEdge[];
}

const isEnd = (n: FlowNode | undefined) => n?.type === 'database' || n?.type === 'external';

// Potential attack paths: from explicitly Public/Partner origins, through a sensitive node, to a database or an
// outside target. An edge is on one when some walk Clients -> ... -> end uses it and a sensitive node
// comes before the end. The search runs over (node, "passed a sensitive node yet") pairs, so each pair
// is visited once: loops end, and the cost grows with the graph size, not the number of paths.
export function attackPaths({ nodes, edges }: Graph): PathSet {
  const byId = new Map(nodes.map(n => [n.id, n]));
  const sensitive = (id: string) => byId.get(id)?.sensitive === true;
  const outOf = new Map<string, FlowEdge[]>();
  const into = new Map<string, FlowEdge[]>();
  for (const e of edges) {
    if (!byId.has(e.source) || !byId.has(e.target)) continue;
    outOf.set(e.source, [...(outOf.get(e.source) ?? []), e]);
    into.set(e.target, [...(into.get(e.target) ?? []), e]);
  }
  const key = (id: string, passed: boolean) => `${passed ? 1 : 0}${id}`;

  // Forward: only typed external-origin scopes seed the walk. `passed` counts prior sensitive nodes.
  const reached = new Set<string>();
  const queue: [string, boolean][] = nodes.filter(externalOrigin).map(n => [n.id, false]);
  queue.forEach(([id, p]) => reached.add(key(id, p)));
  while (queue.length) {
    const [id, passed] = queue.pop()!;
    const next = passed || sensitive(id);
    for (const e of outOf.get(id) ?? []) {
      if (reached.has(key(e.target, next))) continue;
      reached.add(key(e.target, next));
      queue.push([e.target, next]);
    }
  }

  // Backward: pairs from which an end can be reached with a sensitive node passed.
  const leads = new Set<string>();
  const back: [string, boolean][] = nodes.filter(isEnd).map(n => [n.id, true]);
  back.forEach(([id, p]) => leads.add(key(id, p)));
  while (back.length) {
    const [id, passedHere] = back.pop()!;
    for (const e of into.get(id) ?? []) {
      // Pairs (source, p) whose step onto `id` arrives with `passedHere`.
      const before = passedHere ? (sensitive(e.source) ? [false, true] : [true]) : sensitive(e.source) ? [] : [false];
      for (const p of before) {
        if (leads.has(key(e.source, p))) continue;
        leads.add(key(e.source, p));
        back.push([e.source, p]);
      }
    }
  }

  const out: PathSet = { nodes: new Set(), edges: new Set() };
  for (const e of edges) {
    const on = [false, true].some(p => reached.has(key(e.source, p)) && leads.has(key(e.target, p || sensitive(e.source))));
    if (!on) continue;
    out.edges.add(e.id);
    out.nodes.add(e.source);
    out.nodes.add(e.target);
  }
  return out;
}
