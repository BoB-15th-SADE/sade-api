// Fold only the presentation. Topology, traces and evidence always use the original graph.
import type { FlowEdge } from '../api/types';
import type { Highlight } from './trace';
import { mergeEdges, type FlowView, type ViewEdge } from './view';

export const EXTERNAL_GROUP_ID = 'view:external';
export const isExternalGroupId = (id: string) => id === EXTERNAL_GROUP_ID || id.startsWith(`${EXTERNAL_GROUP_ID}:`);

export function externalCalls(parts: readonly FlowEdge[]) {
  const unique = [...new Map(parts.map(p => [p.id, p])).values()];
  return { known: unique.filter(p => p.observed).reduce((sum, p) => sum + p.count, 0),
    observed: unique.some(p => p.observed), unknown: unique.some(p => !p.observed) };
}

export function foldExternals(original: FlowView): FlowView {
  const members = original.nodes.filter(n => n.node.type === 'external');
  if (!members.length) return original;
  const used = new Set(original.nodes.map(n => n.id));
  let id = EXTERNAL_GROUP_ID;
  for (let i = 1; used.has(id); i++) id = `${EXTERNAL_GROUP_ID}:${i}`;
  const memberIds = new Set(members.map(n => n.id));
  const mapped = (node: string) => memberIds.has(node) ? id : node;
  const groups = new Map<string, { source: string; target: string; parts: FlowEdge[] }>();
  const edges: ViewEdge[] = [], internalEdges: FlowEdge[] = [];
  for (const edge of original.edges) {
    const source = mapped(edge.source), target = mapped(edge.target);
    if (source === edge.source && target === edge.target) { edges.push(edge); continue; }
    if (source === target) { internalEdges.push(...edge.parts); continue; }
    const key = JSON.stringify([source, target]);
    const group = groups.get(key) ?? { source, target, parts: [] };
    group.parts.push(...edge.parts);
    groups.set(key, group);
  }
  for (const [key, group] of groups) {
    const parts = [...new Map(group.parts.map(p => [p.id, p])).values()];
    const calls = externalCalls(parts);
    edges.push({ ...mergeEdges(`external:${key}`, group.source, group.target, parts),
      count: calls.known, observed: calls.observed, callsUnknown: calls.unknown, externalGroup: true });
  }
  const first = members[0]!;
  const node = { ...first.node, id, label: 'External', hosts: [], ips: [], system: null,
    sensitive: false, exposed: false, bypass: false,
    sources: { code: members.some(n => n.node.sources.code), spec: members.some(n => n.node.sources.spec), log: members.some(n => n.node.sources.log) } };
  const group = { ...first, id, node, column: Math.max(...members.map(n => n.column)), component: id,
    sensitive: false, exposed: false, unresolved: {}, externalGroup: { members: members.map(n => n.node), internalEdges } };
  return { nodes: [...original.nodes.filter(n => !memberIds.has(n.id)), group], edges };
}

// A folded connection can contain a highlighted part; it never creates a new recorded path.
export function externalHighlight(hit: Highlight | null, view: FlowView): Highlight | null {
  if (!hit) return null;
  return { nodes: new Set(view.nodes.filter(n => hit.nodes.has(n.id) || n.externalGroup?.members.some(m => hit.nodes.has(m.id))).map(n => n.id)),
    edges: new Set(view.edges.filter(e => hit.edges.has(e.id) || e.parts.some(p => hit.edges.has(p.id))).map(e => e.id)),
    missing: hit.missing };
}
