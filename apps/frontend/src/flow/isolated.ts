// Fold only the presentation: services no line touches stand as one box on the whole map, so a repository
// of many standalone apps does not bury the connected part. Topology, traces and evidence use the original view.
import type { Highlight } from './trace';
import type { FlowView, ViewNode } from './view';

export const ISOLATED_GROUP_ID = 'view:unconnected';
// Even one: the box sits in a corner of the screen, apart from the callers that start every flow.
const MIN_MEMBERS = 1;

export function isolatedServices(view: FlowView): ViewNode[] {
  const linked = new Set(view.edges.flatMap(e => [e.source, e.target]));
  return view.nodes.filter(n => n.role === 'service' && !linked.has(n.id));
}

export function foldIsolated(original: FlowView): FlowView {
  const members = isolatedServices(original);
  if (members.length < MIN_MEMBERS) return original;
  const used = new Set(original.nodes.map(n => n.id));
  let id = ISOLATED_GROUP_ID;
  for (let i = 1; used.has(id); i++) id = `${ISOLATED_GROUP_ID}:${i}`;
  const memberIds = new Set(members.map(n => n.id));
  const first = members[0]!;
  const sensitive = members.some(n => n.sensitive), exposed = members.some(n => n.exposed);
  const node = { ...first.node, id, label: 'Unconnected services', hosts: [], ips: [], system: null, sensitive, exposed, bypass: false,
    sources: { code: members.some(n => n.node.sources.code), spec: members.some(n => n.node.sources.spec), log: members.some(n => n.node.sources.log) } };
  const group: ViewNode = { ...first, id, node, column: Math.min(...members.map(n => n.column)), component: id,
    sensitive, exposed, unresolved: {}, isolatedGroup: { members } };
  return { nodes: [...original.nodes.filter(n => !memberIds.has(n.id)), group], edges: original.edges };
}

// A lit member lights its box.
export function isolatedHighlight(hit: Highlight | null, view: FlowView): Highlight | null {
  if (!hit) return null;
  const group = view.nodes.find(n => n.isolatedGroup);
  if (!group || !group.isolatedGroup!.members.some(m => hit.nodes.has(m.id))) return hit;
  return { ...hit, nodes: new Set([...hit.nodes, group.id]) };
}
