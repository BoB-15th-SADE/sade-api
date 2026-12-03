// Presentation only: every flow on the whole map starts from a caller. A service or gateway that calls on
// but that no line reaches (no Clients, no gateway, no other service) starts from one "Unknown callers" box,
// with a dashed line: SADE found no caller, which is not proof of outside access. Topology, traces and evidence
// use the original view.
import type { FlowNode } from '../api/types';
import { topologyColumns } from './grouping';
import type { FlowView, ViewEdge, ViewNode } from './view';

export const UNKNOWN_CALLERS_ID = 'view:unknown-callers';

export function entryServices(view: FlowView): ViewNode[] {
  const reached = new Set(view.edges.map(e => e.target));
  const calling = new Set(view.edges.map(e => e.source));
  return view.nodes.filter(n => (n.role === 'service' || n.role === 'gateway') && calling.has(n.id) && !reached.has(n.id));
}

export function addUnknownCallers(original: FlowView): FlowView {
  const entries = entryServices(original);
  if (!entries.length) return original;
  const used = new Set(original.nodes.map(n => n.id));
  let id = UNKNOWN_CALLERS_ID;
  for (let i = 1; used.has(id); i++) id = `${UNKNOWN_CALLERS_ID}:${i}`;
  const node: FlowNode = {
    id, type: 'clients', label: 'Unknown callers', sources: { code: false, spec: false, log: false },
    hosts: [], ips: [], system: null, sensitive: false, exposed: false, bypass: false,
  };
  const edges: ViewEdge[] = entries.map(entry => ({
    id: `${id}->${entry.id}`, source: id, target: entry.id, parts: [], merged: false,
    kinds: ['http'], code: null, observed: false, count: 0, unknownCaller: true,
  }));
  const all = [...original.edges, ...edges];
  const columns = topologyColumns([...original.nodes.map(n => n.id), id], all);
  const caller: ViewNode = { id, node, role: 'unknown_callers', sensitive: false, exposed: false, unresolved: {},
    ...columns.get(id)!, unknownCallers: { entries } };
  return { nodes: [...original.nodes.map(n => ({ ...n, ...columns.get(n.id)! })), caller], edges: all };
}
