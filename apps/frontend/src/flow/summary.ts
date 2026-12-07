// Whole-run API metrics and the selected access APIs' paths on the visible service graph.
import type { ApiListItem, AssetOverview, FlowEdge, FlowNode, ServiceItem, StatusResponse } from '../api/types';
import type { PathSet } from './trace';
import { serviceName } from './panels';
import { clientScope, gatewayServices } from './grouping';

// Gateway bypass is not a row: whether a request skips the gateway cannot be verified from code and logs.
export const SUMMARY_ROWS = ['discovered', 'external', 'partner', 'sensitive'] as const;
export type SummaryRow = (typeof SUMMARY_ROWS)[number];
export type SummaryState = 'Loading' | 'Unavailable' | null;
export interface SummaryItem {
  row: SummaryRow;
  count: number | null;
  note: SummaryState;
  ready: boolean;
  lights: PathSet;
}

function accessPaths(apis: readonly ApiListItem[], nodes: readonly FlowNode[], edges: readonly FlowEdge[], row: SummaryRow): PathSet {
  const byId = new Map(nodes.map(n => [n.id, n]));
  const lights: PathSet = { nodes: new Set(), edges: new Set() };
  const seeds = new Set(apis.filter(a => byId.has(`svc:${a.service}`)).map(a => a.api_key));
  for (const api of apis) if (byId.has(`svc:${api.service}`)) lights.nodes.add(`svc:${api.service}`);
  const entries = new Set(lights.nodes);
  const links = edges.filter(e => e.kind !== 'database' && byId.has(e.source) && byId.has(e.target)
    && ![byId.get(e.source)!.type, byId.get(e.target)!.type].some(type => type === 'external' || type === 'database'));
  type Step = { edge: FlowEdge; next: string | null };
  const incoming = new Map<string, Step[]>(), outgoing = new Map<string, Step[]>();
  for (const edge of links) for (const call of edge.apis) {
    if (call.to_api) incoming.set(call.to_api, [...(incoming.get(call.to_api) ?? []), { edge, next: call.from_api }]);
    if (call.from_api) outgoing.set(call.from_api, [...(outgoing.get(call.from_api) ?? []), { edge, next: call.to_api }]);
  }
  const accepts = (id: string) => {
    const node = byId.get(id)!;
    return node.type !== 'clients' || clientScope(node) === 'partner' || (row === 'external' && clientScope(node) === 'public');
  };
  const light = (edge: FlowEdge) => {
    lights.nodes.add(edge.source);
    lights.nodes.add(edge.target);
    lights.edges.add(edge.id);
  };
  const downstream = new Set(seeds);
  for (const key of downstream) for (const { edge, next } of outgoing.get(key) ?? []) {
    if (byId.get(edge.target)!.type !== 'service') continue;
    light(edge);
    if (next) downstream.add(next);
  }
  // Walk callers separately: a shared downstream service must not pull in its other entry branches.
  const upstream = new Set(seeds);
  for (const key of upstream) for (const { edge, next } of incoming.get(key) ?? []) {
    if (!accepts(edge.source) || (next && downstream.has(next))) continue;
    light(edge);
    entries.add(edge.source);
    if (next) upstream.add(next);
  }
  // Client/gateway ingress edges need not identify an API; arbitrary service-level calls do.
  const gateways = gatewayServices(links);
  const ingress = new Map<string, FlowEdge[]>();
  for (const edge of links) {
    const source = byId.get(edge.source)!;
    if (edge.apis.length || !accepts(edge.source) || !(source.type === 'clients' || source.type === 'host'
      || (gateways.has(edge.source) && gateways.has(edge.target)))) continue;
    ingress.set(edge.target, [...(ingress.get(edge.target) ?? []), edge]);
  }
  for (const id of entries) for (const edge of ingress.get(id) ?? []) {
    light(edge);
    entries.add(edge.source);
  }
  return lights;
}

export function flowSummary({ nodes, edges, counts, services, accessScopeCounts, selected, filtered, statusState, scopeState, servicesState, filteredState }: {
  nodes: readonly FlowNode[];
  edges: readonly FlowEdge[];
  counts: StatusResponse['counts'] | null;
  services: readonly ServiceItem[] | null;
  accessScopeCounts: AssetOverview['access_scope_counts'] | null;
  selected: SummaryRow | null;
  filtered: readonly ApiListItem[] | null;
  statusState: SummaryState;
  scopeState: SummaryState;
  servicesState: SummaryState;
  filteredState: SummaryState;
}): SummaryItem[] {
  const unique = new Map<string, ApiListItem>();
  let conflict = false;
  for (const api of filtered ?? []) {
    const prior = unique.get(api.api_key);
    if (prior && (prior.service !== api.service || prior.access_scope !== api.access_scope)) conflict = true;
    unique.set(api.api_key, api);
  }
  const totals = { discovered: counts?.apis ?? null, external: accessScopeCounts ? accessScopeCounts.public + accessScopeCounts.partner : null,
    partner: accessScopeCounts?.partner ?? null, sensitive: counts?.sensitive_apis ?? null };
  return SUMMARY_ROWS.map(row => {
    const lazy = row === 'external' || row === 'partner';
    const ready = lazy ? selected === row && filtered !== null && !conflict : services !== null;
    const apis = [...unique.values()].filter(a => a.access_scope === 'partner' || (row === 'external' && a.access_scope === 'public'));
    const matching = new Set(lazy ? apis.map(a => a.service)
      : (services ?? []).filter(s => row === 'discovered' ? s.counts.apis > 0 : s.counts.sensitive_apis > 0).map(s => s.service));
    const count = totals[row];
    return { row, count, ready,
      note: count === null ? lazy ? scopeState : statusState
        : lazy && selected === row && !ready ? conflict ? 'Unavailable' : filteredState
          : !lazy && !ready ? servicesState : null,
      lights: lazy && ready ? accessPaths(apis, nodes, edges, row)
        : { nodes: new Set(ready ? nodes.filter(n => matching.has(serviceName(n) ?? '')).map(n => n.id) : []), edges: new Set() } };
  });
}
