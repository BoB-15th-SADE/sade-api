// Whole-run API metrics; highlights only map those APIs to services visible in this graph.
import type { ApiListItem, FlowNode, ServiceItem, StatusResponse } from '../api/types';
import type { PathSet } from './exposure';
import { serviceName } from './panels';

export const SUMMARY_ROWS = ['discovered', 'public', 'partner', 'sensitive', 'bypass'] as const;
export type SummaryRow = (typeof SUMMARY_ROWS)[number];
export type SummaryState = 'Loading' | 'Unavailable' | null;
export interface SummaryItem {
  row: SummaryRow;
  count: number | null;
  note: SummaryState;
  ready: boolean;
  lights: PathSet;
}

export function flowSummary({ nodes, counts, services, partnerCount, selected, filtered, statusState, partnerState, servicesState, filteredState }: {
  nodes: readonly FlowNode[];
  counts: StatusResponse['counts'] | null;
  services: readonly ServiceItem[] | null;
  partnerCount: number | null;
  selected: SummaryRow | null;
  filtered: readonly ApiListItem[] | null;
  statusState: SummaryState;
  partnerState: SummaryState;
  servicesState: SummaryState;
  filteredState: SummaryState;
}): SummaryItem[] {
  const unique = new Map<string, ApiListItem>();
  let conflict = false;
  for (const api of filtered ?? []) {
    const prior = unique.get(api.api_key);
    if (prior && (prior.service !== api.service || prior.external !== api.external || prior.exposure !== api.exposure)) conflict = true;
    unique.set(api.api_key, api);
  }
  const totals = { discovered: counts?.apis ?? null, public: counts?.exposed_apis ?? null,
    partner: partnerCount, sensitive: counts?.sensitive_apis ?? null,
    bypass: counts?.bypass_apis ?? null };
  return SUMMARY_ROWS.map(row => {
    const lazy = row === 'public' || row === 'partner';
    const ready = lazy ? selected === row && filtered !== null && !conflict : row === 'bypass' || services !== null;
    const matching = new Set(lazy ? [...unique.values()].filter(a => row === 'public' ? a.external === 'public' : a.exposure === 'partner').map(a => a.service)
      : (services ?? []).filter(s => row === 'discovered' ? s.counts.apis > 0 : s.counts.sensitive_apis > 0).map(s => s.service));
    const count = totals[row];
    return { row, count, ready,
      note: count === null ? row === 'partner' ? partnerState : statusState
        : lazy && selected === row && !ready ? conflict ? 'Unavailable' : filteredState
          : !lazy && !ready ? servicesState : null,
      lights: { nodes: new Set(ready ? nodes.filter(n => row === 'bypass' ? n.type === 'service' && n.bypass === true : matching.has(serviceName(n) ?? '')).map(n => n.id) : []), edges: new Set() } };
  });
}
