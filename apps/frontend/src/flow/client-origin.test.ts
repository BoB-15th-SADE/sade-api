import { describe, expect, it } from 'vitest';
import { EMPTY_ANALYSIS_COUNTS } from '../api/analysis';
import type { ClientOrigin, FlowNode } from '../api/types';
import { FLOW_GRAPH, ORDER, ORDERS_DB, SCENARIO_FLOW } from '../mocks/flow';
import { API_DETAILS } from '../mocks/data';
import { nodeLabel, externalOrigin, roleOf } from './grouping';
import { attackPaths } from './exposure';
import { accessReading } from './panels';
import { flowSummary } from './summary';
import { buildView } from './view';

const origin = (scope: ClientOrigin['scope']): ClientOrigin => ({ scope, partner_name: scope === 'partner' ? 'Configured A' : null,
  partner_cidrs: scope === 'partner' ? ['198.51.100.0/24'] : [], settings_version: 7,
  ip_count: 1, ips_truncated: false, complete: true, reasons: [] });
const client = (metadata: ClientOrigin | null | undefined): FlowNode => ({ ...FLOW_GRAPH.nodes[0]!, id: 'arbitrary-source-id', label: 'Public Clients', exposed: true, client_origin: metadata });
const graph = (metadata: ClientOrigin | null | undefined) => ({ nodes: [client(metadata), FLOW_GRAPH.nodes.find(n => n.id === ORDER)!, FLOW_GRAPH.nodes.find(n => n.id === ORDERS_DB)!],
  edges: [{ ...FLOW_GRAPH.edges[0]!, id: 'entry', source: 'arbitrary-source-id', target: ORDER }, FLOW_GRAPH.edges.find(e => e.target === ORDERS_DB)!], unresolved: [] });

describe('stored typed client origins', () => {
  it.each(['public', 'partner', 'internal', 'unknown', 'legacy', null, undefined] as const)('uses only %s metadata for roles, direct entry and external path seeds', scope => {
    const metadata = scope ? origin(scope) : scope;
    const n = client(metadata), external = scope === 'public' || scope === 'partner';
    expect(roleOf(n, new Set())).toBe(`${scope ?? 'legacy'}_clients`);
    expect(externalOrigin(n)).toBe(external);
    const g = graph(metadata);
    expect(accessReading(ORDER, g.nodes, g.edges).direct).toBe(external);
    expect(attackPaths(g).edges.size).toBe(external ? 2 : 0);
    expect(buildView(g).nodes.map(n => n.column)).toEqual([0, 1, 2]);
    expect(buildView(g).nodes[0]!.exposed).toBe(true); // Existing flag meaning is not rewritten.
  });

  it('does not translate a configured Partner name or reclassify from ids, labels, preview or completeness', () => {
    const n = client({ ...origin('partner'), partner_name: 'Public Clients', settings_version: 3, complete: false, ip_count: 4096, ips_truncated: true });
    expect(nodeLabel(n, text => `translated ${text}`)).toBe('Public Clients');
    expect(attackPaths(graph(n.client_origin)).edges.size).toBe(2);
    expect(nodeLabel({ ...n, client_origin: null })).toBe('Unsplit Clients');
    expect(roleOf({ ...n, type: 'external' }, new Set())).toBe('external');
    expect(nodeLabel({ ...n, type: 'service', label: 'real-service' })).toBe('real-service');
  });

  it('loads the stored old scenario as legacy with no confirmed external attack seed', () => {
    const old = SCENARIO_FLOW.nodes.find(n => n.type === 'clients')!;
    expect(old.id).toBe('client:clients');
    expect(old.label).toBe('clients');
    expect(old.client_origin ?? null).toBeNull();
    expect(nodeLabel(old)).toBe('Unsplit Clients');
    expect(attackPaths(SCENARIO_FLOW).edges.size).toBe(0);
  });

  it('keeps whole-run External and Partner API metrics independent of client source scopes', () => {
    const counts = { apis: 1, exposed_apis: 1, sensitive_apis: 0, bypass_apis: 0, services: 1, by_status: { documented: 1, not_in_spec: 0, shadow: 0, unknown: 0 }, by_analysis: { ...EMPTY_ANALYSIS_COUNTS, unknown: 1 }, by_priority: { P1: 0, P2: 0, P3: 0, P4: 0, unassessed: 1 }, by_priority_status: { evaluated: 0, provisional: 0, unassessed: 1 }, hidden: { gateway_probe: 0, external_target: 0 } };
    const api = { ...API_DETAILS[0]!, access_scope: 'partner' as const };
    for (const scope of ['public', 'partner', 'internal', 'unknown', 'legacy'] as const) {
      const rows = flowSummary({ nodes: [client(origin(scope))], counts, services: [], accessScopeCounts: { public: 0, partner: 1, internal: 0, unknown: 0 },
        selected: 'external', filtered: [api], statusState: null, scopeState: null, servicesState: null, filteredState: null });
      expect(rows.find(r => r.row === 'external')!.count).toBe(1);
      expect(rows.find(r => r.row === 'partner')!.count).toBe(1);
      expect(rows.every(r => r.lights.nodes.size === 0)).toBe(true);
    }
  });
});
