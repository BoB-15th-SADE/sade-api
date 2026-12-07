import { describe, expect, it } from 'vitest';
import type { ApiListItem, ClientOrigin, FlowEdge, FlowNode } from '../api/types';
import { API_DETAILS, toListItem } from '../mocks/data';
import { flowSummary, type SummaryRow } from './summary';

const api = (service: string, access_scope: ApiListItem['access_scope'], path = '/entry'): ApiListItem => ({
  ...toListItem(API_DETAILS[0]!), service, api_key: `${service}:GET:${path}`, access_scope,
});
const partner = api('partner-service', 'partner');
const publicApi = api('public-service', 'public');
const internal = api('internal-service', 'internal');
const deep = api('deep-service', 'internal');
const other = api('internal-service', 'internal', '/other');
const node = (id: string, type: FlowNode['type'] = 'service', scope?: ClientOrigin['scope']): FlowNode => ({
  id, type, label: id.replace('svc:', ''), sources: { code: true, spec: false, log: true },
  hosts: [], ips: [], system: null, sensitive: false, exposed: false, bypass: false,
  client_origin: scope ? { scope, partner_name: null, partner_cidrs: [], settings_version: 1,
    ip_count: 1, ips_truncated: false, complete: true, reasons: [] } : null,
});
const edge = (source: string, target: string, from_api: string | null = null, to_api: string | null = null, kind: FlowEdge['kind'] = 'http'): FlowEdge => ({
  id: `${source}->${target}#${kind}`, source, target, kind, code: 'resolved', observed: true, count: 1,
  apis: from_api || to_api ? [{ from_api, to_api, request_labels: [], response_labels: [], estimated: false }] : [],
  tables: [], labels: [], labels_estimated: false,
});
const nodes = [
  node('partner', 'clients', 'partner'), node('public', 'clients', 'public'),
  ...['partner-gateway', 'mobile-gateway', 'partner-service', 'public-service', 'internal-service', 'deep-service', 'unrelated'].map(n => node(`svc:${n}`)),
  node('db', 'database'), node('outside', 'external'),
];
const edges = [
  edge('partner', 'svc:partner-gateway'),
  edge('svc:partner-gateway', 'svc:partner-service', null, partner.api_key, 'route'),
  edge('public', 'svc:mobile-gateway'),
  edge('svc:mobile-gateway', 'svc:public-service', null, publicApi.api_key, 'route'),
  edge('svc:partner-service', 'svc:internal-service', partner.api_key, internal.api_key),
  edge('svc:public-service', 'svc:internal-service', publicApi.api_key, internal.api_key),
  edge('svc:internal-service', 'svc:deep-service', internal.api_key, deep.api_key),
  edge('svc:deep-service', 'svc:partner-service', deep.api_key, partner.api_key),
  edge('svc:internal-service', 'svc:unrelated', other.api_key, 'unrelated:GET:/other'),
  edge('svc:partner-service', 'svc:unrelated'),
  edge('svc:internal-service', 'db', internal.api_key, null, 'database'),
  edge('svc:internal-service', 'outside', internal.api_key),
];
const partnerEdges = [edges[0]!, edges[1]!, edges[4]!, edges[6]!, edges[7]!];
function summary(selected: SummaryRow, graphNodes = nodes, graphEdges = edges, filtered: ApiListItem[] | null = [partner, publicApi]) {
  return flowSummary({ nodes: graphNodes, edges: graphEdges, counts: null, services: [],
    accessScopeCounts: { public: 1, partner: 1, internal: 2, unknown: 0 }, selected, filtered,
    statusState: null, scopeState: null, servicesState: null, filteredState: 'Loading' }).find(r => r.row === selected)!;
}

describe('access API path highlights', () => {
  it('lights the Partner entry, gateway and actual internal calls with all connecting edges', () => {
    const result = summary('partner');
    expect(result.count).toBe(1);
    expect(result.lights.nodes).toEqual(new Set(['partner', 'svc:partner-gateway', 'svc:partner-service', 'svc:internal-service', 'svc:deep-service']));
    expect(result.lights.edges).toEqual(new Set(partnerEdges.map(e => e.id)));
  });

  it('lights both Public and Partner paths for External without pulling unrelated APIs or data destinations in', () => {
    const result = summary('external');
    expect(result.count).toBe(2);
    expect(result.lights.nodes).toEqual(new Set(['partner', 'public', 'svc:partner-gateway', 'svc:mobile-gateway',
      'svc:partner-service', 'svc:public-service', 'svc:internal-service', 'svc:deep-service']));
    expect(result.lights.edges).toEqual(new Set([...partnerEdges, edges[2]!, edges[3]!, edges[5]!].map(e => e.id)));
  });

  it('does not pull other entry branches into a Partner path through shared downstream APIs', () => {
    const withoutCycle = edges.filter(e => e !== edges[7]);
    expect(summary('partner', nodes, withoutCycle).lights.edges.has(edges[5]!.id)).toBe(false);
    expect(summary('partner', nodes, withoutCycle).lights.nodes.has('public')).toBe(false);
  });

  it('includes direct client entry without inventing API attribution for service-level internal calls', () => {
    const direct = edge('partner', 'svc:partner-service');
    const graphEdges = [direct, edges[4]!, edges[9]!];
    expect(summary('partner', nodes, graphEdges).lights).toEqual({
      nodes: new Set(['partner', 'svc:partner-service', 'svc:internal-service']), edges: new Set([direct.id, edges[4]!.id]),
    });
  });

  it('filters typed client origins even when they share one gateway', () => {
    const sources = [...nodes, node('internal', 'clients', 'internal'), node('unknown', 'clients', 'unknown'), node('legacy', 'clients')];
    const graphEdges = [edges[0]!, edges[1]!, ...['public', 'internal', 'unknown', 'legacy'].map(id => edge(id, 'svc:partner-gateway'))];
    expect(summary('partner', sources, graphEdges).lights.nodes).toEqual(new Set(['partner', 'svc:partner-gateway', 'svc:partner-service']));
    expect(summary('external', sources, graphEdges).lights.nodes).toEqual(new Set(['partner', 'public', 'svc:partner-gateway', 'svc:partner-service', 'svc:public-service']));
  });

  it('stops at an internal service when the called API is unidentified', () => {
    const call = edge('svc:partner-service', 'svc:internal-service', partner.api_key);
    expect(summary('partner', nodes, [call, edges[6]!]).lights).toEqual({
      nodes: new Set(['svc:partner-service', 'svc:internal-service']), edges: new Set([call.id]),
    });
  });

  it('does not fabricate missing layer nodes or paths while API pages are loading', () => {
    expect(summary('partner', nodes.filter(n => n.id === 'svc:partner-service'), edges).lights).toEqual({
      nodes: new Set(['svc:partner-service']), edges: new Set(),
    });
    expect(summary('partner', nodes, edges, null)).toMatchObject({ count: 1, ready: false, note: 'Loading', lights: { nodes: new Set(), edges: new Set() } });
  });
});
