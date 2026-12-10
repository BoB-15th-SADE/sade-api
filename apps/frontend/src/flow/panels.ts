// What the node and line panels say, worked out from contract fields only (result_flow.json, /apis).
// The panels draw these; the tests check them against every fake dataset.
import type { ApiListItem, EdgeTable, FlowEdge, FlowNode, SourceName } from '../api/types';
import { externalOrigin, gatewayServices } from './grouping';
import { logicalReceiverOnly } from './view';

// The service name behind a service node: ids are 'svc:{service}' (result_flow.json).
export const serviceName = (node: FlowNode): string | null =>
  node.type === 'service' && node.id.startsWith('svc:') ? node.id.slice('svc:'.length) : null;

export type SelectedApi = Pick<ApiListItem, 'api_key' | 'service' | 'method' | 'path_template'>;

// Only original directions and pairs present in the current view. No service fallback or DB by_api join.
export function apiRelations(apiKey: string, parts: readonly FlowEdge[]): FlowEdge[] {
  return parts.flatMap(part => {
    if (part.kind !== 'http' && part.kind !== 'route') return [];
    const apis = part.apis.filter(a => a.from_api === apiKey || a.to_api === apiKey);
    return apis.length ? [{ ...part, apis }] : [];
  });
}

// Nodes this one sends to and is called by, busiest line first.
export function neighbours(id: string, edges: readonly FlowEdge[]): { sendsTo: string[]; calledBy: string[] } {
  const order = (pick: (e: FlowEdge) => string, list: FlowEdge[]) => {
    const total = new Map<string, number>();
    for (const e of list) total.set(pick(e), (total.get(pick(e)) ?? 0) + e.count);
    return [...total].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([n]) => n);
  };
  return {
    sendsTo: order(e => e.target, edges.filter(e => e.source === id && e.target !== id)),
    calledBy: order(e => e.source, edges.filter(e => e.target === id && e.source !== id)),
  };
}

const union = (lists: readonly (readonly string[])[]) => [...new Set(lists.flat())].sort();

// Explicit Public/Partner origins can supply direct external-entry evidence. Gateway routes remain
// their own evidence. Neither changes the stored node.exposed / API Access Scope contract.
export function accessReading(id: string, nodes: readonly FlowNode[], edges: readonly FlowEdge[]) {
  const clients = new Set(nodes.filter(externalOrigin).map(n => n.id));
  const gateways = gatewayServices(edges);
  const into = edges.filter(e => e.target === id && e.source !== id);
  return {
    direct: into.some(e => clients.has(e.source)),
    gateways: union([into.filter(e => gateways.has(e.source)).map(e => e.source)]),
  };
}

// One row of the Inbound or Outbound table: the node at the other end, its calls (null when no
// line to it was seen in logs), and the sensitive labels going either way on those lines.
export interface PeerRow {
  id: string;
  logicalReceiver?: true;
  calls: number | null;
  labels: string[];
  estimated: boolean;
  sources: SourceName[];
}

const labelsOn = (e: FlowEdge) => [...e.labels, ...e.apis.flatMap(a => [...a.request_labels, ...a.response_labels])];

function peerRows(lines: readonly FlowEdge[], other: (e: FlowEdge) => string): PeerRow[] {
  const by = new Map<string, FlowEdge[]>();
  for (const e of lines) by.set(other(e), [...(by.get(other(e)) ?? []), e]);
  return [...by]
    .map(([id, es]) => ({
      id,
      calls: es.some(e => e.stage !== 'logical_receiver' && e.observed)
        ? es.filter(e => e.stage !== 'logical_receiver').reduce((sum, e) => sum + e.count, 0) : null,
      ...(logicalReceiverOnly(es) ? { logicalReceiver: true as const } : {}),
      labels: union(es.map(labelsOn)),
      estimated: es.some(e => (e.labels.length > 0 && e.labels_estimated) || e.apis.some(a => a.estimated)),
      sources: [...(es.some(e => e.code !== null) ? ['code' as const] : []),
        ...(es.some(e => e.stage !== 'logical_receiver' && e.observed) ? ['log' as const] : [])],
    }))
    .sort((a, b) => (b.calls ?? -1) - (a.calls ?? -1) || (a.id < b.id ? -1 : 1));
}

// Busiest first; lines never seen in logs last.
export function peers(id: string, edges: readonly FlowEdge[]): { inbound: PeerRow[]; outbound: PeerRow[] } {
  return {
    inbound: peerRows(edges.filter(e => e.target === id && e.source !== id), e => e.source),
    outbound: peerRows(edges.filter(e => e.source === id && e.target !== id), e => e.target),
  };
}

export interface TableReading {
  name: string;
  schema: string | null;
  operations: NonNullable<EdgeTable['operation']>[];
  byApi: string[];
}

// A database: who touches it, which tables, and the labels guessed from the APIs that touch it.
export function databaseReading(id: string, edges: readonly FlowEdge[]) {
  const into = edges.filter(e => e.target === id);
  const tables = new Map<string, TableReading>();
  for (const t of into.flatMap(e => e.tables)) {
    const key = `${t.schema ?? ''}.${t.name}`;
    const row = tables.get(key) ?? { name: t.name, schema: t.schema, operations: [], byApi: [] };
    if (t.operation && !row.operations.includes(t.operation)) row.operations.push(t.operation);
    row.byApi = union([row.byApi, t.by_api]);
    tables.set(key, row);
  }
  return {
    services: neighbours(id, edges).calledBy,
    tables: [...tables.values()].sort((a, b) => a.name.localeCompare(b.name)),
    labels: union(into.map(e => e.labels)),
    estimated: into.some(e => e.labels.length > 0 && e.labels_estimated),
  };
}

// "Auth declared" in any source that can declare it (spec or code; logs never can).
export const authDeclared = (a: Pick<ApiListItem, 'access'>) => a.access.auth.spec === 'declared' || a.access.auth.code === 'declared';

// Retain the existing exported ordering helper for callers that sort a supplied list.
export function apiPriority(items: readonly ApiListItem[]): ApiListItem[] {
  const unique = [...new Map(items.map(a => [a.api_key, a])).values()];
  const rank = (a: ApiListItem) => (a.sensitive_labels.length ? (authDeclared(a) ? 1 : 0) : 2);
  return unique.sort((a, b) => rank(a) - rank(b) || a.path_template.localeCompare(b.path_template) || a.method.localeCompare(b.method));
}
