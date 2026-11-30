// Fake result_flow.json for one run (mapping_rules.md 9장 ids and rules).
// Covers: a gateway that emits route edges, a 4-step chain, an order <-> payment loop,
// code resolved / candidate / null edges, unresolved calls, services with 0, 1 and 2 hosts,
// a server with two services (app-01), a service Clients reach past the gateway (user-service),
// and a path with no sensitive service (catalog-service -> catalog DB).
import type { ClientOrigin, DataFlowRow, DataFlowType, EdgeApi, EdgeTable, FlowEdge, FlowEdgeKind, FlowGraph, FlowLayer, FlowNode, FlowUnresolved, SourceName, TraceItem } from '../api/types';
import { ago } from './data';
// The integration scenario's result_flow, as the mapper stored it (sade.run_id left out).
import scenarioFlow from './backend/scenario-flow.json';

const src = (s: string) => ({ code: s.includes('c'), spec: s.includes('s'), log: s.includes('l') });
// Explicit synthetic attribution for new-format public fixtures; the stored scenario stays legacy.
const PUBLIC_ORIGIN: ClientOrigin = { scope: 'public', partner_name: null, partner_cidrs: [], settings_version: 1,
  ip_count: 2, ips_truncated: false, complete: true, reasons: [] };
const node = (id: string, type: FlowNode['type'], label: string, sources: string, extra: Partial<FlowNode> = {}): FlowNode => ({
  id,
  type,
  label,
  sources: src(sources),
  hosts: [],
  ips: [],
  system: null,
  sensitive: false,
  exposed: false,
  bypass: false,
  ...extra,
});
type EdgeExtra = Partial<Pick<FlowEdge, 'apis' | 'tables' | 'labels'>>;
const edge = (source: string, target: string, kind: FlowEdgeKind, code: FlowEdge['code'], count: number, extra: EdgeExtra = {}): FlowEdge => ({
  id: `${source}->${target}#${kind}`,
  source,
  target,
  kind,
  code,
  observed: count > 0,
  count,
  apis: [],
  tables: [],
  labels: [],
  // Database line labels are always guesses from API fields (result_flow.json).
  labels_estimated: kind === 'database',
  ...extra,
});
// api_key is `{service}:{METHOD}:{path with {} for parameters}`, as in the Inventory mock.
const pair = (from_api: string | null, to_api: string | null, request_labels: string[] = [], response_labels: string[] = [], estimated = false): EdgeApi => ({
  from_api,
  to_api,
  request_labels,
  response_labels,
  estimated,
});
const table = (name: string, schema: string | null, operation: EdgeTable['operation'], by_api: string[] = []): EdgeTable => ({ name, schema, operation, by_api });
const ORDERS_POST = 'order-service:POST:/api/orders';
const SIGNUP = 'order-service:POST:/api/members/signup';
const PAY = 'payment-service:POST:/payments';

export const CLIENTS = 'client:clients';
export const GATEWAY = 'svc:api-gateway';
export const ORDER = 'svc:order-service';
export const PAYMENT = 'svc:payment-service';
export const USER = 'svc:user-service';
export const CATALOG = 'svc:catalog-service';
export const ORDERS_DB = 'db:postgresql/orders-db:5432/store';
export const USERS_DB = 'db:postgresql/users-db:5432/users';
export const CATALOG_DB = 'db:postgresql/catalog-db:5432/catalog';
export const CACHE_DB = 'db:log/payment-service/redis/payment-cache';
export const PG = 'ext:pay.example-pg.com:443';
export const SMTP = 'ext:smtp.mailer.example.net';

const NODES: FlowNode[] = [
  node(CLIENTS, 'clients', 'Clients', 'l', { ips: ['203.0.113.7', '198.51.100.22'], client_origin: PUBLIC_ORIGIN }),
  node(GATEWAY, 'service', 'api-gateway', 'cl', { hosts: ['gw-01'] }),
  node(ORDER, 'service', 'order-service', 'csl', { hosts: ['app-01'], sensitive: true }),
  node(PAYMENT, 'service', 'payment-service', 'csl', { hosts: ['app-01', 'app-02'], sensitive: true }),
  node(USER, 'service', 'user-service', 'cs', { sensitive: true }),
  node(CATALOG, 'service', 'catalog-service', 'cl', { hosts: ['app-01'] }),
  node(ORDERS_DB, 'database', 'store', 'cl', { system: 'postgresql' }),
  node(USERS_DB, 'database', 'users', 'c', { system: 'postgresql' }),
  node(CATALOG_DB, 'database', 'catalog', 'cl', { system: 'postgresql' }),
  node(CACHE_DB, 'database', 'payment-cache', 'l', { system: 'redis' }),
  node(PG, 'external', 'pay.example-pg.com:443', 'cl'),
  node(SMTP, 'external', 'smtp.mailer.example.net', 'c'),
];

export const FLOW_EDGES: FlowEdge[] = [
  edge(CLIENTS, GATEWAY, 'http', null, 1840),
  edge(CLIENTS, USER, 'http', null, 12),
  edge(GATEWAY, ORDER, 'route', 'resolved', 1210, {
    apis: [pair(null, ORDERS_POST, ['NAME', 'PHONE', 'ADDRESS']), pair(null, SIGNUP, ['EMAIL', 'PHONE', 'NAME']), pair(null, 'order-service:GET:/api/products')],
  }),
  edge(GATEWAY, USER, 'route', 'resolved', 630, { apis: [pair(null, 'user-service:GET:/admin/users')] }),
  edge(GATEWAY, PAYMENT, 'route', 'candidate', 0),
  edge(GATEWAY, CATALOG, 'route', 'resolved', 520),
  edge(ORDER, PAYMENT, 'http', 'resolved', 410, { apis: [pair(ORDERS_POST, PAY, ['CARD_NO'])] }),
  edge(ORDER, USER, 'http', 'candidate', 95),
  edge(PAYMENT, ORDER, 'http', 'resolved', 38, { apis: [pair('payment-service:POST:/webhooks/pg', 'order-service:GET:/api/orders/{}', [], ['NAME', 'ADDRESS'])] }),
  edge(ORDER, ORDERS_DB, 'database', 'resolved', 2100, {
    tables: [table('orders', 'public', 'read_write', [ORDERS_POST, 'order-service:GET:/api/orders/{}']), table('members', 'public', 'write', [SIGNUP])],
    labels: ['NAME', 'PHONE', 'ADDRESS', 'EMAIL'],
  }),
  edge(USER, USERS_DB, 'database', 'resolved', 0, { tables: [table('users', null, 'read', ['user-service:GET:/admin/users'])] }),
  edge(CATALOG, CATALOG_DB, 'database', 'resolved', 760, { tables: [table('products', 'public', 'read')] }),
  edge(PAYMENT, CACHE_DB, 'database', null, 870),
  edge(PAYMENT, PG, 'http', 'resolved', 402, { apis: [pair(PAY, null, ['CARD_NO'])] }),
  // The mail target is a guess from the code (estimated).
  edge(USER, SMTP, 'http', 'candidate', 0, { apis: [pair('user-service:POST:/admin/users/{}/reset-password', null, ['EMAIL'], [], true)] }),
];

// exposed and bypass come from the APIs behind a service (mapping_rules.md 9장, 11장). These fakes
// have no APIs behind most services, so they follow what Inventory would say: a service a resolved
// gateway route reaches is Public, so is any node Clients send to (v1.5), and a service Clients
// call past the gateway is bypass.
function withReach(nodes: FlowNode[], edges: readonly FlowEdge[]): FlowNode[] {
  const fromClients = new Set(edges.filter(e => e.source === CLIENTS).map(e => e.target));
  const routed = new Set(edges.filter(e => e.kind === 'route' && e.code === 'resolved').map(e => e.target));
  const gateways = new Set(edges.filter(e => e.kind === 'route').map(e => e.source));
  return nodes.map(n => ({
    ...n,
    exposed: fromClients.has(n.id) || (n.type === 'service' && routed.has(n.id)),
    bypass: n.type === 'service' && fromClients.has(n.id) && !gateways.has(n.id),
  }));
}

export const FLOW_NODES = withReach(NODES, FLOW_EDGES);

export const FLOW_UNRESOLVED: FlowUnresolved[] = [
  { from: ORDER, kind: 'http', count: 2 },
  { from: USER, kind: 'database', count: 1 },
  { from: GATEWAY, kind: 'route', count: 1 },
];

// layers per mapping_rules.md 9장: code = edges with code and their nodes, log = observed edges and
// their nodes, spec = service nodes with a customer spec (a spec has no edges).
function layer(edges: FlowEdge[]): FlowLayer {
  return { nodes: [...new Set(edges.flatMap(e => [e.source, e.target]))], edges: edges.map(e => e.id) };
}
export function flowLayers(nodes: FlowNode[], edges: FlowEdge[]): Record<SourceName, FlowLayer> {
  return {
    code: layer(edges.filter(e => e.code !== null)),
    spec: { nodes: nodes.filter(n => n.type === 'service' && n.sources.spec).map(n => n.id), edges: [] },
    log: layer(edges.filter(e => e.observed)),
  };
}

// /flow/data-flows for FLOW_GRAPH: card numbers come in at order-service (which also writes the orders table), go to
// payment-service and the PG, and code traces them into the payments table. Email is received by user-service only.
const place = (row: Partial<DataFlowRow> & Pick<DataFlowRow, 'kind' | 'service' | 'node_ids' | 'edge_ids'>): DataFlowRow => ({
  evidence: ['code'], method: null, path: null, api_ref: null, field: null, part: null, direction: null, target: null, tables: [], outside: [],
  file: null, line: null, ...row,
});
const edgeId = (source: string, target: string, kind: FlowEdgeKind) => `${source}->${target}#${kind}`;
export const DATA_FLOWS: DataFlowType[] = [
  { label: 'card_number', category: 'financial', rows: [
    place({ kind: 'collect', service: 'order-service', method: 'POST', path: '/api/orders', field: 'cardNumber', part: 'body', direction: 'request', api_ref: 'ref-orders',
      tables: [{ name: 'orders', operations: ['insert'], calls: ['insert'] }], file: 'order/OrderController.java', line: 23,
      node_ids: [GATEWAY, ORDER], edge_ids: [edgeId(GATEWAY, ORDER, 'route')] }),
    place({ kind: 'collect', service: 'payment-service', method: 'POST', path: '/payments', field: 'cardNumber', direction: 'request',
      outside: ['pay.example-pg.com:443'], node_ids: [PAYMENT], edge_ids: [] }),
    place({ kind: 'transfer', service: 'order-service', method: 'POST', path: '/api/orders', direction: 'request', target: 'payment-service POST /payments',
      node_ids: [ORDER, PAYMENT], edge_ids: [edgeId(ORDER, PAYMENT, 'http')] }),
    place({ kind: 'store', service: 'payment-service', method: 'POST', path: '/payments', field: 'cardNumber', target: 'payments',
      file: 'payment/PaymentService.java', line: 44, node_ids: [PAYMENT, CACHE_DB], edge_ids: [edgeId(PAYMENT, CACHE_DB, 'database')] }),
    place({ kind: 'external', service: 'payment-service', method: 'POST', path: '/payments', direction: 'request', target: 'pay.example-pg.com:443',
      node_ids: [PAYMENT, PG], edge_ids: [edgeId(PAYMENT, PG, 'http')] }),
  ] },
  { label: 'email', category: 'personal', rows: [
    place({ kind: 'collect', service: 'user-service', method: 'POST', path: '/admin/users/{id}/reset-password', field: 'email', direction: 'request', node_ids: [USER], edge_ids: [] }),
  ] },
];

export const FLOW_GRAPH: Omit<FlowGraph, 'truncated'> = {
  nodes: FLOW_NODES,
  edges: FLOW_EDGES,
  unresolved: FLOW_UNRESOLVED,
  layers: flowLayers(FLOW_NODES, FLOW_EDGES),
};

const hex = (seed: string, len: number) => seed.repeat(Math.ceil(len / seed.length)).slice(0, len);
// Requests that passed through the graph, newest first. One has no trace id, one has no request id.
export const TRACES: TraceItem[] = [
  { trace_id: hex('4bf92f3577b34da6', 32), request_id: 'req-7f1c', timestamp: ago(3), path: [CLIENTS, GATEWAY, ORDER, PAYMENT, PG] },
  { trace_id: hex('a3ce929d0e0e4736', 32), request_id: 'req-7f0a', timestamp: ago(4), path: [CLIENTS, GATEWAY, ORDER, ORDERS_DB] },
  { trace_id: null, request_id: 'req-7e93', timestamp: ago(9), path: [CLIENTS, GATEWAY, USER, USERS_DB] },
  { trace_id: hex('0af7651916cd43dd', 32), request_id: 'req-7e41', timestamp: ago(15), path: [CLIENTS, GATEWAY, ORDER, PAYMENT, ORDER, ORDERS_DB] },
  { trace_id: hex('5b8aa5a2d2c872e8', 32), request_id: null, timestamp: ago(22), path: [CLIENTS, GATEWAY, ORDER, USER] },
];

// ---------- other customers' data shapes ----------
// Each is built from the rules in mapping_rules.md 9장, so the screen can be checked against data it
// was not drawn for. Pick one in the browser with ?flow=<name> before the # (e.g. /?flow=large#/flows).

type Graph = Omit<FlowGraph, 'truncated'>;
export interface FlowDataset {
  graph: Graph;
  traces: TraceItem[];
}

const graphOf = (nodes: FlowNode[], edges: FlowEdge[], unresolved: FlowUnresolved[]): Graph => ({
  nodes,
  edges,
  unresolved,
  layers: flowLayers(nodes, edges),
});
const endsOf = (edges: readonly FlowEdge[]) => new Set(edges.flatMap(e => [e.source, e.target]));

// Code scan only: lines with code, no call counts. Clients and server names come from logs, so neither exists.
function codeOnly(): FlowDataset {
  const edges = FLOW_EDGES.filter(e => e.code !== null).map(e => ({ ...e, observed: false, count: 0 }));
  const ends = endsOf(edges);
  const nodes = FLOW_NODES.filter(n => n.type !== 'clients' && (ends.has(n.id) || n.sources.code || n.sources.spec)).map(n => ({
    ...n,
    sources: { ...n.sources, log: false },
    hosts: [],
    ips: [],
  }));
  return { graph: graphOf(nodes, edges, FLOW_UNRESOLVED), traces: [] };
}

// Logs only: observed calls, nothing from code. With no code route edge there is no gateway, and
// unresolved targets (a code finding) are empty.
function logsOnly(): FlowDataset {
  // API pairs, tables and labels come from code and specs, so logs alone leave them empty.
  const edges = FLOW_EDGES.filter(e => e.observed).map(e => ({ ...e, code: null, apis: [], tables: [], labels: [] }));
  const ends = endsOf(edges);
  const nodes = FLOW_NODES.filter(n => ends.has(n.id)).map(n => ({ ...n, sources: { code: false, spec: false, log: true } }));
  return { graph: graphOf(nodes, edges, []), traces: TRACES };
}

// Logs without host metadata: every service has an empty hosts list.
function noServers(): FlowDataset {
  const nodes = FLOW_NODES.map(n => ({ ...n, hosts: [] }));
  return { graph: graphOf(nodes, FLOW_EDGES, FLOW_UNRESOLVED), traces: TRACES };
}

const WORDS = [
  'account', 'address', 'audit', 'billing', 'cart', 'catalog', 'checkout', 'coupon', 'delivery', 'device',
  'email', 'export', 'fraud', 'gift', 'image', 'inventory', 'invoice', 'ledger', 'login', 'loyalty',
  'media', 'notify', 'order', 'partner', 'payment', 'pricing', 'profile', 'promo', 'rating', 'refund',
  'report', 'review', 'search', 'session', 'shipping', 'stock',
];

// A bigger estate: `services` services behind one gateway, on ceil(services / 7) servers (some
// services on two servers, some with none), with databases and outside targets. Same input, same graph.
export function largeFlow(services: number): Graph {
  const gateway = 'svc:edge-gateway';
  const svc = (i: number) => `svc:${WORDS[i % WORDS.length]}-service${i >= WORDS.length ? `-${Math.floor(i / WORDS.length) + 1}` : ''}`;
  const servers = Math.ceil(services / 7);
  const dbs = Math.ceil(services / 4);
  const exts = Math.ceil(services / 8);
  const db = (k: number) => `db:postgresql/db-${String(k + 1).padStart(2, '0')}:5432/data${k + 1}`;
  const ext = (k: number) => `ext:partner-${k + 1}.example.com:443`;
  const hostsOf = (i: number) =>
    i % 9 === 8 ? [] : i % 11 === 10 ? [`app-${String((i % servers) + 1).padStart(2, '0')}`, `app-${String(((i + 1) % servers) + 1).padStart(2, '0')}`] : [`app-${String((i % servers) + 1).padStart(2, '0')}`];

  const nodes: FlowNode[] = [
    node(CLIENTS, 'clients', 'Clients', 'l', { ips: ['203.0.113.7', '198.51.100.22'], client_origin: PUBLIC_ORIGIN }),
    node(gateway, 'service', 'edge-gateway', 'cl', { hosts: ['gw-01'] }),
    ...Array.from({ length: services }, (_, i) => node(svc(i), 'service', svc(i).slice(4), 'csl', { hosts: hostsOf(i), sensitive: i % 3 === 0 })),
    ...Array.from({ length: dbs }, (_, k) => node(db(k), 'database', `data${k + 1}`, 'cl', { system: 'postgresql' })),
    ...Array.from({ length: exts }, (_, k) => node(ext(k), 'external', `partner-${k + 1}.example.com:443`, 'cl')),
  ];
  const edges: FlowEdge[] = [edge(CLIENTS, gateway, 'http', null, 5000)];
  for (let i = 0; i < services; i++) {
    if (i % 3 !== 2) edges.push(edge(gateway, svc(i), 'route', i % 4 === 1 ? 'candidate' : 'resolved', (i * 37) % 900));
    const callee = (i * 7 + 3) % services;
    if (callee !== i && i % 2 === 0) edges.push(edge(svc(i), svc(callee), 'http', i % 5 === 0 ? 'candidate' : 'resolved', (i * 13) % 300));
    if (i % 2 === 0 || i % 3 === 2) edges.push(edge(svc(i), db(i % dbs), 'database', 'resolved', (i * 29) % 700));
    if (i % 6 === 0) edges.push(edge(svc(i), ext((i / 6) % exts), 'http', 'resolved', (i * 11) % 200));
  }
  // Two services Clients call directly.
  for (const i of [services - 2, services - 5]) if (i >= 0) edges.push(edge(CLIENTS, svc(i), 'http', null, 40 + i));
  return graphOf(withReach(nodes, edges), edges, [{ from: svc(1), kind: 'http', count: 2 }]);
}

// A seeded random estate of `size` nodes: a few gateways, many services on shared servers (some on
// none or two), databases and outside targets, with random calls between them. Same seed, same graph.
export function randomFlow(size: number, seed = 1): Graph {
  let state = seed >>> 0;
  // mulberry32
  const rand = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = <T,>(list: readonly T[]) => list[Math.floor(rand() * list.length)]!;
  const pad = (n: number) => String(n).padStart(3, '0');
  const gateways = Math.max(1, Math.round(size * 0.015));
  const dbs = Math.round(size * 0.15);
  const exts = Math.round(size * 0.08);
  const services = size - 1 - gateways - dbs - exts;
  const servers = Math.max(1, Math.round(services / 6));
  const host = () => `node-${pad(Math.floor(rand() * servers) + 1)}`;

  const gw = Array.from({ length: gateways }, (_, i) => `svc:gateway-${i + 1}`);
  const svc = Array.from({ length: services }, (_, i) => `svc:${WORDS[i % WORDS.length]}-${pad(i + 1)}`);
  const db = Array.from({ length: dbs }, (_, i) => `db:postgresql/rdb-${pad(i + 1)}:5432/d${i + 1}`);
  const ext = Array.from({ length: exts }, (_, i) => `ext:api-${pad(i + 1)}.partner.example:443`);
  const nodes: FlowNode[] = [
    node(CLIENTS, 'clients', 'Clients', 'l', { ips: ['203.0.113.7', '198.51.100.22'], client_origin: PUBLIC_ORIGIN }),
    ...gw.map(id => node(id, 'service', id.slice(4), 'cl', { hosts: [`gw-${id.slice(-1)}`] })),
    ...svc.map(id => {
      const r = rand();
      const hosts = r < 0.1 ? [] : r < 0.18 ? [...new Set([host(), host()])] : [host()];
      return node(id, 'service', id.slice(4), 'csl', { hosts, sensitive: rand() < 0.3 });
    }),
    ...db.map((id, i) => node(id, 'database', `d${i + 1}`, 'cl', { system: 'postgresql' })),
    ...ext.map(id => node(id, 'external', id.slice(4), 'cl')),
  ];
  const seen = new Set<string>();
  const edges: FlowEdge[] = [];
  const add = (source: string, target: string, kind: FlowEdgeKind, code: FlowEdge['code'], count: number) => {
    const e = edge(source, target, kind, code, count);
    if (source === target || seen.has(e.id)) return;
    seen.add(e.id);
    edges.push(e);
  };
  const calls = () => (rand() < 0.2 ? 0 : Math.floor(rand() ** 3 * 5000));
  for (const g of gw) add(CLIENTS, g, 'http', null, 1000 + Math.floor(rand() * 4000));
  svc.forEach((s, i) => {
    if (rand() < 0.65) add(pick(gw), s, 'route', 'resolved', calls());
    if (rand() < 0.04) add(CLIENTS, s, 'http', null, calls());
    const out = rand() < 0.5 ? 1 : rand() < 0.5 ? 0 : 2;
    for (let k = 0; k < out; k++) add(s, pick(svc), 'http', rand() < 0.2 ? 'candidate' : 'resolved', calls());
    if (rand() < 0.7) add(s, pick(db), 'database', 'resolved', calls());
    if (rand() < 0.15) add(s, pick(ext), 'http', 'resolved', calls());
    if (i === 0) add(s, ext[0] ?? db[0]!, 'http', 'resolved', 10);
  });
  return graphOf(withReach(nodes, edges), edges, []);
}

// JSON reads enums as plain strings; the shape test checks this file against the contract types.
export const SCENARIO_FLOW = scenarioFlow as unknown as Graph;

export const FLOW_DATASETS = {
  sample: () => ({ graph: FLOW_GRAPH, traces: TRACES }),
  // Public from the API data alone: order-service and payment-service are exposed with no Clients line.
  scenario: () => ({ graph: SCENARIO_FLOW, traces: [] }),
  'code-only': codeOnly,
  'logs-only': logsOnly,
  'no-servers': noServers,
  large: () => ({ graph: largeFlow(36), traces: [] }),
  random: () => ({ graph: randomFlow(200), traces: [] }),
} satisfies Record<string, () => FlowDataset>;
export type FlowDatasetName = keyof typeof FLOW_DATASETS;
export const isFlowDataset = (v: string | null): v is FlowDatasetName => v !== null && Object.hasOwn(FLOW_DATASETS, v);
