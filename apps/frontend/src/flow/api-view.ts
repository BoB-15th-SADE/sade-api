import type { ApiDetail, ApiImpact, FlowEdge, FlowNode, FlowUnresolved, ImpactStep } from '../api/types';

const apiNodeId = (key: string) => key.startsWith('node:') ? key.slice('node:'.length) : 'api:' + key;
const serviceOf = (key: string) => key.split(/:(.*?):(.*)/s)[0] ?? '';

// What a box of the API graph is, shown above its name: an API and the service it belongs to, or a database table
// and how it is used. The graph mixes the two, so each box says which it is.
export type NodeKicker = { kind: 'api'; service: string } | { kind: 'table'; operations: string[]; store: string | null };
export type KickedNode = FlowNode & { kicker?: NodeKicker };
export const kickerOf = (node: FlowNode): NodeKicker | undefined => (node as KickedNode).kicker;
type ImpactTable = ApiImpact['tables'][number];
export type TableGroup = ImpactTable & { operations: NonNullable<ImpactTable['operation']>[] };

// One entry per table on a path, as the graph draws it: an impact lists a table once per operation (read, write,
// unknown), and a list or a count of those rows would show the same table several times.
export function groupTables(tables: readonly ImpactTable[], byParent = true): TableGroup[] {
  const groups = new Map<string, TableGroup>();
  for (const x of tables) {
    const key = [byParent ? x.parent : '', x.edge, x.table ?? x.store].join('\u0000');
    const group = groups.get(key) ?? { ...x, operations: [], labels: [] };
    if (x.operation && !group.operations.includes(x.operation)) group.operations = [...group.operations, x.operation].sort();
    group.labels = [...new Set([...group.labels, ...x.labels])].sort();
    if (x.evidence.observed && !group.evidence.observed) group.evidence = x.evidence;   // logs win over code
    group.operation = group.operations.length > 1 ? 'read_write' : group.operations[0] ?? null;
    groups.set(key, group);
  }
  return [...groups.values()];
}

const methodPath = (key: string) => { const [, method, path] = key.split(/:(.*?):(.*)/s); return method && path ? `${method} ${path}` : key; };

// "Flows by API": a graph whose nodes are APIs, built from an impact (GET /apis/{api_ref}/impact). A step that
// names an API becomes an API node (METHOD /path); a step without one (clients, a gateway route, an outside
// target) keeps its flow node; each table on the path becomes its own node. Lines carry the step's evidence.
export function apiFlowGraph(graph: { nodes: FlowNode[] }, impact: ApiImpact,
  focus: Pick<ApiDetail, 'api_key' | 'method' | 'path_template' | 'sensitive_labels' | 'access_scope' | 'sources'>) {
  const original = new Map(graph.nodes.map(n => [n.id, n]));
  const nodes = new Map<string, KickedNode>();
  const apiNode = (key: string, sensitive: boolean): KickedNode => ({
    id: apiNodeId(key), type: 'service', label: key === focus.api_key ? `${focus.method} ${focus.path_template}` : methodPath(key),
    sources: key === focus.api_key ? focus.sources : { code: true, spec: false, log: true }, hosts: [], ips: [], system: null, sensitive,
    exposed: key === focus.api_key && focus.access_scope === 'public', bypass: false,
    kicker: { kind: 'api', service: serviceOf(key) } });
  const add = (key: string, sensitive: boolean) => {
    const id = apiNodeId(key);
    if (nodes.has(id)) { if (sensitive) nodes.get(id)!.sensitive = true; return id; }
    nodes.set(id, key.startsWith('node:') ? { ...(original.get(id) ?? apiNode(key, sensitive)) } : apiNode(key, sensitive));
    return id;
  };
  add(focus.api_key, focus.sensitive_labels.length > 0);
  const edges: FlowEdge[] = [];
  const line = (source: string, target: string, kind: FlowEdge['kind'], e: ImpactStep['evidence'], extra: Partial<FlowEdge>) => {
    const id = `${source}->${target}#${kind}`;
    if (edges.some(x => x.id === id)) return;
    edges.push({ id, source, target, kind, code: e.code, observed: e.observed, count: e.count, apis: [], tables: [], labels: [], labels_estimated: false, ...extra });
  };
  for (const s of impact.upstream) {
    const from = add(s.key, s.response_labels.length > 0), to = add(s.parent, false);
    line(from, to, s.via ?? 'http', s.evidence, { apis: [{ from_api: s.api_key, to_api: s.parent.startsWith('node:') ? null : s.parent, request_labels: s.request_labels, response_labels: s.response_labels, estimated: s.evidence.estimated }] });
  }
  for (const s of impact.downstream) {
    const from = add(s.parent, false), to = add(s.key, s.request_labels.length > 0);
    line(from, to, s.via ?? 'http', s.evidence, { apis: [{ from_api: s.parent, to_api: s.api_key, request_labels: s.request_labels, response_labels: s.response_labels, estimated: s.evidence.estimated }] });
  }
  for (const x of impact.tables) {
    const id = `table:${x.edge}:${x.table ?? x.store}`;
    const before = kickerOf(nodes.get(id) ?? ({} as FlowNode));
    const operations = [...new Set([...(before?.kind === 'table' ? before.operations : []), ...(x.operation ? [x.operation] : [])])].sort();
    nodes.set(id, { id, type: 'database', label: x.table ?? x.store, sources: { code: true, spec: false, log: x.evidence.observed }, hosts: [], ips: [], system: null,
      sensitive: x.labels.length > 0 || Boolean(nodes.get(id)?.sensitive), exposed: false, bypass: false,
      kicker: { kind: 'table', operations, store: x.table ? x.store : null } });
    line(add(x.parent, false), id, 'database', x.evidence, { tables: [{ name: x.table ?? x.store, schema: x.schema ?? null, operation: x.operation, by_api: [x.parent] }], labels: x.labels, labels_estimated: x.evidence.estimated });
  }
  const unresolved: FlowUnresolved[] = (impact.unresolved_databases ?? []).map(row => ({
    from: add(row.parent, false), kind: 'database', count: row.count, evidence: row.evidence,
  }));
  for (const row of impact.unresolved_http_calls ?? []) {
    unresolved.push({ from: add(row.parent, false), kind: 'http', count: row.count, evidence: [], http_evidence: row.evidence });
  }
  return { nodes: [...nodes.values()], edges, unresolved };
}
