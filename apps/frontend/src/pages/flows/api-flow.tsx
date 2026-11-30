// API flow: one data type drawn API by API. Clients on the left, the APIs that receive or return it, the APIs they
// call with it, and where code takes the value (a table, an outside call, a log call). Picking a node keeps its
// path lit and opens a short detail beside the map.
import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import {
  Background, BackgroundVariant, Handle, MarkerType, Position, ReactFlow, ReactFlowProvider, useReactFlow,
  type Edge, type Node, type NodeProps,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import type { DataFlowRow, DataFlowTable, DataFlowType } from '../../api/types';
import { Icon, type IconName } from '../../components/Icon';
import { Method } from '../../components/values';
import { askSadeAi } from '../assessments/ask';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

type Kind = 'clients' | 'api' | 'table' | 'external' | 'log' | 'more';
interface FlowNodeData extends Record<string, unknown> {
  kind: Kind;
  title: string;
  method?: string;
  sub?: string;
  dim: boolean;
  picked: boolean;
}
type FlowNode = Node<FlowNodeData>;

// What one API carries of the data type, gathered from its rows.
interface ApiInfo {
  key: string;
  method: string;
  path: string;
  apiRef: string | null;
  fields: { name: string; part: string | null; direction: 'request' | 'response' }[];
  tables: DataFlowTable[];
  file: string | null;
  line: number | null;
  sinks: { kind: 'table' | 'external' | 'log'; target: string; field: string | null; file: string | null; line: number | null; evidence: DataFlowRow['evidence'] }[];
}

const MAX_APIS = 14;
const READABLE = 0.8;
const WIDTH: Record<Kind, number> = { clients: 120, api: 250, table: 190, external: 210, log: 190, more: 140 };
const HEIGHT = 58;
export const PART_NAME: Record<string, string> = { body: 'body', header: 'Header', query: 'Query', path: 'Path', cookie: 'Cookie' };
export const placeOf = (direction: 'request' | 'response' | null, part: string | null) =>
  part === 'body' || !part ? (direction === 'response' ? 'Response body' : 'Request body') : PART_NAME[part] ?? part;

const keyOf = (method: string | null, path: string | null) => `${method ?? ''} ${(path ?? '').replace(/\{[^}]*\}/g, '{}')}`;
const fileLine = (file: string | null, line: number | null) => (file ? `${file.split('/').pop()}${line ? `:${line}` : ''}` : null);

export function apisOf(type: DataFlowType): Map<string, ApiInfo> {
  const apis = new Map<string, ApiInfo>();
  const at = (row: DataFlowRow) => {
    const key = keyOf(row.method, row.path);
    const info = apis.get(key) ?? { key, method: row.method ?? '', path: row.path ?? '', apiRef: row.api_ref, fields: [], tables: [], file: row.file, line: row.line, sinks: [] };
    apis.set(key, info);
    return info;
  };
  for (const row of type.rows) {
    if (!row.method || !row.path) continue;
    const info = at(row);
    if (row.kind === 'collect' || row.kind === 'respond') {
      info.fields.push({ name: row.field ?? '', part: row.part, direction: row.kind === 'collect' ? 'request' : 'response' });
      if (!info.tables.length) info.tables = row.tables;
      info.file ??= row.file; info.line ??= row.line;
    } else if (row.kind === 'store' || row.kind === 'external' || row.kind === 'log') {
      for (const target of (row.target ?? '').split(',').map(x => x.trim()).filter(Boolean)) {
        info.sinks.push({ kind: row.kind === 'store' ? 'table' : row.kind, target, field: row.field, file: row.file, line: row.line, evidence: row.evidence });
      }
    }
  }
  return apis;
}

interface Graph { nodes: FlowNode[]; edges: Edge[] }

function buildGraph(type: DataFlowType, apis: Map<string, ApiInfo>, showAll: boolean): Graph {
  // Calls between services carrying the type: caller -> callee for the request, callee -> caller for the response.
  const calls: [string, string][] = [];
  for (const row of type.rows) {
    if (row.kind !== 'transfer' || !row.target) continue;
    const [, method, path] = row.target.split(' ');
    const caller = keyOf(row.method, row.path), callee = keyOf(method ?? null, path ?? null);
    calls.push(row.direction === 'response' ? [callee, caller] : [caller, callee]);
  }
  const weight = (a: ApiInfo) => a.sinks.length * 2 + calls.filter(c => c.includes(a.key)).length + a.fields.length;
  const ranked = [...apis.values()].sort((a, b) => weight(b) - weight(a) || a.key.localeCompare(b.key));
  const shown = showAll ? ranked : ranked.slice(0, MAX_APIS);
  const shownKeys = new Set(shown.map(a => a.key));
  const nodes: FlowNode[] = [{ id: 'clients', type: 'flow', position: { x: 0, y: 0 }, data: { kind: 'clients', title: 'Clients', dim: false, picked: false } }];
  const edges: Edge[] = [];
  // Every line runs left to right; a response points back at Clients with its arrow at the start.
  const arrow = { type: MarkerType.ArrowClosed, width: 14, height: 14 };
  const edge = (source: string, target: string, { back = false, dashed = false } = {}) => {
    const id = `${source}>${target}`;
    if (edges.some(e => e.id === id)) return;
    edges.push({ id, source, target, type: 'smoothstep', ...(back ? { markerStart: arrow } : { markerEnd: arrow }),
      style: dashed ? { strokeDasharray: '4 3' } : undefined });
  };
  const ends = new Set<string>();
  for (const api of shown) {
    const fields = [...new Set(api.fields.map(f => f.name))];
    nodes.push({ id: api.key, type: 'flow', position: { x: 0, y: 0 },
      data: { kind: 'api', title: api.path, method: api.method, sub: fields.slice(0, 2).join(', ') + (fields.length > 2 ? ` +${fields.length - 2}` : ''), dim: false, picked: false } });
    const asked = api.fields.filter(f => f.direction === 'request').map(f => f.name);
    const returned = api.fields.filter(f => f.direction === 'response').map(f => f.name);
    if (asked.length) edge('clients', api.key);
    else if (returned.length) edge('clients', api.key, { back: true });
    for (const sink of api.sinks) {
      const id = `${sink.kind}:${sink.target}`;
      if (!ends.has(id)) {
        ends.add(id);
        nodes.push({ id, type: 'flow', position: { x: 0, y: 0 },
          data: { kind: sink.kind, title: sink.kind === 'log' ? (fileLine(sink.file, sink.line) ?? sink.target) : sink.target,
            sub: sink.kind === 'table' ? (api.tables.find(t => t.name === sink.target)?.operations.join(', ') ?? 'write') : sink.kind === 'external' ? 'Shared' : 'Logged',
            dim: false, picked: false } });
      }
      edge(api.key, id, { dashed: sink.evidence.every(e => e === 'log') });
    }
  }
  for (const [from, to] of calls) if (shownKeys.has(from) && shownKeys.has(to)) edge(from, to);
  if (!showAll && ranked.length > MAX_APIS) {
    nodes.push({ id: 'more', type: 'flow', position: { x: 0, y: 0 }, data: { kind: 'more', title: `+${ranked.length - MAX_APIS} APIs`, dim: false, picked: false } });
    edge('clients', 'more');
  }
  return { nodes, edges };
}

// Left to right with ELK, as the service map is laid out.
async function layout(graph: Graph): Promise<Graph> {
  const { default: ELK } = await import('elkjs/lib/elk.bundled.js');
  const elk = new ELK();
  const out = await elk.layout({
    id: 'root',
    layoutOptions: { 'elk.algorithm': 'layered', 'elk.direction': 'RIGHT', 'elk.layered.spacing.nodeNodeBetweenLayers': '90',
      'elk.spacing.nodeNode': '22', 'elk.randomSeed': '1' },
    children: graph.nodes.map(n => ({ id: n.id, width: WIDTH[n.data.kind], height: HEIGHT,
      ...(n.id === 'clients' ? { layoutOptions: { 'elk.layered.layering.layerConstraint': 'FIRST' } } : {}) })),
    edges: graph.edges.map(e => ({ id: e.id, sources: [e.source], targets: [e.target] })),
  });
  const at = new Map((out.children ?? []).map(c => [c.id, { x: c.x ?? 0, y: c.y ?? 0 }]));
  return { nodes: graph.nodes.map(n => ({ ...n, position: at.get(n.id) ?? n.position })), edges: graph.edges };
}

const ICON: Record<Kind, IconName> = { clients: 'user', api: 'box', table: 'database', external: 'globe', log: 'flag', more: 'plus' };
const TONE: Record<Kind, string> = {
  clients: 'border-line', api: 'border-line', table: 'border-[#2bb3a3]/60', external: 'border-[#e9a23b]/70', log: 'border-[#e5508f]/60', more: 'border-dashed border-line',
};

function FlowCard({ data }: NodeProps<FlowNode>) {
  return (
    <div className={cn('flex h-[58px] items-center gap-2 rounded-md border bg-card px-3 text-[13px] transition-opacity', TONE[data.kind],
      data.dim && 'opacity-25', data.picked && 'ring-2 ring-primary')} style={{ width: WIDTH[data.kind] }}>
      <Handle type="target" position={Position.Left} className="!opacity-0" />
      {data.kind !== 'api' && <Icon name={ICON[data.kind]} className="size-4 flex-none text-muted-foreground" />}
      <span className="min-w-0">
        <span className="flex items-baseline gap-1.5 truncate">
          {data.method && <Method method={data.method} />}
          <span className="truncate font-mono" title={data.title}>{data.title}</span>
        </span>
        {data.sub && <span className="block truncate font-mono text-[12px] text-muted-foreground">{data.sub}</span>}
      </span>
      <Handle type="source" position={Position.Right} className="!opacity-0" />
    </div>
  );
}
const NODE_TYPES = { flow: FlowCard };

function Tag({ icon, children }: { icon?: IconName; children: ReactNode }) {
  return (
    <span className="inline-flex h-6 items-center gap-1 rounded-full border border-line bg-sunk px-2 text-[12px] text-muted-foreground">
      {icon && <Icon name={icon} className="size-3.5" />}{children}
    </span>
  );
}

export function TableTag({ table }: { table: DataFlowTable }) {
  return (
    <span title={table.calls.join(', ')}>
      <Tag icon="database"><span className="text-foreground">{table.name}</span>{table.operations.map(op => <span key={op} className="font-medium">{op}</span>)}</Tag>
    </span>
  );
}

function Detail({ id, apis, runId, onClose }: { id: string; apis: Map<string, ApiInfo>; runId: string; onClose: () => void }) {
  const api = apis.get(id);
  const users = [...apis.values()].filter(a => a.sinks.some(s => `${s.kind}:${s.target}` === id));
  const head = api
    ? <span className="flex min-w-0 items-baseline gap-1.5"><Method method={api.method} /><span className="truncate font-mono" title={api.path}>{api.path}</span></span>
    : <span className="truncate font-mono">{id.slice(id.indexOf(':') + 1)}</span>;
  return (
    <aside className="h-full w-[300px] flex-none overflow-y-auto border-l border-line bg-card p-4 text-[13px]" aria-label="Details">
      <div className="mb-3 flex items-center justify-between gap-2">
        {head}
        <span className="flex flex-none gap-1">
          {api?.apiRef && (
            <Button size="sm" variant="outline" onClick={() => askSadeAi(api.apiRef!)}>
              <img src="/logo-white.svg" alt="" className="size-3.5 object-contain invert dark:invert-0" />Ask
            </Button>
          )}
          <button type="button" aria-label="Close" className="text-muted-foreground hover:text-foreground" onClick={onClose}><Icon name="close" /></button>
        </span>
      </div>
      {api ? (
        <div className="space-y-2">
          <div className="flex flex-wrap gap-1">
            {api.fields.map((f, i) => <Tag key={i}><span className="font-mono text-foreground">{f.name}</span>{placeOf(f.direction, f.part)}</Tag>)}
          </div>
          {api.tables.length > 0 && <div className="flex flex-wrap gap-1">{api.tables.map(t => <TableTag key={t.name} table={t} />)}</div>}
          {api.sinks.length > 0 && (
            <div className="flex flex-wrap gap-1">
              {api.sinks.map((s, i) => <Tag key={i} icon={s.kind === 'table' ? 'database' : s.kind === 'external' ? 'globe' : 'flag'}><span className="text-foreground">{s.target}</span>{fileLine(s.file, s.line)}</Tag>)}
            </div>
          )}
          {fileLine(api.file, api.line) && <div><Tag icon="search">{fileLine(api.file, api.line)}</Tag></div>}
          {api.apiRef && <Button asChild variant="outline" size="sm" className="mt-2 w-full"><Link to={`/apis/${api.apiRef}?run_id=${encodeURIComponent(runId)}`}>Open API details</Link></Button>}
        </div>
      ) : (
        <ul className="m-0 list-none space-y-1.5 p-0">
          {users.map(a => {
            const s = a.sinks.find(x => `${x.kind}:${x.target}` === id)!;
            return (
              <li key={a.key} className="flex flex-wrap items-baseline gap-1.5">
                <Method method={a.method} /><span className="font-mono">{a.path}</span>
                {s.field && <Tag><span className="font-mono">{s.field}</span></Tag>}
                {fileLine(s.file, s.line) && <span className="font-mono text-[12px] text-muted-foreground">{fileLine(s.file, s.line)}</span>}
              </li>
            );
          })}
        </ul>
      )}
    </aside>
  );
}

function Canvas({ type, runId }: { type: DataFlowType; runId: string }) {
  const apis = useMemo(() => apisOf(type), [type]);
  const [showAll, setShowAll] = useState(false);
  const [laid, setLaid] = useState<Graph | null>(null);
  const [picked, setPicked] = useState<string | null>(null);
  const flow = useReactFlow();
  useEffect(() => {
    let live = true;
    void layout(buildGraph(type, apis, showAll)).then(g => { if (live) setLaid(g); });
    return () => { live = false; };
  }, [type, apis, showAll]);
  useEffect(() => {
    if (!laid) return;
    requestAnimationFrame(() => void flow.fitView({ padding: 0.15, minZoom: READABLE }).then(() => {
      // A tall graph keeps a readable zoom and starts from its top.
      const { x, zoom } = flow.getViewport();
      if (zoom <= READABLE) void flow.setViewport({ x, y: 24 - flow.getNodesBounds(laid.nodes).y * zoom, zoom });
    }));
  }, [laid, flow]);
  // The picked node's whole path, both ways.
  const lit = useMemo(() => {
    if (!picked || !laid) return null;
    const out = new Set([picked]);
    for (const dir of ['source', 'target'] as const) {
      const queue = [picked];
      while (queue.length) {
        const at = queue.pop()!;
        for (const e of laid.edges) {
          const [from, to] = dir === 'source' ? [e.source, e.target] : [e.target, e.source];
          if (from === at && !out.has(to)) { out.add(to); if (to !== 'clients') queue.push(to); }
        }
      }
    }
    return out;
  }, [picked, laid]);
  const nodes = useMemo(() => (laid?.nodes ?? []).map(n => ({ ...n, data: { ...n.data, dim: !!lit && !lit.has(n.id), picked: n.id === picked } })), [laid, lit, picked]);
  const edges = useMemo(() => (laid?.edges ?? []).map(e => ({ ...e, style: { ...e.style, opacity: lit && !(lit.has(e.source) && lit.has(e.target)) ? 0.15 : 1 } })), [laid, lit]);
  const detail = picked && picked !== 'clients' && picked !== 'more' ? picked : null;
  return (
    <div className="flex h-full min-h-0">
      <div className="relative min-w-0 flex-1" data-api-flow={type.label}>
        <ReactFlow nodes={nodes} edges={edges} nodeTypes={NODE_TYPES} nodesDraggable={false} nodesConnectable={false} proOptions={{ hideAttribution: true }}
          onNodeClick={(_, n) => { if (n.id === 'more') setShowAll(true); else setPicked(p => (p === n.id ? null : n.id)); }}
          onPaneClick={() => setPicked(null)} minZoom={0.2} maxZoom={2}>
          <Background variant={BackgroundVariant.Dots} gap={20} size={1.4} color="var(--color-canvas-dot)" />
        </ReactFlow>
      </div>
      {detail && <Detail id={detail} apis={apis} runId={runId} onClose={() => setPicked(null)} />}
    </div>
  );
}

export function ApiFlow({ type, runId }: { type: DataFlowType; runId: string }) {
  return <ReactFlowProvider><Canvas key={type.label} type={type} runId={runId} /></ReactFlowProvider>;
}
