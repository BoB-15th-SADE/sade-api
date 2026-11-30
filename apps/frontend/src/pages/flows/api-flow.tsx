// API flow: one data type drawn API by API, in columns. Clients, the APIs that receive or return it (an API another
// API calls sits one column further right), and where code takes the value: a table, an outside call, a log call.
// A line's color is its strongest source (code, spec, log), the same colors as the layer switch. Picking a node keeps
// its path lit and opens a short detail beside the map.
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import {
  Background, BackgroundVariant, Handle, MarkerType, Position, ReactFlow, ReactFlowProvider, useReactFlow,
  type Edge, type Node, type NodeProps,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import type { DataFlowRow, DataFlowTable, DataFlowType, SourceName } from '../../api/types';
import { Icon, type IconName } from '../../components/Icon';
import { Method } from '../../components/values';
import { askSadeAi } from '../assessments/ask';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

type Kind = 'clients' | 'api' | 'table' | 'external' | 'log' | 'more' | 'band';
interface FlowNodeData extends Record<string, unknown> {
  kind: Kind;
  title: string;
  method?: string;
  sub?: string;
  width?: number;
  dim: boolean;
  picked: boolean;
}
type FlowNode = Node<FlowNodeData>;
type Evidence = DataFlowRow['evidence'][number];

// What one API carries of the data type, gathered from its rows.
interface ApiInfo {
  key: string;
  method: string;
  path: string;
  apiRef: string | null;
  fields: { name: string; part: string | null; direction: 'request' | 'response' }[];
  evidence: Evidence[];
  tables: DataFlowTable[];
  file: string | null;
  line: number | null;
  sinks: { kind: 'table' | 'external' | 'log'; target: string; field: string | null; file: string | null; line: number | null; evidence: Evidence[] }[];
}

const MAX_APIS = 14;
const READABLE = 0.8;
const NODE_W = 220;
const COL = 360;
const ROW = 96;
const NODE_H = 80;
export const PART_NAME: Record<string, string> = { body: 'body', header: 'Header', query: 'Query', path: 'Path', cookie: 'Cookie' };
export const placeOf = (direction: 'request' | 'response' | null, part: string | null) =>
  part === 'body' || !part ? (direction === 'response' ? 'Response body' : 'Request body') : PART_NAME[part] ?? part;

const keyOf = (method: string | null, path: string | null) => `${method ?? ''} ${(path ?? '').replace(/\{[^}]*\}/g, '{}')}`;
export const fileLine = (file: string | null, line: number | null) => (file ? `${file.split('/').pop()}${line ? `:${line}` : ''}` : null);
const strongest = (evidence: Iterable<Evidence>): SourceName => {
  const all = new Set(evidence);
  return all.has('code') ? 'code' : all.has('spec') ? 'spec' : 'log';
};

export function apisOf(type: DataFlowType): Map<string, ApiInfo> {
  const apis = new Map<string, ApiInfo>();
  const at = (row: DataFlowRow) => {
    const key = keyOf(row.method, row.path);
    const info = apis.get(key) ?? { key, method: row.method ?? '', path: row.path ?? '', apiRef: row.api_ref, fields: [], evidence: [], tables: [], file: row.file, line: row.line, sinks: [] };
    apis.set(key, info);
    return info;
  };
  for (const row of type.rows) {
    if (!row.method || !row.path) continue;
    const info = at(row);
    if (row.kind === 'collect' || row.kind === 'respond') {
      info.fields.push({ name: row.field ?? '', part: row.part, direction: row.kind === 'collect' ? 'request' : 'response' });
      info.evidence = [...new Set([...info.evidence, ...row.evidence])];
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

// The tables an API touches, with the ones code stores this value in marked by where it does so.
export function tablesOf(tables: DataFlowTable[], stored: { target: string; file: string | null; line: number | null }[]) {
  const out = tables.map(t => ({ table: t, at: null as string | null }));
  for (const s of stored) {
    const at = fileLine(s.file, s.line) ?? '';
    const known = out.find(x => x.table.name === s.target);
    if (known) known.at ??= at;
    else out.push({ table: { name: s.target, operations: [], calls: [] }, at });
  }
  return out.sort((a, b) => Number(b.at !== null) - Number(a.at !== null));
}

interface Graph { nodes: FlowNode[]; edges: Edge[] }

function buildGraph(type: DataFlowType, apis: Map<string, ApiInfo>, showAll: boolean): Graph {
  // Calls between services carrying the type. A response goes back from the callee to the caller.
  const calls: { caller: string; callee: string; back: boolean; evidence: Evidence[] }[] = [];
  for (const row of type.rows) {
    if (row.kind !== 'transfer' || !row.target) continue;
    const [, method, path] = row.target.split(' ');
    calls.push({ caller: keyOf(row.method, row.path), callee: keyOf(method ?? null, path ?? null), back: row.direction === 'response', evidence: row.evidence });
  }
  const weight = (a: ApiInfo) => a.sinks.length * 2 + calls.filter(c => c.caller === a.key || c.callee === a.key).length + a.fields.length;
  const ranked = [...apis.values()].sort((a, b) => weight(b) - weight(a) || a.key.localeCompare(b.key));
  const shown = showAll ? ranked : ranked.slice(0, MAX_APIS);
  const shownKeys = new Set(shown.map(a => a.key));
  const shownCalls = calls.filter(c => shownKeys.has(c.caller) && shownKeys.has(c.callee) && c.caller !== c.callee);

  // An API called by another sits one column right of its caller (two at most, so a cycle cannot grow it).
  const depth = new Map(shown.map(a => [a.key, 0]));
  for (let i = 0; i < 2; i++) for (const c of shownCalls) depth.set(c.callee, Math.min(2, Math.max(depth.get(c.callee)!, depth.get(c.caller)! + 1)));
  const apiCols = Math.max(0, ...depth.values()) + 1;
  const destCol = 1 + apiCols;

  const nodes: FlowNode[] = [];
  const add = (id: string, col: number, data: { kind: Kind; title: string; method?: string; sub?: string }) =>
    nodes.push({ id, type: 'flow', position: { x: col * COL, y: 0 }, width: NODE_W, height: NODE_H, data: { ...data, dim: false, picked: false } });
  add('clients', 0, { kind: 'clients', title: 'Clients' });

  const lines = new Map<string, { source: string; target: string; back: boolean; evidence: Set<Evidence> }>();
  const line = (source: string, target: string, evidence: Iterable<Evidence>, back = false) => {
    const id = `${source}>${target}`;
    const known = lines.get(id) ?? { source, target, back, evidence: new Set<Evidence>() };
    for (const e of evidence) known.evidence.add(e);
    lines.set(id, known);
  };

  const ends = new Map<string, number>();
  for (const api of shown) {
    const fields = [...new Set(api.fields.map(f => f.name))];
    add(api.key, 1 + depth.get(api.key)!, { kind: 'api', title: api.path, method: api.method, sub: fields.slice(0, 2).join(', ') + (fields.length > 2 ? ` +${fields.length - 2}` : '') });
    if (api.fields.some(f => f.direction === 'request')) line('clients', api.key, api.evidence);
    else if (api.fields.length) line('clients', api.key, api.evidence, true);
    for (const sink of api.sinks) {
      const id = `${sink.kind}:${sink.target}`;
      if (!ends.has(id)) {
        ends.set(id, nodes.length);
        add(id, destCol, { kind: sink.kind, title: sink.kind === 'log' ? (fileLine(sink.file, sink.line) ?? sink.target) : sink.target,
          sub: sink.kind === 'table' ? (api.tables.find(t => t.name === sink.target)?.operations.join(', ') || 'write') : sink.kind === 'external' ? 'Outside call' : 'Log' });
      }
      line(api.key, id, sink.evidence);
    }
  }
  for (const c of shownCalls) line(c.caller, c.callee, c.evidence, c.back);
  if (!showAll && ranked.length > MAX_APIS) {
    add('more', 1, { kind: 'more', title: 'More APIs', sub: `${ranked.length - MAX_APIS}` });
    line('clients', 'more', []);
  }

  // Rows: Clients on top, APIs by rank, then each later column in the order of what feeds it, to keep lines short.
  const row = new Map<string, number>([['clients', 0]]);
  for (let col = 1; col <= destCol; col++) {
    const here = nodes.filter(n => n.position.x === col * COL);
    const feed = (id: string) => {
      const from = [...lines.values()].filter(l => l.target === id && row.has(l.source)).map(l => row.get(l.source)!);
      return from.length ? from.reduce((a, b) => a + b, 0) / from.length : Infinity;
    };
    const order = col === 1 ? here : [...here].sort((a, b) => feed(a.id) - feed(b.id) || a.id.localeCompare(b.id));
    order.forEach((n, i) => { row.set(n.id, i); n.position = { x: n.position.x, y: i * ROW }; });
  }

  const band = (id: string, title: string, from: number, to: number) => nodes.push({
    id, type: 'flow', position: { x: from * COL - 16, y: -64 }, width: (to - from) * COL + NODE_W + 32, height: 28, selectable: false, focusable: false,
    data: { kind: 'band', title, width: (to - from) * COL + NODE_W + 32, dim: false, picked: false },
  });
  band('band:clients', 'Clients', 0, 0);
  band('band:apis', 'APIs', 1, apiCols);
  if (ends.size) band('band:ends', 'Destinations', destCol, destCol);

  const edges: Edge[] = [...lines.entries()].map(([id, l]) => {
    const tone = l.evidence.size ? `var(--sade-flow-${strongest(l.evidence)})` : 'var(--color-line)';
    const arrow = { type: MarkerType.ArrowClosed, width: 14, height: 14, color: tone };
    return { id, source: l.source, target: l.target, ...(l.back ? { markerStart: arrow } : { markerEnd: arrow }),
      style: { stroke: tone, strokeWidth: 1.4, ...(l.evidence.size && strongest(l.evidence) === 'log' ? { strokeDasharray: '4 3' } : {}) } };
  });
  return { nodes, edges };
}

const ICON: Record<Exclude<Kind, 'api' | 'more' | 'band'>, IconName> = { clients: 'user', table: 'database', external: 'globe', log: 'flag' };

function FlowNodeView({ data }: NodeProps<FlowNode>) {
  if (data.kind === 'band') {
    return <div className="flex h-7 items-center justify-center rounded-md bg-sunk text-[12.5px] font-medium text-muted-foreground" style={{ width: data.width }}>{data.title}</div>;
  }
  return (
    <div className={cn('flex flex-col items-center text-center transition-opacity', data.dim && 'opacity-25')} style={{ width: NODE_W }}>
      <div className={cn('relative flex h-10 min-w-10 items-center justify-center rounded-lg border bg-card px-2', data.kind === 'more' && 'border-dashed',
        data.picked && 'ring-2 ring-primary')}>
        <Handle type="target" position={Position.Left} className="!opacity-0" />
        {data.kind === 'api' ? <Method method={data.method ?? ''} />
          : data.kind === 'more' ? <span className="text-[13px] font-semibold">+{data.sub}</span>
            : <Icon name={ICON[data.kind]} className="size-[18px] text-muted-foreground" />}
        <Handle type="source" position={Position.Right} className="!opacity-0" />
      </div>
      <span className={cn('mt-1.5 max-w-full truncate text-[12.5px] text-foreground', data.kind !== 'clients' && data.kind !== 'more' && 'font-mono')} title={data.title}>{data.title}</span>
      {data.sub && data.kind !== 'more' && <span className="max-w-full truncate font-mono text-[11.5px] text-muted-foreground" title={data.sub}>{data.sub}</span>}
    </div>
  );
}
const NODE_TYPES = { flow: FlowNodeView };

function Tag({ icon, children, className }: { icon?: IconName; children: ReactNode; className?: string }) {
  return (
    <span className={cn('inline-flex h-6 items-center gap-1 rounded-full border border-line bg-sunk px-2 text-[12px] text-muted-foreground', className)}>
      {icon && <Icon name={icon} className="size-3.5" />}{children}
    </span>
  );
}

// A table tag. `at`: where code stores the value in it, which marks the tag.
export function TableTag({ table, at = null }: { table: DataFlowTable; at?: string | null }) {
  return (
    <span title={[at, table.calls.join(', ')].filter(Boolean).join('\n') || undefined}>
      <Tag icon="database" className={at !== null ? 'border-(--sade-flow-code)' : undefined}>
        <span className="text-foreground">{table.name}</span>{table.operations.map(op => <span key={op} className="font-medium">{op}</span>)}
      </Tag>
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
          {(api.tables.length > 0 || api.sinks.some(s => s.kind === 'table')) && (
            <div className="flex flex-wrap gap-1">
              {tablesOf(api.tables, api.sinks.filter(s => s.kind === 'table')).map(({ table, at }) => <TableTag key={table.name} table={table} at={at} />)}
            </div>
          )}
          {api.sinks.some(s => s.kind !== 'table') && (
            <div className="flex flex-wrap gap-1">
              {api.sinks.filter(s => s.kind !== 'table').map((s, i) => <Tag key={i} icon={s.kind === 'external' ? 'globe' : 'flag'}><span className="text-foreground">{s.target}</span>{fileLine(s.file, s.line)}</Tag>)}
            </div>
          )}
          {fileLine(api.file, api.line) && <div className="font-mono text-[12px] text-muted-foreground">{fileLine(api.file, api.line)}</div>}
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
  const laid = useMemo(() => buildGraph(type, apis, showAll), [type, apis, showAll]);
  const [picked, setPicked] = useState<string | null>(null);
  const flow = useReactFlow();
  const box = useRef<HTMLDivElement>(null);
  // Readable size, centered when it fits; a graph too tall or wide starts from its top left. Again when the box
  // changes size, until a node is picked.
  const pickedRef = useRef(picked);
  pickedRef.current = picked;
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const fit = () => {
      if (pickedRef.current) return;
      const b = flow.getNodesBounds(laid.nodes);
      const w = el.clientWidth, h = el.clientHeight;
      if (!w || !h) return;
      const zoom = Math.min(1, Math.max(READABLE, (w - 48) / b.width));
      const x = b.width * zoom + 48 <= w ? (w - b.width * zoom) / 2 - b.x * zoom : 24 - b.x * zoom;
      const y = b.height * zoom + 48 <= h ? (h - b.height * zoom) / 2 - b.y * zoom : 24 - b.y * zoom;
      void flow.setViewport({ x, y, zoom });
    };
    const frame = requestAnimationFrame(fit);
    const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(() => requestAnimationFrame(fit));
    observer?.observe(el);
    return () => { cancelAnimationFrame(frame); observer?.disconnect(); };
  }, [laid, flow]);
  // The picked node's whole path, both ways.
  const lit = useMemo(() => {
    if (!picked) return null;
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
  // Bring the picked path into view once the detail has taken its room.
  useEffect(() => {
    if (!lit || lit.size < 2) return;
    const frame = requestAnimationFrame(() => requestAnimationFrame(() =>
      void flow.fitView({ nodes: [...lit].map(id => ({ id })), padding: 0.15, minZoom: READABLE, maxZoom: 1, duration: 250 })));
    return () => cancelAnimationFrame(frame);
  }, [lit, flow]);
  const nodes = useMemo(() => laid.nodes.map(n => (n.data.kind === 'band' ? n : { ...n, data: { ...n.data, dim: !!lit && !lit.has(n.id), picked: n.id === picked } })), [laid, lit, picked]);
  const edges = useMemo(() => laid.edges.map(e => {
    const on = lit && lit.has(e.source) && lit.has(e.target);
    return { ...e, style: { ...e.style, opacity: lit && !on ? 0.12 : 1, strokeWidth: on ? 2 : 1.4 } };
  }), [laid, lit]);
  const detail = picked && picked !== 'clients' && picked !== 'more' ? picked : null;
  return (
    <div className="flex h-full min-h-0">
      <div ref={box} className="relative min-w-0 flex-1" data-api-flow={type.label}>
        <ReactFlow nodes={nodes} edges={edges} nodeTypes={NODE_TYPES} nodesDraggable={false} nodesConnectable={false} proOptions={{ hideAttribution: true }}
          onNodeClick={(_, n) => { if (n.data.kind === 'band') return; if (n.id === 'more') setShowAll(true); else setPicked(p => (p === n.id ? null : n.id)); }}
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
