// API flow: one data type drawn API by API, in columns. Clients, the APIs that receive or return it (an API another
// API calls sits one column further right), and where code takes the value: a table, an outside call, a log call.
// A place is named from the traced sink, as the Table view's "Goes to" column names it (sinkLabel); reads and writes
// of one place, and every code line of one logger call, share a node.
// APIs that only take or return the value are grouped by the start of their path; a group lists its APIs beside the map.
// A line's color is its strongest source (code, spec, log), the same colors as the layer switch. Picking a node keeps
// its path lit and opens a short detail beside the map.
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import {
  Background, BackgroundVariant, Handle, MarkerType, Position, ReactFlow, ReactFlowProvider, useReactFlow,
  type Edge, type Node, type NodeProps,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import type { DataFlowRow, DataFlowTable, DataFlowType, PrivacySink, SourceName } from '../../api/types';
import { Icon, type IconName } from '../../components/Icon';
import { Method } from '../../components/values';
import { localize, useT, type Vars } from '../../i18n/i18n';
import { askSadeAi } from '../assessments/ask';
import { sinkLabel, sinkText, type SinkLabel } from '../api-detail/privacy-flow';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

type Kind = 'clients' | 'api' | 'group' | 'table' | 'external' | 'log' | 'more';
// Text for t(): an English template and its values.
export interface Text { text: string; vars?: Vars }
interface FlowNodeData extends Record<string, unknown> {
  kind: Kind;
  // `title`: the name as written (a path, a host, a table), in English when `label` names it through t().
  title: string;
  label?: Text;
  // `notes`: the sub line's words put through t() (what code does there, a guess), before the `sub` as written.
  notes?: Text[];
  // The code lines that reach a place, shown on hover.
  places?: string[];
  method?: string;
  // The service an API (or every API of a group) belongs to, so equal paths of two services tell apart.
  service?: string;
  sub?: string;
  count?: number;
  dim: boolean;
  picked: boolean;
}
type FlowNode = Node<FlowNodeData>;
type Evidence = DataFlowRow['evidence'][number];

// What one API carries of the data type, gathered from its rows. `tables`: every table the API uses, which says
// nothing about this value by itself; `sinks` and `calls` are where code takes the value, and `replies` the APIs it
// returns the value to when they call it. `routed`: a gateway route reaches it, so it is called from outside too.
export interface ApiInfo {
  key: string;
  service: string;
  method: string;
  path: string;
  apiRef: string | null;
  // direction null: the logs found the type in a value, so whether it came in or went out is not known.
  fields: { name: string; part: string | null; direction: 'request' | 'response' | null }[];
  evidence: Evidence[];
  tables: DataFlowTable[];
  file: string | null;
  line: number | null;
  // `sink`: the sink the code trace wrote, when the row came from one; it names the place (Redis, a mail client ...).
  sinks: { kind: 'table' | 'external' | 'log'; target: string; field: string | null; file: string | null; line: number | null; evidence: Evidence[]; fragment: boolean; sink: PrivacySink | null }[];
  calls: string[];
  replies: string[];
  routed: boolean;
}

const MAX_APIS = 14;
const READABLE = 0.8;
const NODE_W = 220;
const COL = 360;
// Box, service, path and fields, with room between rows.
const ROW = 108;
const NODE_H = 80;
export const PART_NAME: Record<string, string> = { body: 'body', header: 'Header', query: 'Query', path: 'Path', cookie: 'Cookie' };
export const placeOf = (direction: 'request' | 'response' | null, part: string | null) =>
  part === 'body' || !part ? (direction === 'response' ? 'Response body' : 'Request body') : PART_NAME[part] ?? part;

// One API: its service, method and path with parameters unnamed, as the server keys APIs. A transfer's target is
// written the same way ("payment-service POST /payments").
const keyOf = (service: string | null, method: string | null, path: string | null) =>
  `${service ?? ''} ${method ?? ''} ${(path ?? '').replace(/\{[^}]*\}/g, '{}')}`;
export const UNKNOWN_TABLE = 'Unknown table';
export const fileLine = (file: string | null, line: number | null) => (file ? `${file.split('/').pop()}${line ? `:${line}` : ''}` : null);
const strongest = (evidence: Iterable<Evidence>): SourceName => {
  const all = new Set(evidence);
  return all.has('code') ? 'code' : all.has('spec') ? 'spec' : 'log';
};

export function apisOf(type: DataFlowType): Map<string, ApiInfo> {
  const apis = new Map<string, ApiInfo>();
  const at = (row: DataFlowRow) => {
    const key = keyOf(row.service, row.method, row.path);
    const info = apis.get(key) ?? { key, service: row.service, method: row.method ?? '', path: row.path ?? '', apiRef: row.api_ref, fields: [], evidence: [], tables: [], file: row.file, line: row.line, sinks: [], calls: [], replies: [], routed: false };
    apis.set(key, info);
    return info;
  };
  const replies: [string, string][] = [];
  for (const row of type.rows) {
    if (!row.method || !row.path) continue;
    const info = at(row);
    if (row.kind === 'collect' || row.kind === 'respond') {
      info.fields.push({ name: row.field ?? '', part: row.part, direction: row.kind === 'respond' ? 'response' : row.field ? 'request' : row.direction });
      // The graph's edge into the API: a gateway route edge ends in "#route".
      info.routed ||= row.edge_ids.some(id => id.endsWith('#route'));
      info.evidence = [...new Set([...info.evidence, ...row.evidence])];
      if (!info.tables.length) info.tables = row.tables;
      info.file ??= row.file; info.line ??= row.line;
    } else if (row.kind === 'store' || row.kind === 'external' || row.kind === 'log') {
      // A store with no table: code stores the value but which table is not known (a guessed call has no evidence).
      const targets = (row.target ?? '').split(',').map(x => x.trim()).filter(Boolean);
      for (const target of targets.length ? targets : row.kind === 'store' ? [UNKNOWN_TABLE] : []) {
        info.sinks.push({ kind: row.kind === 'store' ? 'table' : row.kind, target, field: row.field, file: row.file, line: row.line, evidence: row.evidence, fragment: !!row.fragment, sink: row.sink ?? null });
      }
    } else if (row.kind === 'transfer' && row.direction === 'request' && row.target && !info.calls.includes(row.target)) {
      info.calls.push(row.target);
    } else if (row.kind === 'transfer' && row.direction === 'response' && row.target) {
      // The called API returns the value to this one: a place the called API's value goes.
      const [service, method, path] = row.target.split(' ');
      replies.push([keyOf(service ?? null, method ?? null, path ?? null), `${row.service} ${row.method} ${row.path}`]);
    }
  }
  for (const [callee, caller] of replies) {
    const info = apis.get(callee);
    if (info && !info.replies.includes(caller)) info.replies.push(caller);
  }
  return apis;
}

// How many APIs take or return the type: the same APIs Inventory lists for it.
export const apiCount = (type: DataFlowType) => [...apisOf(type).values()].filter(a => a.fields.length).length;

// Where code takes the value from one API: tables it stores it in (with what the API does to each), outside calls,
// logs, other APIs it sends it to, and APIs it returns it to (`reply`). `at`: the code line, when known.
// `guessed`: no evidence confirms it. `fragment`: only a part of the value goes there; the whole value too clears it.
// `label`: the place named from the traced sink, the same words as the API details page; it already says read or
// write, so the table's operations are left off. Rows without a sink keep the table, host or log line.
export interface Destination { kind: 'table' | 'external' | 'log' | 'call' | 'reply'; name: string; label: SinkLabel | null; operations: string[]; calls: string[]; at: string | null; guessed: boolean; fragment: boolean }
export function destinationsOf(api: ApiInfo): Destination[] {
  const out: Destination[] = [];
  for (const s of api.sinks) {
    const label = s.sink ? sinkLabel(s.sink) : null;
    const name = label ? label.key : s.kind === 'log' ? (fileLine(s.file, s.line) ?? s.target) : s.target;
    const known = out.find(d => d.kind === s.kind && d.name === name);
    if (known) { known.guessed &&= !s.evidence.length; known.fragment &&= s.fragment; continue; }
    const table = s.kind === 'table' ? api.tables.find(t => t.name === s.target) : undefined;
    out.push({ kind: s.kind, name, label, operations: label ? [] : table?.operations ?? [], calls: table?.calls ?? [], at: fileLine(s.file, s.line), guessed: !s.evidence.length, fragment: s.fragment });
  }
  for (const c of api.calls) out.push({ kind: 'call', name: c, label: null, operations: [], calls: [], at: null, guessed: false, fragment: false });
  for (const c of api.replies) out.push({ kind: 'reply', name: c, label: null, operations: [], calls: [], at: null, guessed: false, fragment: false });
  return out;
}

// One node a sink of an API draws into, keyed by the place, not by the read or write or the code line. A traced sink
// is named from its label: a database by engine and table, a mail send by its client, a log by its logger call.
// `notes`: what code does there (lookup, store); `raw`: the sub line as written (an outside call's method, a log's
// code line). A row without a sink keeps its table, host or log line, as the Table view does.
type Sink = ApiInfo['sinks'][number];
export interface Place { id: string; kind: Sink['kind']; title: string; label: Text | null; notes: Text[]; raw: string[]; guessed: boolean; at: string | null }
const LOOKUP: Text = { text: 'Lookup' };
const STORE: Text = { text: 'Store' };
export function placeOfSink(s: Sink, api: ApiInfo): Place {
  const at = fileLine(s.file, s.line);
  const base = { kind: s.kind, guessed: !s.evidence.length, at, notes: [] as Text[], raw: [] as string[] };
  const named = (id: string, label: Text, more: Partial<Place> = {}): Place =>
    ({ ...base, id: `${s.kind}:${id}`, title: localize('en', label.text, label.vars), label, ...more });
  const label = s.sink ? sinkLabel(s.sink) : null;
  if (s.sink && label) {
    const same = JSON.stringify([label.text, label.vars ?? {}]);
    if (s.sink.kind === 'database') {
      const db = String(label.vars?.db ?? 'DB');
      const table = s.sink.table?.trim();
      const column = s.sink.column?.trim();
      const op = label.text.startsWith('Read') ? LOOKUP : STORE;
      return table ? named(JSON.stringify([db, table]), { text: '{db} table {table}', vars: { db, table } }, { notes: [op], raw: column ? [column] : [] })
        : { ...base, id: `${s.kind}:${JSON.stringify([db, null])}`, title: db, label: null, notes: [op] };
    }
    if (s.sink.kind === 'log') return named(same, { text: label.text, vars: label.vars }, { raw: at ? [at] : [] });
    // A mail send: its client. Any other outside call: its host, as the mapper's own outside calls are named.
    if (s.sink.kind === 'http' && label.text.startsWith('Email sent')) return named(same, { text: label.text, vars: label.vars });
    if (s.kind === 'external') {
      const method = s.sink.method?.trim().toUpperCase();
      return { ...base, id: `external:${s.target}`, title: s.target, label: null, raw: method ? [method] : [] };
    }
  }
  if (s.kind === 'log') { const name = at ?? s.target; return { ...base, id: `log:${name}`, title: name, label: null }; }
  if (s.kind === 'table') return { ...base, id: `table:${s.target}`, title: s.target, label: null, raw: api.tables.find(t => t.name === s.target)?.operations ?? [] };
  return { ...base, id: `external:${s.target}`, title: s.target, label: null };
}

// The first two, then how many more.
const fewOf = (all: string[]) => all.slice(0, 2).join(', ') + (all.length > 2 ? ` +${all.length - 2}` : '');

// `groups`: each group node's APIs, by key.
interface Graph { nodes: FlowNode[]; edges: Edge[]; groups: Map<string, string[]> }

// The path up to its first segment past /api and a version, so the APIs of one area share a group.
export const prefixOf = (path: string) => {
  const out: string[] = [];
  for (const part of path.split('/').filter(Boolean)) {
    out.push(part);
    if (!/^(api|v\d+)$/i.test(part)) break;
  }
  return '/' + out.join('/');
};
const fieldsLine = (apis: ApiInfo[]) => fewOf([...new Set(apis.flatMap(a => a.fields.map(f => f.name).filter(Boolean)))]);

export function buildGraph(type: DataFlowType, apis: Map<string, ApiInfo>, showAll: boolean): Graph {
  // Calls between services carrying the type. A response goes back from the callee to the caller.
  const calls: { caller: string; callee: string; back: boolean; evidence: Evidence[] }[] = [];
  for (const row of type.rows) {
    if (row.kind !== 'transfer' || !row.target) continue;
    const [service, method, path] = row.target.split(' ');
    calls.push({ caller: keyOf(row.service, row.method, row.path), callee: keyOf(service ?? null, method ?? null, path ?? null),
      back: row.direction === 'response', evidence: row.evidence });
  }
  // An API is drawn alone when code takes the value somewhere from it or it calls or is called by another API.
  // The others only take or return the value; they are grouped by the start of their path.
  const inCalls = new Set(calls.flatMap(c => [c.caller, c.callee]));
  const byPrefix = new Map<string, ApiInfo[]>();
  const alone: ApiInfo[] = [];
  for (const a of apis.values()) {
    if (a.sinks.length || inCalls.has(a.key)) alone.push(a);
    else byPrefix.set(prefixOf(a.path), [...(byPrefix.get(prefixOf(a.path)) ?? []), a]);
  }
  for (const [prefix, members] of byPrefix) if (members.length === 1) { alone.push(members[0]!); byPrefix.delete(prefix); }
  const weight = (a: ApiInfo) => a.sinks.length * 2 + calls.filter(c => c.caller === a.key || c.callee === a.key).length + a.fields.length;
  const ranked = alone.sort((a, b) => weight(b) - weight(a) || a.key.localeCompare(b.key));
  const shown = showAll ? ranked : ranked.slice(0, MAX_APIS);
  const shownKeys = new Set(shown.map(a => a.key));
  const shownCalls = calls.filter(c => shownKeys.has(c.caller) && shownKeys.has(c.callee) && c.caller !== c.callee);

  // An API called by another sits one column right of its caller, as many columns as the calls go. A cycle stops
  // growing once the depth passes the number of APIs.
  const depth = new Map(shown.map(a => [a.key, 0]));
  for (let i = 0; i < shown.length; i++) {
    let moved = false;
    for (const c of shownCalls) {
      const next = Math.min(shown.length - 1, depth.get(c.caller)! + 1);
      if (next > depth.get(c.callee)!) { depth.set(c.callee, next); moved = true; }
    }
    if (!moved) break;
  }
  const apiCols = Math.max(0, ...depth.values()) + 1;
  const destCol = 1 + apiCols;

  const nodes: FlowNode[] = [];
  const add = (id: string, col: number, data: { kind: Kind; title: string; label?: Text; notes?: Text[]; places?: string[]; method?: string; service?: string; sub?: string; count?: number }) =>
    nodes.push({ id, type: 'flow', position: { x: col * COL, y: 0 }, width: NODE_W, height: NODE_H, data: { ...data, dim: false, picked: false } });
  add('clients', 0, { kind: 'clients', title: 'Clients' });

  const lines = new Map<string, { source: string; target: string; back: boolean; evidence: Set<Evidence> }>();
  const line = (source: string, target: string, evidence: Iterable<Evidence>, back = false) => {
    const id = `${source}>${target}`;
    const known = lines.get(id) ?? { source, target, back, evidence: new Set<Evidence>() };
    for (const e of evidence) known.evidence.add(e);
    lines.set(id, known);
  };
  // From Clients: a request carries the value in; an API that only returns it gets the arrow back at Clients. An API
  // another API calls is reached through that call, and from Clients too only when a gateway route reaches it.
  const callees = new Set(calls.map(c => c.callee));
  const fromClients = (id: string, members: ApiInfo[]) => {
    // A field with no direction (a value the logs found) draws no arrow: it is not known to come in or go out.
    const fields = members.flatMap(a => a.fields).filter(f => f.direction);
    if (fields.length && (!callees.has(id) || members.some(a => a.routed)))
      line('clients', id, members.flatMap(a => a.evidence), !fields.some(f => f.direction === 'request'));
  };

  // Each place once, whichever APIs and code lines reach it: a guess only while nothing confirms it.
  const ends = new Map<string, Place & { places: string[] }>();
  for (const api of shown) {
    add(api.key, 1 + depth.get(api.key)!, { kind: 'api', title: api.path, method: api.method, service: api.service, sub: fieldsLine([api]) });
    fromClients(api.key, [api]);
    for (const sink of api.sinks) {
      const place = placeOfSink(sink, api);
      const end = ends.get(place.id) ?? { ...place, notes: [], raw: [], places: [] };
      ends.set(place.id, end);
      end.guessed &&= place.guessed;
      for (const note of place.notes) if (!end.notes.some(n => n.text === note.text)) end.notes.push(note);
      for (const raw of place.raw) if (!end.raw.includes(raw)) end.raw.push(raw);
      if (place.at && !end.places.includes(place.at)) end.places.push(place.at);
      line(api.key, place.id, sink.evidence);
    }
  }
  for (const end of ends.values()) {
    // Lookup before store; an outside call with no method known says what it is.
    const notes = [...end.notes].sort((a, b) => Number(a === STORE) - Number(b === STORE));
    if (end.kind === 'external' && !end.label && !end.raw.length) notes.push({ text: 'Outside call' });
    if (end.guessed) notes.push({ text: 'Guessed' });
    add(end.id, destCol, { kind: end.kind, title: end.title, label: end.label ?? undefined, notes,
      sub: end.raw.length ? fewOf(end.raw) : undefined, places: end.places });
  }
  for (const c of shownCalls) line(c.caller, c.callee, c.evidence, c.back);
  if (!showAll && ranked.length > MAX_APIS) {
    add('more', 1, { kind: 'more', title: 'More APIs', count: ranked.length - MAX_APIS });
    line('clients', 'more', []);
  }
  const groups = new Map<string, string[]>();
  for (const [prefix, members] of [...byPrefix].sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]))) {
    const id = `group:${prefix}`;
    groups.set(id, members.map(a => a.key));
    const services = [...new Set(members.map(a => a.service))];
    add(id, 1, { kind: 'group', title: prefix, service: services.length === 1 ? services[0] : undefined, sub: fieldsLine(members), count: members.length });
    fromClients(id, members);
  }

  // Rows: Clients on top, APIs by rank then the groups, then each later column in the order of what feeds it, to
  // keep lines short.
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

  const edges: Edge[] = [...lines.entries()].map(([id, l]) => {
    const tone = l.evidence.size ? `var(--sade-flow-${strongest(l.evidence)})` : 'var(--color-line)';
    const arrow = { type: MarkerType.ArrowClosed, width: 14, height: 14, color: tone };
    return { id, source: l.source, target: l.target, ...(l.back ? { markerStart: arrow } : { markerEnd: arrow }),
      // Dashed: seen only in logs, or a guess no evidence confirms.
      style: { stroke: tone, strokeWidth: 1.4, ...(!l.evidence.size || strongest(l.evidence) === 'log' ? { strokeDasharray: '4 3' } : {}) } };
  });
  return { nodes, edges, groups };
}

const ICON: Record<Exclude<Kind, 'api' | 'more' | 'group'>, IconName> = { clients: 'user', table: 'database', external: 'globe', log: 'flag' };

// A group's box holds how many APIs it has, stacked to read as several.
function FlowNodeView({ data }: NodeProps<FlowNode>) {
  const t = useT();
  const title = data.label ? t(data.label.text, data.label.vars) : data.title;
  const sub = [...(data.notes ?? []).map(n => t(n.text, n.vars)), data.sub].filter(Boolean).join(', ');
  return (
    <div className={cn('flex flex-col items-center text-center transition-opacity', data.dim && 'opacity-25')} style={{ width: NODE_W }}>
      <div className={cn('relative flex h-10 min-w-10 items-center justify-center rounded-lg border bg-card px-2', data.kind === 'more' && 'border-dashed',
        data.kind === 'group' && 'shadow-[3px_3px_0_-1px_var(--color-card),3px_3px_0_0_var(--color-line)]', data.picked && 'ring-2 ring-primary')}>
        <Handle type="target" position={Position.Left} className="!opacity-0" />
        {data.kind === 'api' ? <Method method={data.method ?? ''} />
          : data.kind === 'more' ? <span className="text-[13px] font-semibold">+{data.count}</span>
            : data.kind === 'group' ? <span className="text-[13px] font-semibold tabular-nums">{data.count}</span>
              : <Icon name={ICON[data.kind]} className="size-[18px] text-muted-foreground" />}
        <Handle type="source" position={Position.Right} className="!opacity-0" />
      </div>
      {data.service && <span className="mt-1 max-w-full truncate text-[11.5px] leading-tight text-muted-foreground" title={data.service}>{data.service}</span>}
      <span className={cn(data.service ? 'mt-0.5' : 'mt-1.5', 'max-w-full truncate text-[12.5px] text-foreground', data.kind !== 'clients' && data.kind !== 'more' && 'font-mono')} title={[title, ...(data.places ?? [])].join('\n')}>{title}</span>
      {sub && data.kind !== 'more' && <span className="max-w-full truncate font-mono text-[11.5px] text-muted-foreground" title={[sub, ...(data.places ?? [])].join('\n')}>{sub}</span>}
    </div>
  );
}
const NODE_TYPES = { flow: FlowNodeView };

// A tag grows with its words: parts move to a second line whole, and a long name breaks anywhere.
export function Tag({ icon, children, className }: { icon?: IconName; children: ReactNode; className?: string }) {
  return (
    <span className={cn('inline-flex min-h-6 max-w-full flex-wrap items-center gap-x-1 rounded-xl border border-line bg-sunk px-2 py-0.5 text-[12px] leading-tight text-muted-foreground', className)}>
      {icon && <Icon name={icon} className="size-3.5 flex-none" />}{children}
    </span>
  );
}

// A field and where it sits in the request or response. No name: the logs found the type in a value, not a field.
export function FieldTag({ name, direction, part, icon = false }: { name: string; direction: 'request' | 'response' | null; part: string | null; icon?: boolean }) {
  const t = useT();
  if (!name) return <Tag>{t('Field unknown')}</Tag>;
  return (
    <Tag icon={icon ? (direction === 'request' ? 'enter' : 'back') : undefined}>
      <span className="min-w-0 font-mono text-foreground [overflow-wrap:anywhere]">{name}</span>
      <span className="whitespace-nowrap">{placeOf(direction, part)}</span>
    </Tag>
  );
}

const DESTINATION_ICON: Record<Destination['kind'], IconName> = { table: 'database', external: 'globe', log: 'flag', call: 'graph', reply: 'back' };

// One place the value goes; the code line and the raw call names show on hover. A guess is dashed and says so; a
// place only a part of the value reaches says that, so it does not read as the whole value.
export function DestinationTag({ to }: { to: Destination }) {
  const t = useT();
  return (
    <span className="max-w-full" title={[to.at, to.calls.join(', ')].filter(Boolean).join('\n') || undefined}>
      <Tag icon={DESTINATION_ICON[to.kind]} className={to.guessed ? 'border-dashed' : undefined}>
        <span className="min-w-0 text-foreground [overflow-wrap:anywhere]">{to.label ? sinkText(t, to.label) : to.name}</span>
        {to.operations.map(op => <span key={op} className="whitespace-nowrap font-medium">{op}</span>)}
        {to.guessed && <span className="whitespace-nowrap">Guessed</span>}
        {to.fragment && <span className="whitespace-nowrap text-amber">{t('Part of the value')}</span>}
      </Tag>
    </span>
  );
}

// A place lists the APIs that reach it, each with its fields and code lines there.
function Detail({ id, node, apis, groups, runId, onClose }: { id: string; node: FlowNodeData | undefined; apis: Map<string, ApiInfo>; groups: Map<string, string[]>; runId: string; onClose: () => void }) {
  const t = useT();
  const api = apis.get(id);
  const members = groups.get(id)?.map(key => apis.get(key)!);
  const users = [...apis.values()].map(a => ({ a, here: a.sinks.filter(s => placeOfSink(s, a).id === id) })).filter(u => u.here.length);
  const name = node?.label ? t(node.label.text, node.label.vars) : node?.title ?? id;
  const head = api
    ? <span className="flex min-w-0 items-baseline gap-1.5"><Method method={api.method} /><span className="truncate font-mono" title={api.path}>{api.path}</span></span>
    : <span className="flex min-w-0 items-baseline gap-1.5"><span className="truncate font-mono" title={name}>{name}</span>{members && <span className="text-muted-foreground tabular-nums">{members.length}</span>}</span>;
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
            {api.fields.map((f, i) => <FieldTag key={i} name={f.name} direction={f.direction} part={f.part} />)}
          </div>
          {destinationsOf(api).length > 0 && (
            <div className="flex flex-wrap gap-1">
              {destinationsOf(api).map(d => <DestinationTag key={`${d.kind}:${d.name}`} to={d} />)}
            </div>
          )}
          {fileLine(api.file, api.line) && <div className="font-mono text-[12px] text-muted-foreground">{fileLine(api.file, api.line)}</div>}
          {api.apiRef && <Button asChild variant="outline" size="sm" className="mt-2 w-full"><Link to={`/apis/${api.apiRef}?run_id=${encodeURIComponent(runId)}`}>Open API details</Link></Button>}
        </div>
      ) : members ? (
        <ul className="m-0 list-none divide-y divide-line p-0">
          {members.map(a => (
            <li key={a.key} className="space-y-1 py-2 first:pt-0">
              <span className="flex flex-wrap items-baseline gap-1.5">
                <Method method={a.method} />
                {a.apiRef
                  ? <Link className="font-mono [overflow-wrap:anywhere] hover:underline" to={`/apis/${a.apiRef}?run_id=${encodeURIComponent(runId)}`}>{a.path}</Link>
                  : <span className="font-mono [overflow-wrap:anywhere]">{a.path}</span>}
              </span>
              <span className="flex flex-wrap gap-1">
                {a.fields.map((f, i) => <FieldTag key={i} name={f.name} direction={f.direction} part={f.part} />)}
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <ul className="m-0 list-none space-y-1.5 p-0">
          {users.map(({ a, here }) => (
            <li key={a.key} className="flex flex-wrap items-baseline gap-1.5">
              <Method method={a.method} /><span className="font-mono">{a.path}</span>
              {[...new Set(here.map(s => s.field).filter(Boolean))].map(field => <Tag key={field}><span className="font-mono">{field}</span></Tag>)}
              {[...new Set(here.map(s => fileLine(s.file, s.line)).filter(Boolean))].map(at => <span key={at} className="font-mono text-[12px] text-muted-foreground">{at}</span>)}
              {here.every(s => !s.evidence.length) && <span className="text-[12px] text-muted-foreground">{t('Guessed')}</span>}
            </li>
          ))}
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
  // Bring the picked path into view once the detail has taken its room. A path too long to read whole keeps the
  // picked node in the middle instead.
  useEffect(() => {
    if (!lit || lit.size < 2 || !picked) return;
    const frame = requestAnimationFrame(() => requestAnimationFrame(() => {
      const el = box.current;
      const path = laid.nodes.filter(n => lit.has(n.id));
      const b = flow.getNodesBounds(path);
      if (!el || ((b.width + 60) * READABLE <= el.clientWidth && (b.height + 60) * READABLE <= el.clientHeight)) {
        void flow.fitView({ nodes: path.map(n => ({ id: n.id })), padding: 0.15, minZoom: READABLE, maxZoom: 1, duration: 250 });
        return;
      }
      const at = laid.nodes.find(n => n.id === picked);
      if (at) void flow.setCenter(at.position.x + NODE_W / 2, at.position.y + NODE_H / 2, { zoom: Math.max(flow.getZoom(), READABLE), duration: 250 });
    }));
    return () => cancelAnimationFrame(frame);
  }, [lit, picked, laid, flow]);
  const nodes = useMemo(() => laid.nodes.map(n => ({ ...n, data: { ...n.data, dim: !!lit && !lit.has(n.id), picked: n.id === picked } })), [laid, lit, picked]);
  const edges = useMemo(() => laid.edges.map(e => {
    const on = lit && lit.has(e.source) && lit.has(e.target);
    return { ...e, style: { ...e.style, opacity: lit && !on ? 0.12 : 1, strokeWidth: on ? 2 : 1.4 } };
  }), [laid, lit]);
  const detail = picked && picked !== 'clients' && picked !== 'more' ? picked : null;
  return (
    <div className="flex h-full min-h-0">
      <div ref={box} className="relative min-w-0 flex-1" data-api-flow={type.label}>
        <ReactFlow nodes={nodes} edges={edges} nodeTypes={NODE_TYPES} nodesDraggable={false} nodesConnectable={false} proOptions={{ hideAttribution: true }}
          onNodeClick={(_, n) => { if (n.id === 'more') setShowAll(true); else setPicked(p => (p === n.id ? null : n.id)); }}
          onPaneClick={() => setPicked(null)} minZoom={0.2} maxZoom={2}>
          <Background variant={BackgroundVariant.Dots} gap={20} size={1.4} color="var(--color-canvas-dot)" />
        </ReactFlow>
      </div>
      {detail && <Detail id={detail} node={laid.nodes.find(n => n.id === detail)?.data} apis={apis} groups={laid.groups} runId={runId} onClose={() => setPicked(null)} />}
    </div>
  );
}

export function ApiFlow({ type, runId }: { type: DataFlowType; runId: string }) {
  return <ReactFlowProvider><Canvas key={type.label} type={type} runId={runId} /></ReactFlowProvider>;
}
