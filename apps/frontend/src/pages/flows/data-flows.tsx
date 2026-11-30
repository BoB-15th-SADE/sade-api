// Sensitive data on the Flows screen: the data type picker, and the Table of one type. A line is one field in one
// direction, with the APIs that carry it and where it goes: the tables and outside calls code takes it to, and the
// tables those APIs touch.
import { Fragment, useMemo, useState, type ReactNode } from 'react';
import type { DataFlowTable, DataFlowType } from '../../api/types';
import { Icon, type IconName } from '../../components/Icon';
import { Method } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { cn } from '@/lib/utils';
import { fileLine, placeOf, TableTag, tablesOf } from './api-flow';

export const DATA_TYPE_NAME: Record<string, string> = {
  name: 'Name', email: 'Email', phone: 'Phone number', address: 'Address', rrn: 'Resident registration number',
  foreign_id: 'Foreign registration number', ci: 'CI', di: 'DI', driver_license: "Driver's license number",
  passport: 'Passport number', birth_date: 'Date of birth', account_number: 'Account number', card_number: 'Card number',
  password: 'Password', access_token: 'Access token', refresh_token: 'Refresh token', api_key: 'API key',
  session_cookie: 'Session cookie', secret: 'Secret',
};
const PAGE = 20;

export const dataTypeName = (label: string) => DATA_TYPE_NAME[label] ?? label;

export function DataPicker({ types, value, disabled, onChange }: {
  types: DataFlowType[] | undefined;
  value: string | null;
  disabled?: boolean;
  onChange: (label: string | null) => void;
}) {
  const t = useT();
  return (
    <Select value={value ?? 'off'} disabled={disabled || !types} onValueChange={v => onChange(v === 'off' ? null : v)}>
      <SelectTrigger size="sm" aria-label={t('Sensitive data flow')} className={cn('min-w-[11rem] text-[14px]', value && 'border-danger text-danger')}>
        <Icon name="shield" />
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        <SelectItem value="off">{t('Sensitive data: off')}</SelectItem>
        {(types ?? []).map(type => (
          <SelectItem key={type.label} value={type.label}>
            {t(dataTypeName(type.label))} <span className="text-muted-foreground">{linesOf(type).length}</span>
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

// The types on the left of the whole map, most lines first. Picking the open one again goes back to the map.
export function DataRail({ types, failed, value, onChange }: {
  types: DataFlowType[] | undefined;
  failed: boolean;
  value: string | null;
  onChange: (label: string | null) => void;
}) {
  const t = useT();
  const list = useMemo(() => (types ?? []).map(type => ({ type, count: linesOf(type).length }))
    .sort((a, b) => b.count - a.count || dataTypeName(a.type.label).localeCompare(dataTypeName(b.type.label))), [types]);
  return (
    <nav aria-label={t('Sensitive data')} className="flex w-52 flex-none flex-col border-r border-line bg-card">
      <h2 className="m-0 flex h-[49px] flex-none items-center gap-2 border-b border-line px-4 text-[14px] font-semibold text-foreground">
        <Icon name="shield" className="size-4 text-muted-foreground" />{t('Sensitive data')}
      </h2>
      <div className="flex min-h-0 flex-1 flex-col gap-0.5 overflow-y-auto p-2">
      {failed ? <span className="px-2.5 text-[13px] text-muted-foreground">{t('Could not load')}</span>
        : !types ? <span className="px-2.5 text-[13px] text-muted-foreground">{t('Loading…')}</span>
          : !list.length ? <span className="px-2.5 text-[13px] text-muted-foreground">{t('No sensitive data detected')}</span>
            : list.map(({ type, count }) => (
              <button key={type.label} type="button" aria-pressed={value === type.label} onClick={() => onChange(value === type.label ? null : type.label)}
                className={cn('flex h-8 flex-none items-center justify-between gap-2 rounded-md px-2.5 text-left text-[13.5px] hover:bg-hover',
                  value === type.label ? 'bg-sel font-medium text-foreground' : 'text-muted-foreground')}>
                <span className="truncate">{t(dataTypeName(type.label))}</span>
                <span className="tabular-nums">{count}</span>
              </button>
            ))}
      </div>
    </nav>
  );
}

interface Api { method: string; path: string; part: string | null; file: string | null; line: number | null }
interface Goes { icon: IconName; text: string; note?: string }
interface Stored { target: string; file: string | null; line: number | null }
// One line: a field in one direction, every API carrying it, and where it goes: tables code stores it in, outside
// calls and logs, and the tables those APIs touch.
interface Line { key: string; field: string; direction: 'request' | 'response'; apis: Api[]; goes: Goes[]; stored: Stored[]; tables: DataFlowTable[] }

const SHOWN_TAGS = 6;
const apiKey = (method: string | null, path: string | null) => `${method ?? ''} ${(path ?? '').replace(/\{[^}]*\}/g, '{}')}`;
const last = (field: string | null) => (field ?? '').split('.').pop()!.replace('[]', '');

function linesOf(type: DataFlowType): Line[] {
  const lines = new Map<string, Line>();
  for (const row of type.rows) {
    if (row.kind !== 'collect' && row.kind !== 'respond') continue;
    const direction = row.kind === 'collect' ? 'request' : 'response';
    const key = `${direction}|${row.field}`;
    const line = lines.get(key) ?? { key, field: row.field ?? '', direction, apis: [], goes: [], stored: [], tables: [] };
    line.apis.push({ method: row.method ?? '', path: row.path ?? '', part: row.part, file: row.file, line: row.line });
    for (const t of row.tables) {
      const known = line.tables.find(x => x.name === t.name);
      if (known) known.operations = [...new Set([...known.operations, ...t.operations])];
      else line.tables.push({ ...t, operations: [...t.operations] });
    }
    lines.set(key, line);
  }
  // Where code takes the value: rows of the same API whose traced field is this field.
  for (const row of type.rows) {
    const goes: Goes | null = row.kind === 'external' ? { icon: 'globe', text: row.target ?? '', note: fileLine(row.file, row.line) ?? undefined }
      : row.kind === 'log' ? { icon: 'flag', text: fileLine(row.file, row.line) ?? row.target ?? '' }
        : row.kind === 'transfer' && row.direction === 'request' ? { icon: 'graph', text: row.target ?? '' } : null;
    if (!goes && row.kind !== 'store') continue;
    const at = apiKey(row.method, row.path);
    for (const line of lines.values()) {
      if (line.direction !== 'request' || !line.apis.some(a => apiKey(a.method, a.path) === at)) continue;
      if (row.field && last(row.field) !== last(line.field)) continue;
      if (goes && !line.goes.some(g => g.text === goes.text)) line.goes.push(goes);
      if (!goes) for (const target of (row.target ?? '').split(',').map(x => x.trim()).filter(Boolean)) line.stored.push({ target, file: row.file, line: row.line });
    }
  }
  return [...lines.values()].sort((a, b) => (a.direction === b.direction ? 0 : a.direction === 'request' ? -1 : 1)
    || b.goes.length + b.stored.length - a.goes.length - a.stored.length || b.apis.length - a.apis.length || a.field.localeCompare(b.field));
}

function Tag({ icon, children }: { icon?: IconName; children: ReactNode }) {
  return (
    <span className="inline-flex h-6 items-center gap-1 rounded-full border border-line bg-sunk px-2 text-[12px] text-muted-foreground">
      {icon && <Icon name={icon} className="size-3.5" />}{children}
    </span>
  );
}

// Where a line goes: tables code stores it in first, then outside calls and logs, then the other tables the APIs touch.
function GoesTo({ line }: { line: Line }) {
  const [all, setAll] = useState(false);
  const tables = tablesOf(line.tables, line.stored);
  const tags = [
    ...tables.filter(x => x.at !== null).map(x => <TableTag key={'t:' + x.table.name} table={x.table} at={x.at} />),
    ...line.goes.map(g => <span key={'g:' + g.text} title={g.note}><Tag icon={g.icon}><span className="text-foreground">{g.text}</span></Tag></span>),
    ...tables.filter(x => x.at === null).map(x => <TableTag key={'t:' + x.table.name} table={x.table} />),
  ];
  const hidden = all ? 0 : Math.max(0, tags.length - SHOWN_TAGS);
  return (
    <span className="flex flex-wrap gap-1">
      {hidden ? tags.slice(0, SHOWN_TAGS) : tags}
      {hidden > 0 && <button type="button" onClick={() => setAll(true)} className="h-6 rounded-full border border-line px-2 text-[12px] text-muted-foreground hover:text-foreground">+{hidden}</button>}
    </span>
  );
}

export function DataTable({ type }: { type: DataFlowType }) {
  const t = useT();
  const lines = useMemo(() => linesOf(type), [type]);
  const [page, setPage] = useState(0);
  const [open, setOpen] = useState<Set<string>>(new Set());
  const pages = Math.max(1, Math.ceil(lines.length / PAGE));
  const at = Math.min(page, pages - 1);
  const toggle = (key: string) => setOpen(o => { const n = new Set(o); if (n.has(key)) n.delete(key); else n.add(key); return n; });

  return (
    <div className="flex h-full flex-col overflow-hidden" data-data-table={type.label}>
      <div className="min-h-0 flex-1 overflow-auto">
        <table className="w-full border-collapse text-[13.5px]">
          <thead className="sticky top-0 z-[1] bg-card text-left text-[12.5px] text-muted-foreground">
            <tr className="border-b border-line">
              <th className="w-[22%] px-5 py-2 font-medium">Field</th>
              <th className="w-[38%] px-2 py-2 font-medium">API</th>
              <th className="px-2 py-2 font-medium">Goes to</th>
            </tr>
          </thead>
          <tbody>
            {lines.slice(at * PAGE, at * PAGE + PAGE).map(line => {
              const first = line.apis[0]!;
              const isOpen = open.has(line.key);
              return (
                <Fragment key={line.key}>
                  <tr className="border-b border-line align-top">
                    <td className="px-5 py-2.5">
                      <button type="button" aria-expanded={isOpen} disabled={line.apis.length < 2} onClick={() => toggle(line.key)}
                        className="flex items-center gap-1 text-left font-mono [overflow-wrap:anywhere] disabled:cursor-default">
                        {line.apis.length > 1 && <Icon name="chevron" className={cn('size-3.5 flex-none transition-transform', isOpen && 'rotate-90')} />}
                        {line.field}
                      </button>
                    </td>
                    <td className="px-2 py-2.5">
                      <span className="flex flex-wrap items-center gap-x-1.5 gap-y-1">
                        <Method method={first.method} /><span className="font-mono [overflow-wrap:anywhere]">{first.path}</span>
                        {line.apis.length > 1 && <Tag>+{line.apis.length - 1}</Tag>}
                      </span>
                      <span className="mt-1 flex"><Tag icon={line.direction === 'request' ? 'enter' : 'back'}>{placeOf(line.direction, first.part)}</Tag></span>
                    </td>
                    <td className="px-2 py-2.5"><GoesTo line={line} /></td>
                  </tr>
                  {isOpen && line.apis.map((a, i) => (
                    <tr key={i} className="border-b border-line bg-sunk/40 text-[13px]">
                      <td />
                      <td className="px-2 py-1.5" colSpan={2}>
                        <span className="flex flex-wrap items-center gap-x-1.5">
                          <Method method={a.method} /><span className="font-mono [overflow-wrap:anywhere]">{a.path}</span>
                          {fileLine(a.file, a.line) && <span className="font-mono text-[12px] text-muted-foreground">{fileLine(a.file, a.line)}</span>}
                        </span>
                      </td>
                    </tr>
                  ))}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
      {pages > 1 && (
        <div className="flex items-center justify-end gap-2 border-t border-line px-5 py-2 text-[13px]">
          <span className="text-muted-foreground">{at * PAGE + 1}-{Math.min(lines.length, at * PAGE + PAGE)} / {lines.length}</span>
          <button type="button" aria-label={t('Previous page')} disabled={at === 0} onClick={() => setPage(at - 1)} className="rounded-md border px-2 disabled:opacity-40">‹</button>
          <button type="button" aria-label={t('Next page')} disabled={at >= pages - 1} onClick={() => setPage(at + 1)} className="rounded-md border px-2 disabled:opacity-40">›</button>
        </div>
      )}
    </div>
  );
}

// What to light on the service map for the chosen type. `stores`: services whose rows store the type, so their
// unresolved-database box lights too when the database itself is unknown.
export function dataLights(type: DataFlowType, picked: number | null) {
  const rows = picked === null ? type.rows : type.rows.filter((_, i) => i === picked);
  return {
    nodes: new Set(rows.flatMap(r => r.node_ids)),
    edges: new Set(rows.flatMap(r => r.edge_ids)),
    stores: new Set(rows.filter(r => r.kind === 'store').map(r => 'svc:' + r.service)),
  };
}
