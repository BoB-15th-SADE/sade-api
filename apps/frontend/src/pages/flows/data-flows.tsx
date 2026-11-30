// Sensitive data on the Flows screen. Pick one data type: a table lists where it goes, one line per field or target
// (Request, Response, Between services, Stored, Shared, Logged) with the APIs under it. The service map can show
// the same type lit, or one API of it.
import { Fragment, useEffect, useMemo, useState } from 'react';
import type { DataFlowRow, DataFlowType } from '../../api/types';
import { Icon } from '../../components/Icon';
import { Method } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { cn } from '@/lib/utils';

export const DATA_TYPE_NAME: Record<string, string> = {
  name: 'Name', email: 'Email', phone: 'Phone number', address: 'Address', rrn: 'Resident registration number',
  foreign_id: 'Foreign registration number', ci: 'CI', di: 'DI', driver_license: "Driver's license number",
  passport: 'Passport number', birth_date: 'Date of birth', account_number: 'Account number', card_number: 'Card number',
  password: 'Password', access_token: 'Access token', refresh_token: 'Refresh token', api_key: 'API key',
  session_cookie: 'Session cookie', secret: 'Secret',
};

type Kind = DataFlowRow['kind'];
// Section names stay in English on the Korean screen too (product decision, 11-30).
const KIND_NAME: Record<Kind, string> = {
  collect: 'Request', respond: 'Response', transfer: 'Between services', store: 'Stored', external: 'Shared', log: 'Logged',
};
const KINDS = Object.keys(KIND_NAME) as Kind[];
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
            {t(dataTypeName(type.label))} <span className="text-muted-foreground">{groupsOf(type).length}</span>
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

// One line of the table: a field (Request, Response) or a target (the others), with every API row under it.
interface Group { key: string; kind: Kind; what: string; rows: { row: DataFlowRow; index: number }[] }

function groupsOf(type: DataFlowType): Group[] {
  const byKey = new Map<string, Group>();
  type.rows.forEach((row, index) => {
    const what = (row.kind === 'collect' || row.kind === 'respond' ? row.field : row.target) ?? row.field ?? row.service;
    const key = `${row.kind}|${what}`;
    const g = byKey.get(key) ?? { key, kind: row.kind, what, rows: [] };
    g.rows.push({ row, index });
    byKey.set(key, g);
  });
  return [...byKey.values()].sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || b.rows.length - a.rows.length || a.what.localeCompare(b.what));
}

const unique = <T,>(xs: T[]) => [...new Set(xs)];

function Touches({ rows }: { rows: DataFlowRow[] }) {
  const tables = unique(rows.flatMap(r => r.tables.map(t => t.name)));
  const outside = unique(rows.flatMap(r => r.outside));
  if (!tables.length && !outside.length) return null;
  return (
    <span className="text-[12.5px] text-muted-foreground">
      {tables.length > 0 && <>DB {tables.slice(0, 4).join(', ')}{tables.length > 4 ? ` +${tables.length - 4}` : ''}</>}
      {tables.length > 0 && outside.length > 0 && ', '}
      {outside.length > 0 && <>→ {outside.slice(0, 2).join(', ')}{outside.length > 2 ? ` +${outside.length - 2}` : ''}</>}
    </span>
  );
}

function Evidence({ rows }: { rows: DataFlowRow[] }) {
  return (
    <span className="flex gap-1">
      {unique(rows.flatMap(r => r.evidence)).map(e => (
        <span key={e} className="rounded-sm border border-line px-1 text-[12px] text-muted-foreground">{e === 'code' ? 'Code' : e === 'spec' ? 'Spec' : 'Log'}</span>
      ))}
    </span>
  );
}

export function DataTable({ type, picked, onPick, onMap }: {
  type: DataFlowType;
  picked: number | null;
  onPick: (index: number | null) => void;
  onMap: (index: number | null) => void;
}) {
  const t = useT();
  const groups = useMemo(() => groupsOf(type), [type]);
  const [kind, setKind] = useState<Kind | 'all'>('all');
  const [page, setPage] = useState(0);
  const [open, setOpen] = useState<Set<string>>(new Set());
  const shown = kind === 'all' ? groups : groups.filter(g => g.kind === kind);
  const pages = Math.max(1, Math.ceil(shown.length / PAGE));
  const at = Math.min(page, pages - 1);
  const counts = KINDS.map(k => [k, groups.filter(g => g.kind === k).length] as const).filter(([, n]) => n > 0);
  // A row picked elsewhere (Red Agent) shows: its group opens on its page.
  useEffect(() => {
    if (picked === null) return;
    const at = groups.findIndex(g => g.rows.some(r => r.index === picked));
    if (at < 0) return;
    setKind('all');
    setPage(Math.floor(at / PAGE));
    setOpen(o => new Set(o).add(groups[at]!.key));
  }, [picked, groups]);
  const toggle = (key: string) => setOpen(o => { const n = new Set(o); if (n.has(key)) n.delete(key); else n.add(key); return n; });

  return (
    <div className="flex h-full flex-col overflow-hidden" data-data-table={type.label}>
      <div className="flex flex-wrap items-center gap-3 border-b border-line px-5 py-3 pr-56">
        <h2 className="m-0 flex items-center gap-2 text-[16px] font-semibold">
          {t(dataTypeName(type.label))}
        </h2>
        <div role="tablist" aria-label={t('Kind')} className="flex flex-wrap gap-1 text-[13px]">
          {([['all', groups.length] as const, ...counts]).map(([k, n]) => (
            <button key={k} role="tab" type="button" aria-selected={kind === k} onClick={() => { setKind(k); setPage(0); }}
              className={cn('rounded-md px-2 py-1', kind === k ? 'bg-sunk font-medium text-foreground' : 'text-muted-foreground hover:text-foreground')}>
              {k === 'all' ? 'All' : KIND_NAME[k]} <span className="text-muted-foreground">{n}</span>
            </button>
          ))}
        </div>
      </div>
      <div className="min-h-0 flex-1 overflow-auto">
        <table className="w-full border-collapse text-[13.5px]">
          <thead className="sticky top-0 z-[1] bg-card text-left text-[12.5px] text-muted-foreground">
            <tr className="border-b border-line">
              <th className="w-[9rem] px-5 py-2 font-medium">{t('Kind')}</th>
              <th className="px-2 py-2 font-medium">{t('Field or target')}</th>
              <th className="w-[6rem] px-2 py-2 font-medium">APIs</th>
              <th className="px-2 py-2 font-medium">{t('API touches')}</th>
              <th className="w-[8rem] px-2 py-2 font-medium">{t('Evidence')}</th>
            </tr>
          </thead>
          <tbody>
            {shown.slice(at * PAGE, at * PAGE + PAGE).map(g => {
              const isOpen = open.has(g.key);
              const rows = g.rows.map(r => r.row);
              return (
                <Fragment key={g.key}>
                  <tr className={cn('border-b border-line hover:bg-sunk', isOpen && 'bg-sunk')}>
                    <td className="px-5 py-2">{KIND_NAME[g.kind]}</td>
                    <td className="px-2 py-2">
                      <button type="button" aria-expanded={isOpen} onClick={() => toggle(g.key)} className="flex items-center gap-1.5 text-left font-mono [overflow-wrap:anywhere]">
                        <Icon name="chevron" className={cn('size-3.5 flex-none transition-transform', isOpen ? 'rotate-90' : '')} />{g.what}
                      </button>
                    </td>
                    <td className="px-2 py-2">{g.rows.length}</td>
                    <td className="px-2 py-2"><Touches rows={rows} /></td>
                    <td className="px-2 py-2"><Evidence rows={rows} /></td>
                  </tr>
                  {isOpen && g.rows.map(({ row, index }) => (
                    <tr key={index} className={cn('border-b border-line text-[13px]', picked === index && 'bg-danger-bg')}>
                      <td />
                      <td className="px-2 py-1.5" colSpan={2}>
                        <button type="button" aria-pressed={picked === index} onClick={() => onPick(picked === index ? null : index)} className="text-left">
                          <span className="text-muted-foreground">{row.service} </span>
                          {row.method && <Method method={row.method} />} <span className="font-mono [overflow-wrap:anywhere]">{row.path}</span>
                          {g.kind !== 'collect' && g.kind !== 'respond' && row.field && <span className="font-mono text-muted-foreground"> {row.field}</span>}
                        </button>
                      </td>
                      <td className="px-2 py-1.5"><Touches rows={[row]} /></td>
                      <td className="px-2 py-1.5">
                        <span className="flex items-center gap-2">
                          {row.file && <span className="font-mono text-[12px] text-muted-foreground">{row.file.split('/').pop()}{row.line ? `:${row.line}` : ''}</span>}
                          <button type="button" aria-label={t('Show on service map')} title={t('Show on service map')} className="text-muted-foreground hover:text-foreground" onClick={() => onMap(index)}>
                            <Icon name="graph" className="size-3.5" />
                          </button>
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
          <span className="text-muted-foreground">{at * PAGE + 1}-{Math.min(shown.length, at * PAGE + PAGE)} / {shown.length}</span>
          <button type="button" aria-label={t('Previous page')} disabled={at === 0} onClick={() => setPage(at - 1)} className="rounded-md border px-2 disabled:opacity-40">‹</button>
          <button type="button" aria-label={t('Next page')} disabled={at >= pages - 1} onClick={() => setPage(at + 1)} className="rounded-md border px-2 disabled:opacity-40">›</button>
        </div>
      )}
    </div>
  );
}

// What to light on the map: the picked row, or every row of the type. `stores`: services whose rows store the type,
// so their unresolved-database box lights too when the database itself is unknown.
export function dataLights(type: DataFlowType, picked: number | null) {
  const rows = picked === null ? type.rows : type.rows.filter((_, i) => i === picked);
  return {
    nodes: new Set(rows.flatMap(r => r.node_ids)),
    edges: new Set(rows.flatMap(r => r.edge_ids)),
    stores: new Set(rows.filter(r => r.kind === 'store').map(r => 'svc:' + r.service)),
  };
}
