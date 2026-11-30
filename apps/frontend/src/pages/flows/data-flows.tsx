// Sensitive data on the Flows screen. Pick one data type: a tree shows where it goes (data type, then Request,
// Response, Between services, Stored, Shared, Logged, then the APIs, tables and hosts), and the panel lists every
// place with its field and code location. The service map can still show the same type lit.
import { useEffect, useMemo, useRef, useState } from 'react';
import type { DataFlowRow, DataFlowType } from '../../api/types';
import type { DrawnLine } from '../../flow/lines';
import { Icon } from '../../components/Icon';
import { Hint, Method } from '../../components/values';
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
const CATEGORY_NAME = { personal: 'Personal data', financial: 'Financial data', credential: 'Credentials' } as const;
export const SENSITIVITY_COLOR = { critical: '#e5675b', high: '#e9a23b' } as const;
export type Sensitivity = keyof typeof SENSITIVITY_COLOR;

type Kind = DataFlowRow['kind'];
// Section names stay in English on the Korean screen too (product decision, 11-30); only the hints are translated.
const KINDS: { kind: Kind; title: string; hint: string; dot: string }[] = [
  { kind: 'collect', title: 'Request', hint: 'APIs whose request has a field of this type.', dot: '#e07a5f' },
  { kind: 'respond', title: 'Response', hint: 'APIs whose response has a field of this type.', dot: '#4f9ee8' },
  { kind: 'transfer', title: 'Between services', hint: 'Calls from one service to another that carry this type in the request or the response.', dot: '#9b8afb' },
  { kind: 'store', title: 'Stored', hint: 'Tables the code writes this field to. Inferred rows: the API writes the table while receiving this type, but the code does not trace the value there.', dot: '#2bb3a3' },
  { kind: 'external', title: 'Shared', hint: 'Calls to outside hosts that carry this type. Inferred rows: the outside call is made by an API that receives this type, but the code does not trace the value into the call.', dot: '#f2a93b' },
  { kind: 'log', title: 'Logged', hint: 'Log calls the code passes this field to.', dot: '#e5508f' },
];
const FIRST_ROWS = 5;
const MORE_ROWS = 20;
const TREE_LEAVES = 3;

export const dataTypeName = (label: string) => DATA_TYPE_NAME[label] ?? label;

// The one thing a row points at, as the tree's leaf: an API, a table, an outside host or a log line.
function leafOf(row: DataFlowRow): string {
  if (row.kind === 'store' || row.kind === 'external') return row.target ?? row.service;
  if (row.kind === 'log') return row.file ? `${row.file.split('/').pop()}${row.line ? `:${row.line}` : ''}` : row.service;
  if (row.kind === 'transfer') return `${row.service} ${row.direction === 'response' ? '←' : '→'} ${row.target ?? ''}`;
  return [row.service, row.method, row.path].filter(Boolean).join(' ');
}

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
            {t(dataTypeName(type.label))} <span className="text-muted-foreground">{type.rows.length}</span>
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

function Place({ row }: { row: DataFlowRow }) {
  const t = useT();
  const api = row.method && row.path
    ? <span className="inline-flex items-baseline gap-1.5"><Method method={row.method} /><span className="font-mono [overflow-wrap:anywhere]">{row.path}</span></span>
    : null;
  const arrow = row.direction === 'response' ? '←' : '→';
  return (
    <>
      <span className="text-muted-foreground">{row.service}</span>
      <span className="block">{api}</span>
      {(row.field || row.target) && (
        <span className="mt-0.5 block text-[13px]">
          {row.field && <span className="font-mono">{row.field}</span>}
          {row.target && <span className="[overflow-wrap:anywhere]">{row.field ? ' ' : ''}{arrow} <span className="font-mono">{row.target}</span></span>}
          {!row.certain && <Hint hint={t('The code does not trace the value to this place.')}><span className="ml-1.5 rounded-sm border border-line px-1 text-[12px] text-muted-foreground">{t('Inferred')}</span></Hint>}
        </span>
      )}
      {row.file && <span className="mt-0.5 block font-mono text-[12.5px] text-muted-foreground [overflow-wrap:anywhere]">{row.file.split('/').pop()}{row.line ? `:${row.line}` : ''}</span>}
    </>
  );
}

function TypeTitle({ type }: { type: DataFlowType }) {
  const t = useT();
  return (
    <div>
      <h2 className="m-0 text-[16px] font-semibold">{t(dataTypeName(type.label))}</h2>
      {(type.category || type.sensitivity) && (
        <p className="m-0 mt-0.5 flex items-center gap-1.5 text-[13px] text-muted-foreground">
          {type.sensitivity && <span className="size-2 rounded-full" style={{ background: SENSITIVITY_COLOR[type.sensitivity] }} />}
          {type.category && t(CATEGORY_NAME[type.category])}
          {type.sensitivity && <span>{type.sensitivity === 'critical' ? 'Critical' : 'High'}</span>}
        </p>
      )}
    </div>
  );
}

// `reveal`: a section the tree asked for ("3 more"), opened whole and scrolled to. `n` changes on every ask.
export function DataFlowPanel({ type, picked, onPick, onClose, reveal }: {
  type: DataFlowType;
  picked: number | null;
  onPick: (index: number | null) => void;
  onClose: () => void;
  reveal?: { kind: Kind; n: number } | null;
}) {
  const t = useT();
  const [shown, setShown] = useState<Partial<Record<Kind, number>>>({});
  const sections = useRef<Partial<Record<Kind, HTMLElement | null>>>({});
  useEffect(() => {
    if (!reveal) return;
    setShown(s => ({ ...s, [reveal.kind]: Number.MAX_SAFE_INTEGER }));
    sections.current[reveal.kind]?.scrollIntoView?.({ block: 'start' });
  }, [reveal]);
  return (
    <div className="px-5 py-4" data-data-flow={type.label}>
      <div className="mb-3 flex items-start justify-between gap-2">
        <TypeTitle type={type} />
        <button type="button" aria-label={t('Close')} className="text-muted-foreground hover:text-foreground" onClick={onClose}><Icon name="close" /></button>
      </div>
      {KINDS.map(({ kind, title, hint, dot }) => {
        const rows = type.rows.map((row, index) => ({ row, index })).filter(({ row }) => row.kind === kind);
        if (!rows.length) return null;
        // A picked row stays in view even when it is past the first rows.
        const pickedAt = rows.findIndex(r => r.index === picked);
        const limit = Math.max(shown[kind] ?? FIRST_ROWS, pickedAt + 1);
        const rest = rows.length - limit;
        return (
          <section key={kind} ref={el => { sections.current[kind] = el; }} className="mb-4 scroll-mt-14" aria-label={title}>
            <Hint hint={t(hint)}>
              <h3 className="m-0 mb-1.5 flex items-center gap-1.5 text-[13.5px] font-semibold">
                <span className="size-2 rounded-full" style={{ background: dot }} />{title} <span className="font-normal text-muted-foreground">{rows.length}</span>
              </h3>
            </Hint>
            <ul className="m-0 list-none divide-y divide-line rounded-md border border-line p-0">
              {rows.slice(0, limit).map(({ row, index }) => (
                <li key={index}>
                  <button type="button" aria-pressed={picked === index} onClick={() => onPick(picked === index ? null : index)}
                    className={cn('block w-full px-3 py-2 text-left text-[13.5px] hover:bg-sunk', picked === index && 'bg-danger-bg')}>
                    <Place row={row} />
                  </button>
                </li>
              ))}
            </ul>
            {rest > 0 && (
              <button type="button" className="mt-1.5 text-[13px] text-primary-text hover:underline"
                onClick={() => setShown(s => ({ ...s, [kind]: limit + MORE_ROWS }))}>
                {t('Show {n} more', { n: Math.min(rest, MORE_ROWS) })} <span className="text-muted-foreground">({t('{n} left', { n: rest })})</span>
              </button>
            )}
          </section>
        );
      })}
    </div>
  );
}

// The data type's tree, drawn like a mind map: the type on the left, its places in the middle, up to three leaves
// each on the right and "n more" for the rest. A leaf picks its first row; "n more" opens that section in the panel.
export function DataTree({ type, picked, onPick, onMore }: {
  type: DataFlowType;
  picked: number | null;
  onPick: (index: number | null) => void;
  onMore: (kind: Kind) => void;
}) {
  const t = useT();
  const branches = useMemo(() => KINDS.flatMap(k => {
    const leaves = new Map<string, number[]>();
    type.rows.forEach((row, index) => {
      if (row.kind !== k.kind) return;
      const key = leafOf(row);
      leaves.set(key, [...(leaves.get(key) ?? []), index]);
    });
    if (!leaves.size) return [];
    const all = [...leaves.entries()].map(([label, rows]) => ({ label, rows, inferred: rows.every(i => !type.rows[i]!.certain) }));
    return [{ ...k, shown: all.slice(0, TREE_LEAVES), more: all.length - TREE_LEAVES }];
  }), [type]);

  const ROW = 34;
  const GAP = 18;
  const slots = branches.map(b => b.shown.length + (b.more > 0 ? 1 : 0));
  const height = Math.max(240, slots.reduce((a, b) => a + b, 0) * ROW + (branches.length - 1) * GAP + 60);
  const X = { root: 40, branch: 300, leaf: 520 };
  let y = 30;
  const laid = branches.map((b, i) => {
    const ys = Array.from({ length: slots[i]! }, (_, j) => y + j * ROW + ROW / 2);
    y += slots[i]! * ROW + GAP;
    return { ...b, ys, mid: (ys[0]! + ys[ys.length - 1]!) / 2 };
  });
  const rootY = laid.length ? (laid[0]!.mid + laid[laid.length - 1]!.mid) / 2 : height / 2;
  const curve = (x1: number, y1: number, x2: number, y2: number) => `M${x1},${y1} C${(x1 + x2) / 2},${y1} ${(x1 + x2) / 2},${y2} ${x2},${y2}`;
  const pickedLeaf = picked === null ? null : leafOf(type.rows[picked]!);

  return (
    <div className="h-full overflow-auto" data-data-tree={type.label}>
      <svg role="group" aria-label={t('{name} flow', { name: t(dataTypeName(type.label)) })} width={920} height={height} className="block text-foreground">
        {laid.map(b => (
          <g key={b.kind}>
            <path d={curve(X.root + 8, rootY, X.branch, b.mid)} fill="none" stroke="var(--line-strong, #8a939b)" strokeOpacity={0.5} />
            {b.ys.map(ly => <path key={ly} d={curve(X.branch + 8, b.mid, X.leaf, ly)} fill="none" stroke="var(--line-strong, #8a939b)" strokeOpacity={0.5} />)}
          </g>
        ))}
        <circle cx={X.root} cy={rootY} r={7} fill="currentColor" />
        <text x={X.root + 16} y={rootY - 12} fontSize={15} fontWeight={600} fill="currentColor">{t(dataTypeName(type.label))}</text>
        {laid.map(b => (
          <g key={b.kind}>
            <circle cx={X.branch} cy={b.mid} r={7} fill={b.dot} />
            <text x={X.branch + 14} y={b.mid - 10} fontSize={14} fontWeight={600} fill="currentColor">{b.title}</text>
            {b.shown.map((leaf, j) => {
              const ly = b.ys[j]!;
              const on = pickedLeaf === leaf.label && type.rows[picked!]!.kind === b.kind;
              return (
                <g key={leaf.label} role="button" tabIndex={0} aria-pressed={on} aria-label={`${b.title}: ${leaf.label}`} className="cursor-pointer outline-none"
                  onClick={() => onPick(on ? null : leaf.rows[0]!)} onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onPick(on ? null : leaf.rows[0]!); } }}>
                  <circle cx={X.leaf} cy={ly} r={on ? 7 : 6} fill={on ? 'var(--color-danger)' : '#5b6670'} />
                  <text x={X.leaf + 14} y={ly + 4.5} fontSize={13.5} fill="currentColor" className="font-mono">
                    <title>{leaf.label}</title>
                    {leaf.label.length > 52 ? leaf.label.slice(0, 51) + '…' : leaf.label}
                    {leaf.rows.length > 1 ? `  ${leaf.rows.length}` : ''}
                    {leaf.inferred ? `  (${t('Inferred')})` : ''}
                  </text>
                </g>
              );
            })}
            {b.more > 0 && (
              <g role="button" tabIndex={0} aria-label={`${b.title}: ${t('{n} more', { n: b.more })}`} className="cursor-pointer outline-none"
                onClick={() => onMore(b.kind)} onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onMore(b.kind); } }}>
                <circle cx={X.leaf} cy={b.ys[b.ys.length - 1]!} r={6} fill="#5b6670" />
                <text x={X.leaf + 14} y={b.ys[b.ys.length - 1]! + 4.5} fontSize={13.5} fill="currentColor" className="underline">{t('{n} more', { n: b.more })}</text>
              </g>
            )}
          </g>
        ))}
      </svg>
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

// The highest sensitivity each drawn line carries, from the places the code traced (inferred ones left out).
export function lineSensitivity(types: readonly DataFlowType[] | undefined, lines: readonly DrawnLine[]): Map<string, Sensitivity> {
  const byEdge = new Map<string, Sensitivity>();
  for (const type of types ?? []) {
    if (!type.sensitivity) continue;
    for (const row of type.rows) {
      if (!row.certain) continue;
      for (const id of row.edge_ids) if (byEdge.get(id) !== 'critical') byEdge.set(id, type.sensitivity);
    }
  }
  const out = new Map<string, Sensitivity>();
  for (const line of lines) {
    const levels = line.edges.flatMap(e => e.parts.map(p => byEdge.get(p.id))).filter((x): x is Sensitivity => !!x);
    if (levels.length) out.set(line.id, levels.includes('critical') ? 'critical' : 'high');
  }
  return out;
}
