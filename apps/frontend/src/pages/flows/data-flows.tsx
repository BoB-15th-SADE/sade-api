// Sensitive data on the Flows screen: the list of data types, and the Table of one type, one row per API. A type's
// count is its APIs, the same APIs the API flow draws.
import { useMemo, useState, type ReactNode } from 'react';
import type { DataFlowType } from '../../api/types';
import { Icon, type IconName } from '../../components/Icon';
import { Method } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { cn } from '@/lib/utils';
import { apisOf, DestinationTag, destinationsOf, fileLine, placeOf } from './api-flow';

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
            {t(dataTypeName(type.label))} <span className="text-muted-foreground">{apisOf(type).size}</span>
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

// The types on the left of the whole map, most APIs first. Picking the open one again goes back to the map.
export function DataRail({ types, failed, value, onChange }: {
  types: DataFlowType[] | undefined;
  failed: boolean;
  value: string | null;
  onChange: (label: string | null) => void;
}) {
  const t = useT();
  const list = useMemo(() => (types ?? []).map(type => ({ type, count: apisOf(type).size }))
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

function Tag({ icon, children }: { icon?: IconName; children: ReactNode }) {
  return (
    <span className="inline-flex h-6 items-center gap-1 rounded-full border border-line bg-sunk px-2 text-[12px] text-muted-foreground">
      {icon && <Icon name={icon} className="size-3.5" />}{children}
    </span>
  );
}

// One row per API: the fields it takes or returns, and only the places code is seen taking the value.
export function DataTable({ type }: { type: DataFlowType }) {
  const t = useT();
  const rows = useMemo(() => [...apisOf(type).values()].map(api => ({ api, goes: destinationsOf(api) }))
    .sort((a, b) => b.goes.length - a.goes.length || b.api.fields.length - a.api.fields.length || a.api.path.localeCompare(b.api.path) || a.api.method.localeCompare(b.api.method)), [type]);
  const [page, setPage] = useState(0);
  const pages = Math.max(1, Math.ceil(rows.length / PAGE));
  const at = Math.min(page, pages - 1);

  return (
    <div className="flex h-full flex-col overflow-hidden" data-data-table={type.label}>
      <div className="min-h-0 flex-1 overflow-auto">
        <table className="w-full border-collapse text-[13.5px]">
          <thead className="sticky top-0 z-[1] bg-card text-left text-[12.5px] text-muted-foreground">
            <tr className="border-b border-line">
              <th className="w-[34%] px-5 py-2 font-medium">API</th>
              <th className="w-[30%] px-2 py-2 font-medium">Field</th>
              <th className="px-2 py-2 font-medium">Goes to</th>
            </tr>
          </thead>
          <tbody>
            {rows.slice(at * PAGE, at * PAGE + PAGE).map(({ api, goes }) => (
              <tr key={api.key} className="border-b border-line align-top">
                <td className="px-5 py-2.5">
                  <span className="flex flex-wrap items-baseline gap-x-1.5">
                    <Method method={api.method} /><span className="font-mono [overflow-wrap:anywhere]">{api.path}</span>
                  </span>
                  {fileLine(api.file, api.line) && <span className="mt-0.5 block font-mono text-[12px] text-muted-foreground">{fileLine(api.file, api.line)}</span>}
                </td>
                <td className="px-2 py-2.5">
                  <span className="flex flex-wrap gap-1">
                    {api.fields.map((f, i) => <Tag key={i} icon={f.direction === 'request' ? 'enter' : 'back'}><span className="font-mono text-foreground">{f.name}</span>{placeOf(f.direction, f.part)}</Tag>)}
                  </span>
                </td>
                <td className="px-2 py-2.5">
                  {goes.length ? <span className="flex flex-wrap gap-1">{goes.map(d => <DestinationTag key={`${d.kind}:${d.name}`} to={d} />)}</span>
                    : <span className="text-muted-foreground">—</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {pages > 1 && (
        <div className="flex items-center justify-end gap-2 border-t border-line px-5 py-2 text-[13px]">
          <span className="text-muted-foreground">{at * PAGE + 1}-{Math.min(rows.length, at * PAGE + PAGE)} / {rows.length}</span>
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
