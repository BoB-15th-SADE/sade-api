import { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import { useAllApis, useFlow, useFrameworkChecks } from '../../api/hooks';
import type { ApiListItem, FlowGraph } from '../../api/types';
import { ErrorState, Loading } from '../../components/states';
import { Method } from '../../components/values';
import { PriorityBadge } from '../../components/priority';
import { useT } from '../../i18n/i18n';
import { cn } from '@/lib/utils';

const GRADE_ORDER: Record<string, number> = { P1: 0, P2: 1, P3: 2, P4: 3 };

// Vulnerable framework checks per API, from the rule-judged checks of the same run.
function useVulnerableCounts(runId: string) {
  const checks = useFrameworkChecks(runId);
  return useMemo(() => {
    const counts = new Map<string, number>();
    for (const area of checks.data?.areas ?? []) for (const item of area.items) for (const check of item.checks)
      for (const f of check.findings) if (f.status === 'fail') counts.set(f.api_ref, (counts.get(f.api_ref) ?? 0) + 1);
    return counts;
  }, [checks.data]);
}

// How many APIs and tables each API is directly linked to in the run's flow: the calls it makes or takes, and
// the tables its code reads or writes. An API with none has nothing to draw.
export function linkCounts(graph: Pick<FlowGraph, 'edges'> | undefined): Map<string, number> {
  const links = new Map<string, Set<string>>();
  const link = (api: string | null | undefined, other: string) => { if (api) links.set(api, (links.get(api) ?? new Set()).add(other)); };
  for (const e of graph?.edges ?? []) {
    for (const call of e.apis) {
      link(call.from_api, call.to_api ?? 'node:' + e.target);
      link(call.to_api, call.from_api ?? 'node:' + e.source);
    }
    for (const table of e.tables) for (const api of table.by_api) link(api, `table:${e.target}:${table.schema ?? ''}.${table.name}`);
  }
  return new Map([...links].map(([api, others]) => [api, others.size]));
}

// Linked APIs first (an API with no link draws one lone box), then the most urgent: management priority,
// vulnerable checks, then the path.
export function sortApis(apis: readonly ApiListItem[], vulnerable: ReadonlyMap<string, number>, links: ReadonlyMap<string, number> = new Map()) {
  return [...apis].sort((a, b) =>
    Number((links.get(b.api_key) ?? 0) > 0) - Number((links.get(a.api_key) ?? 0) > 0)
    || (GRADE_ORDER[a.priority.grade ?? ''] ?? 9) - (GRADE_ORDER[b.priority.grade ?? ''] ?? 9)
    || (vulnerable.get(b.api_ref) ?? 0) - (vulnerable.get(a.api_ref) ?? 0)
    || a.path_template.localeCompare(b.path_template) || a.method.localeCompare(b.method));
}

function Flag({ children, tone }: { children: React.ReactNode; tone: 'danger' | 'amber' | 'neutral' | 'link' }) {
  return <span className={cn('rounded px-1.5 py-0.5 text-[11px] leading-none',
    tone === 'danger' ? 'bg-danger/15 text-danger' : tone === 'amber' ? 'bg-amber/15 text-amber' : tone === 'link' ? 'bg-primary-soft text-primary-text' : 'bg-muted text-muted-foreground')}>{children}</span>;
}

// Every API of the run, most urgent first, with its vulnerable check count. The first one is the default choice.
export function useApiFlowRows(runId: string) {
  const apis = useAllApis(runId, { sort: 'priority' }), vulnerable = useVulnerableCounts(runId);
  const flow = useFlow(runId, undefined);
  const links = useMemo(() => linkCounts(flow.data), [flow.data]);
  const rows = useMemo(() => sortApis(apis.data ?? [], vulnerable, links), [apis.data, vulnerable, links]);
  return { apis, rows, vulnerable, links };
}

// The left column of "Flows by API": every API of the run, searchable, most urgent first.
export function ApiFlowList({ data, selected, onSelect }: { data: ReturnType<typeof useApiFlowRows>; selected: string | null; onSelect: (apiRef: string) => void }) {
  const t = useT(), { apis, vulnerable, links } = data;
  const [q, setQ] = useState('');
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return data.rows.filter(a => !needle || `${a.method} ${a.path_template} ${a.service}`.toLowerCase().includes(needle));
  }, [data.rows, q]);
  return <div className="flex h-full min-h-0 flex-col border-r border-line">
    <div className="border-b border-line p-3">
      <label className="flex items-center gap-2 rounded-md border border-input px-2.5 py-1.5 focus-within:border-ring">
        <Search className="size-4 text-muted-foreground" aria-hidden />
        <input value={q} onChange={e => setQ(e.target.value)} placeholder={t('Search path or service')} aria-label={t('Search APIs')}
          className="min-w-0 flex-1 bg-transparent text-[13px] outline-none placeholder:text-muted-foreground" />
      </label>
      <p className="mt-2 mb-0 text-[12px] text-muted-foreground">{t('{n} APIs, {linked} linked. Linked and most urgent first.', { n: rows.length, linked: rows.filter(a => (links.get(a.api_key) ?? 0) > 0).length })}</p>
    </div>
    {apis.isPending ? <Loading /> : apis.isError ? <ErrorState error={apis.error} what="APIs" onRetry={() => void apis.refetch()} /> :
    <ul className="m-0 min-h-0 flex-1 list-none overflow-y-auto p-0" aria-label={t('APIs')}>
      {rows.map(a => { const n = vulnerable.get(a.api_ref) ?? 0, linked = links.get(a.api_key) ?? 0, on = a.api_ref === selected; return <li key={a.api_ref}>
        <button type="button" onClick={() => onSelect(a.api_ref)} aria-current={on ? 'true' : undefined}
          className={cn('block w-full border-b border-line px-3 py-2.5 text-left hover:bg-muted/40', on && 'bg-primary-soft shadow-[inset_3px_0_0_var(--color-primary)] hover:bg-primary-soft')}>
          <span className="flex items-baseline gap-1.5"><Method method={a.method} /><code className="min-w-0 truncate text-[13px]" title={a.path_template}>{a.path_template}</code></span>
          <span className="mt-1 flex flex-wrap items-center gap-1.5">
            <span className="mr-1 truncate text-[12px] text-muted-foreground">{a.service}</span>
            <PriorityBadge priority={a.priority} />
            {a.external === 'public' && <Flag tone="neutral">{t('Exposed externally')}</Flag>}
            {a.sensitive_labels.length > 0 && <Flag tone="amber">{t('Handles sensitive data')}</Flag>}
            {n > 0 && <Flag tone="danger">{t('Vulnerable {n}', { n })}</Flag>}
            {linked > 0 ? <Flag tone="link">{t('Linked {n}', { n: linked })}</Flag> : <Flag tone="neutral">{t('No links')}</Flag>}
          </span>
        </button>
      </li>; })}
      {!rows.length && <li className="px-3 py-6 text-center text-[13px] text-muted-foreground">{t('No API matches the search.')}</li>}
    </ul>}
  </div>;
}
