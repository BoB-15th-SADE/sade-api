// Inventory: every API, one row each, for the calls a reviewer makes per row: can it be reached from
// outside (Access Scope) and is it in the spec (Spec Status; Shadow is the worst find). Sensitive data and
// declared auth are in the API panel and the filters, not columns. The priority count row on top filters the
// list by grade. Source says where each API was found (code, spec, logs); Base URL shows only when known.
// Picking a row opens the API in a panel over the list; Full Screen opens API details.
// Column titles sort. The filter bar above the table holds every filter; a picked filter shows its values.
// The list is paged with page numbers under the table.
import { useEffect, useMemo, useState, type CSSProperties, type MouseEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { useRun } from '../api/run';
import { useApiFacets, useApiPage, useServices, useStatus } from '../api/hooks';
import { ACCESS_SCOPES, API_STATUSES, AUTH_SUMMARIES, EXTERNALS, EXPOSURES, SOURCES, SOURCE_FILTERS, PRIORITY_GRADES, PRIORITY_STATUSES, ROW_KINDS, HIDDEN_KINDS, type RowKind, type ApiListItem, type ApiSort, type SortKey, type UsageReason } from '../api/types';
import { PriorityBadge, PRIORITY_STATUS_LABEL } from '../components/priority';
import { Icon } from '../components/Icon';
import { PanelResizer, usePanelWidth, type WidthLimits } from '../components/panel-resize';
import { RunGate } from '../components/RunGate';
import { Section } from '../components/section';
import { Empty, ErrorState, Loading } from '../components/states';
import { Hint, InfoHint, SOURCE_LABEL } from '../components/values';
import { useLang, useT } from '../i18n/i18n';
import { Button } from '@/components/ui/button';
import { downloadInventoryFile } from './inventory/export';
import { useInventoryT } from './inventory/words';
import { PageHead } from '../layout/Shell';
import { Input } from '@/components/ui/input';
import { loadPref, PadRows, Pager, savePref } from './policy/Pager';

// Rows a page: 10 unless the viewer picked another size. A page always has that many rows, blank ones included.
const PAGE_SIZE_KEY = 'sade.inventory.pageSize';
const ROW = 'h-11';

import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { cn } from '@/lib/utils';
import {
  ACCESS_SCOPE,
  accessScopeLook,
  AUTH,
  BASE_URL_FROM,
  baseUrlLook,
  callsLook,
  DASH,
  METHOD_CLASS,
  pathPieces,
  SOURCE_CLASS,
  STATUS,
  type Look,
} from './inventory/display';
import { ListLook, LookText, More } from './inventory/look';
import { ANALYSIS_STATES } from '../api/analysis';
import { ANALYSIS_LOOK, CENTERED_TABLE, LEFT_CELL } from './inventory/display';
import { ConfigureTest } from './dast/ConfigureTest';
import type { DastTestRun } from '../api/types';
import { ApiPanel } from './inventory/panel';
import { AddFilter, FilterMenu, type FilterOption, type FilterSection } from './inventory/filters';
import { UnknownServiceNote } from './logs/stored';
import { DEFAULT_SORT, FILTER_KEYS, nextSort, readInventoryParams, sortOf, type InventoryFilters } from './inventory/params';

type ListKey = Exclude<keyof InventoryFilters, 'sensitive' | 'analysis_status' | 'gateway_bypass'>;

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const id = setTimeout(() => setV(value), ms);
    return () => clearTimeout(id);
  }, [value, ms]);
  return v;
}

// A column title: click sorts.
// Base URL needs the room only wide screens have; below 1536px it stays in the API details.
const WIDE_ONLY = 'max-2xl:hidden';

function ColumnHead({ label, sortKey, sort, onSort, align, hint, className }: {
  label: string;
  sortKey: SortKey;
  sort: ApiSort;
  onSort: (s: ApiSort) => void;
  align?: 'right' | 'left';
  className?: string;
  // What the column decides, on the info mark next to the title.
  hint?: string;
}) {
  const t = useInventoryT();
  const dir = sortOf(sort, sortKey);
  return (
    <TableHead aria-sort={dir === 'asc' ? 'ascending' : dir === 'desc' ? 'descending' : 'none'} className={cn('group/head', align === 'right' && 'text-right', align === 'left' && LEFT_CELL, className)}>
      <span className={cn('inline-flex items-center gap-0.5', align === 'right' && 'flex-row-reverse')}>
        <button type="button" className="inline-flex items-center gap-1 rounded-sm hover:text-foreground" onClick={() => onSort(nextSort(sort, sortKey))}>
          {t(label)}
          {/* Every sortable column shows it can be sorted; the chosen one shows its direction. */}
          {dir ? <Icon name="chevron" className={cn('size-3', dir === 'asc' ? 'rotate-90' : '-rotate-90')} />
            : <Icon name="sort" className="size-3 text-faint opacity-60 group-hover/head:opacity-100" />}
        </button>
        {hint && (
          <InfoHint hint={hint}>
            <span className="ml-0.5 grid size-4 place-items-center text-faint">
              <Icon name="info" className="size-3.5" />
            </span>
          </InfoHint>
        )}
      </span>
    </TableHead>
  );
}

// A plain click opens the API over the list; Ctrl, Shift or the middle button follows the link.
const plainClick = (e: MouseEvent) => e.button === 0 && !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey;

function Row({ a, runId, picked, onPick, showBaseUrl, checked, onCheck }: { a: ApiListItem; runId: string; picked: boolean; onPick: (ref: string) => void; showBaseUrl: boolean; checked: boolean; onCheck: (on: boolean) => void }) {
  const t = useInventoryT();
  const base = baseUrlLook(a.base_urls);
  return (
    <TableRow className={cn(ROW, 'cursor-pointer', picked && 'bg-sel hover:bg-sel')} aria-selected={picked} onClick={() => onPick(a.api_ref)}>
      <TableCell onClick={e => e.stopPropagation()}>
        <input type="checkbox" aria-label={t('Select {api}', { api: a.method + ' ' + a.path_template })} checked={checked} onChange={e => onCheck(e.target.checked)} />
      </TableCell>
      <TableCell className="w-20">
        <span className={cn('font-mono text-xs font-semibold', METHOD_CLASS[a.method] ?? 'text-muted-foreground')}>{a.method}</span>
      </TableCell>
      <TableCell className={LEFT_CELL}>
        <div className="flex items-baseline">
          <div className="flex min-w-0 flex-col">
            {/* Breaks only after a '/', so a parameter like {paymentId} stays whole. */}
            <Link
              className="font-mono text-[14.5px] [overflow-wrap:normal] break-normal underline-offset-[3px] hover:underline"
              to={`/apis/${a.api_ref}?run_id=${encodeURIComponent(runId)}`}
              onClick={e => {
                e.stopPropagation();
                if (!plainClick(e)) return;
                e.preventDefault();
                onPick(a.api_ref);
              }}
            >
              {pathPieces(a.path_template).map((piece, i) => (
                <span key={i} className="whitespace-nowrap">
                  {piece}
                  <wbr />
                </span>
              ))}
            </Link>
            {/* A request for an API no code or spec has, answered by the gateway itself (mapping_rules.md 4장). */}
            {a.gateway_probe && (
              <span className="mt-0.5 w-fit rounded-sm bg-amber-bg px-1.5 text-[12.5px] text-amber"
                title={t('The gateway answered this request itself, and no code or spec declares it: someone looked for an API that is not there.')}>
                {t('Probe at the gateway')}
              </span>
            )}
            {/* A host outside our services that they called (Flow's External edge); listed only when picked. */}
            {a.external_target && (
              <span className="mt-0.5 w-fit rounded-sm bg-muted px-1.5 text-[12.5px] text-muted-foreground"
                title={t('A host outside our services that they called. It is not one of our APIs.')}>
                {t('External target')}
              </span>
            )}
          </div>
        </div>
      </TableCell>
      <TableCell className="truncate text-[14px]" title={a.service}>{a.service}</TableCell>
      <TableCell><PriorityBadge priority={a.priority} /></TableCell>
      <TableCell>
        <ListLook look={accessScopeLook(a.access_scope)} />
      </TableCell>
      <TableCell>
        <ListLook look={STATUS[a.status]} />
      </TableCell>
      <TableCell className="text-right tabular-nums">
        <LookText look={callsLook(a.usage)} />
      </TableCell>
      <TableCell className={cn('whitespace-nowrap', LEFT_CELL)}>
        <span className="inline-flex gap-1" data-sources="">
          {SOURCES.filter(s => a.sources[s]).map(s => (
            <span key={s} className={SOURCE_CLASS[s]}>
              {t(SOURCE_LABEL[s])}
            </span>
          ))}
        </span>
      </TableCell>
      {showBaseUrl && <TableCell className={cn('truncate', WIDE_ONLY)}>
        {'urls' in base ? (
          <span className="inline-flex max-w-full items-baseline gap-1.5">
            <Hint hint={a.base_urls.map(u => `${u.url} (${t(BASE_URL_FROM[u.from])})`).join('\n')}>
              <span className="truncate font-mono text-[13.5px] text-muted-foreground">{base.urls.shown[0]}</span>
            </Hint>
            <More n={base.urls.more} all={base.urls.all} />
          </span>
        ) : (
          <LookText look={base.empty} />
        )}
      </TableCell>}
    </TableRow>
  );
}

// Calls, not 호출, in Korean too (the column's word). Two answers, by the API: the logs have calls of it, or they
// do not. "No calls" also takes the APIs whose service sent no logs at all (no_logs_for_service).
const CALL_ANSWERS = [
  { value: 'yes', label: 'Has calls', reasons: ['ok'] },
  { value: 'no', label: 'Has no calls', reasons: ['not_called', 'no_logs_for_service'] },
] as const satisfies readonly { value: string; label: string; reasons: readonly UsageReason[] }[];

// Row kinds of the Kind filter. Without it the list holds APIs only (api); probes and external targets are kept
// for Flow and API details and show here only when picked (mapping_rules.md 4장).
const KIND_LABEL: Record<RowKind, string> = { api: 'APIs', gateway_probe: 'Probes at the gateway', external_target: 'External targets' };

// The dash option in a filter menu says what it stands for, without the word Unknown.
const withDash = (look: Look, value: string, t: ReturnType<typeof useT>, why: string): FilterOption => ({
  value,
  label: look.text === DASH ? `${DASH} ${t(why)}` : t(look.text),
});

function ApiTable({ runId, picked, onPick, checked, onCheck }: { runId: string; picked: string | null; onPick: (ref: string) => void; checked: ReadonlySet<string>; onCheck: (refs: string[], on: boolean) => void }) {
  const t = useInventoryT(), scopeT = useT();
  const [params, setParams] = useSearchParams();
  const { filters, sort, query } = readInventoryParams(params);
  const services = useServices(runId);
  const status = useStatus(runId);
  const facets = useApiFacets(runId);
  // Page numbers: a new filter, search or sort starts again from page 1.
  const queryKey = JSON.stringify([runId, query]);
  const [paging, setPaging] = useState({ key: queryKey, page: 1 });
  const page = paging.key === queryKey ? paging.page : 1;
  const setPage = (n: number) => setPaging({ key: queryKey, page: n });
  const [pageSize, setPageSizeState] = useState(() => loadPref<number>(PAGE_SIZE_KEY, 10));
  const setPageSize = (n: number) => { setPageSizeState(n); savePref(PAGE_SIZE_KEY, n); setPaging({ key: queryKey, page: 1 }); };
  const apis = useApiPage(runId, query, page, pageSize);

  const [search, setSearch] = useState(params.get('q') ?? '');
  const debounced = useDebounced(search, 300);

  // Excel file of the list as filtered and sorted now, in the screen's words (#119).
  const { lang } = useLang();
  const [exporting, setExporting] = useState<'idle' | 'busy' | 'failed'>('idle');
  const exportCsv = () => {
    setExporting('busy');
    downloadInventoryFile(runId, query, lang).then(() => setExporting('idle'), () => setExporting('failed'));
  };

  // Filters move to their own keys; an old ?tab= is folded in on the first change.
  const update = (changes: Record<string, string | null>) =>
    setParams(
      prev => {
        const next = new URLSearchParams(prev);
        const { filters: old } = readInventoryParams(prev);
        next.delete('tab');
        if (old.status.length) next.set('status', old.status.join(','));
        if (old.sensitive !== undefined) next.set('sensitive', String(old.sensitive));
        for (const [k, v] of Object.entries(changes)) (v ? next.set(k, v) : next.delete(k));
        return next;
      },
      { replace: true },
    );
  const toggle = (key: ListKey, value: string) => {
    const on = new Set<string>(filters[key]);
    if (on.has(value)) on.delete(value);
    else on.add(value);
    update({ [key]: [...on].join(',') || null });
  };

  const urlQ = params.get('q') ?? '';
  useEffect(() => {
    if (urlQ !== debounced) update({ q: debounced || null });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [debounced]);

  const rows = useMemo(() => apis.data?.items ?? [], [apis.data]);

  const counts = status.data?.counts;
  // One section of a filter menu: a list filter in the address (?method=GET,POST).
  const section = (key: ListKey, options: FilterOption[], label?: string): FilterSection => ({
    label,
    options,
    selected: filters[key],
    onToggle: v => toggle(key, v),
  });
  const counted = (list: { value: string; count: number }[] | undefined, label = (v: string) => v, mono = false): FilterOption[] =>
    (list ?? []).map(f => ({ value: f.value, label: label(f.value), count: f.count, mono }));
  const usageCount = new Map((facets.data?.usage ?? []).map(f => [f.value, f.count]));
  const statusCount = status.data?.counts.by_status;
  const one = (key: string, selected: string | undefined, options: FilterOption[], label?: string): FilterSection => ({
    label,
    options,
    selected: selected === undefined ? [] : [selected],
    onToggle: v => update({ [key]: selected === v ? null : v }),
  });

  // Every filter. The ⊕ offers those not hidden; hidden ones only come from links (Flows: ?analysis_status=)
  // and show on the bar while they have values.
  const all: { key: string; label: string; sections: FilterSection[]; clear: string[]; hidden?: boolean }[] = [
    { key: 'priority_grade', label: t('Management Priority'), clear: ['priority_grade'], sections: [section('priority_grade', PRIORITY_GRADES.map(value => ({ value, label: value, count: counts?.by_priority?.[value] })))] },
    { key: 'priority_status', hidden: true, label: t('Priority Assessment'), clear: ['priority_status'], sections: [section('priority_status', PRIORITY_STATUSES.filter(value => value !== 'provisional').map(value => ({ value, label: t(PRIORITY_STATUS_LABEL[value]), count: counts?.by_priority_status?.[value] })))] },
    { key: 'service', label: t('Service'), clear: ['service'], sections: [section('service', (services.data ?? []).map(s => ({ value: s.service, label: s.service, count: s.counts.apis })))] },
    { key: 'method', label: t('Method'), clear: ['method'], sections: [section('method', counted(facets.data?.methods, v => v, true))] },
    { key: 'source', label: t('Source'), clear: ['source'], sections: [section('source', SOURCE_FILTERS.map(s => ({ value: s, label: t(s === 'unknown' ? 'Unattributed' : SOURCE_LABEL[s]) })))] },
    {
      key: 'usage',
      label: t('Calls'),
      clear: ['usage'],
      sections: [
        {
          options: CALL_ANSWERS.map(a => ({ value: a.value, label: t(a.label), count: a.reasons.reduce((n, r) => n + (usageCount.get(r) ?? 0), 0) })),
          selected: CALL_ANSWERS.filter(a => a.reasons.some(r => filters.usage.includes(r))).map(a => a.value),
          onToggle: v => {
            const answer = CALL_ANSWERS.find(a => a.value === v)!;
            const on = answer.reasons.some(r => filters.usage.includes(r));
            const rest = filters.usage.filter(r => !(answer.reasons as readonly string[]).includes(r));
            update({ usage: (on ? rest : [...rest, ...answer.reasons]).join(',') || null });
          },
        },
      ],
    },
    {
      key: 'label',
      label: t('Sensitive Type'),
      clear: ['label', 'sensitive'],
      sections: [
        one('sensitive', filters.sensitive === undefined ? undefined : String(filters.sensitive), [
          { value: 'true', label: t('Any type'), count: counts?.sensitive_apis },
          { value: 'false', label: t('None found (analysis done)') },
        ]),
        section('label', counted(facets.data?.labels), t('Types')),
      ],
    },
    { key: 'access_scope', label: t('Access Scope'), clear: ['access_scope'], sections: [section('access_scope', ACCESS_SCOPES.map(v => withDash(accessScopeLook(v), v, t, '(could not tell)')))] },
    { key: 'external', label: t('Legacy Access Scope'), hidden: true, clear: ['external'], sections: [section('external', EXTERNALS.map(v => withDash(ACCESS_SCOPE[v], v, t, '(could not tell)')))] },
    { key: 'exposure', label: t('Observed Access Scope'), clear: ['exposure'], sections: [section('exposure', EXPOSURES.map(value => ({
      value, label: scopeT({ public: 'Public', partner: 'Partner', internal: 'Internal', unknown: 'Unknown' }[value]),
    })))] },
    {
      key: 'status',
      label: t('Spec Status'),
      clear: ['status'],
      // No Spec finds APIs of services with no spec (#92, 11-11): Spec 누락 needs a spec to compare with.
      sections: [section('status', API_STATUSES.map(v => ({ value: v, label: t(v === 'unknown' ? 'No Spec' : STATUS[v].text), count: statusCount?.[v] })))],
    },
    { key: 'auth', label: t('Declared Auth'), clear: ['auth'], hidden: true, sections: [section('auth', AUTH_SUMMARIES.map(v => withDash(AUTH[v], v, t, '(not declared either way)')))] },
    {
      key: 'analysis_status',
      label: t('Sensitive Data Analysis'),
      clear: ['analysis_status'],
      hidden: true,
      sections: [one('analysis_status', filters.analysis_status, ANALYSIS_STATES.map(s => ({ value: s, label: t(ANALYSIS_LOOK[s].text) })))],
    },
    {
      key: 'kind',
      label: t('Row Kind'),
      clear: ['kind'],
      sections: [section('kind', ROW_KINDS.map(value => ({ value, label: t(KIND_LABEL[value]),
        count: value === 'api' ? counts?.apis : counts?.hidden?.[value] })))],
    },
    {
      key: 'gateway_bypass',
      label: t('Gateway Bypass'),
      clear: ['gateway_bypass'],
      hidden: true,
      sections: [one('gateway_bypass', filters.gateway_bypass ? 'true' : undefined, [{ value: 'true', label: t('APIs classified as bypass only'), count: counts?.bypass_apis }])],
    },
  ];
  // The main filters are always on the bar, in this order, so they can be picked without a first step. The rest
  // come from "More filters" in this visit, in the order added; one with values (from a link or a count tile)
  // is on the bar too, after the main ones.
  const [added, setAddedState] = useState<string[]>([]);
  const setAdded = (f: (prev: string[]) => string[]) => setAddedState(f);
  const hasValues = (f: (typeof all)[number]) => f.sections.some(s => s.selected.length > 0);
  const isPinned = (f: (typeof all)[number]) => (PINNED_FILTERS as readonly string[]).includes(f.key);
  const bar = [
    ...PINNED_FILTERS.map(k => all.find(f => f.key === k)!).filter(Boolean),
    ...all.filter(f => !isPinned(f) && hasValues(f) && !added.includes(f.key)),
    ...added.map(k => all.find(f => f.key === k)!).filter(f => f && !isPinned(f)),
  ];
  // A main filter only clears its values; another also leaves the bar.
  const removeFilter = (f: (typeof all)[number]) => {
    if (!isPinned(f)) setAdded(a => a.filter(k => k !== f.key));
    update(Object.fromEntries(f.clear.map(k => [k, null])));
  };
  const filtered = all.some(hasValues) || !!query.scan_id || !!query.q;
  // Rows left out of the list and its counts, shown on the bar while no kind is picked. A click lists them.
  const hidden = HIDDEN_KINDS.filter(k => (counts?.hidden?.[k] ?? 0) > 0);
  // APIs matching the filters, across every page.
  const total = apis.data?.total;

  const onSort = (s: ApiSort) => update({ sort: s === DEFAULT_SORT ? null : s });

  // The count row is the management priority of the whole run. Each tile is a shortcut for the priority
  // filter: All (no priority filter, first), one grade, or Unassessed. Counts stay those of the whole run.
  const grades = filters.priority_grade, statuses = filters.priority_status;
  const tiles: { key: string; label: string; count: number | undefined; on: boolean; pick: Record<string, string | null> }[] = [
    { key: 'all', label: 'All APIs', count: counts?.apis, on: !grades.length && !statuses.length, pick: { priority_grade: null, priority_status: null } },
    ...PRIORITY_GRADES.map(grade => ({ key: grade, label: grade, count: counts?.by_priority?.[grade],
      on: grades.length === 1 && grades[0] === grade && !statuses.length, pick: { priority_grade: grade, priority_status: null } })),
    { key: 'unassessed', label: 'Unassessed', count: counts?.by_priority?.unassessed,
      on: !grades.length && statuses.length === 1 && statuses[0] === 'unassessed', pick: { priority_grade: null, priority_status: 'unassessed' } },
  ];
  const pickTile = (tile: (typeof tiles)[number]) => update(tile.on && tile.key !== 'all' ? { priority_grade: null, priority_status: null } : tile.pick);
  // Once any API of this run shows a Base URL the column stays, so paging and filtering never move columns.
  const [baseUrlSeen, setBaseUrlSeen] = useState(false);
  const pageHasBaseUrl = rows.some(a => a.base_urls.length > 0);
  useEffect(() => { if (pageHasBaseUrl) setBaseUrlSeen(true); }, [pageHasBaseUrl]);
  const showBaseUrl = baseUrlSeen || pageHasBaseUrl;
  const columns = showBaseUrl ? 10 : 9;
  const pageChecked = rows.length > 0 && rows.every(a => checked.has(a.api_ref));

  return (
    <>
      {!query.scan_id && <ul className="m-0 grid list-none grid-cols-6 border-b border-line p-0 max-[900px]:grid-cols-3" aria-label={t('Run Priority Counts')}>
        {tiles.map(r => <li key={r.key} className="border-r border-line last:border-r-0 max-[900px]:[&:nth-child(3n)]:border-r-0" data-tile={r.key}>
          <button type="button" aria-pressed={r.on} onClick={() => pickTile(r)}
            className={cn('relative flex w-full flex-col gap-0.5 px-5 py-2.5 text-left transition-colors hover:bg-hover focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring',
              r.on && 'bg-sel after:absolute after:inset-x-0 after:bottom-0 after:h-0.5 after:bg-brand hover:bg-sel')}>
            <span className={cn('text-[13.5px]', r.on ? 'font-medium text-foreground' : 'text-muted-foreground')}>{t(r.label)}</span>
            <span className={cn('text-[18px] leading-tight font-semibold tabular-nums', !r.count && 'text-faint', r.key === 'P1' && r.count ? 'text-danger' : '')}
              data-count-of={r.key} data-priority-count={r.key === 'all' ? undefined : r.key}>
              {r.count === undefined ? DASH : r.count.toLocaleString('en-US')}
            </span>
          </button>
        </li>)}
      </ul>}
      <div className="flex flex-wrap items-center gap-2.5 border-b border-line px-5 py-1.5">
        <Icon name="search" className="text-faint" />
        <Input
          type="search"
          value={search}
          onChange={e => setSearch(e.target.value)}
          placeholder={t('Search API path')}
          aria-label={t('Search')}
          className="h-8 min-w-[200px] flex-1 border-0 px-0 text-sm text-foreground placeholder:text-faint focus-visible:ring-0"
        />
        {exporting === 'failed' && <span role="alert" className="text-[13.5px] text-danger">{t('Could not export. Try again.')}</span>}
        <Button variant="outline" size="sm" onClick={exportCsv} disabled={exporting === 'busy'}>
          <Icon name="download" />
          {t(exporting === 'busy' ? 'Exporting…' : 'Export to Excel')}
        </Button>
      </div>
      <div className="flex flex-wrap items-center gap-2 border-b border-line px-5 py-2.5" aria-label={t('Filters')}>
        {bar.map(f => (
          <FilterMenu key={f.key} label={f.label} sections={f.sections} pinned={isPinned(f)} onRemove={() => removeFilter(f)} />
        ))}
        <AddFilter options={all.filter(f => !f.hidden && !bar.includes(f)).map(f => ({ key: f.key, label: f.label }))} onAdd={key => setAdded(a => [...a, key])} />
        {query.scan_id && (
          <span className="inline-flex items-center gap-1 rounded-sm border bg-card py-0.5 pr-1 pl-2.5 text-[13.5px]">
            {t('Code scan')}: {query.scan_id}
            <button type="button" className="grid size-5 place-items-center rounded-full text-muted-foreground hover:bg-hover" onClick={() => update({ scan_id: null, run_id: null })} aria-label={t('Remove filter {name}', { name: t('Code scan') })}>
              <Icon name="close" className="size-3" />
            </button>
          </span>
        )}
        {!filters.kind.length && hidden.length > 0 && (
          <button type="button" data-hidden-rows="" className="text-[13.5px] text-muted-foreground hover:text-foreground hover:underline"
            title={t('Requests that never reached an app, and calls to hosts outside our services. They are kept, not listed.')}
            onClick={() => update({ kind: hidden.join(',') })}>
            {t('Not listed')}: {hidden.map(k => `${t(k === 'gateway_probe' ? 'Probes' : 'Outside hosts')} ${counts!.hidden[k].toLocaleString('en-US')}`).join(', ')}
          </button>
        )}
        {filtered && (
          <button
            type="button"
            className="ml-auto text-[13.5px] text-primary-text hover:underline"
            onClick={() => {
              setSearch('');
              setAdded(() => []);
              update(Object.fromEntries([...FILTER_KEYS, 'scan_id'].map(k => [k, null])));
            }}
          >
            {t('Clear Filters')}
          </button>
        )}
      </div>

      {apis.isPending ? (
        <Loading />
      ) : apis.isError && !rows.length ? (
        <ErrorState error={apis.error} what="APIs" onRetry={() => void apis.refetch()} />
      ) : (
        <>
          {/* Fixed column widths, so columns stay put from page to page whatever the rows hold; the path takes the rest.
              No minimum width: the table fits the screen and never scrolls sideways. */}
          {/* The fixed columns take 732px (882px with Base URL); narrower, the table scrolls sideways instead of
              crushing the path column. */}
          <Table className={cn("table-fixed [&_th]:leading-tight [&_th]:whitespace-normal", showBaseUrl ? 'min-w-[1154px]' : 'min-w-[1004px]', CENTERED_TABLE)}>
            <colgroup>
              <col className="w-[44px]" />
              <col className="w-[84px]" />
              <col />
              <col className="w-[116px]" />
              <col className="w-[96px]" />
              <col className="w-[96px]" />
              <col className="w-[104px]" />
              <col className="w-[84px]" />
              <col className="w-[152px]" />
              {showBaseUrl && <col className={cn('w-[150px]', WIDE_ONLY)} />}
            </colgroup>
            <TableHeader>
              <TableRow>
                <TableHead>
                  <input type="checkbox" aria-label={t('Select APIs on this page')} checked={pageChecked} onChange={e => onCheck(rows.map(a => a.api_ref), e.target.checked)} />
                </TableHead>
                <TableHead className="w-20">{t('Method')}</TableHead>
                <ColumnHead label="Path" sortKey="path" sort={sort} onSort={onSort} align="left" />
                <ColumnHead label="Service" sortKey="service" sort={sort} onSort={onSort} />
                <ColumnHead label="Management Priority" sortKey="priority" sort={sort} onSort={onSort} />
                <ColumnHead label="Access Scope" sortKey="access_scope" sort={sort} onSort={onSort} />
                <ColumnHead
                  label={t('Spec Status')}
                  sortKey="status"
                  sort={sort}
                  onSort={onSort}
                 
                  hint={[t('Documented: an API in the uploaded spec'), t('Undocumented: an API in the code but not in the spec'), t('Shadow: an API in neither the spec nor the code, seen only in traffic'), t('No Spec: an API of a service with no spec to compare with')].join('\n')}
                />
                <ColumnHead label="Calls" sortKey="calls" sort={sort} onSort={onSort} align="right" />
                <TableHead>
                  <span className="inline-flex items-center gap-0.5">
                    {t('Source')}
                    <InfoHint hint={t('Where this API was found: Code (source code scan), Spec (uploaded spec), Log (collected logs)')}>
                      <span className="ml-0.5 grid size-4 place-items-center text-faint">
                        <Icon name="info" className="size-3.5" />
                      </span>
                    </InfoHint>
                  </span>
                </TableHead>
                {showBaseUrl && <ColumnHead label="Base URL" sortKey="base_url" sort={sort} onSort={onSort} className={WIDE_ONLY} />}
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.length ? rows.map(a => (
                <Row key={a.api_ref} a={a} runId={runId} picked={a.api_ref === picked} onPick={onPick} showBaseUrl={showBaseUrl}
                  checked={checked.has(a.api_ref)} onCheck={on => onCheck([a.api_ref], on)} />
              )) : <TableRow className="hover:bg-transparent"><TableCell colSpan={columns} className="h-[440px] align-middle">
                {filtered ? <Empty title="No APIs Match" text="Try other filters." /> : <Empty title="No APIs in This Run" />}
              </TableCell></TableRow>}
              {/* A bigger page size keeps the old rows on screen while the rest load: say so instead of blank rows. */}
              {rows.length > 0 && (apis.isPlaceholderData && rows.length < pageSize
                ? <TableRow className="hover:bg-transparent"><TableCell colSpan={columns} role="status" className="py-6 text-center text-muted-foreground">{t('Loading…')}</TableCell></TableRow>
                : <PadRows count={pageSize - rows.length} cols={columns} className={ROW} />)}
            </TableBody>
          </Table>
          {apis.isError && rows.length > 0 && <ErrorState error={apis.error} what="APIs" onRetry={() => void apis.refetch()} />}
          {total !== undefined && <Pager page={page} size={pageSize} total={total} setPage={setPage} setSize={setPageSize} label={t('Pages')} always />}
        </>
      )}
    </>
  );
}

// The panel lies over the list, from the right edge of the screen, so the list keeps every column.
const PANEL_LIMITS: WidthLimits = { min: 420, max: 1000, initial: 600, step: 40 };
// The table keeps at least this much beside the panel. When the page is too narrow for that (a laptop with the
// SADE AI chat open), the panel takes the whole page instead of leaving a strip of table no one can read.
const MIN_TABLE = 480;

// The page area's width (the box beside the sidebar), which shrinks while the SADE AI chat is docked.
function usePageWidth() {
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const page = document.getElementById('content')?.parentElement;
    if (!page || typeof ResizeObserver === 'undefined') return;
    const measure = () => setWidth(page.getBoundingClientRect().width);
    const observer = new ResizeObserver(measure);
    observer.observe(page);
    measure();
    return () => observer.disconnect();
  }, []);
  return width;
}

// Shown on the filter bar from the start: what a security reviewer filters by most.
const PINNED_FILTERS = ['label', 'access_scope', 'method', 'usage', 'service'] as const;

export function InventoryPage() {
  const t = useT();
  const { run, latest } = useRun();
  const [params, setParams] = useSearchParams();
  const [width, setWidth] = usePanelWidth('sade.inventory.panelWidth', PANEL_LIMITS);
  const page = usePageWidth();
  const fills = page > 0 && page - PANEL_LIMITS.min < MIN_TABLE;
  // Beside the table: the chosen width, narrowed so the table keeps MIN_TABLE. Too narrow for both: the whole page.
  const shownWidth = page > 0 && !fills ? Math.min(width, page - MIN_TABLE) : width;
  const picked = params.get('api');
  // Each pick is a history entry, so Back returns to the previous API or closes the panel.
  const pick = (ref: string | null) =>
    setParams(prev => {
      const next = new URLSearchParams(prev);
      if (ref) next.set('api', ref);
      else next.delete('api');
      return next;
    });
  const linkedRunId = params.get('run_id');
  const runId = linkedRunId || (run.kind === 'ready' ? run.runId : null);
  const open = picked !== null && runId !== null;
  // APIs ticked for a test run; none ticked tests every API the filters list. ?test= opens Configure test:
  // `all` for the ticked (or filtered) APIs, or one api_ref (from API details).
  const [checked, setChecked] = useState<ReadonlySet<string>>(new Set());
  const check = (refs: string[], on: boolean) => setChecked(prev => {
    const next = new Set(prev);
    for (const r of refs) if (on) next.add(r); else next.delete(r);
    return next;
  });
  const testParam = params.get('test');
  const setTest = (value: string | null) => setParams(prev => {
    const next = new URLSearchParams(prev);
    if (value) next.set('test', value); else next.delete('test');
    return next;
  }, { replace: true });
  const [started, setStarted] = useState<DastTestRun | null>(null);
  const testRefs = testParam && testParam !== 'all' ? [testParam] : checked.size ? [...checked] : null;
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') pick(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);
  return (
    <>
      <PageHead title={t('Inventory')} />
      <section className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-line bg-card px-6 py-5">
        <h2 className="m-0 text-[18px] font-semibold">{t('Test your APIs')}</h2>
        <Button onClick={() => setTest('all')} disabled={!runId}>
          {checked.size ? t('Run test on {n} APIs', { n: checked.size }) : t('Run test')}
        </Button>
      </section>
      {/* Stored log rows no API can take (no service.name, no host.name). */}
      {!params.get('scan_id') && <UnknownServiceNote rows={latest?.logs?.unknown_service_rows} />}
      <Section>
        {linkedRunId && runId ? <ApiTable key={runId} runId={runId} picked={picked} onPick={pick} checked={checked} onCheck={check} /> :
          <RunGate what="APIs">{id => <ApiTable key={id} runId={id} picked={picked} onPick={pick} checked={checked} onCheck={check} />}</RunGate>}
      </Section>
      {testParam && runId && <ConfigureTest runId={runId} apiRefs={testRefs} query={readInventoryParams(params).query}
        onClose={() => setTest(null)} onStarted={run => { setTest(null); setChecked(new Set()); setStarted(run); }} />}
      {started && <div role="status" className="fixed bottom-6 left-1/2 z-50 flex -translate-x-1/2 items-center gap-4 rounded-lg bg-[#1f2329] px-5 py-3 text-[14px] text-white shadow-xl">
        <span>{t('Test run created.')} <Link to={'/dast/' + started.id} className="font-medium text-sky-300 underline underline-offset-2">{t('View results')}</Link></span>
        <button type="button" aria-label={t('Close')} onClick={() => setStarted(null)} className="text-white/70 hover:text-white"><Icon name="close" className="size-4" /></button>
      </div>}
      {/* Pinned to the page's right edge, which moves left while the SADE AI chat is docked (--sade-chat-push). */}
      {open && (
        <div
          className={'fixed top-(--sade-shell-inset) right-[calc(var(--sade-shell-inset)+var(--sade-chat-push,0px))] bottom-(--sade-shell-inset) z-30 ' + (fills ? '' : 'w-[min(var(--panel-w),calc(100vw-var(--sade-sbw)-48px-var(--sade-chat-push,0px)))]')}
          style={fills ? { width: page } : { '--panel-w': `${shownWidth}px` } as CSSProperties}
          data-fills-page={fills || undefined}
        >
          {!fills && <PanelResizer width={width} onWidth={setWidth} limits={PANEL_LIMITS} />}
          <aside
            className={'h-full overflow-y-auto bg-card text-[14px] ' + (fills ? 'rounded-xl border' : 'rounded-r-xl border-l shadow-[-24px_0_48px_-20px_rgb(15_23_42/.28)]')}
            aria-label={t('API Details')}
          >
            <ApiPanel key={picked} runId={runId} apiRef={picked} onClose={() => pick(null)} />
          </aside>
        </div>
      )}
    </>
  );
}
