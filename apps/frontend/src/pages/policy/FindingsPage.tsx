import { Fragment, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { useSearchParams } from 'react-router';
import {
  byCategory, FINDING_STATUSES, POLICY_CATEGORIES, SEVERITIES, useFindingsPage, usePolicyGet,
  type Finding, type FindingSort, type FindingsQuery, type Policies, type Severity, type SortOrder,
} from '../../api/policy';
import { Icon } from '../../components/Icon';
import { Section } from '../../components/section';
import { Empty, ErrorState, Loading } from '../../components/states';
import { Method, Text, Time } from '../../components/values';
import { LangScope, useT, type T } from '../../i18n/i18n';
import { PageHead } from '../../layout/Shell';
import { Button } from '@/components/ui/button';
import { DropdownMenu, DropdownMenuCheckboxItem, DropdownMenuContent, DropdownMenuTrigger } from '@/components/ui/dropdown-menu';
import { Input } from '@/components/ui/input';
import { TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { cn } from '@/lib/utils';
import { FindingDetail } from './FindingDetail';
import { categoryText, endpointOf, owaspText, ResponseCodes, STATUS_LABEL, StatusTag, statusOf, targetLine, useServerPages } from './FindingParts';
import { loadPref, PadRows, Pager, pageRows, savePref, usePaged } from './Pager';
import { SampleBadge } from './sample';
import { SCORE_KO } from './score-words';
import { control, SEVERITY_LABEL, SeverityTag } from './ui';

// Score (formerly Findings). Filters live in the URL so links like /score?policy=x or
// ?category=data&severity=critical,high open filtered.
// severity, category and status hold comma separated lists, as the API takes them.
const KEYS = ['severity', 'policy', 'category', 'status', 'q'] as const;
type Filters = Record<(typeof KEYS)[number], string>;
const NONE: Filters = { severity: '', policy: '', category: '', status: '', q: '' };
// status "all" is only written when nothing else is, so an empty URL can mean the default view.
const ALL = 'all';
const split = (v: string) => v.split(',').filter(Boolean);

const VIEWS: { id: string; label: string; filters: Partial<Filters> }[] = [
  { id: 'open', label: 'All Open Findings by Severity', filters: { status: 'open' } },
  { id: 'data', label: 'Sensitive Data', filters: { category: 'data' } },
  { id: 'exposure', label: 'Exposed Endpoints', filters: { category: 'exposure' } },
  { id: 'egress', label: 'Data Egress', filters: { category: 'egress' } },
];
const viewFilters = (id: string): Filters => ({ ...NONE, ...VIEWS.find(v => v.id === id)?.filters });
const same = (a: Filters, b: Filters) => KEYS.every(k => a[k] === b[k]);

function readFilters(params: URLSearchParams): Filters {
  if (!KEYS.some(k => params.has(k))) return viewFilters(params.get('view') ?? 'open');
  const f = Object.fromEntries(KEYS.map(k => [k, params.get(k) ?? ''])) as Filters;
  return { ...f, status: f.status === ALL ? '' : f.status };
}
function writeFilters(f: Filters): URLSearchParams {
  const next = new URLSearchParams();
  const view = VIEWS.find(v => same(viewFilters(v.id), f));
  if (view) next.set('view', view.id);
  for (const k of KEYS) if (f[k]) next.set(k, f[k]);
  if (![...next.keys()].length) next.set('status', ALL);
  return next;
}

// One column list for the flat table and every grouped row, so all of them line up (table-layout: fixed).
// Triggered On has no width and takes what is left; the table scrolls sideways below its minimum width.
// The backend sorts by severity, category and first_seen only; the other columns are not sortable.
const COLUMNS: { label: string; width?: number; sort?: FindingSort; first?: SortOrder }[] = [
  { label: 'Severity', width: 150, sort: 'severity', first: 'desc' },
  { label: 'Module', width: 190, sort: 'category', first: 'asc' },
  { label: 'Detection Time', width: 150, sort: 'first_seen', first: 'desc' },
  { label: 'Triggered On' },
  { label: 'Status', width: 120 },
  { label: 'Response Codes', width: 140 },
  { label: 'OWASP', width: 104 },
  { label: 'Policy', width: 240 },
];
const TABLE_CLASS = 'w-full table-fixed min-w-[1320px] caption-bottom text-sm';
// The page fills the Shell's scroll box (viewport minus its 8px insets, 1px borders and main's 24px padding), so the
// page itself never scrolls; the table and the panel body do. min-h keeps it usable on very short screens.
// Phones get a page that flows instead, with the table capped, since the toolbar alone would fill the screen.
const PAGE_CLASS = 'flex min-w-0 flex-col gap-4 md:h-[calc(100dvh-66px)] md:min-h-[480px] md:overflow-hidden';
const FIT_FROM = 768;
const ROW_CLASS = 'h-11';
function FindingCols() {
  return <colgroup>{COLUMNS.map(c => <col key={c.label} style={c.width ? { width: c.width } : undefined} />)}</colgroup>;
}

const DEFAULT_SORT: { sort: FindingSort; order: SortOrder } = { sort: 'severity', order: 'desc' };
const SIZE_KEY = 'sade.findings.pageSize';
// Grouped mode groups one large page; the rows of each last-level group are paged on screen.
const GROUP_LIMIT = 500;

// Group levels, outermost first. Type is the policy.
type Level = 'category' | 'severity' | 'policy';
const LEVEL_LABEL: Record<Level, string> = { category: 'Module', severity: 'Severity', policy: 'Type' };
const LEVELS: Level[] = ['category', 'severity', 'policy'];

interface GroupNode { id: string; level: Level; key: string; depth: number; rows: Finding[]; children: GroupNode[] | null }

const levelKey = (f: Finding, level: Level) => (level === 'severity' ? f.severity : level === 'policy' ? f.policy_id : f.category);
// Severity and module groups keep their natural order; types follow the order the rows were sorted in.
const LEVEL_ORDER: Record<Level, string[]> = { severity: [...SEVERITIES], category: POLICY_CATEGORIES.map(([id]) => id), policy: [] };

function buildTree(rows: Finding[], chain: Level[], depth = 0, parent = ''): GroupNode[] {
  const level = chain[depth]!;
  const groups = new Map<string, Finding[]>();
  for (const f of rows) groups.set(levelKey(f, level), [...(groups.get(levelKey(f, level)) ?? []), f]);
  const order = LEVEL_ORDER[level], at = (k: string) => (order.includes(k) ? order.indexOf(k) : order.length);
  return [...groups.keys()].sort((a, b) => at(a) - at(b)).map(key => {
    const id = `${parent}/${level}:${key}`, group = groups.get(key)!;
    return { id, level, key, depth, rows: group, children: depth + 1 < chain.length ? buildTree(group, chain, depth + 1, id) : null };
  });
}
// Indent inside the first column only, so the other columns stay put.
const indent = (depth: number): CSSProperties => ({ paddingLeft: 20 + depth * 18 });

// The page's height in px: the room left in the Shell's scroll box below the page's top edge. The CSS class
// guesses the same without the banner Shell may show above the page; this measures, so the banner fits too.
function useFitHeight() {
  const ref = useRef<HTMLDivElement>(null);
  const [height, setHeight] = useState<number | null>(null);
  useLayoutEffect(() => {
    const el = ref.current, main = el?.closest('main'), box = main?.parentElement;
    if (!el || !main || !box) return;
    const fit = () => {
      if (!box.clientHeight) return; // no layout (tests)
      if (!window.matchMedia(`(min-width: ${FIT_FROM}px)`).matches) { setHeight(null); return; }
      const top = el.getBoundingClientRect().top - box.getBoundingClientRect().top + box.scrollTop - box.clientTop;
      const pad = parseFloat(getComputedStyle(main).paddingBottom) || 0;
      setHeight(Math.max(480, Math.floor(box.clientHeight - top - pad)));
    };
    fit();
    const watch = new ResizeObserver(fit);
    watch.observe(box);
    watch.observe(main);
    return () => watch.disconnect();
  }, []);
  return [ref, height] as const;
}

// Waits for a pause in typing before the search reaches the URL and the API.
function SearchBox({ initial, onSearch }: { initial: string; onSearch: (q: string) => void }) {
  const t = useT(), [text, setText] = useState(initial);
  useEffect(() => {
    if (text.trim() === initial) return;
    const timer = setTimeout(() => onSearch(text.trim()), 300);
    return () => clearTimeout(timer);
  }, [text, initial, onSearch]);
  return (
    <label className="min-w-[200px] flex-1 text-[14px]"><span className="sr-only">{t('Search Findings')}</span>
      <Input type="search" placeholder={t('Search Findings')} value={text} onChange={e => setText(e.target.value)} />
    </label>
  );
}

function Select({ label, value, onChange, className, children }: { label: string; value: string; onChange: (v: string) => void; className?: string; children: ReactNode }) {
  const t = useT();
  return (
    <label className="max-w-full text-[14px]"><span className="sr-only">{t(label)}</span>
      <select className={cn(control, 'h-8 max-w-full py-0', className)} value={value} onChange={e => onChange(e.target.value)}>{children}</select>
    </label>
  );
}

// A filter that takes several values. value and onChange carry the comma separated list, in option order.
function MultiFilter({ label, options, value, onChange, className }: { label: string; options: [string, string][]; value: string; onChange: (v: string) => void; className?: string }) {
  const t = useT(), chosen = split(value);
  const text = chosen.length ? options.filter(([id]) => chosen.includes(id)).map(([, l]) => t(l)).join(', ') || value : t('All');
  const toggle = (id: string) => {
    const next = chosen.includes(id) ? chosen.filter(c => c !== id) : [...chosen, id];
    onChange(options.map(([o]) => o).filter(o => next.includes(o)).join(','));
  };
  return (
    <div className="text-[14px]">
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button variant="outline" className={cn('h-8 justify-between font-normal', className)} aria-label={`${t(label)}: ${text}`}>
            <span className="truncate"><span className="text-muted-foreground">{t(label)}:</span> {text}</span><Icon name="chevron" className="size-3.5 rotate-90 text-muted-foreground" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start">
          {options.map(([id, l]) => (
            <DropdownMenuCheckboxItem key={id} checked={chosen.includes(id)} onCheckedChange={() => toggle(id)} onSelect={e => e.preventDefault()}>{t(l)}</DropdownMenuCheckboxItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
    </div>
  );
}

// Group levels as removable chips, outermost first, with a select that appends one more.
function GroupChain({ chain, onChange }: { chain: Level[]; onChange: (chain: Level[]) => void }) {
  const t = useT(), unused = LEVELS.filter(l => !chain.includes(l));
  return (
    <div role="group" aria-label={t('Group by')} className="flex shrink-0 flex-wrap items-center gap-1.5 border-b border-line px-5 py-2 text-[14px]">
      <span className="mr-1 text-muted-foreground">{t('Group by')}</span>
      {chain.map((l, i) => (
        <Fragment key={l}>
          {i > 0 && <Icon name="chevron" className="size-3 text-faint" />}
          <span className="inline-flex h-7 items-center gap-1 rounded-md border border-line bg-sunk pr-1 pl-2.5">
            {t(LEVEL_LABEL[l])}
            <button type="button" aria-label={t('Remove {name}', { name: t(LEVEL_LABEL[l]) })} onClick={() => onChange(chain.filter(x => x !== l))}
              className="grid size-5 place-items-center rounded text-muted-foreground hover:bg-hover hover:text-foreground"><Icon name="close" className="size-3" /></button>
          </span>
        </Fragment>
      ))}
      {!chain.length && <span className="text-muted-foreground">{t('None')}</span>}
      <select aria-label={t('Add group')} className={cn(control, 'ml-1 h-7 w-36 py-0')} value=""
        onChange={e => onChange(e.target.value === 'none' ? [] : [...chain, e.target.value as Level])}>
        <option value="" disabled>{t('Add group')}</option>
        {unused.map(l => <option key={l} value={l}>{t(LEVEL_LABEL[l])}</option>)}
        {!!chain.length && <option value="none">{t('None')}</option>}
      </select>
    </div>
  );
}

// Rows of one last-level group, paged on screen with their own page and size.
function GroupRows({ node, reset, open, onPick, onPage }: {
  node: GroupNode; reset: string; open: string | null; onPick: (f: Finding) => void; onPage: () => void;
}) {
  const t = useT(), paged = usePaged(node.rows, reset);
  return <>
    {paged.rows.map(f => <FindingRow key={f.id} finding={f} open={open === f.id} onPick={onPick} depth={node.depth + 1} />)}
    <PadRows count={pageRows(paged) - paged.rows.length} cols={COLUMNS.length} className={ROW_CLASS} />
    {paged.total > paged.size && <TableRow className="hover:bg-transparent">
      <TableCell colSpan={COLUMNS.length} className="p-0">
        <Pager label={t('Pages of {name}', { name: groupName(t, node) })} page={paged.page} size={paged.size} total={paged.total}
          setPage={n => { paged.setPage(n); onPage(); }} setSize={n => { paged.setSize(n); onPage(); }} />
      </TableCell>
    </TableRow>}
  </>;
}

const groupName = (t: T, n: GroupNode) => n.level === 'severity' ? t(SEVERITY_LABEL[n.key as Severity])
  : n.level === 'category' ? categoryText(t, n.key) ?? n.key : n.rows[0]!.policy_name;

// Everything on the screen, shared tags and pager included, reads Score's own Korean words first.
export function FindingsPage() {
  return <LangScope words={SCORE_KO}><ScoreScreen /></LangScope>;
}

function ScoreScreen() {
  const t = useT(), [params, setParams] = useSearchParams();
  const filters = useMemo(() => readFilters(params), [params]);
  const [pageRef, fitHeight] = useFitHeight();
  const [sort, setSort] = useState(DEFAULT_SORT);
  const [chain, setChain] = useState<Level[]>(LEVELS), [open, setOpen] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<Finding | null>(null);
  const [size, setSizeState] = useState(() => loadPref(SIZE_KEY, 10));
  // A new key empties the search box when a view or Clear filters replaces the query.
  const [searchKey, setSearchKey] = useState(0);
  const grouped = chain.length > 0;
  const query: FindingsQuery = {
    severity: filters.severity || undefined, policy: filters.policy || undefined, category: filters.category || undefined,
    status: filters.status || undefined, q: filters.q || undefined, ...sort,
  };
  const reset = JSON.stringify({ query, size, grouped });
  const pages = useServerPages(reset, size);
  const findings = useFindingsPage(query, grouped ? { limit: GROUP_LIMIT, offset: 0 } : pages.param);
  const policyList = usePolicyGet<Policies>('/policies');
  const policies = useMemo(() => new Map((policyList.data?.items ?? []).map(p => [p.id, p])), [policyList.data]);
  const items = findings.data?.items ?? [];
  const total = findings.data?.total ?? items.length;
  const filtered = KEYS.some(k => filters[k]);

  const update = useCallback((patch: Partial<Filters>) => setParams(p => writeFilters({ ...readFilters(p), ...patch }), { replace: true }), [setParams]);
  const search = useCallback((q: string) => update({ q }), [update]);
  const chooseView = (id: string) => { setParams(writeFilters(viewFilters(id)), { replace: true }); setSort(DEFAULT_SORT); setSearchKey(k => k + 1); };
  const clear = () => { setParams(writeFilters(NONE), { replace: true }); setSearchKey(k => k + 1); };
  const sortBy = (key: FindingSort, first: SortOrder) => setSort(s => ({ sort: key, order: s.sort === key ? (s.order === 'asc' ? 'desc' : 'asc') : first }));
  const pick = (f: Finding) => setSelected(s => (s?.id === f.id ? null : f));
  const closePanel = useCallback(() => setSelected(null), []);
  const flip = (id: string) => setOpen(s => { const next = new Set(s); if (next.has(id)) next.delete(id); else next.add(id); return next; });
  const changeChain = (next: Level[]) => { setChain(next); setOpen(new Set()); };
  const setPage = (n: number) => { pages.setPage(n); setSelected(null); };
  const setSize = (n: number) => { setSizeState(n); savePref(SIZE_KEY, n); setSelected(null); };
  const view = VIEWS.find(v => same(viewFilters(v.id), filters));

  const renderNodes = (nodes: GroupNode[]): ReactNode[] => nodes.flatMap(n => {
    const expanded = open.has(n.id);
    const head = (
      <TableRow key={n.id} className={cn(ROW_CLASS, 'hover:bg-hover')}>
        <TableCell colSpan={COLUMNS.length} className="text-[14px]" style={indent(n.depth)}>
          <button type="button" aria-expanded={expanded} onClick={() => flip(n.id)} className="inline-flex items-center gap-1.5 text-left">
            <Icon name="chevron" className={cn('size-3.5 text-muted-foreground transition-transform', expanded && 'rotate-90')} />
            {n.level === 'severity' ? <SeverityTag severity={n.key as Severity} /> : <span className={cn(n.level === 'category' && 'font-semibold')}>{groupName(t, n)}</span>}
            {' '}<span className="text-muted-foreground tabular-nums">({n.rows.length})</span>
          </button>
        </TableCell>
      </TableRow>
    );
    if (!expanded) return [head];
    return [head, ...(n.children ? renderNodes(n.children)
      : [<GroupRows key={`${n.id}#rows`} node={n} reset={reset} open={selected?.id ?? null} onPick={pick} onPage={closePanel} />])];
  });
  const from = total ? (pages.page - 1) * size + 1 : 0;

  return (
    <div ref={pageRef} data-findings-page className={PAGE_CLASS} style={fitHeight ? { height: fitHeight } : undefined}>
    <PageHead title={<span className="inline-flex items-center gap-2">{t('Score')}<SampleBadge path="/findings" /></span>} sub={t('What the policies found, most severe first.')} />
    <div className="flex min-h-0 flex-1 flex-col gap-4 md:flex-row">
      <Section className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
        {/* One wrapping toolbar; labels are for screen readers, the controls say what they hold. */}
        <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line px-5 py-2.5">
          <Select label="Saved View" value={view?.id ?? ''} onChange={chooseView} className="w-64">
            {!view && <option value="" disabled>{t('Custom')}</option>}
            {VIEWS.map(v => <option key={v.id} value={v.id}>{t(v.label)}</option>)}
          </Select>
          <SearchBox key={searchKey} initial={filters.q} onSearch={search} />
          <MultiFilter label="Severity" value={filters.severity} onChange={v => update({ severity: v })} className="w-44"
            options={SEVERITIES.map(s => [s, SEVERITY_LABEL[s]])} />
          <MultiFilter label="Module" value={filters.category} onChange={v => update({ category: v })} className="w-56" options={POLICY_CATEGORIES} />
          <MultiFilter label="Status" value={filters.status} onChange={v => update({ status: v })} className="w-44"
            options={FINDING_STATUSES.map(s => [s, STATUS_LABEL[s]])} />
          <Select label="Policy" value={filters.policy} onChange={v => update({ policy: v })} className="w-60">
            <option value="">{t('All policies')}</option>
            {filters.policy.includes(',') && <option value={filters.policy} disabled>{t('{n} policies', { n: split(filters.policy).length })}</option>}
            {byCategory(policyList.data?.items ?? []).map(g => (
              <optgroup key={g.id} label={t(g.label)}>{g.items.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}</optgroup>
            ))}
          </Select>
          {filtered && <Button variant="ghost" size="sm" onClick={clear}>{t('Clear filters')}</Button>}
        </div>
        <GroupChain chain={chain} onChange={changeChain} />

        {/* Only this area scrolls, both ways; the header row sticks to its top. */}
        <div data-table-scroll className="min-h-0 flex-1 overflow-auto max-md:max-h-[60vh]">
        {findings.isLoading ? <Loading /> : findings.error ? <ErrorState error={findings.error} what="findings" onRetry={() => void findings.refetch()} /> :
          !items.length ? <div className="grid h-full place-items-center"><Empty title="No findings" text={filtered ? 'Try a different filter.' : 'Run the policies to check the current results.'} /></div> :
            <table aria-label={t('Findings')} data-slot="table" className={TABLE_CLASS}>
              <FindingCols />
              <TableHeader className="sticky top-0 z-10 bg-card shadow-[inset_0_-1px_0_var(--color-line)] [&_th]:bg-card"><TableRow className={ROW_CLASS}>
                {COLUMNS.map(c => {
                  if (!c.sort) return <TableHead key={c.label}>{t(c.label)}</TableHead>;
                  const on = sort.sort === c.sort, key = c.sort, first = c.first!;
                  return (
                    <TableHead key={c.label} aria-sort={on ? (sort.order === 'asc' ? 'ascending' : 'descending') : 'none'}>
                      <button type="button" className={cn('inline-flex items-center gap-1 hover:text-foreground', on && 'text-foreground')} onClick={() => sortBy(key, first)}>
                        {t(c.label)}<span aria-hidden className={cn('text-[12px]', !on && 'text-faint')}>{on ? (sort.order === 'asc' ? '↑' : '↓') : '↕'}</span>
                      </button>
                    </TableHead>
                  );
                })}
              </TableRow></TableHeader>
              <TableBody>{grouped ? renderNodes(buildTree(items, chain))
                : <>
                    {items.map(f => <FindingRow key={f.id} finding={f} open={selected?.id === f.id} onPick={pick} depth={0} />)}
                    {/* Short pages are padded, so every page is as tall as the first and the pager stays put. */}
                    <PadRows count={pageRows({ size, total }) - items.length} cols={COLUMNS.length} className={ROW_CLASS} />
                  </>}</TableBody>
            </table>}
        </div>
        {!!items.length && !findings.error && <div className="shrink-0">
            {grouped
              ? <p className="border-t border-line px-5 py-2.5 text-right text-[14px] text-muted-foreground tabular-nums">
                  {items.length < total ? t('Grouped from the first {n} of {total} findings.', { n: items.length, total }) : t('{from}-{to} of {total}', { from: 1, to: items.length, total })}
                </p>
              : total <= size && pages.page === 1
                ? <p className="border-t border-line px-5 py-2.5 text-right text-[14px] text-muted-foreground tabular-nums">{t('{from}-{to} of {total}', { from, to: items.length, total })}</p>
                : <Pager label={t('Findings pages')} page={pages.page} size={size} total={total} setPage={setPage} setSize={setSize} />}
          </div>}
      </Section>
      {selected && <FindingDetail key={selected.id} finding={selected} policy={policies.get(selected.policy_id)} onClose={closePanel} onChange={setSelected} />}
    </div>
    </div>
  );
}

const cell = 'overflow-hidden whitespace-nowrap';
// depth is the group depth; the indent sits inside the first column only.
function FindingRow({ finding: f, open, onPick, depth }: { finding: Finding; open: boolean; onPick: (f: Finding) => void; depth: number }) {
  const t = useT(), line = targetLine(f.target), endpoint = endpointOf(f.target);
  return (
    <TableRow data-state={open ? 'selected' : undefined} className={cn(ROW_CLASS, 'cursor-pointer')} onClick={() => onPick(f)}>
      <TableCell className={cell} style={depth ? indent(depth) : undefined}><SeverityTag severity={f.severity} /></TableCell>
      <TableCell className={cn(cell, 'truncate text-[14px]')}><Text value={categoryText(t, f.category)} why="Not recorded" /></TableCell>
      <TableCell className={cn(cell, 'text-[14px] tabular-nums')}><Time value={f.first_seen} why="Not recorded" /></TableCell>
      <TableCell className={cell}>
        <button type="button" aria-expanded={open} title={line} onClick={e => { e.stopPropagation(); onPick(f); }}
          className="block w-full truncate text-left font-mono text-[14px] leading-5 hover:underline">
          {endpoint ? <><Method method={endpoint.method} />{' '}{endpoint.path}</> : line}
        </button>
      </TableCell>
      <TableCell className={cell}><StatusTag status={statusOf(f)} /></TableCell>
      <TableCell className={cell}><ResponseCodes codes={f.response_codes} /></TableCell>
      <TableCell className={cn(cell, 'font-mono text-xs')}>{owaspText(f)}</TableCell>
      <TableCell className={cn(cell, 'truncate text-[14px]')} title={f.policy_name}>{f.policy_name}</TableCell>
    </TableRow>
  );
}
