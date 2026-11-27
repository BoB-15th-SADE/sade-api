// Route maps show only gateway forwarding rules read from repository configuration (code_flow route edges)
// and the gateway rules the scanner could not model. Services, endpoints, calls and scan progress live in
// the Code inventories and Repositories tabs. Motion marks rows arriving only; reduced motion skips it.
import { useState } from 'react';
import { motion } from 'motion/react';
import { ArrowRightIcon, ChevronRightIcon, ExternalLinkIcon } from 'lucide-react';
import { useManagement, type Inventories } from '../../api/management';
import { Empty, ErrorState, Loading } from '../../components/states';
import { Hint, Method, Tag, Time } from '../../components/values';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { useT } from '../../i18n/i18n';
import { cn } from '@/lib/utils';
import { Download } from './shared';
import { ColumnFilter } from './column-filter';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';

type Evidence = { file: string; line?: number | null; handler?: string };
type FlowNode = { kind: string; name?: string; host?: string; port?: number | null; scheme?: string; system?: string };
type Api = { path: string; method: string };
type Route = { profile?: string; route_id?: string; raw_rewrite?: string; match: { kind: string; path: string; methods?: string[] }; rewrite: { kind: string; from?: string; to?: string } | null; payload_passthrough: boolean | null };
type Edge = {
  kind: string; from: string; to: string; basis?: string; resolution?: string; evidence?: Evidence[]; via?: Evidence[];
  route?: Route; entry_api?: Api; target_api?: Api; target_hint?: string; http_call?: Api & { library?: string };
  database?: { operation?: string; tables?: { name: string }[]; entity_type?: string };
};
type Issue = { at: string; code: string; detail: string };
type Flow = { repo: { url?: string; name: string; commit: string | null }; scan: { id: string; status?: string; issues: Issue[] }; nodes: Record<string, FlowNode>; edges: Edge[] };
type RouteMap = Inventories['routes'][number];

const PAYLOAD = 'GATEWAY_PAYLOAD_UNRESOLVED';
const ISSUE_LABEL: Record<string, string> = {
  GATEWAY_PAYLOAD_UNRESOLVED: 'Body forwarding not analyzed',
  GATEWAY_REWRITE_UNRESOLVED: 'Gateway rewrite not modelled',
};
// Where a rule sends requests is shown only when the scanner is not sure; a confirmed target needs no mark.
const TARGET_DOUBT: Record<string, { label: string; tone: 'amber' | 'danger' }> = {
  candidate: { label: 'Target inferred', tone: 'amber' },
  unresolved: { label: 'Target not found', tone: 'danger' },
};

function nodeLabel(node: FlowNode | undefined, id: string) {
  if (!node) return id;
  if (node.kind === 'service') return node.name ?? id;
  if (node.kind === 'database') return `${node.system ?? 'db'} ${node.host ?? ''}${node.name ? '/' + node.name : ''}`.trim();
  if (node.kind === 'http_endpoint') return `${node.scheme ?? 'http'}://${node.host ?? '?'}${node.port ? ':' + node.port : ''}`;
  return node.name ?? node.host ?? id;
}

function sourceUrl(flow: Flow, e: Evidence) {
  if (!flow.repo.url || !flow.repo.commit) return null;
  return `${flow.repo.url}/blob/${flow.repo.commit}/${e.file.split('/').map(encodeURIComponent).join('/')}${e.line ? `#L${e.line}` : ''}`;
}

function Source({ flow, evidence }: { flow: Flow; evidence: Evidence[] | undefined }) {
  if (!evidence?.length) return <span className="text-faint">—</span>;
  const first = evidence[0], url = sourceUrl(flow, first), label = `${first.file.split('/').pop()}${first.line ? ':' + first.line : ''}`;
  const link = url ? <a href={url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 font-mono text-xs text-primary-text hover:underline">{label}<ExternalLinkIcon className="size-3" /></a> : <span className="font-mono text-xs">{label}</span>;
  return <span className="inline-flex items-center gap-1.5">{link}{evidence.length > 1 && <Hint hint={evidence.slice(1).map(e => `${e.file}${e.line ? ':' + e.line : ''}`).join('\n')}><span className="rounded bg-sunk px-1 text-[12px] text-muted-foreground">+{evidence.length - 1}</span></Hint>}</span>;
}

// Fixed widths: filtering never re-measures the columns. Path takes the rest.
const RULE_WIDTH = ['w-48', undefined, 'w-48', 'w-64', 'w-48'];
const rulePath = (route: Route) => route.match.kind === 'segment_prefix' ? `${route.match.path.replace(/\/$/, '')}/**` : route.match.path;
const rewriteText = (route: Route) => route.raw_rewrite ?? (route.rewrite?.kind === 'replace_prefix' ? `${route.rewrite.from} ${route.rewrite.to || '/'}` : '');

function GatewayRules({ flow, rules, issuesAt }: { flow: Flow; rules: { edge: Edge; index: number }[]; issuesAt: Map<number, Issue[]> }) {
  const t = useT();
  const [search,setSearch] = useState(''), [targets,setTargets] = useState<string[]>([]), [open,setOpen] = useState<Set<string>>(new Set());
  if (!rules.length) return <Empty title="No gateway rules" />;
  const facts = rules.map(rule => ({ ...rule, target: nodeLabel(flow.nodes[rule.edge.to], rule.edge.to) }));
  const targetCounts = [...facts.reduce((m, f) => m.set(f.target, (m.get(f.target) ?? 0) + 1), new Map<string, number>())];
  const query = search.trim().toLowerCase(), filtersOn = !!query || targets.length > 0;
  const shown = facts.filter(f => {
    const route = f.edge.route!;
    const text = [rulePath(route), route.route_id, rewriteText(route), f.target, route.profile, ...(route.match.methods ?? [])].filter(Boolean).join(' ').toLowerCase();
    return (!query || text.includes(query)) && (!targets.length || targets.includes(f.target));
  });
  const clearFilters = () => { setSearch(''); setTargets([]); };
  const byGateway = new Map<string, { gateway: string; profile?: string; list: typeof shown }>();
  for (const rule of shown) {
    const gateway = rule.edge.from, profile = rule.edge.route?.profile;
    const key = `${gateway}\0${profile ?? ''}`, group = byGateway.get(key);
    if (group) group.list.push(rule);
    else byGateway.set(key, { gateway, profile, list: [rule] });
  }
  // Groups start folded; while searching or filtering every matching group is shown open.
  const isOpen = (key: string) => filtersOn || open.has(key), allOpen = [...byGateway.keys()].every(isOpen);
  const toggle = (key: string) => setOpen(current => { const next = new Set(current); if (next.has(key)) next.delete(key); else next.add(key); return next; });
  let n = 0;
  return <div>
    <div className="flex flex-wrap items-center gap-3 border-t border-line px-5 py-3">
      <Input type="search" className="max-w-sm min-w-56 flex-1" aria-label={t('Search gateway rules')} placeholder={t('Path, route ID, rewrite or target')} value={search} onChange={e => setSearch(e.target.value)} />
      <span className="text-xs tabular-nums text-muted-foreground">{filtersOn ? t('{shown} of {n} rules', { shown: shown.length, n: rules.length }) : t('{n} rules', { n: rules.length })}</span>
      {filtersOn && <Button variant="ghost" size="sm" onClick={clearFilters}>{t('Clear filters')}</Button>}
      {!filtersOn && byGateway.size > 0 && <Button variant="ghost" size="sm" className="ml-auto" onClick={() => setOpen(allOpen ? new Set() : new Set(byGateway.keys()))}>{t(allOpen ? 'Collapse all' : 'Expand all')}</Button>}
    </div>
    <Table className="min-w-[1040px] table-fixed"><TableHeader><TableRow>
      <TableHead className={RULE_WIDTH[0]}>{t('Route ID')}</TableHead>
      <TableHead className={RULE_WIDTH[1]}>{t('Path')}</TableHead>
      <TableHead className={RULE_WIDTH[2]}>{t('Rewrite')}</TableHead>
      <TableHead className={RULE_WIDTH[3]}><ColumnFilter label={t('Forwards to')} selected={targets} onChange={setTargets} options={targetCounts.map(([value, c]) => ({ value, count: c, mono: true, label: value }))} /></TableHead>
      <TableHead className={RULE_WIDTH[4]}>{t('Source')}</TableHead>
    </TableRow></TableHeader>
    {!shown.length && <TableBody><TableRow><TableCell colSpan={5} className="py-10 text-center text-sm text-muted-foreground">{t('No matching rules')}<Button variant="link" size="sm" onClick={clearFilters}>{t('Clear filters')}</Button></TableCell></TableRow></TableBody>}
    {[...byGateway.entries()].map(([key, { gateway, profile, list }]) => <TableBody key={key}>
      <TableRow className="bg-sunk/50 hover:bg-sunk"><TableCell colSpan={5} className="p-0"><button type="button" aria-expanded={isOpen(key)} disabled={filtersOn} onClick={() => toggle(key)} className="flex w-full items-center gap-2 px-2 py-2 text-left disabled:cursor-default">
        <ChevronRightIcon aria-hidden className={cn('size-4 shrink-0 text-muted-foreground transition-transform', isOpen(key) && 'rotate-90')} />
        <span className="text-[14px] font-semibold">{nodeLabel(flow.nodes[gateway], gateway)}</span>{profile && <span className="rounded bg-muted px-1.5 py-0.5 text-xs">{profile}</span>}<span className="text-xs tabular-nums text-muted-foreground">{t('{n} rules', { n: list.length })}</span>
      </button></TableCell></TableRow>
      {isOpen(key) && list.map(({ edge, index, target: targetLabel }) => {
        const route = edge.route!, methods = route.match.methods?.filter(m => m !== '*') ?? [], i = n++;
        const issues = (issuesAt.get(index) ?? []).filter(issue => issue.code !== PAYLOAD), doubt = TARGET_DOUBT[edge.resolution ?? ''];
        const path = rulePath(route);
        return <motion.tr key={index} data-rule className="border-b border-line align-top transition-colors hover:bg-hover" initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ duration: 0.2, delay: Math.min(i, 12) * 0.03 }}>
          <TableCell className="font-mono text-xs">{route.route_id ? <span className="block truncate" title={route.route_id}>{route.route_id}</span> : <span className="font-sans text-faint">—</span>}</TableCell>
          <TableCell><span className="flex min-w-0 items-center gap-2">{methods.length ? methods.map(m => <Method key={m} method={m} className="shrink-0" />) : <span className="shrink-0 text-[12px] font-semibold text-faint">ALL</span>}<span className="truncate font-mono text-[14px]" title={path}>{path}</span></span></TableCell>
          <TableCell className="font-mono text-xs">{route.raw_rewrite ? <Hint hint={route.raw_rewrite}><span className="font-sans text-amber">{t('Rewrite not analyzed')}</span></Hint> : route.rewrite?.kind === 'replace_prefix' ? <span className="flex min-w-0 items-center gap-1.5"><span className="truncate" title={route.rewrite.from}>{route.rewrite.from}</span><ArrowRightIcon className="size-3 shrink-0 text-faint" /><span className="truncate" title={route.rewrite.to || '/'}>{route.rewrite.to || '/'}</span></span> : route.rewrite?.kind === 'identity' ? <span className="font-sans text-muted-foreground">{t('Unchanged')}</span> : !route.rewrite ? <span className="font-sans text-amber">{t('Rewrite not analyzed')}</span> : route.rewrite.kind}</TableCell>
          <TableCell><span className="block truncate font-mono text-[14px]" title={targetLabel}>{targetLabel}</span>{(doubt || issues.length > 0) && <span className="mt-1 flex flex-wrap gap-1.5">{doubt && <Tag tone={doubt.tone}>{t(doubt.label)}</Tag>}{issues.map((issue, k) => <Tag key={k} tone="amber" hint={issue.detail}>{t(ISSUE_LABEL[issue.code] ?? issue.code)}</Tag>)}</span>}</TableCell>
          <TableCell className="truncate"><Source flow={flow} evidence={edge.evidence} /></TableCell>
        </motion.tr>;
      })}
    </TableBody>)}
    </Table>
  </div>;
}

// Scanner file references look like "path/File.java:42"; link them to the scanned commit.
function IssueDetail({ flow, text }: { flow: Flow; text: string }) {
  const parts = text.split(/(\S+\.\w+:\d+)/g);
  return <span className="font-mono text-xs [overflow-wrap:anywhere]">{parts.map((part, i) => {
    const m = /^(\S+\.\w+):(\d+)$/.exec(part), url = m && sourceUrl(flow, { file: m[1], line: Number(m[2]) });
    return url ? <a key={i} href={url} target="_blank" rel="noreferrer" className="text-primary-text hover:underline">{part}</a> : <span key={i}>{part}</span>;
  })}</span>;
}

const GATEWAY_ISSUES = new Set(['GATEWAY_PAYLOAD_UNRESOLVED', 'GATEWAY_REWRITE_UNRESOLVED']);

function RouteMapDetail({ map, repo }: { map: RouteMap; repo: string | undefined }) {
  const t = useT();
  const href = `/api/v1/sources/code/scans/${encodeURIComponent(map.scan_id)}/artifacts/code_flow`;
  const flow = useManagement<Flow>(`/sources/code/scans/${map.scan_id}/artifacts/code_flow`);
  if (flow.isLoading) return <Loading />;
  if (flow.error) return <ErrorState error={flow.error} what="route map" onRetry={() => void flow.refetch()} />;
  const data = flow.data!;
  // Only gateway issues belong here: those attached to a route rule, and rules that could not be written at all.
  const issuesAt = new Map<number, Issue[]>(), notModelled: Issue[] = [];
  for (const issue of data.scan.issues) {
    const m = /^\/edges\/(\d+)/.exec(issue.at), index = m ? Number(m[1]) : -1;
    if (index >= 0 && data.edges[index]?.kind === 'route') issuesAt.set(index, [...(issuesAt.get(index) ?? []), issue]);
    else if (index < 0 && GATEWAY_ISSUES.has(issue.code)) notModelled.push(issue);
  }
  const rules = data.edges.map((edge, index) => ({ edge, index })).filter(({ edge }) => edge.kind === 'route' && edge.route);
  // The scanner does not analyze body filters yet, so this flag is either on every rule (one note) or on some (shown per rule).
  const payloadUnknown = rules.filter(({ index }) => issuesAt.get(index)?.some(issue => issue.code === PAYLOAD)).length;
  const commit = data.repo.commit;
  return <div>
    <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
      <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1"><p className="text-[16px] font-semibold">{repo ?? data.repo.name}</p><span className="flex items-center gap-3 text-xs text-muted-foreground">{commit && (data.repo.url ? <a className="font-mono hover:underline" href={`${data.repo.url}/commit/${commit}`} target="_blank" rel="noreferrer">{commit.slice(0, 7)}</a> : <span className="font-mono">{commit.slice(0, 7)}</span>)}<Time value={map.created_at} why="Not available" /></span></div>
      <div className="flex items-center gap-4">{payloadUnknown > 0 && <Tag hint={t('The scanner does not yet check whether gateway filters change request or response bodies.')}>{t('Body forwarding not analyzed')}{payloadUnknown < rules.length && ` (${payloadUnknown})`}</Tag>}<Download name="code_flow.json" href={href} /></div>
    </div>
    <GatewayRules flow={data} rules={rules} issuesAt={issuesAt} />
    {notModelled.length > 0 && <section aria-label={t('Rules not modelled')} className="border-t border-line px-5 py-4">
      <h4 className="mb-2 flex items-center gap-2 text-[14px] font-semibold">{t('Rules not modelled')}<span className="rounded-full bg-amber-bg px-2 text-xs font-normal tabular-nums text-amber">{notModelled.length}</span></h4>
      <ul className="grid gap-1.5">{notModelled.map((issue, k) => <li key={k} className="flex flex-wrap items-baseline gap-x-2 text-[14px]"><span className="text-muted-foreground">{t(ISSUE_LABEL[issue.code] ?? issue.code)}</span><IssueDetail flow={data} text={issue.detail} /></li>)}</ul>
    </section>}
  </div>;
}

export function RouteMaps({ routes, repoOfScan }: { routes: RouteMap[]; repoOfScan: Map<string, string> }) {
  const t = useT(), [picked,setPicked] = useState<string | null>(null);
  const current = routes.find(r => r.id === picked) ?? routes[0];
  if (!routes.length) return <Empty title="No route map" text="Added automatically when a scanned repository has supported gateway configuration." />;
  return <div>
    {routes.length > 1 && <div className="flex gap-2 overflow-x-auto border-b border-line px-5 py-3">{routes.map(r => {
      const selected = r.id === current.id;
      return <button key={r.id} type="button" aria-pressed={selected} onClick={() => setPicked(r.id)} className={cn('relative grid shrink-0 gap-0.5 rounded-lg border px-3.5 py-2 text-left transition-colors', selected ? 'border-primary bg-primary-softer' : 'border-line hover:bg-hover')}>
        <span className="text-sm font-medium">{repoOfScan.get(r.scan_id) ?? r.scan_id.slice(0, 8)}</span>
        <span className="flex items-center gap-2 text-xs text-muted-foreground"><span className="tabular-nums">{t('{n} rules', { n: r.count })}</span><Time value={r.created_at} why="Not available" /></span>
      </button>;
    })}</div>}
    <RouteMapDetail key={current.id} map={current} repo={repoOfScan.get(current.scan_id)} />
  </div>;
}
