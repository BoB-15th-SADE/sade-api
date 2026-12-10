// Flow-specific node perspectives. Source and compact context stay visible; bounded lists
// and the API server pages live in their relevant perspectives. Inventory owns full API details.
import { useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { useApis, useTableReach } from '../../api/hooks';
import { encodeApiRef } from '../../api/client';
import { SOURCES, type FlowEdge, type FlowEdgeKind, type FlowNode, type TableReach, type TraceItem } from '../../api/types';
import { codeView, EXTERNAL_COLOR, FLOW_VIEW, LINE_GREY, type LineFlow } from '../../flow/appearance';
import { accessReading, databaseReading, peers, serviceName, type PeerRow, type SelectedApi } from '../../flow/panels';
import type { SummaryItem, SummaryRow } from '../../flow/summary';
import { hasTracePath, traceKey } from '../../flow/trace';
import { logicalReceiverOnly, unresolvedTotal, type ViewNode } from '../../flow/view';
import { Icon } from '../../components/Icon';
import { KeyValue, KeyValueList } from '../../components/section';
import { ErrorState, Loading } from '../../components/states';
import { Hint, Method, NoValue, SensitiveLabels, SOURCE_LABEL, Tag, Time } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Tabs, TabsList, TabsTrigger, TabsContent } from '@/components/ui/tabs';
import { PanelList } from './panel-list';
import { StablePage } from '../../components/stable-page';
import { PriorityBadge } from '../../components/priority';
import { OriginFacts, OriginSettings } from './client-origin';
import { ClientIpPanel } from './client-ips';
import { clientScope, nodeLabel } from '../../flow/grouping';
import { cn } from '@/lib/utils';
import { clip, SENSITIVE_SHOWN, toneClass } from '../inventory/display';
import { LabelTag, More } from '../inventory/look';
import { ROLE_VIEW, UNRESOLVED_KIND_LABEL } from './canvas';

// Server page size for the API perspective. Inventory retains the full API details.
export const PANEL_APIS = 10;

type PlainNode = ViewNode;

export function PanelHead({ title, kicker, marks, onClose }: { title: ReactNode; kicker: ReactNode; marks?: ReactNode; onClose?: () => void }) {
  const t = useT();
  return (
    <div className="flex items-start justify-between gap-3 px-5 pt-5 pb-3">
      <div className="min-w-0">
        <div className="flex items-center gap-1.5 text-[13px] text-muted-foreground">{kicker}</div>
        <h3 className="text-[17px] leading-snug font-semibold [overflow-wrap:anywhere]">{title}</h3>
        {marks && <div className="mt-1.5 flex flex-wrap gap-1">{marks}</div>}
      </div>
      {onClose && (
        <button type="button" className="grid size-7 flex-none place-items-center rounded-sm text-muted-foreground hover:bg-hover" onClick={onClose} aria-label={t('Close')}>
          <Icon name="close" />
        </button>
      )}
    </div>
  );
}

function Block({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  const t = useT();
  return (
    <section className="border-t border-line px-5 py-3.5">
      <h4 className="mb-2 flex items-baseline justify-between gap-2 text-[13px] font-semibold text-muted-foreground">
        <span>{t(title)}</span>
        {aside}
      </h4>
      {children}
    </section>
  );
}

// "Guessed" as quiet text, so it never looks like a badge.
function Estimated() {
  const t = useT();
  return (
    <Hint hint={t('Guessed, not confirmed.')}>
      <span className="text-[12.5px] text-muted-foreground">{t('Estimated')}</span>
    </Hint>
  );
}

function Labels({ labels, className }: { labels: readonly string[]; className?: string }) {
  const shown = clip(labels, SENSITIVE_SHOWN);
  return (
    <span className={cn('inline-flex flex-wrap items-center gap-1', className)}>
      {shown.shown.map(l => (
        <LabelTag key={l}>{l}</LabelTag>
      ))}
      <More n={shown.more} all={shown.all} />
    </span>
  );
}

// Two buttons sharing one line; each keeps its whole label, so a narrow panel puts them on two lines.
// Only services have APIs in Inventory.
function Actions({ onExplore, service, runId }: { onExplore: () => void; service: string | null; runId: string }) {
  const t = useT();
  return (
    <div className="flex flex-wrap gap-2 px-5 pb-4">
      <Button size="sm" className="min-w-fit flex-1" onClick={onExplore}>
        <Icon name="graph" />
        {t('Explore nearby connections')}
      </Button>
      {service && (
        <Button size="sm" variant="outline" className="min-w-fit flex-1" asChild>
          <Link to={`/inventory?service=${encodeURIComponent(service)}&run_id=${encodeURIComponent(runId)}`}>{t('View in Inventory')}</Link>
        </Button>
      )}
    </div>
  );
}

function Kicker({ v }: { v: PlainNode }) {
  const t = useT();
  return (
    <>
      <Icon name={ROLE_VIEW[v.role].icon} className="size-3.5" />
      {t(v.node.type === 'clients' && clientScope(v.node) !== 'partner' ? 'Clients' : ROLE_VIEW[v.role].label)}
    </>
  );
}

// Public and Sensitive, in the badge shape Inventory uses.
function Marks({ v }: { v: PlainNode }) {
  const t = useT();
  const publicMark = v.node.type !== 'clients' && v.exposed;
  if (!publicMark && !v.sensitive) return null;
  return (
    <>
      {publicMark && (
        <Hint hint={t('Marked Public in the selected analysis.')}>
          <span className={toneClass.public}>{t('Public')}</span>
        </Hint>
      )}
      {v.sensitive && <span className="inline-block rounded-sm bg-danger-bg px-1.5 py-px text-[13px] font-semibold text-danger">{t('Sensitive')}</span>}
    </>
  );
}

// Where the node was found, one short line under the name.
function SourceLine({ node }: { node: FlowNode }) {
  const t = useT();
  const on = SOURCES.filter(s => node.sources[s]);
  return <span className="text-[13px] text-muted-foreground" data-node-sources="">{t('Source')}: {on.length ? on.map(s => t(SOURCE_LABEL[s])).join(', ') : <NoValue why="No source recorded for this node." />}</span>;
}

// A single server page at a time. Query changes never display the previous query's rows.
export function ApiTable({ runId, service, total, onRelations }: { runId: string; service: string; total: number | null; onRelations: (api: SelectedApi) => void }) {
  const t = useT();
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(0);
  const query = useApis(runId, { service: [service], limit: PANEL_APIS, q: search.trim() || undefined });
  const pages = query.isPlaceholderData ? [] : query.data?.pages ?? [];
  const current = Math.min(page, Math.max(0, pages.length - 1));
  const seen = new Set(pages.slice(0, current).flatMap(p => p.items.map(a => a.api_key)));
  const rows = (pages[current]?.items ?? []).filter(a => { if (seen.has(a.api_key)) return false; seen.add(a.api_key); return true; });
  const loaded = new Set(pages.flatMap(p => p.items.map(a => a.api_key))).size;
  const next = async () => {
    if (current + 1 < pages.length) { setPage(current + 1); return; }
    const result = await query.fetchNextPage();
    if (!result.isError && (result.data?.pages.length ?? 0) > current + 1) setPage(current + 1);
  };
  const many = total === null || total > PANEL_APIS || !!search.trim();
  const paged = pages.length > 1 || current > 0 || !!query.hasNextPage;
  return (
    <Block title="API" aside={many && <span className="font-normal tabular-nums">{!search.trim() && total !== null ? t('{shown} of {total} loaded', { shown: loaded, total }) : t('{n} loaded', { n: loaded })}</span>}>
      {many && <Input aria-label={t('Search method or path')} placeholder={t('Search method or path')} className="mb-2 text-[13px]" value={search} onChange={e => { setSearch(e.target.value); setPage(0); }} />}
      <StablePage active={paged} resetKey={`${runId}|${service}|${search.trim()}`}>
      {query.isPending || query.isPlaceholderData ? <Loading /> : query.isError && !query.isFetchNextPageError ?
        <ErrorState error={query.error} what="APIs" onRetry={() => void query.refetch()} flush /> : rows.length ? (
          <ul className="m-0 flex list-none flex-col p-0" aria-label={t('API')}>
            {rows.map(a => <li key={a.api_key} className="flex flex-col gap-1 border-b border-line py-2 last:border-b-0" data-api={a.api_key}>
              <div className="flex min-w-0 items-center gap-2">
                <Link to={`/apis/${encodeApiRef(a.api_key)}?run_id=${encodeURIComponent(runId)}`} className="group flex min-w-0 flex-1 items-baseline gap-2" title={`${a.method} ${a.path_template}`}>
                  <Method method={a.method} /><span className="min-w-0 truncate font-mono text-[13.5px] group-hover:underline">{a.path_template}</span>
                </Link>
                {a.sensitive_labels.length > 0 && <span className="min-w-0 max-w-[45%] shrink-0" title={a.sensitive_labels.join(', ')}><Labels labels={a.sensitive_labels} className="max-w-full flex-nowrap [&>span]:min-w-0 [&>span]:truncate" /></span>}
                <PriorityBadge priority={a.priority} />
                <Hint hint={t('Relations show current graph evidence, not a recorded request trace.')}><button type="button" className="grid size-7 flex-none place-items-center rounded-md text-muted-foreground hover:bg-hover hover:text-foreground" onClick={() => onRelations(a)} aria-label={t('View relations for {method} {path}', { method: a.method, path: a.path_template })}><Icon name="graph" className="size-3.5" /></button></Hint>
              </div>
            </li>)}
          </ul>
        ) : <p className="text-[13px] text-muted-foreground">{t(search.trim() ? 'No APIs match this search.' : 'No additional APIs on this page.')}</p>}
      </StablePage>
      {query.isFetchNextPageError && <ErrorState error={query.error} what="more APIs" onRetry={() => void next()} flush />}
      {paged && <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[12px] text-muted-foreground">
        <Button size="sm" variant="outline" disabled={current === 0 || query.isFetchingNextPage} onClick={() => setPage(current - 1)} aria-label={t('Previous API page')}>{t('Previous')}</Button>
        <span>{t('Page {n}', { n: current + 1 })}</span>
        <Button size="sm" variant="outline" disabled={query.isFetchingNextPage || (current + 1 === pages.length && !query.hasNextPage)} onClick={() => void next()} aria-label={t('Next API page')}>{t(query.isFetchingNextPage ? 'Loading…' : 'Next')}</Button>
      </div>}
    </Block>
  );
}

function PeerTable({ title, rows, nodes, labelOf, onPick, onConnection }: { title: string; rows: PeerRow[]; nodes: readonly FlowNode[]; labelOf: (id: string) => string; onPick: (id: string) => void; onConnection: (id: string) => void }) {
  const t = useT();
  if (!rows.length) return null;
  return <PanelList title={title} items={rows} keyOf={r => r.id} searchText={r => labelOf(r.id)}>{r => (
    <div className="flex flex-col gap-1 border-b border-line py-2 last:border-b-0">
      <div className="grid grid-cols-[minmax(0,1fr)_5rem_4.25rem] items-start gap-2">
        <div className="min-w-0">
          <button type="button" className="text-left font-medium [overflow-wrap:anywhere] hover:underline" onClick={() => onPick(r.id)}>{labelOf(r.id)}</button>
          {r.logicalReceiver && <span className="block text-[13px] text-muted-foreground">{t('Final receiver API connection')}</span>}
          {nodes.some(n => n.id === r.id && n.type === 'database') && <span className="ml-1.5 inline-block whitespace-nowrap rounded-sm bg-muted px-1 text-[12px] text-muted-foreground">{t('Data store')}</span>}
        </div>
        {!r.logicalReceiver ? <span className="text-right text-[13px] whitespace-nowrap tabular-nums text-muted-foreground" title={t(r.calls === null ? 'Not seen in logs, so calls are not counted.' : 'Service log aggregate')}>{r.calls === null ? t('Calls unknown') : t(r.calls === 1 ? '1 call' : '{n} calls', { n: r.calls.toLocaleString('en-US') })}</span> : <span />}
        <button type="button" className="text-right text-[13px] whitespace-nowrap text-primary-text hover:underline" onClick={() => onConnection(r.id)} aria-label={t('View {direction} connection with {name}', { direction: t(title), name: labelOf(r.id) })}>{t('View Details')}</button>
      </div>
    </div>
  )}</PanelList>;
}

const OPERATION_LABEL: Record<'read' | 'write' | 'read_write', string> = { read: 'Read', write: 'Write', read_write: 'Read and Write' };
const FLOW_ISSUE_LABEL: Record<string, string> = {
  SERVICE_TARGET_UNVERIFIED: 'Target service unverified',
  SERVICE_TARGET_AMBIGUOUS: 'Several services match the target',
  TARGET_API_UNRESOLVED: 'Target API not identified',
};

// FastAPI / Rust calls behind a line: where each is made, and why its target is not confirmed.
function CallSites({ edge }: { edge: FlowEdge }) {
  const t = useT();
  const sites = edge.sites ?? [];
  const issues = edge.issues ?? [];
  if (!sites.length && !issues.length) return null;
  return <div className="mb-3 flex flex-col gap-2 text-[13.5px]" data-call-sites>
    {sites.length > 0 && <>
      <strong className="font-semibold">{t('Call sites')}</strong>
      <ul className="m-0 grid list-none gap-1 p-0">{sites.map((site, index) => <li key={index} className="flex flex-wrap items-baseline gap-1.5">
        {site.command ? <span className="font-mono">{site.command.toUpperCase()}</span>
          : site.method ? <span className="font-mono [overflow-wrap:anywhere]">{site.method} {site.path ?? ''}</span> : null}
        {site.operation && <span className="text-muted-foreground">{t(OPERATION_LABEL[site.operation])}</span>}
        <code className="[overflow-wrap:anywhere] text-xs text-muted-foreground">{site.file ?? t('Not recorded')}{site.line != null ? `:${site.line}` : ''}</code>
        {site.after_response && <span className="text-muted-foreground">{t('Runs after the response')}</span>}
        {site.conditional_call && <span className="text-muted-foreground">{t('Conditional call candidate')}</span>}
        {site.related_locations?.map(loc => <code key={`${loc.file}:${loc.line}`} className="[overflow-wrap:anywhere] text-xs text-muted-foreground">
          {loc.file}{loc.line != null ? `:${loc.line}` : ''}
        </code>)}
      </li>)}</ul>
    </>}
    {issues.length > 0 && <>
      <strong className="font-semibold">{t('Why the target is unconfirmed')}</strong>
      <ul className="m-0 grid list-none gap-1 p-0">{issues.map((issue, index) => <li key={index}>
        {issue.detail ? <Hint hint={issue.detail}><span>{t(FLOW_ISSUE_LABEL[issue.code] ?? issue.code)}</span></Hint>
          : <span>{t(FLOW_ISSUE_LABEL[issue.code] ?? issue.code)}</span>}
      </li>)}</ul>
    </>}
  </div>;
}

export function NodePanel({ view, nodes, edges, runId, apiTotal, labelOf, onPick, onConnection, onRelations, onExplore, onClose, back, requests, traceNotice, initialRequests = false }: {
  view: PlainNode;
  nodes: readonly FlowNode[];
  edges: readonly FlowEdge[];
  runId: string;
  apiTotal: number | null;
  labelOf: (id: string) => string;
  onPick: (id: string) => void;
  onConnection: (id: string) => void;
  onRelations: (api: SelectedApi) => void;
  onExplore: () => void;
  onClose?: () => void;
  back?: ReactNode;
  requests?: ReactNode;
  traceNotice?: ReactNode;
  initialRequests?: boolean;
}) {
  const t = useT();
  const { node } = view;
  const service = serviceName(node);
  const hasApis = service !== null && !(view.role === 'gateway' && apiTotal === 0);
  const [perspective, setPerspective] = useState(initialRequests && requests ? 'requests' : 'connections');
  const [tableKey, setTableKey] = useState<string | null>(null);
  const { inbound, outbound } = peers(node.id, edges);
  const db = node.type === 'database' ? databaseReading(node.id, edges) : null;
  const access = service ? accessReading(node.id, nodes, edges) : null;
  const hosts = [...new Set(node.hosts)];
  const connected = edges.filter(e => e.source === node.id || e.target === node.id);
  const labels = [...new Set(connected.flatMap(e => [...e.labels, ...e.apis.flatMap(a => [...a.request_labels, ...a.response_labels])]))].sort();
  const estimated = connected.some(e => (e.labels.length > 0 && e.labels_estimated) || e.apis.some(a => a.estimated));
  const apiPairs = connected.flatMap(e => e.apis.map((api, i) => ({ id: `${e.id}:${i}`, api, source: e.source, target: e.target })));
  const routed = new Set(edges.filter(e => e.source === node.id && e.kind === 'route').map(e => e.target));
  const tableApis = [...new Set(db?.tables.flatMap(tb => tb.byApi) ?? [])];
  const selectedTable = db?.tables.find(tb => `${tb.schema ?? ''}.${tb.name}` === tableKey);
  const hasRelated = node.type === 'external' ? apiPairs.length > 0 : tableApis.length > 0;
  const hasSettings = node.type === 'clients' && node.client_origin?.scope === 'partner';
  const activePerspective = (perspective === 'apis' && !hasApis) || (perspective === 'requests' && !requests) || (perspective === 'related' && !hasRelated) || (perspective === 'hosts' && hosts.length === 0) || (perspective === 'settings' && !hasSettings) ? 'connections' : perspective;
  return (
    <div className="flex h-full min-h-0 flex-col overflow-hidden">
      <div className="shrink-0">
      {back}
      <PanelHead kicker={<Kicker v={view} />} title={nodeLabel(node, t)} marks={<><Marks v={view} /><SourceLine node={node} /></>} onClose={onClose} />
      <Actions onExplore={onExplore} service={hasApis ? service : null} runId={runId} />
      {(node.system || node.type === 'clients' || db || unresolvedTotal(view.unresolved) > 0) && <section className="border-t border-line">
        <KeyValueList>
          {node.system && <KeyValue label={t('System')}><span className="font-mono">{node.system}</span></KeyValue>}
          {node.address_unresolved && <KeyValue label={t('Address')}>{t('Not found in code')}</KeyValue>}
          {node.type === 'clients' && <OriginFacts node={node} />}
          {db && <KeyValue label={t('Tables')}>{db.tables.length.toLocaleString('en-US')}</KeyValue>}
          {unresolvedTotal(view.unresolved) > 0 && <KeyValue label={t('Unresolved')}><Hint hint={Object.entries(view.unresolved).map(([kind, count]) => `${t(UNRESOLVED_KIND_LABEL[kind as FlowEdgeKind])}: ${count}`).join(', ')}><span>{unresolvedTotal(view.unresolved)}</span></Hint></KeyValue>}
        </KeyValueList>
      </section>}
      {traceNotice}
      </div>
      <Tabs value={activePerspective} onValueChange={setPerspective} className="min-h-0 flex-1 gap-0">
        <TabsList aria-label={t('Node perspectives')} variant="line" className="mx-5 my-2 w-auto shrink-0 flex-wrap justify-start gap-y-2 group-data-[orientation=horizontal]/tabs:h-auto [&>[role=tab]]:h-8 [&>[role=tab]]:flex-none [&>[role=tab]]:px-1.5 [&>[role=tab]]:text-[13px]">
          <TabsTrigger value="connections" aria-label={t('Connections')}>{t('Connections')}<span className="ml-1 tabular-nums text-muted-foreground">{inbound.length + outbound.length}</span></TabsTrigger>
          {hasApis && <TabsTrigger value="apis" aria-label={t('API')}>{t('API')}{apiTotal !== null && <span className="ml-1 tabular-nums text-muted-foreground">{apiTotal}</span>}</TabsTrigger>}
          {db && <TabsTrigger value="tables">{t('Tables')}</TabsTrigger>}
          {node.type === 'clients' && <TabsTrigger value="ips">{t('Source IPs')}</TabsTrigger>}
          {hasRelated && <TabsTrigger value="related">{t('Related APIs')}</TabsTrigger>}
          {hasSettings && <TabsTrigger value="settings">{t('Configuration')}</TabsTrigger>}
          {hosts.length > 0 && <TabsTrigger value="hosts">{t('Hosts')}</TabsTrigger>}
          {requests && <TabsTrigger value="requests">{t('Requests')}</TabsTrigger>}
        </TabsList>
        <div className="min-h-0 flex-1 overflow-y-auto">
        <TabsContent value="connections">
          {access?.direct && <p className="mx-5 my-2 text-[13px] text-muted-foreground">{t('Direct calls from Clients')}</p>}
          {(db || node.type === 'external') && labels.length > 0 && <Block title="Labels" aside={<Hint hint={t('Classification labels do not confirm transferred values.')}><span><Icon name="info" className="size-3.5" /></span></Hint>}><Labels labels={labels} />{estimated && <Estimated />}</Block>}
          <PeerTable title="Incoming" rows={inbound} nodes={nodes} labelOf={labelOf} onPick={onPick} onConnection={onConnection} />
          {view.role === 'gateway' && <PeerTable title="Routed Services" rows={outbound.filter(r => routed.has(r.id))} nodes={nodes} labelOf={labelOf} onPick={onPick} onConnection={onConnection} />}
          <PeerTable title="Outgoing" rows={view.role === 'gateway' ? outbound.filter(r => !routed.has(r.id)) : outbound} nodes={nodes} labelOf={labelOf} onPick={onPick} onConnection={onConnection} />
          {!inbound.length && !outbound.length && <p className="mx-5 my-3 text-[13px] text-muted-foreground">{t('No connections in this view.')}</p>}
        </TabsContent>
        {hasApis && service && <TabsContent value="apis"><ApiTable key={`${runId}:${service}`} runId={runId} service={service} total={apiTotal} onRelations={onRelations} /></TabsContent>}
        {db && <TabsContent value="tables"><PanelList title="Tables" items={db.tables} keyOf={tb => `${tb.schema ?? ''}.${tb.name}`} searchText={tb => `${tb.schema ?? ''}.${tb.name} ${tb.operations.join(' ')}`}>
          {tb => <span className="flex flex-wrap items-baseline gap-1.5"><span className="font-mono">{tb.schema ? `${tb.schema}.${tb.name}` : tb.name}</span><span className="text-muted-foreground">{tb.operations.length ? tb.operations.map(op => t(OPERATION_LABEL[op])).join(', ') : t('Operation unknown')}</span>
            {tb.byApi.length > 0 && <button className="text-[13px] text-primary-text hover:underline" onClick={() => { setTableKey(`${tb.schema ?? ''}.${tb.name}`); setPerspective('related'); }} aria-label={t('View APIs for {table}', { table: tb.name })}>{t('{n} related APIs', { n: tb.byApi.length })}</button>}
          </span>}
        </PanelList></TabsContent>}
        {node.type === 'clients' && <TabsContent value="ips"><KeyValueList><OriginFacts node={node} details /></KeyValueList><ClientIpPanel runId={runId} nodeId={node.id} /></TabsContent>}
        {hasSettings && node.client_origin && <TabsContent value="settings"><OriginSettings origin={node.client_origin} /></TabsContent>}
        {db && <TabsContent value="related">
          <div className="mx-5 my-2 text-[13px] text-muted-foreground">{selectedTable ? `${selectedTable.schema ? selectedTable.schema + '.' : ''}${selectedTable.name}` : t('All tables')}{selectedTable && <button className="ml-2 text-primary-text hover:underline" onClick={() => setTableKey(null)}>{t('All tables')}</button>}</div>
          <TableReachView runId={runId} nodeId={node.id} tableKey={tableKey} fallbackKeys={selectedTable?.byApi ?? tableApis} />
          <Hint hint={t('Table/API links are mapping evidence, not query traces.')}><span className="mx-5 my-2 block text-[12px] text-muted-foreground">{t('Mapping evidence')}</span></Hint>
        </TabsContent>}
        {hosts.length > 0 && <TabsContent value="hosts"><PanelList title="Hosts" items={hosts} keyOf={host => host} searchText={host => host}>
          {host => <div className="flex min-w-0 items-center gap-3 rounded-md border border-line bg-muted/40 px-3 py-2.5">
            <Icon name="server" className="size-4 text-muted-foreground" />
            <span className="min-w-0 font-mono text-[13px] [overflow-wrap:anywhere]">{host}</span>
          </div>}
        </PanelList></TabsContent>}
        {node.type === 'external' && <TabsContent value="related"><PanelList title="Related APIs" items={apiPairs} keyOf={p => p.id} searchText={p => `${p.api.from_api ?? ''} ${p.api.to_api ?? ''}`}>
          {p => <span className="flex flex-col gap-1 border-b border-line py-2"><ApiKey runId={runId} apiKey={p.api.from_api} fallback={`${labelOf(p.source)} (${t('API unidentified')})`} /><span className="text-muted-foreground">→</span><ApiKey runId={runId} apiKey={p.api.to_api} fallback={`${labelOf(p.target)} (${t('API unidentified')})`} />{p.api.estimated && <Estimated />}</span>}
        </PanelList></TabsContent>}
        {requests && <TabsContent value="requests">{requests}</TabsContent>}
        </div>
      </Tabs>
    </div>
  );
}
const SUMMARY_VIEW: Record<SummaryRow, { label: string; hint: string }> = {
  discovered: { label: 'APIs Discovered', hint: 'All APIs discovered in this run, across code, specifications and logs.' },
  external: { label: 'External Access APIs', hint: 'APIs classified as Public or Partner in Inventory Access Scope.' },
  partner: { label: 'Partner Access APIs', hint: 'APIs classified as Partner in Inventory Access Scope.' },
  sensitive: { label: 'Sensitive APIs', hint: 'APIs with recorded classification labels. Runtime value transfer and absence of sensitive data in unclassified APIs are not verified.' },
};

// Only the counts that light something on the map: external access, partner access and sensitive data. A zero lights nothing, so it is left out; the run total lives on Overview and Inventory.
export function SummaryBar({ items, picked, onPick }: { items: SummaryItem[]; picked: SummaryRow | null; onPick: (row: SummaryRow | null) => void }) {
  const t = useT();
  const shown = items.filter(i => i.row !== 'discovered' && i.count !== 0);
  if (!shown.length) return null;
  return (
    <div role="list" aria-label={t('Summary')} className="flex flex-wrap items-center gap-1 border-b border-line px-5 py-1.5">
      {shown.map(({ row, count, lights, note, ready }) => {
        const lazy = row === 'external' || row === 'partner';
        const on = picked === row && (!ready || lights.nodes.size > 0);
        return (
          <div role="listitem" key={row} className="min-w-0" data-summary={row}>
              <button type="button" aria-pressed={on} disabled={!count || (!lazy && lights.nodes.size === 0)}
                onClick={() => onPick(on ? null : row)}
                className={cn('inline-flex h-7 items-center gap-1.5 rounded-sm border border-line px-3 text-[13.5px] hover:bg-hover disabled:cursor-default disabled:opacity-60 disabled:hover:bg-transparent',
                  on && 'border-primary bg-primary-soft hover:bg-primary-soft')}>
                <span className={on ? 'text-primary-text' : 'text-foreground'}>{t(SUMMARY_VIEW[row].label)}</span>
                <span className={cn('font-semibold tabular-nums', count === null && 'text-faint', on && 'text-primary-text')} data-count-of={row}>{count === null ? '—' : count.toLocaleString('en-US')}</span>
                {note && <span className="text-[12px] text-muted-foreground">{t(note)}</span>}
              </button>
          </div>
        );
      })}
    </div>
  );
}
// An api_key reads `{service}:{METHOD}:{path}`; anything else shows as is.
type ReachApi = TableReach['tables'][number]['apis'][number];

function ReachLink({ api, runId }: { api: ReachApi; runId: string }) {
  const t = useT();
  return <span className="inline-flex min-w-0 flex-wrap items-baseline gap-1.5">
    <Link to={`/apis/${api.api_ref}?run_id=${encodeURIComponent(runId)}`} className="inline-flex min-w-0 items-baseline gap-1.5 hover:underline">
      <Method method={api.method} /><span className="font-mono text-[13.5px] [overflow-wrap:anywhere]">{api.path}</span>
    </Link>
    <span className="text-[12px] text-muted-foreground">{api.service}</span>
    {api.external && <Tag tone="danger">{t('External')}</Tag>}
  </span>;
}

// For the chosen table (or all of them): the APIs that read or write it, and the external APIs that reach it
// through calls. Until the answer comes, the table's API keys as before.
function TableReachView({ runId, nodeId, tableKey, fallbackKeys }: { runId: string; nodeId: string; tableKey: string | null; fallbackKeys: string[] }) {
  const t = useT(), reach = useTableReach(runId, nodeId);
  if (!reach.data) return <PanelList title="Related APIs" items={fallbackKeys} keyOf={key => key} searchText={key => key}>{key => <ApiKey runId={runId} apiKey={key} fallback={t('API unidentified')} />}</PanelList>;
  const tables = reach.data.tables.filter(tb => tableKey === null || `${tb.schema ?? ''}.${tb.name}` === tableKey);
  const apis = [...new Map(tables.flatMap(tb => tb.apis).map(a => [a.api_ref, a])).values()];
  const entries = [...new Map(tables.flatMap(tb => tb.external_entries).map(e => [e.api_ref + '|' + e.via.api_ref, e])).values()];
  const unidentified = tables.reduce((n, tb) => n + tb.unidentified_apis, 0);
  return <>
    <PanelList title="APIs that read or write it" items={apis} keyOf={a => a.api_ref} searchText={a => `${a.method} ${a.path} ${a.service}`}>{a => <ReachLink api={a} runId={runId} />}</PanelList>
    {unidentified > 0 && <p className="mx-5 my-1 text-[12px] text-muted-foreground">{t('{n} APIs not identified', { n: unidentified })}</p>}
    {entries.length > 0
      ? <PanelList title="External APIs that reach it" items={entries} keyOf={e => e.api_ref + '|' + e.via.api_ref} searchText={e => `${e.method} ${e.path} ${e.via.path}`}>
        {e => <span className="flex flex-col gap-1 border-b border-line py-2"><ReachLink api={e} runId={runId} />
          <span className="text-[12.5px] text-muted-foreground">{t(e.calls === 1 ? 'Through {api}, 1 call away' : 'Through {api}, {n} calls away', { api: `${e.via.method} ${e.via.path}`, n: e.calls })}</span></span>}
      </PanelList>
      : <p className="mx-5 my-2 text-[13px] text-muted-foreground">{t(apis.some(a => a.external) ? 'Only the external APIs above reach this table.' : 'No external API reaches this table in the stored call relations.')}</p>}
  </>;
}

function ApiKey({ apiKey, fallback, runId }: { apiKey: string | null; fallback: string; runId: string }) {
  if (apiKey === null) return <span className="text-[13.5px] text-muted-foreground">{fallback}</span>;
  const m = /^([^:]+):([^:]+):(.*)$/.exec(apiKey);
  return (
    <Link to={`/apis/${encodeApiRef(apiKey)}?run_id=${encodeURIComponent(runId)}`} className="inline-flex min-w-0 items-baseline gap-1.5 hover:underline">
      {m ? (
        <>
          <Method method={m[2]!} />
          <span className="font-mono text-[13.5px] [overflow-wrap:anywhere]">{m[3]}</span>
        </>
      ) : (
        <span className="font-mono text-[13.5px] [overflow-wrap:anywhere]">{apiKey}</span>
      )}
    </Link>
  );
}

// Code and log evidence describe this original service direction, never an individual API pair.
export function Evidence({ code, observed }: { code: FlowEdge['code']; observed: boolean }) {
  const t = useT();
  const c = codeView(code);
  return (
    <span className="flex flex-wrap items-center gap-1">
      {c ? (
        <Tag tone="neutral" hint={t(code === 'resolved' ? 'Target resolved by code analysis; runtime execution is not verified.' : 'Code connection candidate; runtime execution is not verified.')}>
          {t(c.label)}
        </Tag>
      ) : <span>{t('No code relationship evidence.')}</span>}
      {observed && <Tag tone="neutral">{t('Log')}</Tag>}
    </span>
  );
}

function LineLabels({ labels, estimated }: { labels: string[]; estimated?: boolean }) {
  return (
    <span className="flex flex-wrap items-center gap-1">
      <SensitiveLabels labels={labels} />
      {estimated && <Estimated />}
    </span>
  );
}

export function EdgePanel({ parts, title, flow, external = false, labelOf, onClose, back, runId }: {
  runId: string;
  parts: readonly FlowEdge[];
  title: ReactNode;
  // Omitted for a selected API's exact relations.
  flow?: LineFlow;
  // The line ends at an outside target (drawn in colour).
  external?: boolean;
  labelOf: (id: string) => string;
  onClose: () => void;
  back?: ReactNode;
}) {
  const t = useT();
  const kicker = logicalReceiverOnly(parts) ? t('Final receiver API connection') : flow ? (
    <>
      <span className="h-[3px] w-4 rounded" style={{ background: external ? EXTERNAL_COLOR : LINE_GREY }} />
      {t(FLOW_VIEW[flow].label)}
    </>
  ) : t('API Relations');
  return (
    <>
      {back}
      <PanelHead kicker={kicker} title={title} onClose={onClose} />
      <KeyValueList><KeyValue label={t('Source')}>
        {parts.some(p => p.code !== null || p.observed) ? [parts.some(p => p.code !== null) ? t('Code') : null, parts.some(p => p.stage !== 'logical_receiver' && p.observed) ? t('Log') : null].filter(Boolean).join(', ') : <NoValue why="No source recorded for this relationship." />}
      </KeyValue></KeyValueList>
      {parts.length === 0 && <p className="px-5 py-3 text-muted-foreground" role="status">{t('No relations for this API in the current view.')}</p>}
      {parts.length > 0 && <PanelList title="Relationships" items={parts} keyOf={p => p.id} searchText={p => `${labelOf(p.source)} ${labelOf(p.target)} ${p.kind}`} empty="No relations for this API in the current view.">{p => (
        <section key={p.id} className="border-t border-line px-5 py-4" aria-label={`${labelOf(p.source)} → ${labelOf(p.target)} (${t(p.stage === 'logical_receiver' ? 'Final receiver API connection' : UNRESOLVED_KIND_LABEL[p.kind])})`} data-relation={p.id}>
          <h4 className="mb-3 flex flex-wrap items-baseline gap-1.5 text-[14px] font-semibold [overflow-wrap:anywhere]">
            {labelOf(p.source)} → {labelOf(p.target)}
            <span className="text-[13px] font-normal text-muted-foreground">{t(p.stage === 'logical_receiver' ? 'Final receiver API connection' : UNRESOLVED_KIND_LABEL[p.kind])}</span>
          </h4>
          {p.apis.length > 0 ? (
            <PanelList title="APIs on This Line" items={p.apis.map((api, index) => ({ api, index }))} keyOf={a => String(a.index)} searchText={({ api }) => `${api.from_api ?? ''} ${api.to_api ?? ''}`}>{({ api: a }) => (
                <div className="flex flex-col gap-2 border-b border-line py-3 first:pt-0 last:border-b-0" data-api-pair>
                  <span className="flex flex-wrap items-baseline gap-1.5">
                    <ApiKey runId={runId} apiKey={a.from_api} fallback={`${labelOf(p.source)} (${t('API unidentified')})`} />
                    <span className="text-muted-foreground">→</span>
                    <ApiKey runId={runId} apiKey={a.to_api} fallback={`${labelOf(p.target)} (${t('API unidentified')})`} />
                  </span>
                  {a.package_sites?.map(site => <code key={`${site.file}:${site.line}`} className="[overflow-wrap:anywhere] text-xs text-muted-foreground">{site.file}:{site.line}</code>)}
                  <dl className="m-0 grid gap-2 text-[13px]">
                    {(['request', 'response'] as const).map(side => (
                      <div key={side}>
                        <dt className="text-muted-foreground">{t(side === 'request' ? 'Request' : 'Response')}: {side === 'request' ? `${labelOf(p.source)} → ${labelOf(p.target)}` : `${labelOf(p.target)} → ${labelOf(p.source)}`}</dt>
                        <dd className="m-0 mt-1">{a[`${side}_labels`].length ? <LineLabels labels={a[`${side}_labels`]} /> : t('No classification labels provided.')}</dd>
                      </div>
                    ))}
                  </dl>
                  {a.estimated && <Estimated />}
                </div>
              )}</PanelList>
          ) : null}
          {p.apis.some(a => a.estimated) && <Hint hint={t('Caller input estimate; external fields and receipt unverified.')}><span className="my-2 block text-[13px] text-muted-foreground">{t('Estimated inputs')}</span></Hint>}
          <CallSites edge={p} />
          {p.kind === 'database' && (
            <div className="mb-3 flex flex-col gap-2 text-[13.5px]">
              {p.tables.length ? <PanelList title="Tables" items={p.tables.map((table, index) => ({ table, index }))} keyOf={t => String(t.index)} searchText={({ table }) => `${table.schema ?? ''}.${table.name}`}>
                {({ table: tb }) => <span className="flex flex-wrap gap-1.5">
                  <span className="font-mono">{tb.schema ? `${tb.schema}.${tb.name}` : tb.name}</span>
                  <span className="text-muted-foreground">{t(tb.operation ? OPERATION_LABEL[tb.operation] : 'Operation unknown')}</span>
                </span>}
              </PanelList> : <span className="text-muted-foreground">{t(p.sites?.some(site => site.technology === 'redis') ? 'Not applicable (key-value)' : 'Table and operation information unavailable.')}</span>}
              <Hint hint={t('API-field estimate: Read = DB → service (response); Write = service → DB (request); mixed/unknown = both. Values and SQL execution unverified.')}><strong className="font-semibold">{t('Labels')}</strong></Hint>
              {p.labels.length ? <LineLabels labels={p.labels} estimated={p.labels_estimated} /> : <span className="text-muted-foreground">{t('No classification labels provided.')}</span>}
            </div>
          )}
          <p className="m-0 flex flex-wrap items-center gap-2 text-[13px] tabular-nums text-muted-foreground">
            <Evidence code={p.code} observed={p.stage !== 'logical_receiver' && p.observed} />
            {p.stage !== 'logical_receiver' && (p.observed ? t(p.count === 1 ? '1 call' : '{n} calls', { n: p.count.toLocaleString('en-US') }) : t('Calls unknown'))}
          </p>
        </section>
      )}</PanelList>}
    </>
  );
}

const shortId = (id: string) => (id.length > 16 ? `${id.slice(0, 16)}…` : id);

export function TracePanel({ focusLabel, traces, selected, onSelect, labelOf, hasMore, loadingMore, onMore, moreError }: {
  focusLabel: string;
  traces: TraceItem[];
  selected: string | null;
  onSelect: (key: string | null) => void;
  labelOf: (id: string) => string;
  hasMore: boolean;
  loadingMore: boolean;
  onMore: () => void;
  moreError: unknown;
}) {
  const t = useT();
  const available = traces.filter(hasTracePath);
  if (available.length === 0) return <>
    <p className="border-t border-line px-5 py-3 text-[13px] text-muted-foreground" role="status">{t('Request traces are unavailable in this response.')}</p>
    {(moreError || hasMore) && <div className="flex flex-col gap-2 px-5 py-4">
      {moreError ? <ErrorState error={moreError} what="more requests" onRetry={onMore} flush /> :
        <Button variant="outline" onClick={onMore} disabled={loadingMore}>{t(loadingMore ? 'Loading…' : 'Load More')}</Button>}
    </div>}
  </>;
  return (
    <>
      <PanelHead kicker={t('Requests')} title={t('Requests through {name}', { name: focusLabel })} />
      <div className="flex flex-col gap-2 px-5 py-4">
          <PanelList title="Requests" items={available} keyOf={traceKey} searchText={tr => `${tr.trace_id ?? tr.request_id ?? ''} ${tr.path.map(labelOf).join(' ')}`}>{tr => {
            const key = traceKey(tr);
            const on = key === selected;
            return (
              <button
                key={key}
                type="button"
                className={cn(
                  'flex w-full flex-col gap-1.5 rounded-lg border bg-card p-3 text-left text-[13.5px] hover:border-primary',
                  on && 'border-primary bg-hover shadow-[inset_3px_0_var(--primary)]',
                )}
                aria-pressed={on}
                onClick={() => onSelect(on ? null : key)}
              >
                <span className="[overflow-wrap:anywhere]">{tr.path.map(labelOf).join(' → ')}</span>
                <span className="flex flex-wrap items-center justify-between gap-2 text-[12.5px] text-muted-foreground">
                  <span className="font-mono">
                    {tr.trace_id ? `trace ${shortId(tr.trace_id)}` : `request ${tr.request_id ?? '—'}`}
                  </span>
                  <Time value={tr.timestamp} why="Time not recorded" relative />
                </span>
              </button>
            );
          }}</PanelList>
          {moreError ? <ErrorState error={moreError} what="more requests" onRetry={onMore} flush /> : null}
          {hasMore && !moreError && (
            <Button variant="outline" onClick={onMore} disabled={loadingMore}>
              {t(loadingMore ? 'Loading…' : 'Load More')}
            </Button>
          )}
      </div>
    </>
  );
}
