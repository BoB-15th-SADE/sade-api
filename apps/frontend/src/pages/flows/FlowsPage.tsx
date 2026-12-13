// Flows: the way in from Clients, through gateways and services, to databases and outside targets.
// One node can be explored; a sensitive data type's flow or a request can be lit.
// Loaded on demand (React.lazy), so React Flow and ELK stay out of the other screens' bundle.
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type CSSProperties, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Link, useSearchParams } from 'react-router';
import { useAllApis, useApiDetail, useApiImpact, useAssetOverview, useDataFlows, useFlow, useFlowExplore, useServices, useStatus } from '../../api/hooks';
import { ApiError, decodeApiRef, encodeApiRef } from '../../api/client';
import { useRun } from '../../api/run';
import { SOURCES, type DataFlowType, type FlowEdge, type FlowNode, type FlowUnresolved, type SourceName, type TraceItem } from '../../api/types';
import { lineFlow } from '../../flow/appearance';
import { nodeLabel, sameServer } from '../../flow/grouping';
import { drawnLines, lineEdge } from '../../flow/lines';
import { serviceName } from '../../flow/panels';
import { flowSummary, type SummaryRow } from '../../flow/summary';
import { apiFlowGraph, kickerOf } from '../../flow/api-view';
import { hasTracePath, pathsOnView, traceKey, tracePath } from '../../flow/trace';
import { buildView, type FlowView, type ViewNode } from '../../flow/view';
import { externalHighlight, foldExternals, isExternalGroupId } from '../../flow/external';
import { foldIsolated, isolatedHighlight, isolatedServices } from '../../flow/isolated';
import { IsolatedPanel } from './isolated-panel';
import { RouteAliases } from '../api-detail/route-aliases';
import { addUnknownCallers } from '../../flow/callers';
import { UnknownCallersPanel } from './callers-panel';
import { Icon } from '../../components/Icon';
import { PanelResizer, usePanelWidth, type WidthLimits } from '../../components/panel-resize';

const API_PANEL_WIDTH: WidthLimits = { min: 280, max: 560, initial: 320, step: 24 };
import { RunGate } from '../../components/RunGate';
import { Section } from '../../components/section';
import { Empty, ErrorState, Loading } from '../../components/states';
import { Hint, Method, SOURCE_DOT, SOURCE_LABEL, Tag } from '../../components/values';
import { PriorityBadge, priorityReason } from '../../components/priority';
import { SourceBadges } from '../inventory/look';
import { useT } from '../../i18n/i18n';
import { PageHead } from '../../layout/Shell';
import { SetImplicitFlowApi } from '../assessments/ask';
import { Button } from '@/components/ui/button';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { cn } from '@/lib/utils';
import { FlowCanvas } from './canvas';
import { EdgePanel, NodePanel, SummaryBar, TracePanel } from './panel';
import { ExternalCalls, ExternalPanel } from './external-panel';
import { applyFlowChange, DEPTHS, DIRECTIONS, readFlowParams, toggleLayer, type FlowChange, type FlowParams } from './params';
import { FlowFinder } from './FlowFinder';
import { ServiceNamesDialog } from '../policy/SettingsPage';
import { ImpactSummary } from './impact-panel';
import { ApiAnswers } from './api-answers';
import { ApiFlowList, useApiFlowRows } from './api-list';
import { UnresolvedDatabasePanel } from './unresolved-database';
import { DataPicker, DataRail, DataTable, dataLights } from './data-flows';
import { ApiFlow } from './api-flow';

const DIRECTION_LABEL = { upstream: 'Upstream', downstream: 'Downstream', both: 'Both Ways' } as const;

interface GraphData {
  nodes: FlowNode[];
  edges: FlowEdge[];
  unresolved: FlowUnresolved[];
}

interface ExploreData {
  focus: FlowNode | undefined;
  focusId: string;
  traces: TraceItem[];
  hasMore: boolean;
  loadingMore: boolean;
  moreError: unknown;
  onMore: () => void;
}

function Segmented<T extends string>({ label, value, options, onChange, isOn }: {
  label: string;
  value?: T;
  options: { id: T; label: ReactNode; disabled?: boolean }[];
  onChange: (v: T) => void;
  isOn?: (v: T) => boolean;
}) {
  const t = useT();
  return (
    <div className="flex items-center gap-2 text-[14px] text-muted-foreground">
      <span>{t(label)}</span>
      <div role="group" aria-label={t(label)} className="flex gap-0.5 rounded-lg border bg-card p-0.5">
        {options.map(o => {
          const on = isOn ? isOn(o.id) : o.id === value;
          return (
            <button
              key={o.id}
              type="button"
              aria-pressed={on}
              disabled={o.disabled}
              onClick={() => onChange(o.id)}
              className={cn(
                'flex h-7 items-center gap-1.5 rounded-md px-2.5 text-[13.5px] font-medium',
                on ? 'bg-sunk text-foreground' : 'text-muted-foreground hover:text-foreground',
                o.disabled && 'cursor-not-allowed',
              )}
            >
              {o.label}
            </button>
          );
        })}
      </div>
    </div>
  );
}

// The page's top row, where the map controls join the finder so the map starts one row higher.
const ToolbarSlot = createContext<HTMLElement | null>(null);

function Toolbar(props: { params: FlowParams; update: (c: FlowChange) => void; explore: Pick<ExploreData, 'focus' | 'focusId'> | null; apiMode?: boolean; external?: { expanded: boolean; forced: boolean; toggle: () => void }; isolated?: { expanded: boolean; toggle: () => void }; dataTypes?: DataFlowType[] }) {
  const slot = useContext(ToolbarSlot);
  const controls = <ToolbarControls {...props} />;
  return slot ? createPortal(controls, slot) : <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-line px-5 py-2">{controls}</div>;
}

function ToolbarControls({ params, update, explore, external, isolated, dataTypes, apiMode = false }: { params: FlowParams; update: (c: FlowChange) => void; explore: Pick<ExploreData, 'focus' | 'focusId'> | null; apiMode?: boolean; external?: { expanded: boolean; forced: boolean; toggle: () => void }; isolated?: { expanded: boolean; toggle: () => void }; dataTypes?: DataFlowType[] }) {
  const t = useT();
  const layersOn = new Set(params.layers ?? SOURCES);
  return (
    <>
      {explore && (
        <div className="flex flex-wrap items-center gap-2 text-[14px] text-muted-foreground">
          <span>
            {t('Exploring')} <strong className="font-mono font-medium text-foreground">{explore.focus ? nodeLabel(explore.focus, t) : explore.focusId}</strong>
          </span>
          <Select value={params.direction} onValueChange={v => update({ dir: v, trace: null })}>
            <SelectTrigger size="sm" aria-label={t('Direction')} className="text-[14px] text-foreground">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {DIRECTIONS.map(d => (
                <SelectItem key={d} value={d}>
                  {t(DIRECTION_LABEL[d])}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select value={String(params.depth)} onValueChange={v => update({ depth: v, trace: null })}>
            <SelectTrigger size="sm" aria-label={t('Depth')} className="text-[14px] text-foreground">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {DEPTHS.map(d => (
                <SelectItem key={d} value={String(d)}>
                  {t('Depth {n}', { n: d })}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button variant="outline" onClick={() => update({ focus: null, dir: null, depth: null, trace: null })}>
            <Icon name="back" />
            {t('Show All')}
          </Button>
        </div>
      )}
      {/* The whole map lists the types on its left; around one service they stay here. */}
      {explore && params.sensitiveOpen && <DataPicker types={dataTypes} value={params.data} disabled={apiMode} onChange={label => update({ sensitive: '1', data: label, trace: null })} />}
      <Segmented<SourceName>
        label="Layers"
        isOn={s => layersOn.has(s)}
        options={SOURCES.map(s => ({
          id: s,
          label: (
            <>
              <span className="size-2 rounded-full border-2" style={{ borderColor: SOURCE_DOT[s], background: layersOn.has(s) ? SOURCE_DOT[s] : 'transparent' }} />
              {t(SOURCE_LABEL[s])}
            </>
          ),
          // The last layer on stays on.
          disabled: layersOn.has(s) && layersOn.size === 1,
        }))}
        onChange={s => update({ layers: toggleLayer(params.layers, s), trace: null })}
      />
      <Button variant="outline" className="min-w-[9.5rem]" aria-pressed={external?.expanded ?? false} disabled={!external || external.forced} onClick={external?.toggle}
        title={external?.forced ? t('External destinations stay expanded while exploring a real destination.') : undefined}>
        {t(external?.expanded ? 'Group external destinations' : 'Expand external destinations')}
      </Button>
      {isolated && <Button variant="outline" aria-pressed={isolated.expanded} onClick={isolated.toggle}>
        {t(isolated.expanded ? 'Group unconnected services' : 'Expand unconnected services')}
      </Button>}
    </>
  );
}

const BAND_TONE = {
  info: 'border-primary-softer bg-primary-soft text-primary-text',
  amber: 'border-[#eedbb5] bg-amber-bg text-amber dark:border-[#5a4a1e]',
  danger: 'border-[#f1c9c9] bg-danger-bg text-danger dark:border-[#5a2d26]',
} as const;

function Band({ tone, children }: { tone: keyof typeof BAND_TONE; children: ReactNode }) {
  return (
    <div
      role="status"
      className={cn('flex items-center gap-2 border-b px-5 py-2 text-[14px]', BAND_TONE[tone])}
    >
      <Icon name={tone === 'info' ? 'info' : tone === 'danger' ? 'shield' : 'alert'} />
      <span className="[overflow-wrap:anywhere]">{children}</span>
    </div>
  );
}

function CollisionNotice({ collisions }: { collisions?: { name: string }[] }) {
  const t = useT();
  if (!collisions?.length) return null;
  const names = collisions.map(item => item.name).join(', ');
  return <Band tone="amber">{t('Service name collision ({names}): code APIs were separated by repository. Name-only logs and specs were not linked. Calls and Shadow/Zombie results may be incomplete; review API owners, history, findings, and name-based settings.', { names })}</Band>;
}

// A data type's places on the drawn view. A store whose database is unknown lights the service's unresolved-database box.
function dataOnView(paths: ReturnType<typeof dataLights>, view: FlowView) {
  const lit = pathsOnView(paths, view);
  for (const n of view.nodes) {
    if (n.unresolvedDatabase && paths.stores.has(n.unresolvedDatabase.source)) {
      lit.nodes.add(n.id);
      lit.edges.add(n.id);
    }
  }
  return lit;
}

type Selection = { kind: 'node'; id: string } | { kind: 'edge'; id: string } | null;

function Workspace({ runId, graph, names, truncated, params, update, explore, apiPanel }: {
  runId: string;
  graph: GraphData;
  // Labels for nodes outside this graph (a request path can leave the explore view).
  names?: readonly FlowNode[];
  truncated: boolean;
  params: FlowParams;
  update: (c: FlowChange) => void;
  explore: ExploreData | null;
  apiPanel?: ReactNode;
}) {
  const t = useT();
  const apiMode = apiPanel !== undefined;
  const [selection, setSelection] = useState<Selection>(null);
  // API counts per service, for the service panel. The graph draws without them.
  const services = useServices(runId);
  const apiCounts = useMemo(() => new Map((services.data ?? []).map(s => [s.service, s.counts.apis])), [services.data]);

  const originalView = useMemo(() => buildView(graph), [graph]);
  const originalParts = useMemo(() => originalView.edges.flatMap(e => e.parts), [originalView]);
  const focusedExternal = !!explore && graph.nodes.some(n => n.id === explore.focusId && n.type === 'external');
  const expanded = params.externalsExpanded || focusedExternal;
  // On the whole map only: explore and API views show what they are about.
  const foldLonely = !explore && !apiMode && !params.isolatedExpanded;
  const wholeMap = !explore && !apiMode;
  const view = useMemo(() => {
    const folded = expanded ? originalView : foldExternals(originalView);
    const started = wholeMap ? addUnknownCallers(folded) : folded;
    return foldLonely ? foldIsolated(started) : started;
  }, [originalView, expanded, foldLonely, wholeMap]);
  const lonelyCount = useMemo(() => !explore && !apiMode ? isolatedServices(originalView).length : 0, [originalView, explore, apiMode]);
  const lines = useMemo(() => drawnLines(view), [view]);
  const originalLines = useMemo(() => drawnLines(originalView), [originalView]);
  const nodeById = useMemo(() => new Map([...(names ?? []), ...graph.nodes].map(n => [n.id, n])), [graph, names]);
  const labelOf = useCallback(
    (id: string) => {
      const v = view.nodes.find(n => n.id === id);
      const node = v?.node ?? nodeById.get(id);
      return node ? nodeLabel(node, t) : id;
    },
    [view, nodeById, t],
  );

  // Overview counts describe the pinned run; Explore prioritizes its focus and request list.
  const status = useStatus(runId);
  const [summaryRow, setSummaryRow] = useState<SummaryRow | null>(null);
  if (!params.sensitiveOpen && summaryRow === 'sensitive') setSummaryRow(null);
  const overview = useAssetOverview(runId, !explore && !apiMode);
  const lazyRow = !explore && !apiMode && (summaryRow === 'external' || summaryRow === 'partner');
  const filtered = useAllApis(runId, { access_scope: summaryRow === 'external' ? ['public', 'partner'] : ['partner'] }, lazyRow);
  const summary = explore || apiMode ? null : flowSummary({
    nodes: graph.nodes, edges: graph.edges, counts: status.isSuccess ? status.data.counts : null,
    services: services.isSuccess ? services.data : null,
    accessScopeCounts: overview.isSuccess ? overview.data.access_scope_counts : null,
    selected: summaryRow, filtered: lazyRow && filtered.isSuccess && !filtered.isFetching ? filtered.data : null,
    statusState: status.isPending ? 'Loading' : 'Unavailable',
    scopeState: overview.isPending ? 'Loading' : 'Unavailable',
    servicesState: services.isPending ? 'Loading' : 'Unavailable',
    filteredState: filtered.isError ? 'Unavailable' : 'Loading',
  });
  // The API view sits beside the API list, so its panel starts narrower to leave the graph room.
  const [panelWidth, setPanelWidth] = usePanelWidth(apiMode ? 'sade.flows.apiPanelWidth' : 'sade.flows.panelWidth', apiMode ? API_PANEL_WIDTH : undefined);
  const [revealRequest, setRevealRequest] = useState(0);

  const traces = useMemo(() => explore?.traces.filter(hasTracePath) ?? [], [explore?.traces]);
  const trace = params.trace ? traces.find(x => traceKey(x) === params.trace) : undefined;
  const dataFlows = useDataFlows(runId, !apiMode && params.sensitiveOpen);
  const dataType = !apiMode && params.data ? dataFlows.data?.types.find(x => x.label === params.data) ?? null : null;
  // A chosen data type opens as its API flow; Service flow lights it on the service map; Table lists it.
  const [dataView, setDataView] = useState<'api' | 'service' | 'table'>('api');
  // While exploring one service the type stays on its map; the views are for the whole map.
  const onService = !dataType || dataView === 'service' || !!explore;
  const dataPaths = useMemo(() => (dataType ? dataLights(dataType, null) : null), [dataType]);
  const picked = !trace && !dataPaths && summaryRow ? summary?.find(s => s.row === summaryRow && s.count !== null && s.count > 0) : undefined;
  // One highlight at a time. The controls replace each other; if the address has both, a request
  // wins over the data flow, and either wins over a summary row.
  const originalHighlight = useMemo(
    () =>
      trace ? tracePath(trace.path, originalView) : dataPaths ? dataOnView(dataPaths, originalView) : picked?.lights.nodes.size ? pathsOnView(picked.lights, originalView)
        : apiMode ? { nodes: new Set(originalView.nodes.map(n => n.id)), edges: new Set(originalView.edges.map(e => e.id)), missing: [] } : null,
    [trace, dataPaths, picked, originalView, apiMode],
  );
  const highlight = useMemo(() => isolatedHighlight(externalHighlight(originalHighlight, view), view), [originalHighlight, view]);
  const clear = useCallback(() => {
    setSelection(null);
    setSummaryRow(null);
    if (params.trace) update({ trace: null });
  }, [params.trace, update]);
  // A summary row and a picked node or line light different things, so picking one drops the other.
  const pickSummary = (row: SummaryRow | null) => {
    setSummaryRow(row);
    if (row) setSelection(null);
    if (row && params.data) update({ sensitive: '1', data: null });
  };
  const select = useCallback((next: Selection) => {
    setSelection(next);
    setSummaryRow(null);
  }, []);
  const selectNode = useCallback((n: ViewNode) => select({ kind: 'node', id: n.id }), [select]);

  const selectedNode = selection?.kind === 'node' ? view.nodes.find(n => n.id === selection.id) : undefined;
  const selectedLine = selection?.kind === 'edge' ? lines.find(l => l.id === selection.id) : undefined;
  const panelNode = selectedNode ?? (!selection && explore ? view.nodes.find(n => n.id === explore.focusId) : undefined);
  const originalSelectionNodes = useMemo(() => {
    if (selectedNode) return [selectedNode.id];
    if (selectedLine) return [selectedLine.source, selectedLine.target];
    if (picked) return [...picked.lights.nodes];
    if (apiMode) return graph.nodes.map(n => n.id);
    return panelNode ? [panelNode.id] : [];
  }, [selectedNode, selectedLine, picked, panelNode, apiMode, graph.nodes]);
  const selectionNodes = useMemo(() => [...externalHighlight({ nodes: new Set(originalSelectionNodes), edges: new Set(), missing: [] }, view)!.nodes], [originalSelectionNodes, view]);
  // Services sharing a server with the chosen service are outlined.
  const peersOnServer = useMemo(
    () => (selectedNode && selectedNode.node.type === 'service' ? sameServer(selectedNode.node, graph.nodes) : null),
    [selectedNode, graph.nodes],
  );
  const back = explore ? (
    <button type="button" className="flex items-center gap-1.5 px-5 pt-4 text-[13.5px] text-primary-text hover:underline" onClick={() => setSelection(null)}>
      <Icon name="back" className="size-3.5" />
      {t(traces.length ? 'Back to Requests' : 'Back to Explore Summary')}
    </button>
  ) : undefined;

  // A node named in a panel opens its own panel.
  const pick = (id: string) => {
    if (!expanded && graph.nodes.some(n => n.id === id && n.type === 'external')) update({ externals: 'expanded' });
    select({ kind: 'node', id });
  };
  const typeOf = (id: string) => view.nodes.find(n => n.id === id)?.node.type;
  const requestsPanel = explore ? <TracePanel
    focusLabel={explore.focus ? nodeLabel(explore.focus, t) : explore.focusId}
    traces={traces}
    selected={trace ? traceKey(trace) : null}
    onSelect={key => update({ trace: key, data: null, sensitive: params.sensitiveOpen ? '1' : null })}
    labelOf={labelOf}
    hasMore={explore.hasMore}
    loadingMore={explore.loadingMore}
    onMore={explore.onMore}
    moreError={explore.moreError}
  /> : null;

  const unresolvedDb = panelNode?.unresolvedDatabase ?? (selectedLine?.unresolvedDatabase
    ? view.nodes.find(node => node.id === selectedLine.target)?.unresolvedDatabase : undefined);
  const callers = panelNode?.unknownCallers ?? (selectedLine?.unknownCaller
    ? view.nodes.find(node => node.id === selectedLine.source)?.unknownCallers : undefined);
  let panel: ReactNode = null;
  if (unresolvedDb) {
    const source = nodeById.get(unresolvedDb.source);
    const kicker = source && kickerOf(source);
    const service = kicker?.kind === 'api' ? kicker.service : source ? serviceName(source) ?? undefined : undefined;
    panel = <UnresolvedDatabasePanel source={labelOf(unresolvedDb.source)} service={service}
      runId={runId} count={unresolvedDb.count} evidence={unresolvedDb.evidence}
      partial={graph.edges.some(edge => edge.source === unresolvedDb.source && edge.kind === 'database' && (edge.code === 'resolved' || edge.observed))}
      onClose={() => setSelection(null)} />;
  } else if (callers) {
    panel = <UnknownCallersPanel entries={callers.entries} labelOf={labelOf}
      onExplore={id => { setSelection(null); update({ api: null, focus: id, trace: null }); }} onClose={() => setSelection(null)} />;
  } else if (panelNode?.isolatedGroup) {
    panel = <IsolatedPanel members={panelNode.isolatedGroup.members} labelOf={labelOf}
      onExplore={id => { setSelection(null); update({ api: null, focus: id, trace: null }); }}
      onExpand={() => { setSelection(null); update({ isolated: 'expanded' }); }} onClose={() => setSelection(null)} />;
  } else if (panelNode?.externalGroup) {
    panel = <ExternalPanel members={panelNode.externalGroup.members} nodes={graph.nodes} edges={originalParts}
      truncated={truncated} focused={!!explore} labelOf={labelOf} onPick={pick} onClose={() => setSelection(null)} />;
  } else if (panelNode) {
    const svc = serviceName(panelNode.node);
    panel = (
      <>
      <NodePanel
        key={panelNode.id}
        view={panelNode}
        nodes={graph.nodes}
        edges={graph.edges}
        runId={runId}
        apiTotal={svc ? (apiCounts.get(svc) ?? null) : null}
        labelOf={labelOf}
        onPick={pick}
        onConnection={other => {
          const openExternal = !expanded && graph.nodes.some(n => n.id === other && n.type === 'external');
          if (openExternal) update({ externals: 'expanded' });
          const line = (openExternal ? originalLines : lines).find(l => (l.source === panelNode.id && l.target === other) || (l.target === panelNode.id && l.source === other));
          if (line) select({ kind: 'edge', id: line.id });
        }}
        onRelations={api => {
          update({ api: encodeApiRef(api.api_key), focus: null, data: null, trace: null });
        }}
        back={selectedNode ? back : undefined}
        onClose={selectedNode ? () => setSelection(null) : undefined}
        requests={!selectedNode && traces.length ? requestsPanel : undefined}
        traceNotice={!selectedNode && explore && !traces.length ? requestsPanel : undefined}
        initialRequests={!!trace}
        onExplore={() => {
          if (panelNode.externalGroup) return;
          setSelection(null);
          update({ api: null, focus: panelNode.id, trace: null });
        }}
      />
      </>
    );
  } else if (selectedLine) {
    const edge = lineEdge(selectedLine);
    panel = (
      <>
      {selectedLine.externalGroup && <div className="px-5 pt-4 text-[13px]">
        <ExternalCalls parts={edge.parts} />
        <Hint hint={t(explore ? 'Counts and search cover only the current explore graph.' : 'Counts and search cover only the current graph and layers.')}><span className="mt-1 block text-muted-foreground">{t('Current view')}</span></Hint>
        {truncated && <p role="status" className="mt-1 mb-0 text-amber">{t('This graph is truncated. More destinations and calls may exist outside this list.')}</p>}
      </div>}
      <EdgePanel
        runId={runId}
        parts={edge.parts}
        title={`${labelOf(edge.source)} ${selectedLine.both ? '↔' : '→'} ${labelOf(edge.target)}`}
        flow={lineFlow(edge, typeOf)}
        external={selectedLine.external}
        labelOf={labelOf}
        back={back}
        onClose={() => setSelection(null)}
      />
      </>
    );
  } else if (explore) panel = requestsPanel;
  else if (apiMode) panel = apiPanel;

  // Beside the whole map, the sensitive data types are listed on the left; picking one opens its views.
  const body = (
    <>
      {dataType && !trace && !apiMode && !explore && (
        <div className="flex items-center gap-3 border-b border-line px-5 py-2">
          <div role="tablist" aria-label={t('Data view')} className="flex gap-0.5 rounded-lg border bg-card p-0.5 text-[13.5px]">
            {([['api', 'API flow'], ['service', 'Service flow'], ['table', 'Table']] as const).map(([v, name]) => (
              <button key={v} role="tab" type="button" aria-selected={dataView === v} onClick={() => { setSelection(null); setDataView(v); }}
                className={cn('h-7 rounded-md px-2.5 font-medium', dataView === v ? 'bg-sunk text-foreground' : 'text-muted-foreground hover:text-foreground')}>
                {name}
              </button>
            ))}
          </div>
        </div>
      )}
      {view.nodes.length === 0 && !apiMode ? (
        <Empty
          title={params.layers ? 'Nothing in These Layers' : 'No Flow in This Run'}
          text={params.layers ? 'Turn on more layers to see nodes and connections.' : 'This run has no nodes or connections yet.'}
        />
      ) : (
        <div
          className={cn(
            'grid', !apiMode ? 'min-h-[300px] flex-1' : panel ? 'h-[calc(100dvh-236px)] min-h-[440px]' : 'h-[52dvh] min-h-[440px]',
            panel && onService ? 'grid-cols-[minmax(0,1fr)_min(var(--panel-w),62%)] max-[1000px]:grid-cols-1' : 'grid-cols-1',
          )}
          style={{ '--panel-w': `${panelWidth}px` } as CSSProperties}
        >
          <div className={cn('relative min-h-0 min-w-0', explore || apiMode ? 'bg-canvas-focus' : 'bg-canvas')}>
            {(explore || apiMode) && <div className="pointer-events-none absolute top-3 left-1/2 z-10 -translate-x-1/2 rounded-sm bg-primary px-3.5 py-1 text-[13.5px] font-medium text-primary-foreground shadow-sm" data-view-mode="">
              {explore ? t('Around {name}', { name: explore.focus ? nodeLabel(explore.focus, t) : explore.focusId }) : t(params.impact ? 'Impact' : 'API direct relations')}
            </div>}
            {!onService && !trace ? (dataView === 'api' ? <ApiFlow type={dataType!} runId={runId} /> : <DataTable key={dataType!.label} type={dataType!} />)
              : view.nodes.length === 0 ? <Empty title="Nothing in These Layers" text="Turn on more layers to see nodes and connections." /> : <FlowCanvas
              view={view}
              lines={lines}
              focus={explore && view.nodes.some(n => n.id === explore.focusId) ? explore.focusId : null}
              highlight={highlight}
              tone={dataPaths && !trace && !picked ? 'data' : 'trace'}
              showSensitive={params.sensitiveOpen && !apiMode}
              selected={selection?.id ?? null}
              selectionNodes={selectionNodes}
              revealRequest={revealRequest}
              sameServer={peersOnServer}
              onSelectNode={selectNode}
              onSelectLine={l => select({ kind: 'edge', id: l.id })}
              onClear={clear}
            />}
          </div>
          {panel && onService && (
            <div className="relative min-h-0 border-l bg-card shadow-[-16px_0_32px_-24px_rgb(15_23_42/.28)] max-[1000px]:min-h-[560px] max-[1000px]:border-t max-[1000px]:border-l-0">
              <PanelResizer width={panelWidth} onWidth={setPanelWidth} />
              <aside className="flex h-full min-h-0 flex-col overflow-hidden text-[14px]" aria-label={t('Details')}>
                <div className="shrink-0 border-b border-line bg-card px-5 py-2">
                  <Button size="sm" variant="outline" disabled={selectionNodes.length === 0} onClick={() => setRevealRequest(n => n + 1)}><Icon name="fit" />{t('Show Selection')}</Button>
                </div>
                <div className="min-h-0 flex-1 overflow-y-auto">{panel}</div>
              </aside>
            </div>
          )}
        </div>
      )}
    </>
  );
  return (
    <>
      {/* The impact graph comes from the server whole: layers, exposure paths and external folding do not change it. */}
      {!(apiMode && params.impact) && <Toolbar params={params} update={update} explore={explore} apiMode={apiMode} dataTypes={dataFlows.data?.types} external={graph.nodes.some(n => n.type === 'external') ? { expanded, forced: focusedExternal, toggle: () => {
        setSelection(null);
        update({ externals: expanded ? null : 'expanded' });
      } } : undefined} isolated={lonelyCount >= 1 ? { expanded: params.isolatedExpanded, toggle: () => {
        setSelection(null);
        update({ isolated: params.isolatedExpanded ? null : 'expanded' });
      } } : undefined} />}
      {summary && <SummaryBar items={summary.filter(item => params.sensitiveOpen || item.row !== 'sensitive')} picked={picked?.row ?? null} onPick={pickSummary} />}
      {lazyRow && filtered.isError && <ErrorState error={filtered.error} what="matching API services" onRetry={() => void filtered.refetch()} />}
      {truncated && <Band tone="amber"><Hint hint={t('There are too many nodes or connections, so only part of the graph is shown.')}><span>{t('Graph truncated')}</span></Hint></Band>}
      {params.data && !apiMode && dataFlows.isSuccess && !dataType && (
        <Band tone="amber">{t('This data type does not appear in this run.')}</Band>
      )}
      {highlight && highlight.missing.length > 0 && (
        <Band tone="info">
          {t('Part of this request path is outside the graph: {nodes}', { nodes: highlight.missing.map(labelOf).join(', ') })}
        </Band>
      )}
      {!explore && !apiMode ? (
        <div className="flex min-h-0 flex-1">
          {params.sensitiveOpen && <DataRail types={dataFlows.data?.types} failed={dataFlows.isError} value={params.data} onChange={label => update({ sensitive: '1', data: label, trace: null })} />}
          <div className="flex min-w-0 flex-1 flex-col">{body}</div>
        </div>
      ) : body}
    </>
  );
}

function OverviewData({ runId, params, update }: { runId: string; params: FlowParams; update: (c: FlowChange) => void }) {
  const flow = useFlow(runId, params.layers);
  if (flow.isPending) return <Loading />;
  if (flow.isError) return <ErrorState error={flow.error} what="flows" onRetry={() => void flow.refetch()} />;
  return <><CollisionNotice collisions={flow.data.service_name_collisions} />
    <Workspace runId={runId} graph={flow.data} truncated={flow.data.truncated} params={params} update={update} explore={null} /></>;
}

function ExploreView({ runId, focus, params, update }: { runId: string; focus: string; params: FlowParams; update: (c: FlowChange) => void }) {
  const t = useT();
  // The overview of the same run and layers names request-path nodes outside the explore graph.
  const overview = useFlow(runId, params.layers);
  // A local presentation ID from a copied URL is not a server focus. A colliding real ID is valid.
  const localFocus = isExternalGroupId(focus) && (overview.isPlaceholderData || !overview.data?.nodes.some(n => n.id === focus));
  const q = useFlowExplore(runId, { focus, direction: params.direction, depth: params.depth, layers: params.layers }, !localFocus);
  const first = q.data?.pages[0];
  const graph: GraphData | null = first ? first.graph : null;

  const context = { focus: overview.data?.nodes.find(n => n.id === focus), focusId: focus };
  if (localFocus) return <><Toolbar params={params} update={update} explore={context} />{overview.isPending || overview.isPlaceholderData ? <Loading />
    : overview.isError ? <ErrorState error={overview.error} what="flows" onRetry={() => void overview.refetch()} />
      : <Band tone="amber">{t('Focus is unavailable in this run or selected layers. Change layers or show all.')}</Band>}</>;
  if (q.isPending) return <><Toolbar params={params} update={update} explore={context} /><Loading /></>;
  // A failed first page (unknown focus, focus gone from these layers) replaces the old graph;
  // a failed "load more" stays in the request list.
  if (q.isError && !q.isFetchNextPageError) {
    return (
      <>
        <Toolbar params={params} update={update} explore={context} />
        {q.error instanceof ApiError && q.error.status === 404 && <Band tone="amber">{t('Focus is unavailable in this run or selected layers. Change layers or show all.')}</Band>}
        <ErrorState error={q.error} what="the explore view" onRetry={() => void q.refetch()} />
      </>
    );
  }
  const explore: ExploreData = {
    focus: first!.graph.nodes.find(n => n.id === focus),
    focusId: focus,
    traces: q.data!.pages.flatMap(p => p.traces.items),
    hasMore: q.hasNextPage,
    loadingMore: q.isFetchingNextPage,
    moreError: q.isFetchNextPageError ? q.error : null,
    onMore: () => void q.fetchNextPage(),
  };
  return (
    <Workspace runId={runId} graph={graph!} names={overview.data?.nodes} truncated={first!.graph.truncated} params={params} update={update} explore={explore} />
  );
}


// One API: what it is, the four answers (where requests come from, how far they go, what data they reach, what it
// sends back), then its impact graph. The impact is the API's view; the service map is one click on its service.
function ApiData({ runId, apiRef, params, update }: { runId: string; apiRef: string; params: FlowParams; update: (c: FlowChange) => void }) {
  const t = useT();
  const detail = useApiDetail(runId, apiRef);
  const flow = useFlow(runId, params.layers);
  const impact = useApiImpact(runId, apiRef, true);
  const graph = useMemo(() => detail.data && flow.isSuccess && !flow.isPlaceholderData && impact.data
    ? apiFlowGraph(flow.data, impact.data, detail.data) : null, [detail.data, flow.isSuccess, flow.isPlaceholderData, flow.data, impact.data]);
  if (detail.isPending) return <Loading />;
  if (detail.isError) return <ErrorState error={detail.error} what="API details" onRetry={() => void detail.refetch()} />;
  const api = detail.data;
  const close = () => update({ api: null, focus: null, trace: null, data: null, impact: null });
  const linked = graph && (graph.edges.length > 0 || graph.unresolved.length > 0);
  return <>
    <div className="flex flex-wrap items-center gap-2 border-b px-5 py-3 text-[14px]" data-selected-api={api.api_key}>
      <button type="button" className="font-mono text-primary-text hover:underline" title={t('Show {service} on the service map', { service: api.service })}
        onClick={() => update({ api: null, focus: `svc:${api.service}`, trace: null, data: null, impact: null, mode: null })}>{api.service}</button>
      <Method method={api.method} /><strong className="font-mono [overflow-wrap:anywhere]">{api.path_template}</strong>
      <PriorityBadge priority={api.priority} /><SourceBadges sources={api.sources} />
      {api.priority?.matched_rules.map(rule => <Tag key={rule} hint={rule}>{priorityReason(api.priority!, rule, t)}</Tag>)}
      <Button variant="outline" asChild className="ml-auto"><Link to={`/apis/${encodeApiRef(api.api_key)}?run_id=${encodeURIComponent(runId)}`}>{t('API Details')}</Link></Button>
    </div>
    {!!api.code?.next_route?.aliases?.length && <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 border-b px-5 py-2 text-[13px]">
      <span className="text-muted-foreground">{t('Configured route aliases')}</span>
      <RouteAliases code={api.code} />
    </div>}
    {impact.data && <ApiAnswers api={api} impact={impact.data} />}
    {flow.isPending || flow.isPlaceholderData || impact.isPending ? <Loading /> : flow.isError || impact.isError
      ? <ErrorState error={flow.error ?? impact.error} what="flows" onRetry={() => { void flow.refetch(); void impact.refetch(); }} />
      : !linked
      // Nothing calls this API and it calls nothing: say so instead of one box on an empty canvas.
      ? <p className="m-5 rounded-md border border-dashed border-line px-4 py-6 text-center text-[14px] text-muted-foreground" role="status">{t('No API or DB table is linked to this API. Code and logs show no calls to or from it.')}</p>
      : graph && <>
        <Workspace runId={runId} graph={graph} names={flow.data.nodes} truncated={flow.data.truncated}
          params={{ ...params, data: null, trace: null, impact: true }} update={update} explore={null}
          apiPanel={params.mode === 'api' ? null : <ImpactSummary data={impact.data} title={`${api.method} ${api.path_template}`} onClose={close} />} />
        {params.mode === 'api' && <ImpactSummary data={impact.data} title={`${api.method} ${api.path_template}`} wide />}
      </>}
  </>;
}

// The two ways to look at flows. The service map shows every service; Flows by API lists the APIs and draws the
// chosen one's impact, so going down the list shows each API's flow.
function ModeTabs({ mode, onMode }: { mode: FlowParams['mode']; onMode: (mode: FlowParams['mode']) => void }) {
  const t = useT();
  return <div role="tablist" aria-label={t('Flow view')} className="flex gap-1 border-b px-5 pt-2">
    {([['map', 'Service map'], ['api', 'Flows by API']] as const).map(([id, label]) => <button key={id} role="tab" type="button" aria-selected={mode === id}
      onClick={() => onMode(id)}
      className={cn('-mb-px border-b-2 px-3 py-2 text-[14px]', mode === id ? 'border-primary font-semibold text-foreground' : 'border-transparent text-muted-foreground hover:text-foreground')}>{t(label)}</button>)}
  </div>;
}

function ApiFlows({ runId, params, update }: { runId: string; params: FlowParams; update: (c: FlowChange) => void }) {
  const t = useT();
  const pick = (api: string) => update({ api, impact: '1', mode: 'api', focus: null, trace: null, data: null });
  const data = useApiFlowRows(runId);
  // Without a chosen API the most urgent one is shown; the address only changes when the user picks one.
  const chosen = params.api ?? data.rows[0]?.api_ref ?? null;
  const shown = params.api === null && chosen ? { ...params, api: chosen, impact: true } : params;
  const apiKey = chosen === null ? null : decodeApiRef(chosen);
  const invalidApi = chosen !== null && (!apiKey || chosen.length > 4000 || encodeApiRef(apiKey) !== chosen);
  const setImplicitApi = useContext(SetImplicitFlowApi);
  useEffect(() => {
    if (params.api !== null || !chosen || invalidApi) return;
    setImplicitApi({ runId, apiRef: chosen });
    return () => setImplicitApi(null);
  }, [runId, chosen, invalidApi, params.api, setImplicitApi]);
  return <div className="grid grid-cols-[minmax(240px,280px)_minmax(0,1fr)] max-[900px]:grid-cols-1">
    <div className="h-[calc(100dvh-236px)] min-h-[440px] max-[900px]:h-80"><ApiFlowList data={data} selected={chosen} onSelect={pick} /></div>
    <div className="min-w-0">
      {chosen === null
        ? data.apis.isPending ? <Loading /> : <Empty title="No APIs yet" text="Connect code, specifications or logs to see API flows." />
        : invalidApi ? <ErrorState error={new ApiError('problem', { type: 'about:blank', title: 'Invalid API link', status: 422 })} what="API details" />
        : <ApiData key={`${runId}|${chosen}`} runId={runId} apiRef={chosen} params={shown} update={c => update(c.impact === null ? { ...c, api: chosen } : c)} />}
      <span className="sr-only">{t('Flows by API')}</span>
    </div>
  </div>;
}

function FlowContent({ runId, params, update }: { runId: string; params: FlowParams; update: (c: FlowChange) => void }) {
  const t = useT();
  // Pin implicit/latest entry before any shareable view change.
  const pinnedUpdate = (change: FlowChange) => update({ ...change, run_id: runId });
  // Hooks run before the mode branch: switching tabs reuses this component, so the hook count must not change.
  const [slot, setSlot] = useState<HTMLElement | null>(null);
  if (params.mode === 'api') return <>
    <ModeTabs mode="api" onMode={mode => pinnedUpdate(mode === 'api' ? {} : { mode: null, api: null, impact: null })} />
    <ApiFlows runId={runId} params={params} update={pinnedUpdate} />
  </>;
  const apiKey = params.api === null ? null : decodeApiRef(params.api);
  const invalidApi = params.api !== null && (!apiKey || params.api.length > 4000 || encodeApiRef(apiKey) !== params.api);
  return <ToolbarSlot.Provider value={slot}>
    <ModeTabs mode="map" onMode={mode => pinnedUpdate(mode === 'api' ? { mode: 'api', focus: null, trace: null, data: null, sensitive: null } : {})} />
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b px-5 py-2 text-[14px]">
      <FlowFinder runId={runId}
        onService={id => pinnedUpdate({ api: null, focus: id, dir: null, depth: null, trace: null, data: null })}
        onApi={ref => pinnedUpdate({ api: ref, focus: null, trace: null, data: null })} />
      {/* Back to the first screen: the whole map with nothing chosen. */}
      <Button variant="outline" aria-pressed={params.api === null && !params.focus && !params.sensitiveOpen && !params.trace}
        onClick={() => pinnedUpdate({ api: null, focus: null, trace: null, data: null, sensitive: null, impact: null })}>{t('Whole map')}</Button>
      {params.api === null && <Button variant="outline" aria-pressed={params.sensitiveOpen}
        className={cn('gap-2', params.sensitiveOpen && 'border-primary bg-sel')}
        onClick={() => pinnedUpdate({ sensitive: params.sensitiveOpen ? null : '1', data: null })}>
        <span className="grid size-6 shrink-0 place-items-center rounded-full bg-red-700">
          <img src="/logo-white.svg" alt="" className="h-4 w-3.5 object-contain" />
        </span>
        {t('Sensitive data')}
      </Button>}
      {(params.api !== null || params.focus) && <strong>{t(params.api !== null ? (params.impact ? 'Impact' : 'API direct relations') : 'Neighborhood')}</strong>}
      <div ref={setSlot} className="ml-auto flex flex-wrap items-center gap-x-4 gap-y-2 empty:hidden" />
    </div>
    {params.api !== null ? invalidApi
      ? <ErrorState error={new ApiError('problem', { type: 'about:blank', title: 'Invalid API link', status: 422 })} what="API details" />
      : <ApiData key={`${runId}|${params.api}`} runId={runId} apiRef={params.api} params={params} update={pinnedUpdate} />
      : params.focus
        ? <ExploreView key={`${runId}|${params.focus}`} runId={runId} focus={params.focus} params={params} update={pinnedUpdate} />
        : <OverviewData key={runId} runId={runId} params={params} update={pinnedUpdate} />}
  </ToolbarSlot.Provider>;
}

export default function FlowsPage() {
  const t = useT();
  const [search, setSearch] = useSearchParams();
  const params = readFlowParams(search);
  const linkedRun = search.get('run_id');
  const { run } = useRun();
  const resolvedRun = linkedRun ?? (run.kind === 'ready' ? run.runId : null);
  // Each change is a history entry, so Back returns to the previous picture.
  const update = useCallback((change: FlowChange) => setSearch(prev => applyFlowChange(prev, change)), [setSearch]);
  const [namesOpen, setNamesOpen] = useState(false);
  const content = (runId: string) => <FlowContent key={runId} runId={runId} params={params} update={update} />;
  return (
    <>
      <PageHead
        title={t('Flows')}
        actions={<Button variant="outline" onClick={() => setNamesOpen(true)}>{t('Service names')}</Button>}
      />
      {namesOpen && <ServiceNamesDialog onClose={() => setNamesOpen(false)} />}
      {/* The map fits the screen; the API views keep their own heights and the page scrolls. */}
      <Section className={cn('overflow-hidden', params.mode !== 'api' && params.api === null && 'min-h-[480px]')} fill={params.mode !== 'api' && params.api === null}>
        {linkedRun !== null && (!linkedRun.length || linkedRun.length > 200)
          ? <ErrorState error={new ApiError('problem', { type: 'about:blank', title: 'Invalid analysis link', status: 422 })} what="flows" flush />
          : resolvedRun !== null ? content(resolvedRun) : <RunGate what="flows">{content}</RunGate>}
      </Section>
    </>
  );
}
