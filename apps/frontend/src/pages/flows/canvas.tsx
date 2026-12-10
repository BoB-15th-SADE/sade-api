// React Flow drawing of a FlowView: card nodes in ELK columns, right-angle grey lines (outside
// targets in colour), zoom and the legend. Every mark on the canvas is in the legend.
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  applyNodeChanges,
  Background,
  BackgroundVariant,
  BaseEdge,
  EdgeLabelRenderer,
  Handle,
  MarkerType,
  Panel,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
  type Edge,
  type EdgeProps,
  type Node,
  type NodeChange,
  type NodeProps,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import type { FlowEdgeKind } from '../../api/types';
import { CALL_STEPS, countShown, edgeLook, EXTERNAL_COLOR, LINE_GREY, type EdgeLook } from '../../flow/appearance';
import { boundsOf, CARD, databaseSystem, entryOf, fitViewport, fitWhole, FLOOR_ZOOM, layoutInput, MAX_ZOOM, NAME_PX, nodeWidth } from '../../flow/drawing';
import { nodeLabel, type NodeRole } from '../../flow/grouping';
import { layoutGraph, LayoutCancelled, type Layout } from '../../flow/layout';
import { lineLit, type DrawnLine } from '../../flow/lines';
import type { Point } from '../../flow/quality';
import { neighbourhood, type Highlight } from '../../flow/trace';
import type { FlowView, ViewNode } from '../../flow/view';
import { Icon, type IconName } from '../../components/Icon';
import { useT } from '../../i18n/i18n';
import { cn } from '@/lib/utils';
import { kickerOf, type NodeKicker } from '../../flow/api-view';

// Kinds go by their industry names, also in Korean (see the keep list in ko.extra.json).
export const ROLE_VIEW: Record<NodeRole, { icon: IconName; label: string }> = {
  public_clients: { icon: 'user', label: 'Public Clients' },
  partner_clients: { icon: 'user', label: 'Partner Clients' },
  internal_clients: { icon: 'user', label: 'Internal Clients' },
  unknown_clients: { icon: 'user', label: 'Unknown Clients' },
  legacy_clients: { icon: 'user', label: 'Unsplit Clients' },
  unknown_callers: { icon: 'user', label: 'Unknown callers' },
  host: { icon: 'enter', label: 'Host' },
  gateway: { icon: 'gateway', label: 'Gateway' },
  service: { icon: 'box', label: 'Service' },
  database: { icon: 'database', label: 'DB' },
  external: { icon: 'globe', label: 'External' },
};

export const UNRESOLVED_KIND_LABEL: Record<FlowEdgeKind, string> = {
  http: 'HTTP calls',
  route: 'Routes',
  database: 'Database accesses',
};

// Data flows keep the normal connection colours while unrelated paths fade.
export type HighlightTone = 'trace' | 'data';
// Public: orange, apart from the outside-target colour and from red.
const PUBLIC = '#D97A00';

// A type alias, not an interface: React Flow node data must be indexable.
type Decor = {
  dim: boolean;
  lit: boolean;
  selected: boolean;
  focus: boolean;
};

type NodeData = { view: ViewNode; width: number; sameServer: boolean; sensitive: boolean } & Decor;


// The two marks, one look each.
function SensitiveMark() {
  const t = useT();
  return <span className="grid size-4 place-items-center rounded-full bg-sunk text-foreground ring-2 ring-card" role="img" aria-label={t('Sensitive')} title={t('Sensitive')}><Icon name="shield" className="size-3" /></span>;
}
function PublicMark() {
  const t = useT();
  return (
    <span className="grid size-[18px] place-items-center rounded-full text-white ring-2 ring-card" style={{ background: PUBLIC }} role="img" aria-label={t('Public')} title={t('Public')}>
      <Icon name="enter" className="size-3" />
    </span>
  );
}

const hiddenHandle = '!size-px !min-w-0 !border-0 !bg-transparent';

function CardNode({ data }: NodeProps<Node<NodeData, 'card'>>) {
  const t = useT();
  const v = data.view;
  const role = v.role;
  const strong = data.selected || data.focus;
  const border = data.lit || strong ? 'var(--primary)' : '#b9c0c4';
  const name = v.unknownCallers ? t('Unknown callers') : v.unresolvedDatabase ? t('Unresolved database')
    : v.externalGroup ? `${t('External')} (${v.externalGroup.members.length})`
    : v.isolatedGroup ? t('Unconnected services ({n})', { n: v.isolatedGroup.members.length }) : nodeLabel(v.node, t);
  const publicMark = v.node.type !== 'clients' && v.exposed;
  const kicker = kickerText(kickerOf(v.node), t) ?? databaseSystem(v);
  return (
    <div
      className={cn(
        'relative flex items-center rounded-lg border bg-card transition-opacity',
        (role === 'external' || role === 'unknown_callers' || v.unresolvedDatabase || v.node.address_unresolved) && 'border-dashed',
        data.dim && 'opacity-25',
        strong && 'ring-4 ring-primary-soft',
        data.sameServer && 'outline-2 outline-offset-[3px] outline-primary outline-dashed',
      )}
      style={{ width: data.width, height: CARD.height, paddingInline: CARD.padX, gap: CARD.gap, borderColor: border }}
      data-node={v.id}
      data-unresolved-database={v.unresolvedDatabase ? '' : undefined}
    >
      {/* ELK draws the line routes; handles only anchor them for React Flow. */}
      <Handle type="target" position={Position.Left} className={hiddenHandle} isConnectable={false} />
      <Handle type="source" position={Position.Right} className={hiddenHandle} isConnectable={false} />
      <span className="grid flex-none place-items-center rounded-full bg-sunk text-foreground" style={{ width: CARD.icon, height: CARD.icon }}>
        <Icon name={ROLE_VIEW[role].icon} className="size-3.5" />
      </span>
      {kicker ? <span className="flex min-w-0 flex-col" style={{ maxWidth: CARD.nameMax }}>
        <span className="truncate text-[10.5px] leading-3 text-muted-foreground" title={kicker}>{kicker}</span>
        <span className={cn('truncate leading-4 font-semibold', data.focus && 'text-primary-text')} style={{ fontSize: NAME_PX }} title={name}>{name}</span>
      </span> : <span className={cn('min-w-0 truncate leading-4 font-semibold', data.focus && 'text-primary-text')} style={{ fontSize: NAME_PX, maxWidth: CARD.nameMax }} title={name}>
        {name}
      </span>}
      {(publicMark || data.sensitive) && (
        <span className="absolute -top-2 -right-2 flex gap-0.5">
          {publicMark && <PublicMark />}
          {data.sensitive && <SensitiveMark />}
        </span>
      )}
      <span className="sr-only">{t(ROLE_VIEW[role].label)}</span>
      {data.focus && <span className="sr-only">{LEGEND.focus}</span>}
      {data.sameServer && <span className="sr-only">{LEGEND.sameServer}</span>}
    </div>
  );
}

type LineData = { line: DrawnLine; look: EdgeLook; color: string; points: Point[]; showCount: boolean } & Decor;

const polyline = (points: readonly Point[]) => points.map((p, i) => `${i ? 'L' : 'M'}${p.x},${p.y}`).join(' ');

// The count sits on the middle of the longest straight piece of the line.
function countSpot(points: readonly Point[]): Point | null {
  let best: Point | null = null;
  let longest = -1;
  for (let i = 1; i < points.length; i++) {
    const a = points[i - 1]!;
    const b = points[i]!;
    const len = Math.hypot(b.x - a.x, b.y - a.y);
    if (len > longest) (longest = len), (best = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 });
  }
  return best;
}

function FlowLine({ id, data, markerEnd, markerStart }: EdgeProps<Edge<LineData, 'line'>>) {
  const t = useT();
  if (!data || data.points.length < 2) return null;
  const { look } = data;
  const strong = data.lit || data.selected;
  const at = data.showCount ? countSpot(data.points) : null;
  return (
    <>
      <BaseEdge
        id={id}
        path={polyline(data.points)}
        markerEnd={markerEnd}
        markerStart={markerStart}
        interactionWidth={14}
        aria-label={data.line.logicalReceiver ? t('Final receiver API connection') : undefined}
        style={{ stroke: data.color, strokeWidth: look.width + (strong ? 0.75 : 0), opacity: data.dim ? 0.12 : 0.9,
          // Dashed: the database or the caller is unknown, or code names this target only as a candidate.
          strokeDasharray: data.line.unresolvedDatabase || data.line.unknownCaller || data.line.candidate ? '4 4' : undefined }}
      />
      {at && (
        <EdgeLabelRenderer>
          <div
            className="nodrag nopan pointer-events-none absolute rounded-sm px-2 py-0.5 text-[13px] leading-4 font-semibold whitespace-nowrap text-white tabular-nums shadow-[0_2px_6px_rgb(15_23_42/.25)] ring-2 ring-white"
            // Lines sit in raised layers (zIndex 1 to 3), so the count goes above all of them.
            style={{ transform: `translate(-50%, -50%) translate(${at.x}px, ${at.y}px)`, background: 'var(--foreground)', zIndex: 10 }}
            data-count={id}
          >
            {look.label === null ? t('Calls unknown') : data.line.callsUnknown
              ? t('{n} known calls; additional calls unknown', { n: look.label }) : t(data.line.count === 1 ? '1 call' : '{n} calls', { n: look.label })}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

const nodeTypes = { card: CardNode };
const edgeTypes = { line: FlowLine };

// A strip under the canvas, so it never covers part of the graph. Lines: outside targets, width by
// calls, selection. Nodes: the visible marks, same-server outline and explore focus.
// Short English words in every language, like the node kinds (Service, DB, External).
export const LEGEND = {
  external: 'To External',
  width: 'Call Volume',
  sensitive: 'Sensitive',
  public: 'Public',
  sameServer: 'Same Server',
  focus: 'Explore Focus',
  api: 'API',
  table: 'DB Table',
} as const;

const OPERATION_WORD: Record<string, string> = { read: 'Read', write: 'Write', read_write: 'Read and Write' };

// "order service", "DB table, Write (products-db)": the line above a box of the API graph.
function kickerText(k: NodeKicker | undefined, t: ReturnType<typeof useT>): string | null {
  if (!k) return null;
  if (k.kind === 'api') return k.service ? t('{service} service', { service: k.service }) : t('API');
  const ops = k.operations.map(op => t(OPERATION_WORD[op] ?? op)).join(', ');
  return [t('DB table'), ops, k.store].filter(Boolean).join(', ');
}

function Legend({ sameServer, focus, apiGraph, showSensitive }: { sameServer: boolean; focus: boolean; apiGraph: boolean; showSensitive: boolean }) {
  const t = useT();
  const item = 'flex items-center gap-1.5';
  return (
    <div className="flex flex-none flex-wrap items-center gap-x-5 gap-y-1.5 border-t border-line px-5 py-2.5 text-[13px] text-muted-foreground" aria-label={t('Legend')}>
      {apiGraph && <>
        <span className={item}><span className="grid size-5 place-items-center rounded-full bg-sunk text-foreground"><Icon name={ROLE_VIEW.service.icon} className="size-3" /></span>{LEGEND.api}</span>
        <span className={item}><span className="grid size-5 place-items-center rounded-full bg-sunk text-foreground"><Icon name={ROLE_VIEW.database.icon} className="size-3" /></span>{LEGEND.table}</span>
      </>}
      <span className={item} data-legend-line="external">
        <svg width="30" height="8" aria-hidden="true">
          <line x1="1" y1="4" x2="29" y2="4" stroke={EXTERNAL_COLOR} strokeWidth="2" />
        </svg>
        {LEGEND.external}
      </span>
      <span className={item} data-legend-line="width" title={CALL_STEPS.map(s => t(s.label)).join(', ')}>
        <svg width="34" height="16" aria-hidden="true">
          {CALL_STEPS.map((s, i) => (
            <line key={s.label} x1="1" y1={3 + i * 5} x2="33" y2={3 + i * 5} stroke={LINE_GREY} strokeWidth={s.width} />
          ))}
        </svg>
        {LEGEND.width}
      </span>
      <span className={item} data-legend-line="selection">
        <svg width="30" height="8" aria-hidden="true"><line x1="1" y1="4" x2="29" y2="4" stroke="var(--primary)" strokeWidth="2" /></svg>
        {t('Selection')}
      </span>
      {showSensitive && <span className={item}>
        <SensitiveMark />
        {LEGEND.sensitive}
      </span>}
      <span className={item}>
        <PublicMark />
        {LEGEND.public}
      </span>
      {sameServer && (
        <span className={item}>
          <span className="h-3 w-5 rounded-sm outline-2 outline-primary outline-dashed" />
          {LEGEND.sameServer}
        </span>
      )}
      {focus && (
        <span className={item}>
          <span className="size-3 rounded-full border-2 border-primary ring-2 ring-primary-soft" />
          {LEGEND.focus}
        </span>
      )}
    </div>
  );
}

function ZoomButtons({ onFit, onUserMove }: { onFit: () => void; onUserMove: () => void }) {
  const t = useT();
  const { zoomIn, zoomOut } = useReactFlow();
  const buttons: { icon: IconName; label: string; run: () => void }[] = [
    { icon: 'plus', label: 'Zoom In', run: () => void zoomIn({ duration: 150 }) },
    { icon: 'minus', label: 'Zoom Out', run: () => void zoomOut({ duration: 150 }) },
    { icon: 'fit', label: 'Fit to Screen', run: onFit },
  ];
  return (
    <div className="flex flex-col overflow-hidden rounded-lg border bg-card shadow-card">
      {buttons.map(b => (
        <button
          key={b.label}
          type="button"
          className="grid size-8 place-items-center border-b border-line text-muted-foreground last:border-b-0 hover:bg-hover hover:text-foreground"
          onClick={() => { onUserMove(); b.run(); }}
          aria-label={t(b.label)}
          title={t(b.label)}
        >
          <Icon name={b.icon} className="size-3.5" />
        </button>
      ))}
    </div>
  );
}

export interface CanvasProps {
  view: FlowView;
  lines: DrawnLine[];
  // The explored node as drawn (itself, or its server node), drawn emphasised.
  focus: string | null;
  highlight: Highlight | null;
  tone: HighlightTone;
  showSensitive: boolean;
  // A node id or a line id.
  selected: string | null;
  selectionNodes: readonly string[];
  // An explicit panel action, independent of selection and automatic fitting.
  revealRequest: number;
  // Services sharing a server with the chosen service, outlined.
  sameServer: ReadonlySet<string> | null;
  onSelectNode: (node: ViewNode) => void;
  onSelectLine: (line: DrawnLine) => void;
  onClear: () => void;
}

function Canvas({ view: whole, lines, focus, highlight: given, tone: givenTone, showSensitive, selected, selectionNodes, revealRequest, sameServer, onSelectNode, onSelectLine, onClear }: CanvasProps) {
  const t = useT();
  // Services with no line sit in a fixed corner of the screen, outside the layout: they are a list to check,
  // not part of any flow, and a corner keeps one place however the graph is moved or zoomed.
  const corner = whole.nodes.find(n => n.isolatedGroup);
  const view = useMemo(() => corner ? { nodes: whole.nodes.filter(n => n !== corner), edges: whole.edges } : whole, [whole, corner]);
  // The node under the mouse, else the chosen node (while its panel is open), lights itself, its
  // neighbours and the lines between, over any other highlight. Every highlight (request, server,
  // attack paths, a node) is drawn the same way: lit parts strong and on top, the rest faded.
  const [hoveredNode, setHoveredNode] = useState<string | null>(null);
  const [hovered, setHovered] = useState<string | null>(null);
  const hoveredLine = lines.find(l => l.id === hovered);
  const isNode = (id: string | null): id is string => id !== null && view.nodes.some(n => n.id === id);
  const lead = isNode(hoveredNode) ? hoveredNode : !hoveredLine && isNode(selected) ? selected : null;
  const leadLine = hoveredLine ?? (!lead ? lines.find(l => l.id === selected) : undefined);
  const highlight = useMemo(() => lead ? neighbourhood(lead, view) : leadLine ? { nodes: new Set([leadLine.source, leadLine.target]), edges: new Set(leadLine.edges.map(e => e.id)), missing: [] } : given, [lead, leadLine, view, given]);
  const tone: HighlightTone = lead || leadLine ? 'trace' : givenTone;
  const { setViewport } = useReactFlow();
  // Once the user zooms or pans, the screen stays as they left it.
  const userMoved = useRef(false);
  const frame = useRef<HTMLDivElement>(null);

  // A new layout only when what is drawn changes (view, layers, explore), not on highlighting.
  const shape = useMemo(() => JSON.stringify([
    view.nodes.map(n => [n.id, n.column, n.component, nodeWidth(n)]),
    view.edges.map(e => [e.id, e.source, e.target]),
    lines.map(l => [l.id, l.source, l.target, l.both]),
  ]), [view, lines]);
  const [placed, setPlaced] = useState<{ shape: string; layout: Layout } | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let live = true;
    setFailed(false);
    const { nodes, edges } = layoutInput(view, lines);
    layoutGraph(nodes, edges).then(
      layout => live && setPlaced({ shape, layout }),
      error => live && !(error instanceof LayoutCancelled) && setFailed(true),
    );
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [shape]);
  const layout = placed?.shape === shape ? placed.layout : null;

  const viewById = useMemo(() => new Map(view.nodes.map(n => [n.id, n])), [view]);
  const decor = useCallback(
    (id: string, lit: boolean): Decor => ({ dim: highlight !== null && !lit, lit, selected: selected === id, focus: focus === id }),
    [highlight, selected, focus],
  );

  const [nodes, setNodes] = useState<Node<NodeData>[]>([]);
  useEffect(() => {
    if (!layout) return setNodes([]);
    setNodes(
      view.nodes.flatMap(v => {
        const box = layout.boxes.get(v.id);
        if (!box) return [];
        const width = nodeWidth(v);
        return [{
          id: v.id,
          type: 'card',
          position: { x: box.x, y: box.y },
          width,
          height: CARD.height,
          // Sizes and handle spots are known, so React Flow draws lines without measuring the page first.
          measured: { width, height: CARD.height },
          handles: [
            { type: 'target' as const, position: Position.Left, x: 0, y: CARD.height / 2, width: 1, height: 1 },
            { type: 'source' as const, position: Position.Right, x: width - 1, y: CARD.height / 2, width: 1, height: 1 },
          ],
          draggable: false,
          data: { view: v, width, sameServer: sameServer?.has(v.id) ?? false, sensitive: showSensitive && v.sensitive, ...decor(v.id, highlight?.nodes.has(v.id) ?? false) },
          zIndex: 3,
        }];
      }),
    );
  }, [layout, view, decor, highlight, sameServer, showSensitive]);

  // The first view. With a highlight (a data type's paths, a request), the lit nodes: the rest stay faded around them.
  const fit = useCallback(
    (duration = 0) => {
      const lit = given?.nodes.size ? boundsOf(layout ?? { boxes: new Map(), routes: new Map() }, [...given.nodes]) : null;
      const bounds = lit ?? (layout && boundsOf(layout));
      const el = frame.current;
      if (!layout || !bounds || !el || !el.clientWidth || !el.clientHeight) return;
      void setViewport(fitViewport(bounds, { width: el.clientWidth, height: el.clientHeight }, lit ? null : entryOf(view, layout)), { duration });
    },
    [layout, view, given, setViewport],
  );
  // "Fit to Screen": the whole graph, however small.
  const fitAll = useCallback(
    (duration = 0) => {
      const bounds = layout && boundsOf(layout);
      const el = frame.current;
      if (!bounds || !el || !el.clientWidth || !el.clientHeight) return;
      void setViewport(fitWhole(bounds, { width: el.clientWidth, height: el.clientHeight }), { duration });
    },
    [layout, setViewport],
  );
  const fitSelected = useCallback((whole = false) => {
    const bounds = layout && boundsOf(layout, selectionNodes);
    const el = frame.current;
    if (!bounds || !el || !el.clientWidth || !el.clientHeight) return;
    const size = { width: el.clientWidth, height: el.clientHeight };
    // A graph that fits the screen at its first-view size shows whole, so nothing around the selection is cut off.
    const all = !whole && boundsOf(layout);
    if (all) {
      const first = fitViewport(all, size, entryOf(view, layout));
      if (all.width * first.zoom <= size.width && all.height * first.zoom <= size.height)
        return void setViewport(first, { duration: 150 });
    }
    void setViewport(whole ? fitWhole(bounds, size) : fitViewport(bounds, size), { duration: 150 });
  }, [layout, view, selectionNodes, setViewport]);
  // A fresh layout fits the screen.
  const fittedLayout = useRef<Layout | null>(null);
  useEffect(() => {
    if (!layout || fittedLayout.current === layout) return;
    fittedLayout.current = layout;
    userMoved.current = false;
    fit();
  }, [layout, fit]);

  useEffect(() => {
    if (!userMoved.current) {
      if (selectionNodes.length) fitSelected();
      else fit();
    }
  }, [fit, fitSelected, selectionNodes]);
  const lastReveal = useRef(revealRequest);
  useEffect(() => {
    if (lastReveal.current === revealRequest) return;
    lastReveal.current = revealRequest;
    userMoved.current = true;
    fitSelected(true);
  }, [revealRequest, fitSelected]);

  // A panel opening or closing changes the canvas width: fit again, unless the user has moved the view.
  useEffect(() => {
    const el = frame.current;
    if (!el) return;
    let width = el.clientWidth;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const watch = new ResizeObserver(() => {
      if (el.clientWidth === width) return;
      width = el.clientWidth;
      clearTimeout(timer);
      timer = setTimeout(() => {
        if (!userMoved.current) {
          if (selectionNodes.length) fitSelected();
          else fit(150);
        }
      }, 80);
    });
    watch.observe(el);
    return () => {
      watch.disconnect();
      clearTimeout(timer);
    };
  }, [fit, fitSelected, selectionNodes]);

  const edges = useMemo<Edge<LineData>[]>(() => {
    if (!layout) return [];
    return lines.flatMap(l => {
      const points = layout.routes.get(l.id);
      if (!points) return [];
      const look = edgeLook(l);
      const lit = lineLit(l, highlight?.edges);
      const color = lit && tone === 'trace' && !l.external ? 'var(--primary)' : look.color;
      const marker = { type: MarkerType.ArrowClosed, color, width: 12, height: 12, markerUnits: 'userSpaceOnUse' };
      return [{
        id: l.id,
        source: l.source,
        target: l.target,
        type: 'line',
        // Lit lines go over the others, so a lit line inside a bundle shows whole.
        zIndex: lit ? 2 : 1,
        data: { line: l, look, color, points, showCount: !l.logicalReceiver && !l.unresolvedDatabase && !l.unknownCaller && countShown(l.id, { hovered, selected }), ...decor(l.id, lit) },
        markerEnd: marker,
        ...(l.both ? { markerStart: marker } : {}),
      }];
    });
  }, [layout, lines, highlight, tone, hovered, selected, decor]);

  const onNodesChange = useCallback((changes: NodeChange[]) => setNodes(ns => applyNodeChanges(changes, ns) as Node<NodeData>[]), []);

  return (
    <div className="flex h-full flex-col">
      <div className="relative min-h-0 flex-1" ref={frame}>
        {!layout && (
          <p className="absolute inset-0 grid place-items-center text-[14px] text-muted-foreground" role="status">
            {t(failed ? 'Could not lay out the graph.' : 'Laying out the graph…')}
          </p>
        )}
        <ReactFlow
          nodes={nodes as Node[]}
          edges={edges}
          nodeTypes={nodeTypes}
          edgeTypes={edgeTypes}
          onNodesChange={onNodesChange}
          onNodeClick={(_, n) => {
            const v = viewById.get(n.id);
            if (v) onSelectNode(v);
          }}
          onEdgeClick={(_, e) => {
            const l = lines.find(x => x.id === e.id);
            if (l) onSelectLine(l);
          }}
          onNodeMouseEnter={(_, n) => setHoveredNode(n.id)}
          onNodeMouseLeave={() => setHoveredNode(null)}
          onEdgeMouseEnter={(_, e) => setHovered(e.id)}
          onEdgeMouseLeave={() => setHovered(null)}
          onPaneClick={onClear}
          // Only user moves come with an event; fitting from code does not. onMove, not onMoveStart: a click on a
          // node starts a pan gesture without moving, and must not stop the refit when the details panel opens.
          onMove={event => {
            if (event) userMoved.current = true;
          }}
          nodesDraggable={false}
          nodesConnectable={false}
          elementsSelectable
          // The first view keeps names 11px or more; zooming out further shows any graph whole.
          minZoom={FLOOR_ZOOM}
          maxZoom={Math.max(2.5, MAX_ZOOM)}
          proOptions={{ hideAttribution: true }}
          aria-label={t('Flow graph')}
        >
          <Background variant={BackgroundVariant.Dots} gap={20} size={1.4} color="var(--color-canvas-dot)" />
          <Panel position="top-left">
            <ZoomButtons onFit={() => fitAll(200)} onUserMove={() => { userMoved.current = true; }} />
          </Panel>
          {corner && <Panel position="bottom-left">
            <button type="button" onClick={() => onSelectNode(corner)} aria-pressed={selected === corner.id}
              className={cn('flex items-center gap-2 rounded-lg border bg-card px-3 py-2 text-[13px] font-semibold shadow-[0_2px_8px_rgb(15_23_42/.18)] hover:bg-sunk',
                (selected === corner.id || given?.nodes.has(corner.id)) && 'border-primary ring-4 ring-primary-soft')}
              data-node={corner.id}>
              <span className="grid size-6 place-items-center rounded-full bg-sunk"><Icon name="box" className="size-3.5" /></span>
              {t('Unconnected services ({n})', { n: corner.isolatedGroup!.members.length })}
            </button>
          </Panel>}
        </ReactFlow>
      </div>
      <Legend sameServer={(sameServer?.size ?? 0) > 0} focus={focus !== null} apiGraph={view.nodes.some(n => kickerOf(n.node))} showSensitive={showSensitive} />
    </div>
  );
}

export function FlowCanvas(props: CanvasProps) {
  return (
    <ReactFlowProvider>
      <Canvas {...props} />
    </ReactFlowProvider>
  );
}
