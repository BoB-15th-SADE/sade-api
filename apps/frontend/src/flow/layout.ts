// ELK lays out the SCC condensation DAG in calculated dependency columns and routes its edges.
// Each component contains a fixed vertical card stack; internal links are orthogonal port loops.
// ELK runs in a Web Worker so a big graph never blocks the page.
// Same nodes and lines in, same layout out: input is sorted by id and ELK's seed is fixed.
import type { ElkExtendedEdge, ElkNode } from 'elkjs/lib/elk-api';
import type { Point, Rect } from './quality';
import { measureQuality, segmentHitsRect } from './quality';

export interface LayoutNode {
  id: string;
  // Calculated dependency depth. Lower columns sit to the left.
  column: number;
  component?: string;
  width: number;
  height: number;
}

export interface LayoutEdge {
  id: string;
  source: string;
  target: string;
}

export interface Layout {
  // Top-left corner and size of each node.
  boxes: Map<string, Rect>;
  // Each line as points: start on the source box, bends, end on the target box.
  routes: Map<string, Point[]>;
}

const byId = (a: { id: string }, b: { id: string }) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

export const ELK_OPTIONS: Record<string, string> = {
  'elk.algorithm': 'layered',
  'elk.direction': 'RIGHT',
  'elk.edgeRouting': 'ORTHOGONAL',
  'elk.layered.layering.strategy': 'INTERACTIVE',
  'elk.layered.cycleBreaking.strategy': 'INTERACTIVE',
  // One graph, so columns hold across parts that are not connected.
  'elk.separateConnectedComponents': 'false',
  'elk.randomSeed': '1',
  'elk.layered.crossingMinimization.strategy': 'LAYER_SWEEP',
  // Above the default 7: fewer crossings on small graphs (logs-only server view 3 -> 0) for about
  // 1.5x the time on 200 nodes. Higher values found no more.
  'elk.layered.thoroughness': '12',
  // NETWORK_SIMPLEX gives the same crossings but took over a minute on 200 nodes; this takes seconds.
  'elk.layered.nodePlacement.strategy': 'BRANDES_KOEPF',
  'elk.spacing.nodeNode': '22',
  'elk.spacing.edgeNode': '14',
  'elk.spacing.edgeEdge': '8',
  'elk.layered.spacing.nodeNodeBetweenLayers': '36',
  // A shared trunk keeps clear of the column it leaves, so a branch never seems to start at the node beside it.
  'elk.layered.spacing.edgeNodeBetweenLayers': '40',
  'elk.layered.spacing.edgeEdgeBetweenLayers': '8',
  'elk.padding': '[top=0,left=0,bottom=0,right=0]',
};

// Which lines share a trunk. A line joins a node's shared port at no more than one of its ends: the
// end with more lines (a tie goes to the start). Lines through one shared port run together near
// that node and part towards their other ends, which all have their own ports. So two lines share a
// stretch only when they leave the same node or enter the same node; lines with a different start
// and a different end never do. (Shared ports at both ends would let ELK chain trunks across nodes.)
export const SHARED_FROM = 2;

export type Trunk = 'source' | 'target' | null;

export function trunksFor(edges: readonly LayoutEdge[], sharedFrom = SHARED_FROM): Map<string, Trunk> {
  const out = new Map<string, number>();
  const into = new Map<string, number>();
  for (const e of edges) {
    out.set(e.source, (out.get(e.source) ?? 0) + 1);
    into.set(e.target, (into.get(e.target) ?? 0) + 1);
  }
  return new Map(
    edges.map(e => {
      const from = out.get(e.source)!;
      const to = into.get(e.target)!;
      const trunk: Trunk = Math.max(from, to) < sharedFrom ? null : from >= to ? 'source' : 'target';
      return [e.id, trunk];
    }),
  );
}

export function toElk(nodes: readonly LayoutNode[], edges: readonly LayoutEdge[], sharedFrom = SHARED_FROM): ElkNode {
  const known = new Set(nodes.map(n => n.id));
  const kept = [...edges].filter(e => known.has(e.source) && known.has(e.target) && e.source !== e.target).sort(byId);
  const trunks = trunksFor(kept, sharedFrom);
  const groups = new Map<string, LayoutNode[]>();
  for (const n of [...nodes].sort(byId)) {
    const key = n.component ?? n.id;
    groups.set(key, [...(groups.get(key) ?? []), n]);
  }
  const components = [...groups].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([key, members]) => {
    let y = 0;
    const children = members.map(n => {
      const child = { id: n.id, x: 0, y, width: n.width, height: n.height };
      y += n.height + Number(ELK_OPTIONS['elk.spacing.nodeNode']);
      return child;
    });
    return { id: JSON.stringify(['component', key]), column: members[0]!.column, children,
      width: Math.max(...members.map(n => n.width)), height: y - Number(ELK_OPTIONS['elk.spacing.nodeNode']),
      ports: new Map<string, { id: string; x: number; y: number; width: number; height: number; layoutOptions: Record<string, string> }>() };
  });
  const owners = new Map(components.flatMap(c => c.children.map(n => [n.id, c] as const)));
  // Interactive layering reads non-overlapping x spans. These seeds encode computed depth only;
  // final column spacing, y positions and edge channels remain ELK's responsibility.
  const widths = new Map<number, number>();
  for (const c of components) widths.set(c.column, Math.max(widths.get(c.column) ?? 0, c.width));
  const starts = new Map<number, number>();
  let x = 0;
  for (const column of [...widths.keys()].sort((a, b) => a - b)) {
    starts.set(column, x);
    x += widths.get(column)! + Number(ELK_OPTIONS['elk.layered.spacing.nodeNodeBetweenLayers']);
  }
  const port = (nodeId: string, side: 'EAST' | 'WEST', group: string) => {
    const owner = owners.get(nodeId)!, child = owner.children.find(n => n.id === nodeId)!;
    const id = JSON.stringify([nodeId, side, group]);
    owner.ports.set(id, { id, x: side === 'EAST' ? owner.width : 0, y: child.y + child.height / 2,
      width: 0, height: 0, layoutOptions: { 'elk.port.side': side } });
    return id;
  };
  const routed = kept.map<ElkExtendedEdge>(e => {
    const trunk = trunks.get(e.id);
    const sameComponent = owners.get(e.source) === owners.get(e.target);
    return { id: e.id,
      sources: [owners.get(e.source)!.children.length === 1 && trunk !== 'source' ? owners.get(e.source)!.id : port(e.source, 'EAST', trunk === 'source' ? 'source' : `source:${e.id}`)],
      targets: [owners.get(e.target)!.children.length === 1 && trunk !== 'target' ? owners.get(e.target)!.id : port(e.target, sameComponent ? 'EAST' : 'WEST', trunk === 'target' ? 'target' : `target:${e.id}`)] };
  });
  for (const c of components) for (const child of c.children) for (const side of ['EAST', 'WEST']) {
    const ports = [...c.ports.values()].filter(p => {
      const [id, direction] = JSON.parse(p.id) as string[];
      return id === child.id && direction === side;
    });
    ports.forEach((p, i) => { p.y = child.y + child.height * (i + 1) / (ports.length + 1); });
  }
  return {
    id: 'root',
    layoutOptions: ELK_OPTIONS,
    children: components.map(c => ({ id: c.id, x: starts.get(c.column), y: 0, width: c.width, height: c.height,
      children: c.children, ports: [...c.ports.values()],
      layoutOptions: { 'elk.algorithm': 'fixed', 'elk.padding': '[top=0,left=0,bottom=0,right=0]', 'elk.alignment': 'LEFT', 'elk.portConstraints': c.children.length === 1 ? 'FIXED_SIDE' : 'FIXED_POS' } })),
    edges: routed,
  };
}

export function fromElk(done: ElkNode): Layout {
  const boxes = new Map<string, Rect>();
  for (const c of done.children ?? []) for (const n of c.children ?? []) boxes.set(n.id, {
    x: (c.x ?? 0) + (n.x ?? 0), y: (c.y ?? 0) + (n.y ?? 0), width: n.width ?? 0, height: n.height ?? 0,
  });
  const routes = new Map<string, Point[]>();
  for (const e of (done.edges ?? []) as ElkExtendedEdge[]) {
    const points = (e.sections ?? []).flatMap(s => [s.startPoint, ...(s.bendPoints ?? []), s.endPoint]).map(p => ({ x: p.x, y: p.y }));
    // The SCC port sits at the widest member's border. Extend its horizontal connector to
    // a narrower card's real border, on that card's row; no boxes or routed bends are moved.
    const source = JSON.parse(e.sources[0]!) as string[];
    const target = JSON.parse(e.targets[0]!) as string[];
    const a = source.length === 3 ? boxes.get(source[0]!) : undefined;
    const b = target.length === 3 ? boxes.get(target[0]!) : undefined;
    if (points.length < 2) throw new Error(`No route for ${e.id}`);
    const first = points[0]!, last = points[points.length - 1]!;
    const sx = a ? a.x + (source[1] === 'EAST' ? a.width : 0) : first.x;
    const tx = b ? b.x + (target[1] === 'EAST' ? b.width : 0) : last.x;
    if (sx !== first.x) points.unshift({ x: sx, y: first.y });
    if (tx !== last.x) points.push({ x: tx, y: last.y });
    routes.set(e.id, points);
  }
  // Remove repeated points and forward collinear joins without changing the path or its ends.
  const compact = (points: readonly Point[]) => {
    const result: Point[] = [];
    for (const p of points) {
      if (result.at(-1)?.x === p.x && result.at(-1)?.y === p.y) continue;
      result.push(p);
      while (result.length >= 3) {
        const [a, b, c] = result.slice(-3) as [Point, Point, Point];
        if (!((a.x === b.x && b.x === c.x && (b.y - a.y) * (c.y - b.y) >= 0) ||
          (a.y === b.y && b.y === c.y && (b.x - a.x) * (c.x - b.x) >= 0))) break;
        result.splice(result.length - 2, 1);
      }
    }
    return result;
  };
  const owner = new Map((done.children ?? []).map(c => [c.id, c.children?.[0]?.id]));
  const endpoint = (id: string) => {
    const parts = JSON.parse(id) as string[];
    return parts.length === 3 ? parts[0]! : owner.get(id)!;
  };
  const lines = ((done.edges ?? []) as ElkExtendedEdge[]).map(e => ({ id: e.id,
    source: endpoint(e.sources[0]!), target: endpoint(e.targets[0]!), points: compact(routes.get(e.id)!) }));
  const shapes = [...boxes].map(([id, rect]) => ({ id, rect }));
  for (const line of lines) for (const reverse of [false, true]) {
    const points = reverse ? [...line.points].reverse() : line.points;
    if (points.length < 5) continue; // Both endpoints must stay fixed.
    const [a, b, c, end] = points.slice(-4) as [Point, Point, Point, Point];
    // ELK can leave a one-unit terminal offset between an edge channel and a fixed port.
    // Align that channel to the exact port, never round coordinates or move a card/endpoint.
    if (a.y !== b.y || b.x !== c.x || c.y !== end.y || a.y === end.y || Math.abs(a.y - end.y) > 1 ||
      points.at(-5)!.x !== a.x || (b.x - a.x) * (end.x - b.x) <= 0) continue;
    const joined = compact([...points.slice(0, -4), { x: a.x, y: end.y }, end]);
    const candidate = { ...line, points: reverse ? joined.reverse() : joined };
    // Check card interiors, including sub-pixel incursions that the display quality metric ignores.
    if (shapes.some(({ rect }) => candidate.points.slice(1).some((p, i) => segmentHitsRect(candidate.points[i]!, p,
      { x: rect.x + 1e-6, y: rect.y + 1e-6, width: Math.max(0, rect.width - 2e-6), height: Math.max(0, rect.height - 2e-6) })))) continue;
    const safe = lines.every(other => {
      if (other === line) return true;
      const before = measureQuality({ shapes: [], names: [], lines: [line, other] });
      const after = measureQuality({ shapes: [], names: [], lines: [candidate, other] });
      return after.shared <= before.shared && after.crossings <= before.crossings;
    });
    if (safe) line.points = candidate.points;
  }
  for (const line of lines) routes.set(line.id, line.points);
  return { boxes, routes };
}

let worker: Worker | null = null;
let nextId = 0;
const waiting = new Map<number, { resolve: (g: ElkNode) => void; reject: (e: Error) => void }>();

function runInWorker(graph: ElkNode): Promise<ElkNode> {
  if (!worker) {
    worker = new Worker(new URL('./layout.worker.ts', import.meta.url), { type: 'module' });
    worker.onmessage = (event: MessageEvent<{ id: number; graph?: ElkNode; error?: string }>) => {
      const job = waiting.get(event.data.id);
      waiting.delete(event.data.id);
      if (event.data.error !== undefined) job?.reject(new Error(event.data.error));
      else job?.resolve(event.data.graph!);
    };
  }
  const id = nextId++;
  return new Promise((resolve, reject) => {
    waiting.set(id, { resolve, reject });
    worker!.postMessage({ id, graph });
  });
}

// When a newer layout is asked for, the older one is useless, so a busy worker is stopped.
export class LayoutCancelled extends Error {}

function cancelPending() {
  if (!worker || waiting.size === 0) return;
  worker.terminate();
  worker = null;
  for (const job of waiting.values()) job.reject(new LayoutCancelled('A newer layout replaced this one'));
  waiting.clear();
}

// Tests (jsdom) have no Worker, so ELK runs on this thread there. The MODE check is replaced at build
// time, which drops this branch and keeps a second copy of ELK out of the production files.
async function runHere(graph: ElkNode): Promise<ElkNode> {
  const { default: ELK } = await import('elkjs/lib/elk.bundled.js');
  return new ELK().layout(graph);
}

export async function layoutGraph(nodes: readonly LayoutNode[], edges: readonly LayoutEdge[]): Promise<Layout> {
  const graph = toElk(nodes, edges);
  if (import.meta.env.MODE === 'test') return fromElk(await runHere(graph));
  cancelPending();
  return fromElk(await runInWorker(graph));
}
