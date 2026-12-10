// The lines the canvas draws: one per pair of drawn nodes. Every view edge between the two (any
// kind, either way) becomes that one line; when edges run both ways it gets an arrow at each end.
import { logicalReceiverOnly, mergeEdges, type FlowView, type ViewEdge } from './view';

export interface DrawnLine {
  logicalReceiver?: true;
  id: string;
  // The way the line is drawn (and laid out). For a both-ways line, the left end comes first.
  source: string;
  target: string;
  edges: ViewEdge[];
  both: boolean;
  observed: boolean;
  count: number;
  // Some edge on it ends at an outside target.
  external: boolean;
  externalGroup?: boolean;
  callsUnknown?: boolean;
  unresolvedDatabase?: boolean;
  unknownCaller?: boolean;
  // Every edge on it is a code candidate nothing observed: one of several possible targets.
  candidate?: boolean;
}

export function drawnLines(view: FlowView): DrawnLine[] {
  const nodeById = new Map(view.nodes.map(n => [n.id, n]));
  const column = (id: string) => nodeById.get(id)?.column ?? 0;
  const isExternal = (id: string) => nodeById.get(id)?.node.type === 'external';
  const pairs = new Map<string, ViewEdge[]>();
  for (const e of view.edges) {
    const key = e.source < e.target ? `${e.source}\n${e.target}` : `${e.target}\n${e.source}`;
    pairs.set(key, [...(pairs.get(key) ?? []), e]);
  }
  const out: DrawnLine[] = [];
  for (const [key, edges] of pairs) {
    const [a, b] = key.split('\n') as [string, string];
    const calls = (from: string) => edges.filter(e => e.source === from).reduce((sum, e) => sum + e.count, 0);
    const fromA = edges.some(e => e.source === a), fromB = edges.some(e => e.source === b);
    // A one-way line must retain its real direction, including inside one SCC column.
    // Only a genuinely bidirectional pair chooses a representative drawing orientation.
    const forward = !fromB || (fromA && (column(a) !== column(b) ? column(a) < column(b) : calls(a) !== calls(b) ? calls(a) > calls(b) : true));
    const [source, target] = forward ? [a, b] : [b, a];
    out.push({
      id: `line:${source}->${target}`,
      source,
      target,
      edges: [...edges].sort((x, y) => (x.id < y.id ? -1 : 1)),
      ...(edges.every(e => logicalReceiverOnly(e.parts)) ? { logicalReceiver: true as const } : {}),
      both: fromA && fromB,
      observed: edges.some(e => e.observed),
      count: edges.reduce((sum, e) => sum + e.count, 0),
      external: edges.some(e => isExternal(e.target)),
      externalGroup: edges.some(e => e.externalGroup),
      callsUnknown: edges.some(e => e.callsUnknown),
      unresolvedDatabase: edges.some(e => e.unresolvedDatabase),
      unknownCaller: edges.some(e => e.unknownCaller),
      candidate: edges.every(e => e.code === 'candidate' && !e.observed),
    });
  }
  return out.sort((x, y) => (x.id < y.id ? -1 : 1));
}

// What the line panel reads: the one edge, or every edge on the line merged.
export const lineEdge = (line: DrawnLine): ViewEdge =>
  line.edges.length === 1 ? line.edges[0]! : mergeEdges(line.id, line.source, line.target, line.edges.flatMap(e => e.parts));

// A line is lit when any edge on it is.
export const lineLit = (line: DrawnLine, lit: ReadonlySet<string> | null | undefined) => line.edges.some(e => lit?.has(e.id) ?? false);
