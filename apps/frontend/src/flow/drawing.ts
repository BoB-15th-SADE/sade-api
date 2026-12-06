// Sizes and screen fit for the Flow canvas, kept apart from React so the quality check measures
// exactly what the canvas draws. A node is a card: icon on the left, its name to the right, on one line.
import type { Layout, LayoutEdge, LayoutNode } from './layout';
import type { DrawnLine } from './lines';
import type { QualityInput, Rect } from './quality';
import type { FlowView, ViewNode } from './view';
import { nodeLabel } from './grouping';

export const NAME_PX = 13;
// Names never show smaller than this on screen, so the canvas never zooms out past MIN_ZOOM.
export const MIN_NAME_PX = 11;
export const MIN_ZOOM = MIN_NAME_PX / NAME_PX;
// How far the user can zoom out: far enough to see any graph whole, names small.
export const FLOOR_ZOOM = 0.05;
// The first view never zooms past 100%, so a small graph is not blown up to fill the screen.
export const MAX_ZOOM = 1;

export const CARD = { height: 40, padX: 10, icon: 24, gap: 8, border: 1, nameMax: 184, minWidth: 96 } as const;
const NAME_HEIGHT = 16;
const NAME_LEFT = CARD.border + CARD.padX + CARD.icon + CARD.gap;
// Spare room after the name, so a font a little wider than the estimate still fits.
const SLACK = 4;

// Width of a name at 13px semibold, a little generous so the text fits the card it gets.
export function nameWidth(text: string): number {
  let w = 0;
  for (const ch of text) w += /[mwMW@%]/.test(ch) ? 11.5 : /[il.:,;|!'`]/.test(ch) ? 4.2 : /[A-Z]/.test(ch) ? 9 : /[0-9]/.test(ch) ? 8.1 : 7.4;
  return Math.ceil(w);
}

// A database's product, shown above its name: many databases share a name such as "test".
const SYSTEM_NAME: Record<string, string> = {
  mongodb: 'MongoDB', mysql: 'MySQL', mariadb: 'MariaDB', postgresql: 'PostgreSQL', postgres: 'PostgreSQL',
  redis: 'Redis', oracle: 'Oracle', mssql: 'SQL Server', sqlserver: 'SQL Server', sqlite: 'SQLite',
  elasticsearch: 'Elasticsearch', cassandra: 'Cassandra', dynamodb: 'DynamoDB', h2: 'H2',
};
export const databaseSystem = (v: ViewNode): string | null => {
  // An address-unknown database already carries its kind in its name.
  const system = v.node.type === 'database' && !v.unresolvedDatabase && !v.node.address_unresolved ? v.node.system : null;
  return system ? SYSTEM_NAME[system.toLowerCase()] ?? system : null;
};

export const nodeName = (v: ViewNode) => v.unknownCallers ? 'Unknown callers' : v.externalGroup ? `External (${v.externalGroup.members.length})`
  : v.isolatedGroup ? `Unconnected services (${v.isolatedGroup.members.length})` : nodeLabel(v.node);
// A box of the API graph also has a smaller line above its name (api-view.ts kicker); the box fits the wider of the two.
const KICKER_SCALE = 0.85;
export const nodeWidth = (v: ViewNode) => {
  const k = (v.node as { kicker?: { kind: string; service?: string; operations?: string[]; store?: string | null } }).kicker;
  const line = !k ? databaseSystem(v) ?? '' : k.kind === 'api' ? `${k.service ?? ''} service` : ['DB table', ...(k.operations ?? []), k.store ?? ''].filter(Boolean).join(', ');
  // A database product is short and drawn at full kicker size, so its width is not scaled down.
  return Math.max(cardWidth(nodeName(v)), line ? Math.round(cardWidth(line) * (k ? KICKER_SCALE : 1)) : 0);
};

// Longer names are cut with an ellipsis inside the card (the full name is on hover and in the panel).
export const nameBoxWidth = (text: string) => Math.min(CARD.nameMax, nameWidth(text));
export const cardWidth = (text: string) => Math.max(CARD.minWidth, NAME_LEFT + nameBoxWidth(text) + SLACK + CARD.padX + CARD.border);

export function layoutInput(view: FlowView, lines: readonly DrawnLine[]): { nodes: LayoutNode[]; edges: LayoutEdge[] } {
  const group = view.nodes.find(v => v.externalGroup);
  // Folding can split a real SCC. Keep its calculated column in one physical stack;
  // ViewNode components remain the original semantic SCCs, including disconnected ones.
  return {
    nodes: view.nodes.map(v => ({ id: v.id, component: group && v.column === group.column ? group.id : v.component, column: v.column, width: nodeWidth(v), height: CARD.height })),
    edges: lines.map(l => ({ id: l.id, source: l.source, target: l.target })),
  };
}

// The name's box inside its card.
export function nameRect(card: Rect, text: string): Rect {
  return { x: card.x + NAME_LEFT, y: card.y + (CARD.height - NAME_HEIGHT) / 2, width: nameBoxWidth(text), height: NAME_HEIGHT };
}

export function qualityInput(view: FlowView, lines: readonly DrawnLine[], layout: Layout): QualityInput {
  const placed = view.nodes.filter(v => layout.boxes.has(v.id));
  return {
    shapes: placed.map(v => ({ id: v.id, rect: layout.boxes.get(v.id)! })),
    names: placed.map(v => ({ id: v.id, rect: nameRect(layout.boxes.get(v.id)!, nodeName(v)) })),
    lines: lines.map(l => ({ id: l.id, source: l.source, target: l.target, points: layout.routes.get(l.id) ?? [] })),
  };
}

export function boundsOf(layout: Layout, ids?: readonly string[]): Rect | null {
  const boxes = ids ? ids.flatMap(id => layout.boxes.get(id) ?? []) : [...layout.boxes.values()];
  if (!boxes.length) return null;
  const x = Math.min(...boxes.map(b => b.x));
  const y = Math.min(...boxes.map(b => b.y));
  return { x, y, width: Math.max(...boxes.map(b => b.x + b.width)) - x, height: Math.max(...boxes.map(b => b.y + b.height)) - y };
}

const FIT_PAD = 28;

// Dependency roots (depth 0) are the entry column in either overview or explore.
export function entryOf(view: FlowView, layout: Layout): Rect | null {
  const first = Math.min(...view.nodes.map(v => v.column));
  const boxes = view.nodes.filter(v => v.column === first).flatMap(v => layout.boxes.get(v.id) ?? []);
  return boundsOf({ boxes: new Map(boxes.map((b, i) => [String(i), b])), routes: new Map() });
}

// The whole graph on screen, centred, however small the names get ("Fit to Screen").
export function fitWhole(bounds: Rect, frame: { width: number; height: number }): { x: number; y: number; zoom: number } {
  const fit = Math.min(MAX_ZOOM, (frame.width - 2 * FIT_PAD) / bounds.width, (frame.height - 2 * FIT_PAD) / bounds.height);
  const zoom = Number.isFinite(fit) && fit > FLOOR_ZOOM ? fit : FLOOR_ZOOM;
  return { x: (frame.width - bounds.width * zoom) / 2 - bounds.x * zoom, y: (frame.height - bounds.height * zoom) / 2 - bounds.y * zoom, zoom };
}

// The first view. The whole graph when it fits at a readable size; else every column across, from
// Clients to databases and outside targets, with the height left to scroll, level with the entry
// column (where Clients come in) and never past the top or bottom of the graph. Names stay 11px or
// more, so a graph too wide even for that starts at the left edge.
export function fitViewport(bounds: Rect, frame: { width: number; height: number }, entry: Rect | null = null): { x: number; y: number; zoom: number } {
  const room = { width: frame.width - 2 * FIT_PAD, height: frame.height - 2 * FIT_PAD };
  const readable = (z: number) => Number.isFinite(z) && z >= MIN_ZOOM;
  const whole = Math.min(MAX_ZOOM, room.width / bounds.width, room.height / bounds.height);
  const across = Math.min(MAX_ZOOM, room.width / bounds.width);
  const zoom = readable(whole) ? whole : readable(across) ? across : MIN_ZOOM;
  const centred = (size: number, space: number, start: number) => (space - size * zoom) / 2 - start * zoom;
  const fits = (size: number, space: number) => size * zoom <= space - 2 * FIT_PAD;
  const x = fits(bounds.width, frame.width) ? centred(bounds.width, frame.width, bounds.x) : FIT_PAD - bounds.x * zoom;
  let y = centred(bounds.height, frame.height, bounds.y);
  if (!fits(bounds.height, frame.height)) {
    const middle = entry ? entry.y + entry.height / 2 : bounds.y;
    const top = FIT_PAD - bounds.y * zoom;
    const bottom = frame.height - FIT_PAD - (bounds.y + bounds.height) * zoom;
    y = Math.min(top, Math.max(bottom, frame.height / 2 - middle * zoom));
  }
  return { x, y, zoom };
}
