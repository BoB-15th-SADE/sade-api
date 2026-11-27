// How readable a drawn Flow graph is, counted from its geometry alone (no screen needed):
// - crossings: two lines crossing each other
// - through: a line passing over a node or a name it does not end at
// - overlaps: two names on top of each other, or a name over another node
// - shared: two lines with different starts and different ends running along the same stretch, so
//   the eye cannot tell which goes where (lines from one node, or into one node, may share a trunk)
// Lines are polylines (a curve is given as points along it). Touching at a shared end is not a crossing.

export interface Point {
  x: number;
  y: number;
}

export interface Rect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface QualityInput {
  // What each node draws besides its name (an icon, a card). A line may end at its own node's shape.
  shapes: readonly { id: string; rect: Rect }[];
  // Node names. A line may not cross any name, its own ends' names included.
  names: readonly { id: string; rect: Rect }[];
  lines: readonly { id: string; source: string; target: string; points: readonly Point[] }[];
}

export interface Quality {
  crossings: number;
  through: number;
  overlaps: number;
  shared: number;
}

const EPS = 1e-6;
// Rects are shrunk by this much first, so a line ending on a border or two cards a gap apart do not count.
const INSET = 1;

const inset = (r: Rect): Rect => ({ x: r.x + INSET, y: r.y + INSET, width: Math.max(0, r.width - 2 * INSET), height: Math.max(0, r.height - 2 * INSET) });

const cross = (o: Point, a: Point, b: Point) => (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x);

// Two segments cross at a point inside both (end points touching does not count; overlapping on one
// line does not count either).
export function segmentsCross(a: Point, b: Point, c: Point, d: Point): boolean {
  const d1 = cross(c, d, a);
  const d2 = cross(c, d, b);
  const d3 = cross(a, b, c);
  const d4 = cross(a, b, d);
  return ((d1 > EPS && d2 < -EPS) || (d1 < -EPS && d2 > EPS)) && ((d3 > EPS && d4 < -EPS) || (d3 < -EPS && d4 > EPS));
}

// A segment enters a rect (Liang-Barsky clipping), touching its border included.
export function segmentHitsRect(a: Point, b: Point, r: Rect): boolean {
  let t0 = 0;
  let t1 = 1;
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const clip = (p: number, q: number) => {
    if (Math.abs(p) < EPS) return q >= 0;
    const t = q / p;
    if (p < 0) {
      if (t > t1) return false;
      if (t > t0) t0 = t;
    } else {
      if (t < t0) return false;
      if (t < t1) t1 = t;
    }
    return true;
  };
  return clip(-dx, a.x - r.x) && clip(dx, r.x + r.width - a.x) && clip(-dy, a.y - r.y) && clip(dy, r.y + r.height - a.y) && t0 <= t1;
}

// Two segments lying on one line (within half a pixel) for more than a pixel.
const ON_LINE = 0.5;
const MIN_SHARED = 1;
export function segmentsShare(a: Point, b: Point, c: Point, d: Point): boolean {
  const len = Math.hypot(b.x - a.x, b.y - a.y);
  if (len < EPS) return false;
  const off = (p: Point) => Math.abs(cross(a, b, p)) / len;
  if (off(c) > ON_LINE || off(d) > ON_LINE) return false;
  const along = (p: Point) => ((p.x - a.x) * (b.x - a.x) + (p.y - a.y) * (b.y - a.y)) / len;
  const [lo, hi] = [Math.min(along(c), along(d)), Math.max(along(c), along(d))];
  return Math.min(len, hi) - Math.max(0, lo) > MIN_SHARED;
}

export const rectsOverlap = (a: Rect, b: Rect) => a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;

const segmentsOf = (points: readonly Point[]) => points.slice(1).map((p, i) => [points[i]!, p] as const);

function bounds(points: readonly Point[]): Rect {
  const xs = points.map(p => p.x);
  const ys = points.map(p => p.y);
  const x = Math.min(...xs);
  const y = Math.min(...ys);
  return { x, y, width: Math.max(...xs) - x, height: Math.max(...ys) - y };
}
const grow = (r: Rect, by: number): Rect => ({ x: r.x - by, y: r.y - by, width: r.width + 2 * by, height: r.height + 2 * by });

export function measureQuality({ shapes, names, lines }: QualityInput): Quality {
  const segs = lines.map(l => ({ line: l, segs: segmentsOf(l.points), box: grow(bounds(l.points), 1) }));

  let crossings = 0;
  for (let i = 0; i < segs.length; i++) {
    for (let j = i + 1; j < segs.length; j++) {
      const a = segs[i]!;
      const b = segs[j]!;
      if (!rectsOverlap(a.box, b.box)) continue;
      for (const [p, q] of a.segs) for (const [r, s] of b.segs) if (segmentsCross(p, q, r, s)) crossings++;
    }
  }

  // One count per line and thing crossed, however many of its segments cross it.
  const obstacles = [
    ...shapes.map(s => ({ owner: s.id, rect: inset(s.rect), mayEnd: true })),
    ...names.map(n => ({ owner: n.id, rect: inset(n.rect), mayEnd: false })),
  ];
  let through = 0;
  for (const { line, segs: ss, box } of segs) {
    for (const o of obstacles) {
      if (o.mayEnd && (o.owner === line.source || o.owner === line.target)) continue;
      if (!rectsOverlap(box, o.rect)) continue;
      if (ss.some(([p, q]) => segmentHitsRect(p, q, o.rect))) through++;
    }
  }

  let shared = 0;
  for (let i = 0; i < segs.length; i++) {
    for (let j = i + 1; j < segs.length; j++) {
      const a = segs[i]!;
      const b = segs[j]!;
      if (a.line.source === b.line.source || a.line.target === b.line.target) continue;
      if (!rectsOverlap(a.box, b.box)) continue;
      for (const [p, q] of a.segs) for (const [r, t] of b.segs) if (segmentsShare(p, q, r, t)) shared++;
    }
  }

  let overlaps = 0;
  const nameRects = names.map(n => ({ owner: n.id, rect: inset(n.rect) }));
  for (let i = 0; i < nameRects.length; i++) {
    for (let j = i + 1; j < nameRects.length; j++) if (rectsOverlap(nameRects[i]!.rect, nameRects[j]!.rect)) overlaps++;
    for (const s of shapes) if (s.id !== nameRects[i]!.owner && rectsOverlap(nameRects[i]!.rect, inset(s.rect))) overlaps++;
  }
  return { crossings, through, overlaps, shared };
}
