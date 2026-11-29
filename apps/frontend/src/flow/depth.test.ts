import { describe, expect, it } from 'vitest';
import type { FlowEdge, FlowNode } from '../api/types';
import { layoutInput, qualityInput } from './drawing';
import { topologyColumns } from './grouping';
import { layoutGraph } from './layout';
import { drawnLines } from './lines';
import { measureQuality, type Point, type Rect } from './quality';
import { buildView } from './view';

const node = (id: string): FlowNode => ({ id, type: 'service', label: id === 'b' ? 'A much wider service card name' : id,
  sources: { code: false, spec: false, log: true }, hosts: [], ips: [], system: null, sensitive: false, exposed: false, bypass: false });
const graph = (ids: string[], pairs: [string, string][]) => ({ nodes: ids.map(node),
  edges: pairs.map(([source, target]): FlowEdge => ({ id: `${source}->${target}`, source, target, kind: 'http', code: null, observed: true, count: 1, apis: [], tables: [], labels: [], labels_estimated: false })), unresolved: [] });
const columns = (ids: string[], pairs: [string, string][]) => Object.fromEntries([...topologyColumns(ids, pairs.map(([source, target]) => ({ source, target })))].map(([id, value]) => [id, value.column]));
const boundary = (p: Point, r: Rect) => ((Math.abs(p.x - r.x) < 1e-6 || Math.abs(p.x - r.x - r.width) < 1e-6) && p.y >= r.y && p.y <= r.y + r.height) ||
  ((Math.abs(p.y - r.y) < 1e-6 || Math.abs(p.y - r.y - r.height) < 1e-6) && p.x >= r.x && p.x <= r.x + r.width);

describe('calculated dependency depth', () => {
  it('uses longest predecessor depth, including shortcut edges, roots and isolates', () => {
    expect(columns(['a', 'b', 'c', 'd', 'e', 'f', 'alone'], [['a', 'b'], ['a', 'c'], ['b', 'd'], ['c', 'd'], ['a', 'd'], ['e', 'f']])).toEqual({ a: 0, b: 1, c: 1, d: 2, e: 0, f: 1, alone: 0 });
  });
  it('collapses original directed cycles before ranking, never the merged line orientation', () => {
    const g = graph(['root', 'a', 'b', 'c', 'sink'], [['root', 'a'], ['a', 'b'], ['b', 'c'], ['c', 'a'], ['b', 'sink']]);
    const view = buildView(g);
    expect(Object.fromEntries(view.nodes.map(n => [n.id, n.column]))).toEqual({ root: 0, a: 1, b: 1, c: 1, sink: 2 });
    expect(new Set(view.nodes.filter(n => ['a', 'b', 'c'].includes(n.id)).map(n => n.component)).size).toBe(1);
    const lines = drawnLines(view);
    for (const edge of g.edges) expect(lines.find(l => l.edges.some(p => p.id === edge.id))).toMatchObject({ source: edge.source, target: edge.target, both: false });
  });
  it('recalculates an explore/layer subgraph from its own original edges', () => {
    const full = graph(['a', 'b', 'c', 'd'], [['a', 'b'], ['b', 'c'], ['c', 'b'], ['c', 'd']]);
    const explore = { nodes: full.nodes.slice(1), edges: full.edges.filter(e => e.source !== 'a'), unresolved: [] };
    const layer = { ...full, edges: full.edges.filter(e => e.source !== 'c' || e.target !== 'b') };
    expect(buildView(full).nodes.map(n => n.column)).toEqual([0, 1, 1, 2]);
    expect(buildView(explore).nodes.map(n => n.column)).toEqual([0, 0, 1]);
    expect(buildView(layer).nodes.map(n => n.column)).toEqual([0, 1, 2, 3]);
    expect(buildView(full).nodes.map(n => n.column)).toEqual([0, 1, 1, 2]);
  });
});

describe('strict dependency columns and routed endpoints', () => {
  it.each([
    ['diamond and shortcut', graph(['a', 'b', 'c', 'd', 'alone'], [['a', 'b'], ['a', 'c'], ['b', 'd'], ['c', 'd'], ['a', 'd']])],
    ['directed cycle', graph(['root', 'a', 'b', 'c', 'sink'], [['root', 'a'], ['a', 'b'], ['b', 'c'], ['c', 'a'], ['b', 'sink']])],
    ['disconnected components', graph(['a', 'b', 'c', 'd', 'e', 'alone'], [['a', 'b'], ['b', 'a'], ['c', 'd'], ['d', 'e']])],
  ] as const)('aligns %s exactly and keeps variable-width cards and routes collision-free', async (_name, g) => {
    const view = buildView(g), lines = drawnLines(view), input = layoutInput(view, lines);
    const layout = await layoutGraph(input.nodes, input.edges);
    expect(layout.boxes.size).toBe(g.nodes.length);
    expect(layout.routes.size).toBe(lines.length);
    for (const depth of new Set(view.nodes.map(n => n.column))) {
      const same = view.nodes.filter(n => n.column === depth);
      expect(new Set(same.map(n => layout.boxes.get(n.id)!.x)).size).toBe(1);
    }
    const boxes = [...layout.boxes.values()];
    for (let i = 0; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++) {
      const a = boxes[i]!, b = boxes[j]!;
      expect(a.x + a.width <= b.x || b.x + b.width <= a.x || a.y + a.height <= b.y || b.y + b.height <= a.y).toBe(true);
    }
    for (const line of lines) {
      const points = layout.routes.get(line.id)!;
      expect(points.length).toBeGreaterThanOrEqual(2);
      expect(points.every(p => Number.isFinite(p.x) && Number.isFinite(p.y))).toBe(true);
      expect(boundary(points[0]!, layout.boxes.get(line.source)!)).toBe(true);
      expect(boundary(points.at(-1)!, layout.boxes.get(line.target)!)).toBe(true);
      for (let i = 1; i < points.length; i++) expect(points[i]!.x === points[i - 1]!.x || points[i]!.y === points[i - 1]!.y).toBe(true);
    }
    const quality = measureQuality(qualityInput(view, lines, layout));
    expect(quality.through).toBe(0);
    expect(quality.overlaps).toBe(0);
    const reversed = buildView({ ...g, nodes: [...g.nodes].reverse(), edges: [...g.edges].reverse() });
    const other = layoutInput(reversed, drawnLines(reversed)), again = await layoutGraph(other.nodes, other.edges);
    expect([...again.boxes].sort()).toEqual([...layout.boxes].sort());
    expect([...again.routes].sort()).toEqual([...layout.routes].sort());
  });
});
