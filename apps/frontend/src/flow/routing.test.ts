import { describe, expect, it } from 'vitest';
import type { ElkNode } from 'elkjs/lib/elk-api';
import { SCENARIO_FLOW } from '../mocks/flow';
import { layoutInput, qualityInput } from './drawing';
import { fromElk, layoutGraph } from './layout';
import { drawnLines } from './lines';
import { measureQuality, type Point } from './quality';
import { buildView } from './view';

describe('orthogonal terminal joins', () => {
  it('straightens the actual Clients -> User 1px terminal jog without moving either endpoint', async () => {
    const view = buildView(SCENARIO_FLOW), lines = drawnLines(view), input = layoutInput(view, lines);
    const layout = await layoutGraph(input.nodes, input.edges);
    const line = lines.find(l => l.source === 'client:clients' && l.target === 'svc:user-service')!;
    const points = layout.routes.get(line.id)!;
    // ELK originally returned (164,11) -> (530,11) -> (530,10) -> (554,10).
    // The long incoming leg can meet the exact existing target port directly at y=10.
    expect(points).toHaveLength(4);
    const source = layout.boxes.get(line.source)!, target = layout.boxes.get(line.target)!;
    // Origin labels can change card width; preserve the exact real borders rather than old x constants.
    expect(points[0]!.x).toBe(source.x + source.width);
    expect(points.at(-1)!.x).toBe(target.x);
    expect(points[0]!.y).toBeGreaterThan(source.y);
    expect(points[0]!.y).toBeLessThan(source.y + source.height);
    expect(points.at(-1)!.y).toBeGreaterThan(target.y);
    expect(points.at(-1)!.y).toBeLessThan(target.y + target.height);
    expect(points.at(-2)).toEqual({ x: points[1]!.x, y: points.at(-1)!.y });
    expect(measureQuality(qualityInput(view, lines, layout))).toMatchObject({ through: 0, shared: 0, overlaps: 0 });
  });

  const route = [{ x: 10, y: 25 }, { x: 20, y: 25 }, { x: 20, y: 11 }, { x: 80, y: 11 }, { x: 80, y: 10 }, { x: 100, y: 10 }];
  const component = (id: string, x: number, y: number, width: number, height: number) => ({
    id: JSON.stringify(['component', id]), x, y, children: [{ id, x: 0, y: 0, width, height }],
  });
  const edge = (id: string, source: string, target: string, points: Point[]) => ({ id,
    sources: [JSON.stringify(['component', source])], targets: [JSON.stringify(['component', target])],
    sections: [{ id: `${id}:section`, startPoint: points[0]!, bendPoints: points.slice(1, -1), endPoint: points.at(-1)! }],
  });
  const graph = (): ElkNode => ({ id: 'root', children: [component('a', 0, 20, 10, 10), component('b', 100, 0, 40, 20)], edges: [edge('a-b', 'a', 'b', route)] });

  it('keeps an intentional terminal jog when straightening would enter another card', () => {
    const g = graph();
    g.children!.push(component('obstacle', 40, -29.5, 20, 40));
    expect(fromElk(g).routes.get('a-b')).toEqual(route);
  });

  it('keeps a terminal jog when straightening would share an unrelated line', () => {
    const g = graph();
    g.children!.push(component('c', 30, -10, 10, 10), component('d', 70, -10, 10, 10));
    g.edges!.push(edge('c-d', 'c', 'd', [{ x: 40, y: 0 }, { x: 40, y: 10 }, { x: 70, y: 10 }, { x: 70, y: 0 }]));
    expect(fromElk(g).routes.get('a-b')).toEqual(route);
  });

  it('removes duplicate/collinear points while retaining exact endpoints and direction', () => {
    const g = graph();
    const points = [{ x: 10, y: 25 }, { x: 10, y: 25 }, { x: 20, y: 25 }, { x: 50, y: 25 }, { x: 50, y: 10 }, { x: 100, y: 10 }];
    g.edges = [edge('a-b', 'a', 'b', points)];
    expect(fromElk(g).routes.get('a-b')).toEqual([points[0], points[3], points[4], points[5]]);
  });
});
