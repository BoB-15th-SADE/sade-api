import { describe, expect, it } from 'vitest';
import { FLOW_DATASETS, type FlowDatasetName } from '../mocks/flow';
import { boundsOf, fitViewport, fitWhole, FLOOR_ZOOM, layoutInput, MIN_ZOOM, NAME_PX, qualityInput } from './drawing';
import { layoutGraph } from './layout';
import { drawnLines } from './lines';
import { measureQuality, segmentHitsRect, segmentsCross, segmentsShare } from './quality';
import { buildView } from './view';

describe('quality measures', () => {
  it('recovers selected endpoints without including unrelated graph bounds', () => {
    const layout = { boxes: new Map([
      ['source', { x: 2000, y: 800, width: 160, height: 40 }],
      ['target', { x: 2500, y: 900, width: 180, height: 40 }],
      ['unrelated', { x: 9000, y: 6000, width: 180, height: 40 }],
    ]), routes: new Map() };
    const selected = boundsOf(layout, ['source', 'target'])!;
    expect(selected).toEqual({ x: 2000, y: 800, width: 680, height: 140 });
    expect(boundsOf(layout, ['missing'])).toBeNull();
    const frame = { width: 600, height: 440 };
    const viewport = fitWhole(selected, frame);
    for (const id of ['source', 'target']) {
      const box = layout.boxes.get(id)!;
      expect(viewport.x + box.x * viewport.zoom).toBeGreaterThanOrEqual(0);
      expect(viewport.x + (box.x + box.width) * viewport.zoom).toBeLessThanOrEqual(frame.width);
      expect(viewport.y + (box.y + box.height) * viewport.zoom).toBeLessThanOrEqual(frame.height);
    }
    expect(viewport.zoom).toBeGreaterThan(fitWhole(boundsOf(layout)!, frame).zoom);
  });
  it('counts a crossing only inside both segments', () => {
    expect(segmentsCross({ x: 0, y: 0 }, { x: 10, y: 10 }, { x: 0, y: 10 }, { x: 10, y: 0 })).toBe(true);
    // Touching at an end, or running side by side, is not a crossing.
    expect(segmentsCross({ x: 0, y: 0 }, { x: 10, y: 0 }, { x: 10, y: 0 }, { x: 10, y: 10 })).toBe(false);
    expect(segmentsCross({ x: 0, y: 0 }, { x: 10, y: 0 }, { x: 0, y: 2 }, { x: 10, y: 2 })).toBe(false);
  });

  it('finds a segment passing over a box', () => {
    const box = { x: 4, y: -2, width: 2, height: 4 };
    expect(segmentHitsRect({ x: 0, y: 0 }, { x: 10, y: 0 }, box)).toBe(true);
    expect(segmentHitsRect({ x: 0, y: 5 }, { x: 10, y: 5 }, box)).toBe(false);
  });

  it('counts lines over other nodes and names, and names over each other', () => {
    const q = measureQuality({
      shapes: [
        { id: 'a', rect: { x: 0, y: 0, width: 10, height: 10 } },
        { id: 'b', rect: { x: 100, y: 0, width: 10, height: 10 } },
        { id: 'c', rect: { x: 50, y: 0, width: 10, height: 10 } },
      ],
      names: [
        { id: 'a', rect: { x: 0, y: 12, width: 40, height: 10 } },
        { id: 'c', rect: { x: 30, y: 12, width: 40, height: 10 } },
      ],
      lines: [{ id: 'a-b', source: 'a', target: 'b', points: [{ x: 10, y: 5 }, { x: 100, y: 5 }] }],
    });
    expect(q).toEqual({ crossings: 0, through: 1, overlaps: 1, shared: 0 });
  });

  it('counts a stretch two unrelated lines run along together, not a trunk from one node', () => {
    const line = (id: string, source: string, target: string, y: number) => ({ id, source, target, points: [{ x: 0, y }, { x: 50, y }, { x: 50, y: 100 }, { x: 100, y: 100 }] });
    const shapes: never[] = [];
    // a->x and b->y both run down x = 50 from y = 50: which goes where cannot be read.
    expect(measureQuality({ shapes, names: [], lines: [line('1', 'a', 'x', 0), { ...line('2', 'b', 'y', 50), points: [{ x: 0, y: 50 }, { x: 50, y: 50 }, { x: 50, y: 160 }, { x: 100, y: 160 }] }] }).shared).toBe(1);
    // Same start (a trunk out of one node) or same end is allowed.
    expect(measureQuality({ shapes, names: [], lines: [line('1', 'a', 'x', 0), line('2', 'a', 'y', 0)] }).shared).toBe(0);
    expect(measureQuality({ shapes, names: [], lines: [line('1', 'a', 'x', 0), line('2', 'b', 'x', 0)] }).shared).toBe(0);
    // Parallel a pixel apart is not shared.
    expect(segmentsShare({ x: 0, y: 0 }, { x: 10, y: 0 }, { x: 0, y: 1 }, { x: 10, y: 1 })).toBe(false);
  });
});

// Crossings (segment pairs) today, per dataset: a ceiling, so a change that adds crossings fails
// here and is looked at on purpose. Bundled lines count once per line they carry, so a line over a
// bundle of five counts five. For reference, step 5 (d3-force) had sample 6, code-only 2,
// logs-only 13, no-servers 3, large 328, random 14,029.
// FLOW-06: strict dependency depth replaces role columns. The Clients -> User shortcut now
// crosses gateway routes in sample/no-servers (2) and logs-only (1), previously all 0.
// S0 accepted these crossings; card collisions, card traversal and unrelated shared runs stay 0.
const CROSSINGS_AT_MOST: Record<FlowDatasetName, number> = {
  sample: 2,
  'code-only': 0,
  'logs-only': 1,
  'no-servers': 2,
  large: 137,
  random: 6862,
  scenario: 0,
};

describe('the Flow drawing on every dataset (step 9 completion criteria)', () => {
  it.each(Object.keys(FLOW_DATASETS) as FlowDatasetName[])(
    '%s: no stretch shared by unrelated lines, no line over a node or name, no names on top of each other',
    async d => {
      const view = buildView(FLOW_DATASETS[d]().graph);
      const lines = drawnLines(view);
      const { nodes, edges } = layoutInput(view, lines);
      const layout = await layoutGraph(nodes, edges);
      const q = measureQuality(qualityInput(view, lines, layout));
      expect(q.shared, JSON.stringify(q)).toBe(0);
      expect(q.through, JSON.stringify(q)).toBe(0);
      expect(q.overlaps).toBe(0);
      expect(q.crossings).toBeLessThanOrEqual(CROSSINGS_AT_MOST[d]);
    },
    60_000,
  );

  it('keeps names at 11px or more on screen, even when the graph does not fit', () => {
    expect(NAME_PX * MIN_ZOOM).toBeGreaterThanOrEqual(11);
    const huge = fitViewport({ x: 0, y: 0, width: 6000, height: 9000 }, { width: 1000, height: 600 });
    expect(huge.zoom * NAME_PX).toBeGreaterThanOrEqual(11);
    // It starts at the left, level with where Clients come in.
    expect(huge.x).toBeGreaterThan(0);
    const entry = { x: 0, y: 4000, width: 100, height: 40 };
    const atEntry = fitViewport({ x: 0, y: 0, width: 6000, height: 9000 }, { width: 1000, height: 600 }, entry);
    expect(atEntry.y + 4020 * atEntry.zoom).toBeCloseTo(300);
    // ...but never past the top of the graph.
    const nearTop = fitViewport({ x: 0, y: 0, width: 6000, height: 9000 }, { width: 1000, height: 600 }, { ...entry, y: 0 });
    expect(nearTop.y).toBeLessThanOrEqual(28);
    // A small graph stays at 100%, centred, instead of being blown up to fill the screen.
    const small = fitViewport({ x: 0, y: 0, width: 300, height: 200 }, { width: 1000, height: 600 });
    expect(small.zoom).toBe(1);
    expect(small.x).toBeCloseTo(350);
    // Tall but not wide: every column across, the height scrolls.
    const tall = fitViewport({ x: 0, y: 0, width: 1150, height: 4000 }, { width: 1100, height: 600 });
    expect(1150 * tall.zoom).toBeLessThanOrEqual(1100 - 56);
    expect(1150 * tall.zoom).toBeGreaterThan(1100 - 60);
  });

  it('fits even the 200-node graph whole on Fit to Screen', async () => {
    const view = buildView(FLOW_DATASETS.random().graph);
    const lines = drawnLines(view);
    const { nodes, edges } = layoutInput(view, lines);
    const bounds = boundsOf(await layoutGraph(nodes, edges))!;
    const frame = { width: 1100, height: 640 };
    const fit = fitWhole(bounds, frame);
    expect(fit.zoom).toBeGreaterThan(FLOOR_ZOOM);
    expect(fit.x).toBeGreaterThanOrEqual(0);
    expect(fit.y).toBeGreaterThanOrEqual(0);
    expect(fit.x + bounds.width * fit.zoom).toBeLessThanOrEqual(frame.width);
    expect(fit.y + bounds.height * fit.zoom).toBeLessThanOrEqual(frame.height);
  }, 60_000);

  it('shows every column of the large data across a 1,100px canvas', async () => {
    const view = buildView(FLOW_DATASETS.large().graph);
    const lines = drawnLines(view);
    const { nodes, edges } = layoutInput(view, lines);
    const bounds = boundsOf(await layoutGraph(nodes, edges))!;
    const fit = fitViewport(bounds, { width: 1100, height: 640 });
    expect(fit.zoom * NAME_PX).toBeGreaterThanOrEqual(11);
    expect(fit.x).toBeGreaterThanOrEqual(0);
    expect(fit.x + bounds.width * fit.zoom).toBeLessThanOrEqual(1100);
  });

  it('fits the sample whole on a normal screen', async () => {
    const view = buildView(FLOW_DATASETS.sample().graph);
    const lines = drawnLines(view);
    const { nodes, edges } = layoutInput(view, lines);
    const bounds = boundsOf(await layoutGraph(nodes, edges))!;
    const fit = fitViewport(bounds, { width: 1100, height: 640 });
    expect(bounds.width * fit.zoom).toBeLessThanOrEqual(1100);
    expect(bounds.height * fit.zoom).toBeLessThanOrEqual(640);
    expect(fit.zoom * NAME_PX).toBeGreaterThanOrEqual(11);
  });
});
