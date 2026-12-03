import { fireEvent, render, waitFor } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { FLOW_GRAPH, ORDER, PAYMENT, PG } from '../mocks/flow';
import { FlowCanvas } from '../pages/flows/canvas';
import { Providers, testQueryClient } from '../test/render';
import * as layout from './layout';
import { drawnLines } from './lines';
import { buildView } from './view';

it('relayouts changed SCC depth with unchanged node/line IDs, but not API highlighting', async () => {
  const graph = {
    nodes: FLOW_GRAPH.nodes.filter(n => [ORDER, PAYMENT, PG].includes(n.id)),
    edges: FLOW_GRAPH.edges.filter(e => (e.source === ORDER && e.target === PAYMENT) || (e.source === PAYMENT && e.target === PG)),
    unresolved: [],
  };
  const before = buildView(graph);
  const after = buildView({ ...graph, edges: [...graph.edges, FLOW_GRAPH.edges.find(e => e.source === PAYMENT && e.target === ORDER)!] });
  expect(before.nodes.map(n => n.id)).toEqual(after.nodes.map(n => n.id));
  expect(drawnLines(before).map(l => l.id)).toEqual(drawnLines(after).map(l => l.id));
  const spy = vi.spyOn(layout, 'layoutGraph');
  const client = testQueryClient();
  const props = { focus: null, selected: null, selectionNodes: [], revealRequest: 0, sameServer: null,
    tone: 'trace' as const, showSensitive: false, onSelectNode: vi.fn(), onSelectLine: vi.fn(), onClear: vi.fn() };
  const tree = (view: typeof before, highlight: { nodes: Set<string>; edges: Set<string>; missing: string[] } | null = null) => (
    <Providers client={client}><FlowCanvas {...props} view={view} lines={drawnLines(view)} highlight={highlight} /></Providers>
  );
  const card = (id: string) => document.querySelector<HTMLElement>(`.react-flow__node[data-id="${id}"]`);
  const x = (id: string) => Number(card(id)!.style.transform.match(/translate\(([-\d.]+)px/)![1]);
  const screen = render(tree(before));
  await waitFor(() => expect(card(PG)).toBeTruthy());
  expect(x(ORDER)).toBeLessThan(x(PAYMENT));
  const calls = spy.mock.calls.length;
  screen.rerender(tree(before, { nodes: new Set([ORDER]), edges: new Set(), missing: [] }));
  await waitFor(() => expect(document.querySelector(`[data-node="${PG}"]`)!.className).toContain('opacity-25'));
  expect(spy).toHaveBeenCalledTimes(calls);
  screen.rerender(tree(after));
  await waitFor(() => expect(spy.mock.calls.length).toBe(calls + 1));
  await waitFor(() => expect(card(PG)).toBeTruthy());
  expect(x(ORDER)).toBe(x(PAYMENT));
  expect(x(PAYMENT)).toBeLessThan(x(PG));
  // Selection still works after the topology refresh.
  fireEvent.click(document.querySelector(`[data-node="${ORDER}"]`)!);
  expect(props.onSelectNode).toHaveBeenCalled();
  spy.mockRestore();
});
