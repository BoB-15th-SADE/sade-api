import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { http, HttpResponse } from 'msw/http';
import { FLOW_GRAPH, ORDER, TRACES } from '../../mocks/flow';
import { EXTERNAL_GROUP_ID } from '../../flow/external';
import { traceKey } from '../../flow/trace';
import { pressTab, Providers, renderApp, testQueryClient } from '../../test/render';
import { server } from '../../test/setup';
import { TracePanel } from './panel';

const empty = { ...TRACES[0]!, trace_id: 'empty-recorded-path', path: [] };
const valid = { ...TRACES[1]!, trace_id: 'valid-recorded-path' };
// The sample has two external destinations, displayed as one group by default.
const displayedNodes = FLOW_GRAPH.nodes.filter(n => n.type !== 'external').length + 1;
const props = { focusLabel: 'fixture', selected: null, labelOf: (id: string) => id,
  hasMore: false, loadingMore: false, moreError: null };
const undimmed = () => [...document.querySelectorAll('[data-node]')].every(node => !node.classList.contains('opacity-25'));
const serve = (items: typeof TRACES) => server.use(http.get('/api/v1/flow/explore', () => HttpResponse.json({
  focus: ORDER, graph: { ...FLOW_GRAPH, truncated: false }, traces: { items, next_cursor: null },
})));

describe('nonempty recorded request paths', () => {
  it('keeps an empty direct TracePanel path unavailable and unselectable', () => {
    const onSelect = vi.fn();
    render(<Providers client={testQueryClient()}><TracePanel {...props} selected={traceKey(empty)} traces={[empty]} onSelect={onSelect} onMore={() => {}} /></Providers>);
    const request = screen.queryByRole('button');
    if (request) fireEvent.click(request);
    expect(onSelect).not.toHaveBeenCalled();
    expect(screen.queryByRole('list', { name: 'Requests' })).toBeNull();
    expect(screen.getByText('Request traces are unavailable in this response.')).toBeInTheDocument();
  });

  it('offers only valid paths in mixed results and preserves selecting/clearing them', () => {
    const onSelect = vi.fn();
    const tree = (selected: string | null) => <Providers client={testQueryClient()}><TracePanel {...props} selected={selected} traces={[empty, valid]} onSelect={onSelect} onMore={() => {}} /></Providers>;
    const view = render(tree(traceKey(empty)));
    const list = screen.getByRole('list', { name: 'Requests' });
    expect(within(list).getAllByRole('listitem')).toHaveLength(1);
    const button = within(list).getByRole('button');
    expect(button).toHaveAttribute('aria-pressed', 'false');
    fireEvent.click(button);
    expect(onSelect).toHaveBeenLastCalledWith(traceKey(valid));
    view.rerender(tree(traceKey(valid)));
    fireEvent.click(screen.getByRole('button', { pressed: true }));
    expect(onSelect).toHaveBeenLastCalledWith(null);
  });

  it('can load a later valid page after an all-empty page without selecting an empty path', () => {
    const onSelect = vi.fn(), onMore = vi.fn();
    const tree = (traces: typeof TRACES, hasMore: boolean) => <Providers client={testQueryClient()}><TracePanel {...props} traces={traces} hasMore={hasMore} onSelect={onSelect} onMore={onMore} /></Providers>;
    const view = render(tree([empty], true));
    expect(screen.queryByRole('list', { name: 'Requests' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Load More' }));
    expect(onMore).toHaveBeenCalledOnce();
    expect(onSelect).not.toHaveBeenCalled();
    view.rerender(tree([empty, valid], false));
    fireEvent.click(within(screen.getByRole('list', { name: 'Requests' })).getByRole('button'));
    expect(onSelect).toHaveBeenCalledWith(traceKey(valid));
  });

  it('ignores an all-empty URL trace selection and keeps the focused Connections perspective', async () => {
    serve([empty]);
    renderApp(`/flows?focus=${ORDER}&trace=${traceKey(empty)}`);
    await screen.findByText('Request traces are unavailable in this response.');
    expect(screen.queryByRole('tab', { name: 'Requests' })).toBeNull();
    expect(screen.getByRole('tab', { name: 'Connections' })).toHaveAttribute('aria-selected', 'true');
    await waitFor(() => expect(document.querySelectorAll('[data-node]').length).toBe(displayedNodes));
    expect(undimmed()).toBe(true);
    expect(screen.queryByText(/Part of this request path is outside/)).toBeNull();
  });

  it('keeps manual Explore pagination after an all-empty first page', async () => {
    const cursors: (string | null)[] = [];
    server.use(http.get('/api/v1/flow/explore', ({ request }) => {
      const cursor = new URL(request.url).searchParams.get('traces_cursor');
      cursors.push(cursor);
      return HttpResponse.json({ focus: ORDER, graph: { ...FLOW_GRAPH, truncated: false },
        traces: { items: cursor ? [valid] : [empty], next_cursor: cursor ? null : 'valid-next' } });
    }));
    renderApp(`/flows?focus=${ORDER}&trace=${traceKey(empty)}`);
    await screen.findByText('Request traces are unavailable in this response.');
    expect(screen.queryByRole('tab', { name: 'Requests' })).toBeNull();
    expect(cursors).toEqual([null]);
    fireEvent.click(screen.getByRole('button', { name: 'Load More' }));
    const requestsTab = await screen.findByRole('tab', { name: 'Requests' });
    expect(cursors).toEqual([null, 'valid-next']);
    expect(requestsTab).toHaveAttribute('aria-selected', 'false');
    pressTab(requestsTab);
    expect(within(screen.getByRole('list', { name: 'Requests' })).getAllByRole('button')).toHaveLength(1);
    expect(within(screen.getByRole('list', { name: 'Requests' })).getByRole('button')).toHaveAttribute('aria-pressed', 'false');
  });

  it('ignores an empty URL key in mixed data while keeping valid path highlight and clear behavior', async () => {
    serve([empty, valid]);
    renderApp(`/flows?focus=${ORDER}&trace=${traceKey(empty)}`);
    const requestsTab = await screen.findByRole('tab', { name: 'Requests' });
    expect(requestsTab).toHaveAttribute('aria-selected', 'false');
    await waitFor(() => expect(document.querySelectorAll('[data-node]').length).toBe(displayedNodes));
    expect(undimmed()).toBe(true);
    pressTab(requestsTab);
    const button = within(screen.getByRole('list', { name: 'Requests' })).getByRole('button');
    expect(button).toHaveAttribute('aria-pressed', 'false');
    fireEvent.click(button);
    await waitFor(() => expect(document.querySelector(`[data-node="${EXTERNAL_GROUP_ID}"]`)).toHaveClass('opacity-25'));
    expect(button).toHaveAttribute('aria-pressed', 'true');
    fireEvent.click(button);
    await waitFor(() => expect(undimmed()).toBe(true));
  });
});
