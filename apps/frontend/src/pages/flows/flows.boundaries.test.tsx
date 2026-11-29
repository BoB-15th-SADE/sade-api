import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import { http, HttpResponse } from 'msw/http';
import { encodeApiRef } from '../../api/client';
import { FLOW_GRAPH, ORDER } from '../../mocks/flow';
import { mockState } from '../../mocks/handlers';
import { Providers, renderApp, testQueryClient } from '../../test/render';
import { server } from '../../test/setup';
import { EdgePanel } from './panel';

describe('Flow selection and metadata boundaries', () => {
  it('keeps the run total and clears dimming when matching API services leave the view', async () => {
    server.use(http.get('/api/v1/flow', ({ request }) => new URL(request.url).searchParams.has('layers')
      ? HttpResponse.json({ ...FLOW_GRAPH, nodes: FLOW_GRAPH.nodes.filter(n => n.type === 'clients'), edges: [], unresolved: [], truncated: false }) : undefined));
    renderApp('/flows');
    const sensitive = await screen.findByRole('button', { name: /^Sensitive APIs/ });
    await waitFor(() => expect(sensitive).toBeEnabled());
    const count = sensitive.querySelector('[data-count-of]')!.textContent;
    fireEvent.click(sensitive);
    fireEvent.click(screen.getByRole('button', { name: /^Code$/ }));
    await waitFor(() => expect(sensitive).toBeDisabled());
    expect(sensitive.querySelector('[data-count-of]')).toHaveTextContent(count!);
    expect(screen.queryByRole('complementary', { name: 'Details' })).toBeNull();
    await waitFor(() => {
      const cards = [...document.querySelectorAll('[data-node]')];
      expect(cards.length).toBeGreaterThan(0);
      expect(cards.every(el => !el.classList.contains('opacity-25'))).toBe(true);
    });
  });

  it('keeps graph context when whole-run bypass APIs have no matching service in view', async () => {
    mockState.flow = { ...FLOW_GRAPH, nodes: FLOW_GRAPH.nodes.map(n => ({ ...n, bypass: false })) };
    renderApp('/flows');
    const bypass = await screen.findByRole('button', { name: /^Gateway Bypass APIs/ });
    await waitFor(() => expect(bypass.querySelector('[data-count-of]')!.textContent).not.toBe('—'));
    expect(bypass).toBeDisabled();
    fireEvent.click(bypass);
    await waitFor(() => expect(document.querySelector(`[data-node="${ORDER}"]`)).toBeTruthy());
    expect([...document.querySelectorAll('[data-node]')].every(el => !el.classList.contains('opacity-25'))).toBe(true);
  });

  it('renders hostile service, field and API text as text and keeps API navigation internal', () => {
    const hostile = '<img src=x onerror="window.__s7=1">';
    const key = `evil:GET:/javascript:alert(1)/${hostile}`;
    const original = FLOW_GRAPH.edges.find(e => e.apis.length > 0)!;
    const part = { ...original, apis: [{ from_api: key, to_api: null, request_labels: [hostile], response_labels: [], estimated: false }] };
    render(<Providers client={testQueryClient()}><MemoryRouter><EdgePanel runId="run-20261106-0900" parts={[part]} title={hostile} labelOf={() => hostile} onClose={() => {}} /></MemoryRouter></Providers>);
    const region = screen.getByRole('region');
    expect(within(region).getByRole('link')).toHaveAttribute('href', `/apis/${encodeApiRef(key)}?run_id=run-20261106-0900`);
    expect(document.querySelector('img[src="x"]')).toBeNull();
    expect(document.querySelector('[onerror]')).toBeNull();
    expect(screen.getByRole('heading', { level: 3 })).toHaveTextContent(hostile);
    expect(within(region).getAllByText(hostile).length).toBeGreaterThan(0);
  });
});
