import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { describe, expect, it } from 'vitest';
import { apiGet } from '../../api/client';
import type { AssetOverview, StatusResponse } from '../../api/types';
import { API_DETAILS } from '../../mocks/data';
import { recordRequests, renderApp } from '../../test/render';
import { server } from '../../test/setup';
import './FlowsPage';
import 'elkjs/lib/elk.bundled.js';

const metric = (name: string) => screen.getByRole('button', { name: new RegExp(`^${name}`) });
const value = (name: string) => metric(name).querySelector('[data-count-of]')!.textContent;
const first = { ...API_DETAILS[0]!, access_scope: 'partner' as const };
const nodes = () => [...document.querySelectorAll('[data-node]')];
const undimmed = () => nodes().every(n => !n.classList.contains('opacity-25'));

async function totals(partner = 2) {
  const overview = await apiGet<AssetOverview>('/overview/assets');
  server.use(http.get('/api/v1/overview/assets', () => HttpResponse.json({ ...overview,
    access_scope_counts: { public: 1, partner, internal: 0, unknown: overview.counts.apis - 1 - partner }, metric_history: [] })));
  return overview;
}

describe('Flows aggregate counts and deferred service highlights', () => {
  it('uses aggregates without any initial API listing, including the Partner subset of External', async () => {
    await totals(2);
    const requests = recordRequests();
    renderApp('/flows');
    await waitFor(() => expect(value('Partner Access APIs')).toBe('2'));
    expect(value('External Access APIs')).toBe('3');
    expect(requests().filter(u => u.pathname === '/api/v1/apis')).toEqual([]);
    fireEvent.click(screen.getByRole('button', { name: 'Sensitive data' }));
    await waitFor(() => expect(metric('Sensitive APIs')).toBeEnabled());
    fireEvent.click(metric('Sensitive APIs'));
    await waitFor(() => expect(metric('Sensitive APIs')).toHaveAttribute('aria-pressed', 'true'));
    expect(requests().filter(u => u.pathname === '/api/v1/apis')).toEqual([]);
    expect(requests().some(u => /findings|policy-summary/.test(u.pathname))).toBe(false);
  });

  it('waits for every filtered page before highlighting and retains the server total', async () => {
    await totals(2);
    let finish!: () => void;
    const gate = new Promise<void>(resolve => { finish = resolve; });
    server.use(http.get('/api/v1/apis', async ({ request }) => {
      const url = new URL(request.url);
      expect(url.searchParams.get('access_scope')).toBe('partner');
      expect(url.searchParams.get('run_id')).toBeTruthy();
      expect(url.searchParams.get('limit')).toBe('500');
      if (!url.searchParams.has('cursor')) return HttpResponse.json({ items: [first], next_cursor: 'page2' });
      await gate;
      return HttpResponse.json({ items: [first], next_cursor: null });
    }));
    const requests = recordRequests();
    renderApp('/flows');
    await waitFor(() => expect(value('Partner Access APIs')).toBe('2'));
    expect(requests().filter(u => u.pathname === '/api/v1/apis')).toHaveLength(0);
    fireEvent.click(metric('Partner Access APIs'));
    await waitFor(() => expect(metric('Partner Access APIs')).toHaveTextContent('Loading'));
    expect(value('Partner Access APIs')).toBe('2');
    expect(undimmed()).toBe(true);
    await act(async () => { finish(); });
    await waitFor(() => expect(metric('Partner Access APIs')).not.toHaveTextContent('Loading'));
    await waitFor(() => expect(nodes().some(n => n.classList.contains('opacity-25'))).toBe(true));
    expect(value('Partner Access APIs')).toBe('2');
  });

  it.each(['error', 'repeated cursor', 'conflicting duplicate'] as const)('shows unavailable highlights after %s, with aggregate counts intact', async failure => {
    await totals(2);
    server.use(http.get('/api/v1/apis', ({ request }) => {
      if (!new URL(request.url).searchParams.has('cursor')) return HttpResponse.json({ items: [first], next_cursor: 'page2' });
      if (failure === 'error') return HttpResponse.error();
      return HttpResponse.json({ items: [{ ...first, access_scope: 'internal' }], next_cursor: failure === 'repeated cursor' ? 'page2' : null });
    }));
    renderApp('/flows');
    await waitFor(() => expect(value('Partner Access APIs')).toBe('2'));
    fireEvent.click(metric('Partner Access APIs'));
    await waitFor(() => expect(metric('Partner Access APIs')).toHaveTextContent('Unavailable'));
    expect(value('Partner Access APIs')).toBe('2');
    expect(undimmed()).toBe(true);
  });

  it('requests the same Public and Partner union used by the External aggregate', async () => {
    await totals();
    const requests = recordRequests();
    renderApp('/flows');
    await waitFor(() => expect(metric('External Access APIs')).toBeEnabled());
    fireEvent.click(metric('External Access APIs'));
    await waitFor(() => expect(requests().some(u => u.pathname === '/api/v1/apis')).toBe(true));
    const calls = requests().filter(u => u.pathname === '/api/v1/apis');
    expect(calls.every(u => u.searchParams.get('access_scope') === 'public,partner' && !u.searchParams.has('external') && !u.searchParams.has('exposure'))).toBe(true);
  });

  it('keeps failed Partner counts unknown and successful zero disabled without an API listing', async () => {
    await totals(0);
    const requests = recordRequests();
    const view = renderApp('/flows');
    await waitFor(() => expect(value('External Access APIs')).not.toBe('—'));
    await waitFor(() => expect(screen.queryByRole('button', { name: /^Partner Access APIs/ })).toBeNull());
    expect(requests().some(u => u.pathname === '/api/v1/apis')).toBe(false);
    view.unmount();
    server.use(http.get('/api/v1/overview/assets', () => HttpResponse.error()));
    renderApp('/flows');
    await waitFor(() => expect(metric('Partner Access APIs')).toHaveTextContent('Unavailable'));
    expect(value('Partner Access APIs')).toBe('—');
    expect(value('External Access APIs')).toBe('—');
  });

  it('does not query lists before a completed analysis exists', async () => {
    const status = await apiGet<StatusResponse>('/status');
    server.use(http.get('/api/v1/status', () => HttpResponse.json({ ...status, run: null })));
    const requests = recordRequests();
    renderApp('/flows');
    await screen.findByText('No Results Yet');
    expect(requests().some(u => u.pathname === '/api/v1/apis' || u.pathname === '/api/v1/services')).toBe(false);
  });
});
