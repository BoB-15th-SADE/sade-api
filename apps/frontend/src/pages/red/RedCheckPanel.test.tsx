import { fireEvent, render, screen } from '@testing-library/react';
import { http, HttpResponse } from 'msw';
import { describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import { Providers, testQueryClient } from '../../test/render';
import { server } from '../../test/setup';
import { RedTestingPage } from './RedTestingPage';
import type { Catalog, RedCheckTarget, RunResult } from './api';

const catalog: Catalog = { environments: [{
  id: 'local', label: '주문 예제', label_en: 'Order demo', apis: [{
    id: 'orders', service: 'demo', method: 'GET', path: '/orders/{id}', scenarios: [
      { id: 'login', category: 'authentication', label: '로그인', label_en: 'Login', roles: [
        { id: 'guest', label: '비회원', label_en: 'Guest', expected: '거부', expected_en: 'Denied' },
      ] },
      { id: 'owner', category: 'authorization', label: '소유자', label_en: 'Ownership', roles: [
        { id: 'member', label: '회원', label_en: 'Member', expected: '허용', expected_en: 'Allowed' },
      ] },
    ],
  }],
}] };

function showPanel(target: RedCheckTarget | null, results = false) {
  const runs = vi.fn();
  const questions = vi.fn();
  const result = { id: 'run-123', environment_id: 'local', api_id: 'orders', scenario_id: 'login',
        role_id: 'guest', environment: '주문 예제', environment_en: 'Order demo', method: 'GET', path: '/orders/{id}',
        scenario: '로그인', scenario_en: 'Login', role: '비회원', role_en: 'Guest', expected_access: 'login_required',
        expected: '거부', expected_en: 'Denied', observation: 'login_required', observed: '로그인 필요',
        observed_en: 'Sign-in required', status_code: 401, verdict: 'match', checked_at: '2026-11-28T10:00:00Z' } satisfies RunResult;
  const history = vi.fn();
  server.use(
    http.get('*/api/v1/red-checks/catalog', () => HttpResponse.json(catalog)),
    http.get('*/api/v1/red-checks/runs', ({ request }) => {
      const q = new URL(request.url).searchParams;
      history(Object.fromEntries(q));
      const items = q.get('service') === 'live-orders' ? [] : [result];
      return HttpResponse.json({ items, total: items.length });
    }),
    http.get('*/api/v1/red-checks/runs/:id', () => HttpResponse.json(result)),
    http.post('*/api/v1/red-checks/runs', async ({ request }) => {
      runs(await request.json());
      return HttpResponse.json(result);
    }),
    http.post('*/api/v1/red-checks/runs/:id/questions', async ({ request, params }) => {
      questions(params.id, await request.json());
      return HttpResponse.json({ source: 'local', answer: 'Sign-in is required.', notice: 'Local explanation is active.' });
    }),
  );
  const q = new URLSearchParams(target ? { method: target.method, path: target.path, service: target.service ?? '' } : {});
  if (results) q.set('tab', 'results');
  render(<Providers client={testQueryClient()}><MemoryRouter initialEntries={['/red-testing?' + q]}><RedTestingPage /></MemoryRouter></Providers>);
  return { runs, questions, history };
}

describe('Red testing workspace', () => {
  it('runs an Akto template from Test setup using the same environment and API', async () => {
    const aktoRuns = vi.fn();
    server.use(
      http.get('*/api/v1/red-checks/akto/catalog', () => HttpResponse.json({ templates: [
        { id: 'content-type', name: 'Content Type Header Missing', category: 'Misconfigured HTTP Headers',
          kind: 'passive', executable: true, reason: null, requests: 1 },
      ] })),
      http.get('*/api/v1/red-checks/akto/runs', () => HttpResponse.json({ items: [] })),
      http.post('*/api/v1/red-checks/akto/runs', async ({ request }) => {
        aktoRuns(await request.json());
        return HttpResponse.json({ id: 'akto-1', template_id: 'content-type', template_name: 'Content Type Header Missing',
          service: 'demo', path: '/orders/{id}', verdict: 'pass', observation: 'Template validation did not match.',
          requests: [{ path: '/orders/1', status_code: 200, outcome: 'pass' }], checked: 1 });
      }),
    );
    const { runs } = showPanel(null);
    fireEvent.click(await screen.findByRole('radio', { name: 'Akto DAST' }));
    expect(screen.queryByRole('button', { name: 'Run Akto DAST' })).toBeNull();
    fireEvent.change(await screen.findByRole('combobox', { name: 'Akto template' }), { target: { value: 'content-type' } });
    fireEvent.change(screen.getByRole('combobox', { name: 'Test role' }), { target: { value: 'member' } });
    fireEvent.click(screen.getByRole('button', { name: 'Run once' }));
    expect(await screen.findByText('Content Type Header Missing: pass')).toBeInTheDocument();
    expect(aktoRuns).toHaveBeenCalledExactlyOnceWith({ environment_id: 'local', api_id: 'orders',
      role_id: 'member', template_id: 'content-type', request_id: expect.stringMatching(/^[a-f0-9-]{36}$/) });
    expect(runs).not.toHaveBeenCalled();
  });
  it('requires a new target selection when the inventory service differs, even for the same path', async () => {
    const { runs } = showPanel({ method: 'GET', path: '/orders/{id}', service: 'live-orders' });
    expect(await screen.findByText('No registered QA environment')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Run once' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Choose another API' }));
    expect(await screen.findByRole('combobox', { name: 'Test API' })).toHaveValue('orders');
    expect(screen.getByRole('button', { name: 'Run once' })).toBeEnabled();
    expect(runs).not.toHaveBeenCalled();
  });

  it('opens the result after a single execution and keeps its explanation scoped to the run', async () => {
    const { runs, questions } = showPanel({ method: 'GET', path: '/orders/{id}', service: 'demo' });
    const run = await screen.findByRole('button', { name: 'Run once' });
    expect(screen.getByRole('option', { name: 'Guest' })).toBeInTheDocument();
    expect(runs).not.toHaveBeenCalled();
    fireEvent.click(run);
    fireEvent.click(run);
    expect(await screen.findByText('Matches policy')).toBeInTheDocument();
    expect(screen.getByText('HTTP 401')).toBeInTheDocument();
    expect(runs).toHaveBeenCalledExactlyOnceWith({ environment_id: 'local', api_id: 'orders',
      scenario_id: 'login', role_id: 'guest', request_id: expect.stringMatching(/^[a-f0-9-]{36}$/) });
    fireEvent.change(screen.getByRole('textbox', { name: 'Ask about this result' }), { target: { value: 'Why?' } });
    fireEvent.click(screen.getByRole('button', { name: 'Send question' }));
    expect(await screen.findByText('Sign-in is required.')).toBeInTheDocument();
    expect(screen.getByText('Local explanation is active.')).toBeInTheDocument();
    expect(questions).toHaveBeenCalledExactlyOnceWith('run-123', { question: 'Why?', language: 'en' });
    fireEvent.click(screen.getByRole('button', { name: 'Test setup' }));
    fireEvent.click(await screen.findByRole('radio', { name: 'Authorization' }));
    expect(screen.queryByText('Sign-in is required.')).toBeNull();
    expect(screen.getByText('Allowed')).toBeInTheDocument();
    expect(runs).toHaveBeenCalledOnce();
  });
  it('loads saved runs on direct entry and clears the exact inventory scope on request', async () => {
    const { runs, history } = showPanel({ method: 'GET', path: '/orders/{id}', service: 'live-orders' }, true);
    expect(await screen.findByText('No runs recorded for this API.')).toBeInTheDocument();
    expect(history).toHaveBeenCalledWith(expect.objectContaining({ service: 'live-orders', method: 'GET', path: '/orders/{id}' }));
    fireEvent.click(screen.getByRole('button', { name: 'Show all APIs' }));
    fireEvent.click(await screen.findByRole('button', { name: 'GET /orders/{id}' }));
    expect(await screen.findByText('HTTP 401')).toBeInTheDocument();
    expect(runs).not.toHaveBeenCalled();
  });
});
