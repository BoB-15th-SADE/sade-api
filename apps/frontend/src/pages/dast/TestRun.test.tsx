import { fireEvent, screen, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { describe, expect, it } from 'vitest';
import { renderApp } from '../../test/render';
import { server } from '../../test/setup';

const CHECKS = [
  { id: 'REDIS_CONFIG', name: 'Redis config exposed', category: 'Security Misconfiguration (SM)', severity: 'HIGH', scope: 'api_probe' },
  { id: 'UNWANTED_RESPONSE_HEADERS', name: 'Unwanted response headers', category: 'Misconfigured HTTP Headers (MHH)', severity: 'LOW', scope: 'passive' },
  { id: 'SADE_CODE_AUTH', name: 'Sign-in required by code, open without credentials', category: 'SADE Code Checks', severity: 'HIGH', scope: 'code' },
];
const RUN = {
  id: '11111111-1111-4111-8111-111111111111', name: 'inventory_SM_MHH_SADE', origin: 'http://qa.test:8080', state: 'done',
  checks: 2, endpoints: 3, skipped: 0, done: 3, not_run: 0, requests: 9, issues: 2,
  created_at: '2026-11-29T10:00:00Z', finished_at: '2026-11-29T10:01:00Z',
  host_findings: [{ check_id: 'REDIS_CONFIG', name: 'Redis config exposed', category: 'Security Misconfiguration (SM)', severity: 'HIGH',
    verdict: 'fail', note: null, requests: [{ path: '/redis.conf', status_code: 200, outcome: 'fail' }] }],
  apis: [{ api_ref: 'x', service: 'user-service', path_template: '/api/users', path: '/api/users', priority_grade: 'P1', base_status: 200,
    findings: [{ check_id: 'SADE_CODE_AUTH', name: 'Sign-in required by code, open without credentials', category: 'SADE Code Checks',
      severity: 'HIGH', verdict: 'fail', note: 'HTTP 200 without credentials.', requests: [{ path: '/api/users', status_code: 200, outcome: 'fail' }] }] }],
};

function fakeDast() {
  let body: Record<string, unknown> | undefined;
  server.use(
    http.get('/api/v1/dast/checks', () => HttpResponse.json(CHECKS)),
    http.get('/api/v1/dast/origins', () => HttpResponse.json({ origins: ['http://qa.test:8080'], authorization: false })),
    http.post('/api/v1/dast/tests', async ({ request }) => {
      body = await request.json() as Record<string, unknown>;
      return HttpResponse.json({ ...RUN, state: 'running', done: 0, issues: 0, host_findings: [], apis: [] }, { status: 202 });
    }),
    http.get('/api/v1/dast/tests', () => HttpResponse.json({ items: [{ ...RUN, host_findings: [], apis: [] }], issues: 2 })),
    http.get('/api/v1/dast/tests/:id', () => HttpResponse.json(RUN)),
  );
  return () => body;
}

describe('DAST test runs', () => {
  it('runs the checked categories on the ticked APIs from the inventory and links to the results', async () => {
    const sent = fakeDast();
    renderApp('/inventory');
    const boxes = await screen.findAllByRole('checkbox', { name: /^Select (GET|POST|PUT|PATCH|DELETE)/ });
    fireEvent.click(boxes[0]!);
    fireEvent.click(screen.getByRole('button', { name: 'Run test on 1 APIs' }));
    const dialog = within(await screen.findByRole('dialog', { name: 'Configure test' }));
    expect(await dialog.findByText('3 tests selected')).toBeVisible();
    fireEvent.click(dialog.getByText('Misconfigured HTTP Headers (MHH)'));
    fireEvent.click(dialog.getByRole('checkbox', { name: 'Unwanted response headers' }));
    expect(dialog.getByText('2 tests selected')).toBeVisible();
    fireEvent.click(dialog.getByRole('button', { name: 'Run once now' }));
    expect(await screen.findByText('Test run created.')).toBeVisible();
    expect(sent()).toMatchObject({ check_ids: ['REDIS_CONFIG', 'SADE_CODE_AUTH'], api_refs: [expect.any(String)] });
    expect(await screen.findByRole('link', { name: 'View results' })).toHaveAttribute('href', '/dast/' + RUN.id);
  });

  it('lists the runs and shows one run’s issues', async () => {
    fakeDast();
    renderApp('/dast');
    expect(await screen.findByText('Found 2 vulnerabilities in total')).toBeVisible();
    fireEvent.click(screen.getByRole('link', { name: RUN.name }));
    expect(await screen.findByRole('heading', { name: RUN.name })).toBeVisible();
    expect(screen.getByText('Redis config exposed')).toBeVisible();
    expect(screen.getByText('HTTP 200 without credentials.')).toBeVisible();
  });

  it('opens Configure test from the red button', async () => {
    fakeDast();
    renderApp('/overview');
    fireEvent.click((await screen.findAllByRole('button', { name: 'Run test' })).at(-1)!);
    expect(await screen.findByRole('dialog', { name: 'Configure test' })).toBeVisible();
  });
});
