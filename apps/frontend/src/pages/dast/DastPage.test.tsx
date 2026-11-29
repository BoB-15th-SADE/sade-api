import { fireEvent, screen, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { describe, expect, it } from 'vitest';
import { API_DETAILS } from '../../mocks/data';
import { renderApp } from '../../test/render';
import { server } from '../../test/setup';

const TEMPLATES = [
  { id: 'REDIS_CONFIG', name: 'Redis config exposed', category: 'Security Misconfiguration (SM)', executable: true, reason: null, requests: 1 },
  { id: 'UNWANTED_RESPONSE_HEADERS', name: 'Unwanted response headers', category: 'Misconfigured HTTP Headers (MHH)', executable: true, reason: null, requests: 1 },
  { id: 'OPEN_REDIRECT_IN_PATH', name: 'Open redirect', category: 'Security Misconfiguration (SM)', executable: false, reason: 'follows redirects; DAST runs do not', requests: 0 },
];
const api = API_DETAILS.find(a => a.method === 'GET' && a.path_template.includes('{'))!;
const param = /\{([^{}/]+)\}/.exec(api.path_template)![1]!;

function setUp(origins: string[]) {
  let body: Record<string, unknown> | undefined;
  const runs: unknown[] = [];
  server.use(
    http.get('/api/v1/dast/templates', () => HttpResponse.json(TEMPLATES)),
    http.get('/api/v1/dast/origins', () => HttpResponse.json({ origins, authorization: false })),
    http.get('/api/v1/dast/runs', () => HttpResponse.json({ items: runs })),
    http.post('/api/v1/dast/runs', async ({ request }) => {
      body = await request.json() as Record<string, unknown>;
      const run = {
        id: body.request_id, api_ref: api.api_ref, service: api.service, method: 'GET', path_template: api.path_template,
        path: api.path_template.replace('{' + param + '}', '42'), origin: origins[0], state: 'done', base_status: 200,
        summary: { fail: 1, pass: 1, not_applicable: 0, inconclusive: 0 }, requests: 2,
        created_at: '2026-11-29T10:00:00Z', checked_at: '2026-11-29T10:00:01Z',
        results: [
          { template_id: 'REDIS_CONFIG', name: 'Redis config exposed', category: 'Security Misconfiguration (SM)', verdict: 'pass',
            requests: [{ path: '/x/redis.conf', status_code: 404, outcome: 'pass' }] },
          { template_id: 'UNWANTED_RESPONSE_HEADERS', name: 'Unwanted response headers', category: 'Misconfigured HTTP Headers (MHH)',
            verdict: 'fail', requests: [{ path: '/x', status_code: 200, outcome: 'fail' }] },
        ],
      };
      runs.unshift(run);
      return HttpResponse.json(run);
    }),
  );
  return { sent: () => body };
}

describe('DAST testing', () => {
  it('says how to turn DAST on when no QA address is allowed', async () => {
    setUp([]);
    renderApp('/dast');
    expect(await screen.findByText('DAST Is Off')).toBeVisible();
    expect(screen.getByText(/SADE_DAST_ALLOWED_ORIGINS/)).toBeVisible();
  });

  it('runs the selected checks on the API with its path value and shows the findings first', async () => {
    const { sent } = setUp(['http://qa.test:8080']);
    renderApp('/dast?api=' + api.api_ref);
    expect(await screen.findByText('1 bundled checks cannot run here')).toBeInTheDocument();
    const run = screen.getByRole('button', { name: 'Run DAST' });
    expect(run).toBeDisabled();
    fireEvent.change(screen.getByLabelText(`Value for {${param}}`), { target: { value: '42' } });
    fireEvent.click(screen.getByLabelText('Redis config exposed'));
    fireEvent.click(screen.getByLabelText('Redis config exposed'));
    fireEvent.click(run);
    const result = await screen.findByRole('heading', { name: 'Result' });
    const rows = within(result.closest('section')!).getAllByRole('row');
    expect(rows[1]).toHaveTextContent('Unwanted response headers');
    expect(rows[1]).toHaveTextContent('Found');
    expect(sent()).toMatchObject({ api_ref: api.api_ref, origin: 'http://qa.test:8080', path_params: { [param]: '42' },
      template_ids: ['REDIS_CONFIG', 'UNWANTED_RESPONSE_HEADERS'] });
    expect(await screen.findByText('Past runs of this API')).toBeVisible();
  });

  it('opens from the API details page', async () => {
    setUp(['http://qa.test:8080']);
    renderApp('/apis/' + api.api_ref);
    expect(await screen.findByRole('link', { name: 'DAST testing' })).toHaveAttribute('href', expect.stringContaining('/dast?'));
  });
});
