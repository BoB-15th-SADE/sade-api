import { fireEvent, screen, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { describe, expect, it, vi } from 'vitest';
import { onAskAI } from '../../api/ai';
import { API_DETAILS } from '../../mocks/data';
import { renderApp } from '../../test/render';
import { server } from '../../test/setup';

const TEMPLATES = [
  {
    id: 'REDIS_CONFIG', name: 'Redis config exposed', category: 'Security Misconfiguration (SM)',
    executable: true, reason: null, requests: 1, scope: 'api_probe', severity: 'HIGH',
    description: 'Checks for exposed redis.conf', remediation: 'Deny external access to config files.',
  },
  {
    id: 'UNWANTED_RESPONSE_HEADERS', name: 'Unwanted response headers', category: 'Misconfigured HTTP Headers (MHH)',
    executable: true, reason: null, requests: 1, scope: 'passive', severity: 'MEDIUM',
    description: 'Checks Server header exposure', remediation: 'Remove Server header in reverse proxy.',
  },
  {
    id: 'NGINX_LOG_EXPOSED', name: 'Nginx logs exposed', category: 'Security Misconfiguration (SM)',
    executable: true, reason: null, requests: 1, scope: 'host', severity: 'HIGH',
    description: 'Checks exposed nginx access logs', remediation: 'Restrict log directory access.',
  },
  {
    id: 'OPEN_REDIRECT_IN_PATH', name: 'Open redirect', category: 'Security Misconfiguration (SM)',
    executable: false, reason: 'follows redirects; DAST runs do not', requests: 0, scope: null, severity: 'MEDIUM',
    description: null, remediation: null,
  },
];
const api = API_DETAILS.find(a => a.method === 'GET' && a.path_template.includes('{'))!;
const param = /\{([^{}/]+)\}/.exec(api.path_template)![1]!;

function setUp(origins: string[]) {
  let body: Record<string, unknown> | undefined;
  let lastApisUrl = '';
  const runs: unknown[] = [];
  server.use(
    http.get('/api/v1/apis', ({ request }) => {
      lastApisUrl = request.url;
      return HttpResponse.json({
        items: [{
          api_ref: api.api_ref, api_key: api.api_key, service: api.service, method: 'GET',
          path_template: api.path_template, path_key: api.path_key, summary: api.summary,
          status: 'shadow', external_target: false, gateway_probe: false,
          sources: api.sources, external: 'public', access_scope: 'public',
          external_access_unconfirmed: false,
          priority: {
            grade: 'P1', status: 'evaluated', provisional: false, matched_rules: [], missing_inputs: [],
            reasons: [], rule_version: 'api-priority-v1', evidence_version: 'priority-evidence-v1',
          },
          access: api.access, base_urls: api.base_urls, sensitive_labels: api.sensitive_labels,
          sensitive_state: api.sensitive_state, hosts: api.hosts,
          usage: { calls: 10, last_seen: '2026-11-29T10:00:00Z', reason: 'ok' },
          log_via: [], has_mismatch: false,
        }],
        total: 1,
        next_cursor: null,
      });
    }),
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
        observation: {
          body_truncated: false, encoding_unsupported: false, observed_field_count: 2,
          undocumented_fields: ['secretNote'], sensitive_types_observed: ['email'], undeclared_sensitive_types: ['email'],
        },
        results: [
          {
            template_id: 'REDIS_CONFIG', name: 'Redis config exposed', category: 'Security Misconfiguration (SM)',
            severity: 'HIGH', verdict: 'pass', requests: [{ path: '/x/redis.conf', status_code: 404, outcome: 'pass' }],
          },
          {
            template_id: 'UNWANTED_RESPONSE_HEADERS', name: 'Unwanted response headers', category: 'Misconfigured HTTP Headers (MHH)',
            severity: 'MEDIUM', remediation: 'Remove Server header in reverse proxy.', verdict: 'fail',
            requests: [{ path: '/x', status_code: 200, outcome: 'fail' }],
          },
        ],
      };
      runs.unshift(run);
      return HttpResponse.json(run);
    }),
  );
  return { sent: () => body, apisUrl: () => lastApisUrl };
}

describe('DAST testing', () => {
  it('says how to turn DAST on when no QA address is allowed', async () => {
    setUp([]);
    renderApp('/dast');
    expect(await screen.findByText('DAST Is Off')).toBeVisible();
    expect(screen.getByText(/SADE_DAST_ALLOWED_ORIGINS/)).toBeVisible();
  });

  it('orders GET APIs by priority and shows priority tags in the picker', async () => {
    const { apisUrl } = setUp(['http://qa.test:8080']);
    renderApp('/dast');
    expect(await screen.findByText('P1')).toBeVisible();
    expect(screen.getByText('Shadow')).toBeVisible();
    expect(apisUrl()).toContain('sort=priority');
  });

  it('runs the selected checks, shows remediation and drift observation, and connects Ask AI', async () => {
    const { sent } = setUp(['http://qa.test:8080']);
    const asked = vi.fn();
    const off = onAskAI(asked);
    try {
      renderApp('/dast?api=' + api.api_ref);
      expect(await screen.findByText('1 bundled checks cannot run here')).toBeInTheDocument();

      fireEvent.click(screen.getByRole('button', { name: 'Passive only' }));
      expect(screen.getByText('1 selected, up to 2 requests')).toBeVisible();
      fireEvent.click(screen.getByRole('button', { name: 'Select all' }));

      const run = screen.getByRole('button', { name: 'Run DAST' });
      expect(run).toBeDisabled();
      fireEvent.change(screen.getByLabelText(`Value for {${param}}`), { target: { value: '42' } });
      fireEvent.click(screen.getByLabelText('Redis config exposed'));
      fireEvent.click(screen.getByLabelText('Redis config exposed'));
      fireEvent.click(run);

      const result = await screen.findByRole('heading', { name: 'Result' });
      const section = result.closest('section')!;
      const rows = within(section).getAllByRole('row');
      expect(rows[1]).toHaveTextContent('Unwanted response headers');
      expect(rows[1]).toHaveTextContent('Found');
      expect(rows[1]).toHaveTextContent('Remove Server header in reverse proxy.');
      expect(within(section).getByText(/secretNote/)).toBeVisible();
      expect(within(section).getByText('email')).toBeVisible();
      expect(sent()).toMatchObject({
        api_ref: api.api_ref, origin: 'http://qa.test:8080', path_params: { [param]: '42' },
        template_ids: ['REDIS_CONFIG', 'UNWANTED_RESPONSE_HEADERS', 'NGINX_LOG_EXPOSED'],
      });

      fireEvent.click(within(section).getAllByRole('button', { name: 'Ask AI' })[0]!);
      expect(asked).toHaveBeenCalledWith(expect.objectContaining({
        question: expect.stringContaining('Unwanted response headers'),
      }));
      expect(await screen.findByText('Past runs of this API')).toBeVisible();
    } finally {
      off();
    }
  });

  it('opens from the API details page', async () => {
    setUp(['http://qa.test:8080']);
    renderApp('/apis/' + api.api_ref);
    expect(await screen.findByRole('link', { name: 'DAST testing' })).toHaveAttribute('href', expect.stringContaining('/dast?'));
  });
});
