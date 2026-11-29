import { fireEvent, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { http, HttpResponse } from 'msw/http';
import { server } from '../../test/setup';
import { renderApp } from '../../test/render';

const SERVICES = { next_cursor: null, items: [
  { service: 'api', sources: { code: true, spec: true, log: true }, hosts: [], counts: { apis: 160 }, alias_suggestions: [] },
  { service: 'admin.example.com', sources: { code: false, spec: true, log: false }, hosts: [], counts: { apis: 92 },
    alias_suggestions: [{ service: 'api', display: 'api', shared_apis: 92, log_apis: null, spec_apis: 92, examples: ['GET /api/admin/news'] }] },
  { service: 'shop-api-1', sources: { code: false, spec: false, log: true }, hosts: [], counts: { apis: 58 },
    alias_suggestions: [{ service: 'api', display: 'api', shared_apis: 48, log_apis: 58, spec_apis: null, examples: [] }] },
] };

function serve(saved: unknown[]) {
  server.use(
    http.get('*/api/v1/services', () => HttpResponse.json(SERVICES)),
    http.get('*/api/v1/settings', () => HttpResponse.json({ version: 7, updated_at: null, service_aliases: [],
      address_services: [], context_paths: [], gateway_rules: [], internal_networks: [], partner_ips: [] })),
    http.patch('*/api/v1/settings', async ({ request }) => {
      saved.push(await request.json());
      return HttpResponse.json({ job_id: 'job-1' }, { status: 202 });
    }),
  );
}

describe('names that look like another service', () => {
  it('lists each name with its match and merges only the one a person picks', async () => {
    const saved: unknown[] = [];
    serve(saved);
    renderApp('/inventory');
    const card = within(await screen.findByRole('region', { name: '2 names look like another service' }, { timeout: 15000 }));
    expect(card.getByText('92 of its 92 APIs match')).toBeTruthy();
    expect(card.getByText('48 of its 58 APIs match')).toBeTruthy();
    fireEvent.click(card.getAllByRole('button', { name: 'Merge into api' })[0]!);
    await screen.findByText('Merging, the results update when the analysis is done');
    expect(saved).toEqual([{ base_version: 7, service_aliases: [{ alias: 'admin.example.com', service: 'api' }] }]);
  }, 30000);

  it('hides a name the person keeps apart', async () => {
    serve([]);
    renderApp('/inventory');
    const card = within(await screen.findByRole('region', { name: '2 names look like another service' }, { timeout: 15000 }));
    fireEvent.click(card.getAllByRole('button', { name: 'Keep apart' })[1]!);
    expect(await screen.findByRole('region', { name: '1 names look like another service' })).toBeTruthy();
  }, 30000);
});
