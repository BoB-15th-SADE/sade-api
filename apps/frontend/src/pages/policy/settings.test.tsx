// Settings: service name rules (service_aliases), saved with PATCH /settings.
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import { server } from '../../test/setup';
import { renderApp } from '../../test/render';

const patches = () => {
  const sent: Record<string, unknown>[] = [];
  server.events.on('request:start', async ({ request }) => {
    if (request.method === 'PATCH' && new URL(request.url).pathname === '/api/v1/settings') sent.push(await request.clone().json());
  });
  return sent;
};
const mergeInto = (n: number) => screen.getByRole('combobox', { name: `Merge into, row ${n}` });
const otherName = (n: number) => screen.getByRole('combobox', { name: `Other name, row ${n}` });

describe('Settings: service names', { timeout: 20_000 }, () => {
  it('lists the saved rules and offers the current service names with their sources', async () => {
    renderApp('/settings');
    expect(await screen.findByDisplayValue('orders')).toBeInTheDocument();
    expect(mergeInto(1)).toHaveValue('order-service');
    await waitFor(() => expect(within(mergeInto(1)).getByRole('option', { name: /^order-service \(/ })).toBeInTheDocument());
    expect(within(mergeInto(1)).getByRole('option', { name: /^user-service/ })).toBeInTheDocument();
  });

  it('saves the whole list with base_version and nothing else', async () => {
    const sent = patches();
    renderApp('/settings');
    await screen.findByDisplayValue('orders');
    fireEvent.click(screen.getByRole('button', { name: 'Add' }));
    fireEvent.change(otherName(2), { target: { value: '  pay  ' } });
    await waitFor(() => expect(within(mergeInto(2)).getByRole('option', { name: /^payment-service/ })).toBeInTheDocument());
    fireEvent.change(mergeInto(2), { target: { value: 'payment-service' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(sent).toHaveLength(1));
    // Spaces are trimmed; Access Scope fields are not sent, so they stay as they are.
    expect(sent[0]).toEqual({ base_version: 3, service_aliases: [{ alias: 'orders', service: 'order-service' }, { alias: 'pay', service: 'payment-service' }] });
    expect(await screen.findByText('Saved as settings version 4.')).toBeInTheDocument();
  });

  it('removes a rule by sending the list without it', async () => {
    const sent = patches();
    renderApp('/settings');
    await screen.findByDisplayValue('orders');
    fireEvent.click(screen.getByRole('button', { name: 'Remove row 1' }));
    expect(screen.getByText('No rules yet')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(sent).toEqual([{ base_version: 3, service_aliases: [] }]));
    // Wait for the save to finish, so it cannot land in the next test's fake settings.
    expect(await screen.findByText('Saved as settings version 4.')).toBeInTheDocument();
  });

  it('blocks a repeated name, a rule pointing to itself and a chain before saving', async () => {
    renderApp('/settings');
    await screen.findByDisplayValue('orders');
    const save = screen.getByRole('button', { name: 'Save' });
    fireEvent.click(screen.getByRole('button', { name: 'Add' }));
    fireEvent.change(otherName(2), { target: { value: 'orders' } });
    await waitFor(() => expect(within(mergeInto(2)).getByRole('option', { name: /^user-service/ })).toBeInTheDocument());
    fireEvent.change(mergeInto(2), { target: { value: 'user-service' } });
    expect(screen.getByRole('alert')).toHaveTextContent('orders is listed more than once.');
    expect(save).toBeDisabled();

    fireEvent.change(otherName(2), { target: { value: 'user-service' } });
    expect(screen.getByRole('alert')).toHaveTextContent('user-service points to itself.');

    // order-service is not an alias, so merging into it is fine; merging into an alias is not.
    fireEvent.change(otherName(1), { target: { value: 'order-service' } });
    fireEvent.change(otherName(2), { target: { value: 'users' } });
    fireEvent.change(mergeInto(2), { target: { value: 'order-service' } });
    expect(screen.getByRole('alert')).toHaveTextContent('order-service is itself merged into another service.');
    expect(save).toBeDisabled();
  });

  it('keeps a saved name that the current results no longer have', async () => {
    server.use(http.get('/api/v1/settings', () => HttpResponse.json({ version: 7, updated_at: '2026-11-11T00:00:00Z', internal_networks: [], partner_ips: [],
      gateway_rules: [], context_paths: [], address_services: [], service_aliases: [{ alias: 'catalog', service: 'catalog-service' }] })));
    renderApp('/settings');
    expect(await screen.findByText('Not in current results')).toBeInTheDocument();
    expect(mergeInto(1)).toHaveValue('catalog-service');
  });

  it('asks to reload when someone saved first', async () => {
    server.use(http.patch('/api/v1/settings', () => HttpResponse.json({ type: 'about:blank', title: 'Conflict', status: 409, detail: 'Version conflict' },
      { status: 409, headers: { 'Content-Type': 'application/problem+json' } })));
    renderApp('/settings');
    await screen.findByDisplayValue('orders');
    fireEvent.click(screen.getByRole('button', { name: 'Remove row 1' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/Someone else saved first/)).toBeInTheDocument();
  });

  it('shows the recalculation when the save starts a mapping job', async () => {
    let polls = 0;
    server.use(
      http.patch('/api/v1/settings', () => HttpResponse.json({ job_id: 'job-alias-1' }, { status: 202, headers: { Location: '/api/v1/jobs/job-alias-1' } })),
      http.get('/api/v1/jobs/job-alias-1', () => HttpResponse.json({ job_id: 'job-alias-1', kind: 'mapping', status: ++polls > 1 ? 'done' : 'running',
        stage: 'mapping', progress: null, error: null, result_ref: null, created_at: '2026-11-11T00:00:00Z', started_at: null, finished_at: null })),
    );
    renderApp('/settings');
    await screen.findByDisplayValue('orders');
    fireEvent.click(screen.getByRole('button', { name: 'Remove row 1' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Saved. Recalculating the results with the new service names (mapping).')).toBeInTheDocument();
    expect(await screen.findByText('Saved. Results now use the new service names.', {}, { timeout: 8000 })).toBeInTheDocument();
  });
});

describe('Settings: alias suggestions', { timeout: 20_000 }, () => {
  it('shows a suggestion and adds its rule to the list without saving', async () => {
    const sent = patches();
    server.use(http.get('/api/v1/services', () => HttpResponse.json({
      items: [
        { service: 'shop-api', sources: { code: false, spec: false, log: true }, hosts: [], counts: { apis: 5, sensitive_apis: 0, shadow: 0 },
          alias_suggestions: [{ service: 'shop-admin', display: 'shop-admin', shared_apis: 4, log_apis: 5,
                                examples: ['GET /api/admin/item0', 'GET /api/admin/item1'] }] },
        { service: 'shop-admin', sources: { code: false, spec: true, log: false }, hosts: [], counts: { apis: 6, sensitive_apis: 0, shadow: 0 } },
      ],
      next_cursor: null,
    })));
    renderApp('/settings');
    expect(await screen.findByText('shop-api has 4 of its 5 APIs with the same method and path as shop-admin.')).toBeInTheDocument();
    expect(screen.getByText('GET /api/admin/item0, GET /api/admin/item1')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Add the rule shop-api → shop-admin' }));
    expect(otherName(2)).toHaveValue('shop-api');
    expect(mergeInto(2)).toHaveValue('shop-admin');
    // the suggestion is gone once its rule is in the list, and nothing was sent
    expect(screen.queryByText(/has 4 of its 5 APIs/)).toBeNull();
    expect(screen.getByText('Unsaved changes')).toBeInTheDocument();
    expect(sent).toEqual([]);
  });
});
