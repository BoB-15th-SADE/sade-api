// Stored log rows: analysis out of date + "Analyze again", rows with an unknown service, deleting what one input stored,
// cancelling one CSV upload, and the dashboard strip (pages/logs/stored.tsx). All values are made up.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { http, HttpResponse } from 'msw/http';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { pace, type CsvUpload, type LogFreshness, type LogStatus } from '../../logs/api';
import type { StatusResponse } from '../../api/types';
import { EMPTY_ANALYSIS_COUNTS } from '../../api/analysis';
import { Providers, renderApp, testQueryClient } from '../../test/render';
import { ServiceNameRulesEditor, UnnamedServices } from './stored';
import { server } from '../../test/setup';

beforeEach(() => {
  pace.scale = 0;
});
afterEach(() => {
  pace.scale = 1;
});

const FRESH: LogFreshness = {
  last_analysis_at: '2026-11-09T01:00:00Z', rows_since_analysis: 1234, deletions_since_analysis: 0, rows_deleted_since_analysis: 0,
  unknown_service_rows: 12, stored_rows: 5000, out_of_date: true,
};

function logStatus(freshness: LogFreshness, analysis: LogStatus['analysis'] = { job_id: 'log-1', created_at: '2026-11-09T01:00:00Z' }): LogStatus {
  return {
    vector: true,
    clickhouse: {
      rows: 5000, last_ingested_at: '2026-11-09T02:00:00Z',
      sources: { csv: { rows: 4990, last_ingested_at: '2026-11-09T02:00:00Z' }, kafka: { rows: 10, last_ingested_at: '2026-11-09T02:00:00Z' } },
    },
    mapping_updated_at: '2026-11-09T00:00:00Z',
    analysis,
    freshness,
    streams: { kafka: { state: 'live', updated_at: '2026-11-08T00:00:00Z', last_sample_at: null, health: { status: 'ok', reason: null, lag: 0, quiet_minutes: 0, error: null } } },
  };
}

// The naming-rule parts are no longer on the Log Sources page (demo 11-16); they are tested on their own.
const renderNaming = () => render(<Providers client={testQueryClient()}><MemoryRouter>
  <UnnamedServices storedRows={FRESH.stored_rows} /><ServiceNameRulesEditor />
</MemoryRouter></Providers>);

function requests() {
  const spy = vi.spyOn(globalThis, 'fetch');
  return () =>
    spy.mock.calls.map(([input, init]) => ({
      url: new URL(input instanceof Request ? input.url : String(input), window.location.href),
      method: (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase(),
    }));
}

describe('Log Sources: stored rows', { timeout: 20_000 }, () => {
  it('can retry analysis after the last stored log was deleted', async () => {
    server.use(http.get('/api/logs/status', () => HttpResponse.json(logStatus({
      ...FRESH, stored_rows: 0, rows_since_analysis: 0,
      deletions_since_analysis: 1, rows_deleted_since_analysis: 62, out_of_date: true,
    }))));
    renderApp('/logs');
    expect(await screen.findByText(/62 rows deleted after it/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Analyze again' })).toBeInTheDocument();
  });

  it('saves an ordered rule for an unnamed service and asks for analysis', async () => {
    let rules: { kind: string; pattern: string; service: string }[] = [];
    server.use(
      http.get('/api/logs/status', () => HttpResponse.json(logStatus(FRESH))),
      http.get('/api/logs/service-name-rules', () => HttpResponse.json({ rules })),
      http.put('/api/logs/service-name-rules', async ({ request }) => {
        rules = (await request.json() as { rules: typeof rules }).rules;
        return HttpResponse.json({ rules });
      }),
    );
    renderNaming();
    fireEvent.click(await screen.findByRole('button', { name: 'Manage naming rules' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Add rule' }));
    fireEvent.change(screen.getByRole('textbox', { name: 'Match value 1' }), { target: { value: 'web-01' } });
    fireEvent.change(screen.getByRole('textbox', { name: 'Service name 1' }), { target: { value: 'orders' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save rules' }));
    expect(await screen.findByText('Saved. Analyze again to apply these names to stored logs.')).toBeInTheDocument();
    expect(rules).toEqual([{ kind: 'host', pattern: 'web-01', service: 'orders' }]);
  });

  it('shows masked source groups only after opening the summary', async () => {
    server.use(
      http.get('/api/logs/status', () => HttpResponse.json(logStatus(FRESH))),
      http.get('/api/logs/unknown-services', () => HttpResponse.json({ total: 2, truncated: false,
        groups: [{ source: 'csv', host: 'web-01', source_network: '203.0.113.0/24',
          request_address: '/orders/…', rows: 2, example_paths: ['/orders/{segment}'] }] })),
    );
    const seen = requests();
    renderNaming();
    const button = await screen.findByRole('button', { name: 'Show source summary' });
    expect(seen().some(r => r.url.pathname === '/api/logs/unknown-services')).toBe(false);
    fireEvent.click(button);
    expect(await screen.findByText('203.0.113.0/24')).toBeInTheDocument();
    expect(screen.getByText('/orders/{segment}')).toBeInTheDocument();
  });

  it('says what changed after the last analysis and analyzes again on request', async () => {
    let status = logStatus(FRESH);
    server.use(
      http.get('/api/logs/status', () => HttpResponse.json(status)),
      http.post('/api/logs/analyze', () => {
        const requested_at = new Date().toISOString();
        status = logStatus({ ...FRESH, rows_since_analysis: 0, out_of_date: false }, { job_id: 'log-2', created_at: new Date(Date.now() + 1000).toISOString() });
        return HttpResponse.json({ requested_at });
      }),
    );
    const seen = requests();
    renderApp('/logs');
    expect(await screen.findByText('Changed after it: 1,234 log rows stored after it. Inventory and Flows do not show this yet.')).toBeInTheDocument();
    expect(screen.getByText('12 rows with an unknown service')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Analyze again' }));
    expect(await screen.findByText('No log row was stored or deleted after it.')).toBeInTheDocument();
    expect(seen().filter(r => r.url.pathname === '/api/logs/analyze' && r.method === 'POST')).toHaveLength(1);
  });

  it('deletes one input\'s rows only after the confirmation, and says what stays', async () => {
    server.use(
      http.get('/api/logs/status', () => HttpResponse.json(logStatus({ ...FRESH, out_of_date: false }))),
      http.delete('/api/logs/stored/:source', ({ params }) => HttpResponse.json({ source: params.source, rows_deleted: 10 })),
    );
    const seen = requests();
    renderApp('/logs');
    const kafkaRow = await waitFor(() => {
      const row = document.querySelector<HTMLElement>('tr[data-source="kafka"]');
      if (!row) throw new Error('no Kafka row yet');
      return row;
    });
    fireEvent.click(within(kafkaRow).getByRole('button', { name: 'Delete stored rows' }));
    const dialog = await screen.findByRole('dialog', { name: 'Delete the rows Kafka stored?' });
    expect(dialog.textContent).toContain('All 10 rows Kafka stored are deleted from ClickHouse. Rows of the other inputs stay.');
    expect(dialog.textContent).toContain('Messages Kafka already handed over are not read again.');
    expect(dialog.textContent).toContain('Inventory and Flows update automatically after deletion.');
    expect(dialog.textContent).toContain('This cannot be undone.');
    expect(seen().some(r => r.method === 'DELETE')).toBe(false);
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete stored rows' }));
    expect(await screen.findByText('10 rows deleted')).toBeInTheDocument();
    const deletes = seen().filter(r => r.method === 'DELETE');
    expect(deletes.map(r => r.url.pathname + r.url.search)).toEqual(['/api/logs/stored/kafka?confirm=kafka']);
  });

  it('does not offer to delete everything', async () => {
    server.use(http.get('/api/logs/status', () => HttpResponse.json(logStatus({ ...FRESH, out_of_date: false }))));
    renderApp('/logs');
    await screen.findByRole('tab', { name: /Connected sources/ });
    expect(screen.getAllByRole('button', { name: 'Delete stored rows' })).toHaveLength(2); // csv and kafka rows
    expect(screen.queryByRole('button', { name: /delete all|everything/i })).toBeNull();
  });
});

describe('CSV uploads', { timeout: 20_000 }, () => {
  it('cancels one upload after the confirmation', async () => {
    const upload: CsvUpload = {
      id: 7, file_name: 'gateway.csv', rows_in_file: 100, rows_stored: 98, time_mapped: true,
      created_at: '2026-11-09T01:00:00Z', deleted_at: null, deleted_rows: null,
    };
    server.use(
      http.get('/api/logs/csv/uploads', () => HttpResponse.json({ uploads: [upload] })),
      http.delete('/api/logs/csv/uploads/:id', ({ params }) => {
        upload.deleted_at = '2026-11-09T02:00:00Z';
        return HttpResponse.json({ upload_id: Number(params.id), rows_deleted: 98 });
      }),
    );
    const seen = requests();
    renderApp('/csv');
    fireEvent.click(await screen.findByRole('button', { name: 'Cancel this upload' }));
    const dialog = await screen.findByRole('dialog', { name: 'Cancel this upload?' });
    expect(dialog.textContent).toContain('A line that another upload sent too can go with it.');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel this upload' }));
    expect(await screen.findByText('Cancelled')).toBeInTheDocument();
    expect(seen().filter(r => r.method === 'DELETE').map(r => r.url.pathname)).toEqual(['/api/logs/csv/uploads/7']);
  });
});

describe('CSV upload counts', { timeout: 20_000 }, () => {
  it('shows the files in use, the rows stored and each file\'s duplicates', async () => {
    const uploads: CsvUpload[] = [
      { id: 2, file_name: 'app.csv', rows_in_file: 559, rows_stored: 559, time_mapped: true, created_at: '2026-11-09T02:00:00Z',
        deleted_at: null, deleted_rows: null, rows_already_sent: 0, rows_empty: 0, older_than_retention: 0 },
      { id: 1, file_name: 'gateway.csv', rows_in_file: 2000, rows_stored: 1995, time_mapped: true, created_at: '2026-11-09T01:00:00Z',
        deleted_at: null, deleted_rows: null, rows_already_sent: 3, rows_empty: 2, older_than_retention: 0 },
      { id: 0, file_name: 'old.csv', rows_in_file: 10, rows_stored: 10, time_mapped: true, created_at: '2026-11-08T01:00:00Z',
        deleted_at: '2026-11-08T02:00:00Z', deleted_rows: 10 },
    ];
    server.use(http.get('/api/logs/csv/uploads', () =>
      HttpResponse.json({ uploads, summary: { files: 2, rows_stored: 2554 } })));
    renderApp('/csv');
    expect(await screen.findByText('2 files in use, 2,554 log rows stored')).toBeInTheDocument();
    expect(screen.getByRole('columnheader', { name: 'Already stored' })).toBeInTheDocument();
    const gateway = screen.getByText('gateway.csv').closest('tr')!;
    expect(within(gateway).getByText('3')).toBeInTheDocument();
    expect(within(gateway).getByText('2 empty')).toBeInTheDocument();
    // an upload from before the counts were kept shows a dash, not 0 (a cancelled one has no service names either)
    expect(within(screen.getByText('old.csv').closest('tr')!).getAllByText('—')).toHaveLength(2);
  });

  it('still lists uploads from a backend without the summary', async () => {
    server.use(http.get('/api/logs/csv/uploads', () => HttpResponse.json({ uploads: [
      { id: 7, file_name: 'gateway.csv', rows_in_file: 100, rows_stored: 98, time_mapped: true,
        created_at: '2026-11-09T01:00:00Z', deleted_at: null, deleted_rows: null }] })));
    renderApp('/csv');
    expect(await screen.findByText('gateway.csv')).toBeInTheDocument();
    expect(screen.queryByText(/files in use/)).toBeNull();
  });
});

describe('Dashboard strip and Inventory', { timeout: 20_000 }, () => {
  it('says logs changed after the analysis and shows rows with an unknown service above Inventory', async () => {
    const body: StatusResponse = {
      run: { run_id: 'run-1', finished_at: '2026-11-09T00:00:00Z', input_scope: null },
      inputs: { code: { connected: false, updated_at: null }, spec: { connected: false, updated_at: null }, log: { connected: true, updated_at: null } },
      results_stale: true,
      counts: { apis: 0, services: 0, sensitive_apis: 0, exposed_apis: 0, bypass_apis: 0, by_status: { documented: 0, not_in_spec: 0, shadow: 0, unknown: 0 }, by_state: { shadow: 0, zombie: 0, none: 0 }, by_analysis: { ...EMPTY_ANALYSIS_COUNTS }, by_priority: { P1: 0, P2: 0, P3: 0, P4: 0, unassessed: 0 }, by_priority_status: { evaluated: 0, provisional: 0, unassessed: 0 }, hidden: { gateway_probe: 0, external_target: 0 } },
      logs: { ...FRESH, deletions_since_analysis: 1, rows_deleted_since_analysis: 40 },
    };
    server.use(http.get('/api/v1/status', () => HttpResponse.json(body, { headers: { 'SADE-Run-Id': 'run-1' } })));
    renderApp('/inventory');
    await waitFor(() =>
      expect(screen.getByRole('status', { name: '' }).textContent ?? '').toContain('Logs changed after the last log analysis'),
    );
    expect(document.body.textContent).toContain('1,234 log rows stored after it, 40 rows deleted after it');
    expect(screen.getByText('12 rows with an unknown service')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Analyze again' })).toBeInTheDocument();
  });
});

describe('Requests the gateways answered themselves', { timeout: 20_000 }, () => {
  it('lists each gateway with its kinds of traffic', async () => {
    server.use(http.get('/api/v1/services', () => HttpResponse.json({
      items: [
        { service: 'www.example.com', sources: { code: false, spec: false, log: true }, hosts: ['nginx'],
          counts: { apis: 3, sensitive_apis: 0, shadow: 0 },
          gateway_traffic: { calls: 1608, kinds: { page: 900, static: 400, redirect: 110, probe: 180, api: 18 }, declared_calls: 2, truncated: false } },
        { service: 'news', sources: { code: false, spec: true, log: true }, hosts: [], counts: { apis: 9, sensitive_apis: 0, shadow: 0 } },
      ],
      next_cursor: null,
    })));
    renderApp('/logs');
    const row = (await screen.findByText('www.example.com')).closest('tr')!;
    expect(screen.getByRole('heading', { name: 'Requests the gateways answered themselves' })).toBeInTheDocument();
    expect([...row.querySelectorAll('td')].map(td => td.textContent)).toEqual(
      ['www.example.com', '1,608', '900', '400', '110', '180', '18', '2']);
    expect(document.querySelector('[data-gateway="news"]')).toBeNull();
  });
});
