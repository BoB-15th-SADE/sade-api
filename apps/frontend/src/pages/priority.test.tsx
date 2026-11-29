import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { http, HttpResponse } from 'msw/http';
import { expect, it, vi } from 'vitest';
import type { ApiPriority } from '../api/types';
import { API_DETAILS, toListItem } from '../mocks/data';
import { LEGACY_PRIORITY } from '../mocks/priority';
import { server } from '../test/setup';
import { Providers, pressTab, recordRequests, renderApp, testQueryClient } from '../test/render';
import { PriorityManagement, PrioritySummary } from './api-detail/priority';
import { ApiTable } from './flows/panel';
import { readInventoryParams } from './inventory/params';
import { exportQuery } from './inventory/export';
import { inventoryCsv } from '../mocks/inventoryCsv';
import { inventoryXlsx } from '../mocks/inventoryXlsx';

const RUN = 'run-20261106-0900';
const P2: ApiPriority = { ...structuredClone(LEGACY_PRIORITY), grade: 'P2', status: 'provisional', provisional: true,
  rule_version: 'api-priority-v1', evidence_version: 'priority-evidence-v1',
  matched_rules: ['P2_SENSITIVE_EXTERNAL'], signals: { S: true, E: true, H: null, U: null, M: null, O: null, D: null },
  reasons: [{ code: 'SENSITIVE_EXTERNAL', signals: ['S', 'E'], evidence_ids: ['source-1'] }], missing_inputs: ['O', 'H'],
  quality: { ...structuredClone(LEGACY_PRIORITY.quality), status: 'partial', sources: { code: 'partial', spec: 'unknown', log: 'not_available' } } };
const stored = { ...API_DETAILS[0]!, priority: P2 };
const listRequests = (urls: URL[]) => urls.filter(u => u.pathname === '/api/v1/apis');
const detail = () => within(screen.getByLabelText('Key Facts').querySelector<HTMLElement>('[data-fact="Management Priority"]')!);
const manage = (priority?: ApiPriority | null, runId: string | null = 'run') =>
  render(<Providers client={testQueryClient()}><MemoryRouter><PriorityManagement priority={priority} runId={runId} /></MemoryRouter></Providers>);

it('keeps priority/status multi-select queries and both export formats pinned to the same run and server sort', () => {
  const { query } = readInventoryParams(new URLSearchParams('priority_grade=P2,P3&priority_status=provisional,unassessed&service=orders&sort=-priority'));
  expect(query).toMatchObject({ priority_grade: ['P2', 'P3'], priority_status: ['provisional', 'unassessed'], sort: '-priority' });
  const { limit: _limit, ...filters } = query;
  expect(exportQuery('historical-run', query, 'ko', 540)).toMatchObject({ ...filters, run_id: 'historical-run', format: 'xlsx' });
  expect(readInventoryParams(new URLSearchParams('priority_grade=P9&priority_status=bad')).query).toMatchObject({ priority_grade: undefined, priority_status: undefined, sort: 'priority' });
});

it('sends server grade/state filters and displays whole-run grade counts', async () => {
  const requests = recordRequests();
  server.use(http.get('/api/v1/status', () => HttpResponse.json({
    run: { run_id: RUN, finished_at: '2026-11-15T00:00:00Z', priority_rule_version: 'api-priority-v1' },
    inputs: { code: { connected: true, updated_at: null }, spec: { connected: true, updated_at: null }, log: { connected: true, updated_at: null } }, results_stale: false,
    counts: { apis: 120, services: 1, sensitive_apis: 0, exposed_apis: 0, bypass_apis: 0, by_status: {},
      by_priority: { P1: 7, P2: 63, P3: 30, P4: 10, unassessed: 10 }, by_priority_status: { evaluated: 40, provisional: 70, unassessed: 10 } },
  })), http.get('/api/v1/apis', ({ request }) => {
    const q = new URL(request.url).searchParams, offset = Number(q.get('offset') ?? 0), limit = Number(q.get('limit') ?? 10);
    return HttpResponse.json({ items: Array.from({ length: Math.min(limit, 70 - offset) }, (_, i) => ({ ...toListItem(stored), api_key: 'key-' + (offset + i), api_ref: stored.api_ref + '-' + (offset + i), path_template: '/priority/' + (offset + i) })), total: 70, next_cursor: null });
  }));
  renderApp('/inventory?priority_grade=P2,P3&priority_status=provisional');
  await waitFor(() => expect(document.querySelector('tbody')).toHaveTextContent('/priority/0'));
  const counts = screen.getByLabelText('Run Priority Counts');
  expect(counts.querySelector('[data-priority-count=P1]')).toHaveTextContent('7');
  expect(counts.querySelector('[data-priority-count=unassessed]')).toHaveTextContent('10');
  const params = listRequests(requests()).at(-1)!.searchParams;
  expect([params.get('priority_grade'), params.get('priority_status'), params.get('sort'), params.get('run_id')]).toEqual(['P2,P3', 'provisional', 'priority', RUN]);
  expect(counts.querySelector('[data-priority-count=P1]')).toHaveTextContent('7');
});

it('adds an assessment state as one OR-list parameter without hiding unassessed results', async () => {
  const requests = recordRequests();
  renderApp('/inventory?priority_status=unassessed');
  await waitFor(() => expect(document.querySelectorAll('tbody tr:not([data-pad])')).toHaveLength(10));
  fireEvent.keyDown(within(screen.getByLabelText('Filters')).getByRole('button', { name: /^Priority Assessment:/ }), { key: 'Enter' });
  fireEvent.click(await screen.findByRole('menuitemcheckbox', { name: /^Evaluated/ }));
  fireEvent.keyDown(screen.getByRole('menu'), { key: 'Escape' });
  await waitFor(() => expect(listRequests(requests()).at(-1)!.searchParams.get('priority_status')).toBe('unassessed,evaluated'));
  expect(listRequests(requests()).at(-1)!.searchParams.getAll('priority_status')).toHaveLength(1);
  expect(listRequests(requests()).at(-1)!.searchParams.get('offset')).toBe('0');
  expect(document.querySelectorAll('tbody tr:not([data-pad])')).toHaveLength(10);
});

it('keeps the stored grade equal in the side panel and full detail, and opens the Management tab from it', async () => {
  const requests = recordRequests(), before = JSON.stringify(stored.priority);
  server.use(http.get('/api/v1/apis', () => HttpResponse.json({ items: [toListItem(stored)], total: 1, next_cursor: null })),
    http.get('/api/v1/apis/:ref', ({ params }) => params.ref === stored.api_ref ? HttpResponse.json(stored) : undefined));
  const view = renderApp('/inventory');
  const link = await screen.findByRole('link', { name: stored.path_template });
  fireEvent.click(link);
  await screen.findByLabelText('Key Facts');
  expect(detail().getByText('P2')).toBeInTheDocument();
  expect(detail().queryByText('Provisional')).toBeNull();
  fireEvent.click(detail().getByRole('button', { name: 'Why' }));
  expect(await screen.findByRole('heading', { level: 2, name: 'Decision' })).toBeInTheDocument();
  // The grade rules are folded; the decided grade's clauses show Met.
  expect(document.querySelector('li[data-grade="P2"]')).toHaveTextContent('Met');
  const full = screen.getByRole('link', { name: 'Full Screen' }).getAttribute('href')!;
  expect(full).toContain('run_id=' + RUN);
  view.unmount();
  renderApp(full);
  await screen.findByLabelText('Key Facts');
  expect(detail().getByText('P2')).toBeInTheDocument();
  expect(screen.getAllByRole('tab').map(t => t.textContent?.replace(/\d+$/, ''))).toEqual(['Summary', 'Fields', 'Priority Evidence']);
  pressTab(screen.getByRole('tab', { name: /^Fields/ }));
  pressTab(screen.getByRole('tab', { name: 'Summary' }));
  expect(requests().filter(u => u.pathname.endsWith('/' + stored.api_ref)).every(u => u.searchParams.get('run_id') === RUN)).toBe(true);
  expect(JSON.stringify(stored.priority)).toBe(before);
});

it('renders the same stored Flow API priority and links to its exact historical run', async () => {
  const requests = recordRequests();
  server.use(http.get('/api/v1/apis', () => HttpResponse.json({ items: [toListItem(stored)], next_cursor: null })));
  render(<Providers client={testQueryClient()}><MemoryRouter><ApiTable runId="historic-run" service={stored.service} total={1} onRelations={vi.fn()} /></MemoryRouter></Providers>);
  const list = await screen.findByRole('list', { name: 'API' });
  expect(within(list).getByText('P2')).toBeInTheDocument();
  expect(within(list).queryByText('Provisional')).toBeNull();
  expect(within(list).getByRole('link')).toHaveAttribute('href', expect.stringContaining('run_id=historic-run'));
  expect(listRequests(requests())[0]!.searchParams.get('run_id')).toBe('historic-run');
});

it.each([undefined, LEGACY_PRIORITY])('keeps missing/legacy assessment unassessed and asks for reanalysis', priority => {
  render(<Providers client={testQueryClient()}><PrioritySummary priority={priority} onDetails={vi.fn()} /></Providers>);
  expect(screen.getByText('This result has no priority assessment. Reanalysis is required.')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'View details' })).toBeNull();
  expect(screen.queryByText('P4')).toBeNull();
  cleanup();
  manage(priority);
  expect(screen.getByText('This result has no priority assessment. Reanalysis is required.')).toBeInTheDocument();
  expect(screen.queryByText('P4')).toBeNull();
});

it.each(['P1', 'P4'] as const)('decides stored %s on the ladder independently of reference calls', grade => {
  const p: ApiPriority = { ...structuredClone(P2), grade, status: 'evaluated', provisional: false,
    matched_rules: grade === 'P1' ? ['P1_EXTERNAL_HTTP_SENSITIVE'] : ['P4_EVALUATED_NEGATIVE'],
    signals: grade === 'P1' ? { ...P2.signals, O: true } : { S: false, E: false, H: false, U: false, M: false, O: false, D: false },
    reference: { calls: 0, first_found_at: null, last_called_at: null } };
  if (grade === 'P4') {
    p.quality.status = 'complete'; p.quality.sources = { code: 'complete', spec: 'complete', log: 'complete' };
    p.quality.code_spec_comparison = 'comparable'; p.missing_inputs = [];
  }
  const before = JSON.stringify(p);
  manage(p, 'stored-run');
  const rows = [...document.querySelectorAll('li[data-grade]')];
  expect(rows.map(r => r.textContent!.slice(0, 2))).toEqual(['P1', 'P2', 'P3', 'P4']);
  expect(rows[grade === 'P1' ? 0 : 3]).toHaveTextContent('Met');
  // Grades below the decided one are not judged, so they carry no Met, Not met or Not known tag.
  if (grade === 'P1') for (const r of rows.slice(1)) expect(r.textContent).not.toMatch(/Met|Not met|Not known/);
  expect(screen.queryByText('Provisional')).toBeNull();
  expect(JSON.stringify(p)).toBe(before);
});

it('keeps historical run selection through API tabs even when latest is a different run', async () => {
  const requests = recordRequests();
  const { priority: _priority, ...old } = stored;
  server.use(http.get('/api/v1/apis/:ref', ({ params }) => params.ref === stored.api_ref ? HttpResponse.json(old) : undefined));
  renderApp('/apis/' + stored.api_ref + '?run_id=historical-snapshot');
  await screen.findByLabelText('Key Facts');
  expect(detail().getByText('Unassessed')).toBeInTheDocument();
  expect(screen.queryByText('P4')).toBeNull();
  pressTab(screen.getByRole('tab', { name: 'Priority Evidence' }));
  expect(await screen.findByText('This result has no priority assessment. Reanalysis is required.')).toBeInTheDocument();
  pressTab(screen.getByRole('tab', { name: /^Fields/ }));
  pressTab(screen.getByRole('tab', { name: 'Summary' }));
  expect(requests().filter(u => u.pathname.endsWith('/' + stored.api_ref)).every(u => u.searchParams.get('run_id') === 'historical-snapshot')).toBe(true);
});

it('keeps long stored metadata bounded and never runs supplied HTML', () => {
  const hostile = '<img src=x onerror=alert(1)>', p = structuredClone(P2);
  p.evidence = Array.from({ length: 101 }, (_, i) => ({ id: 'e-' + String(i).padStart(3, '0'), signal: 'S', value: true, source: 'log', kind: 'observation',
    input_ref: 'source-' + i, pointer: i === 100 ? hostile : 'file.ts:' + i, api_key: stored.api_key, window: { from: null, to: null },
    point: null, request: { event_id: i === 100 ? hostile : 'event-' + i }, type_id: 'email', location: 'body', code: 'CLASSIFIED',
    credential_kind: 'not_credential', value_present: null, context_confirmed: null })) as unknown as ApiPriority['evidence'];
  manage(p);
  const item = document.querySelector('[data-item="S"]')!;
  expect(item).toHaveTextContent('Used in grade');
  expect(item.textContent!.length).toBeLessThan(3000);
  expect(document.querySelector('img[src=x]')).toBeNull();
});

it('keeps stored-data failures visible and never displays a fallback P4', async () => {
  server.use(http.get('/api/v1/apis/:ref', () => HttpResponse.json({ title: 'Stored data error', detail: 'stored_priority_invalid', status: 409 }, { status: 409 })));
  renderApp('/apis/' + stored.api_ref);
  expect(await screen.findByText('Stored assessment data is invalid. Reanalysis is required.')).toBeInTheDocument();
  expect(screen.queryByText('P4')).toBeNull();
});

it('adds priority columns to CSV/XLSX using stored codes only and escapes spreadsheet formulas', () => {
  const p = { ...P2, reasons: [{ code: '=UNTRUSTED', signals: [], evidence_ids: [] }, { code: '!FIRST', signals: [], evidence_ids: [] }] };
  const data = { ...stored, priority: p };
  const csv = inventoryCsv([data], 'en', 0);
  expect(csv).toContain('Priority,Priority Status,Priority Reasons,Priority Rule Version');
  expect(csv).toContain("P2,provisional,'=UNTRUSTED; !FIRST,api-priority-v1");
  const xml = new TextDecoder().decode(inventoryXlsx([data], 'en', 0));
  expect(xml).toContain('Priority Rule Version');
  expect(xml).toContain('=UNTRUSTED');
  expect(xml).toContain('=UNTRUSTED; !FIRST');
  expect(xml).not.toContain('<f>');
});
