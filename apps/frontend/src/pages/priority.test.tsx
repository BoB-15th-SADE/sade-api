import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { http, HttpResponse } from 'msw/http';
import { expect, it, vi } from 'vitest';
import type { ApiPriority } from '../api/types';
import { API_DETAILS, toListItem } from '../mocks/data';
import { LEGACY_PRIORITY } from '../mocks/priority';
import { ORDER_PRIORITY_V4, UNASSESSED_V4, mockPriorityV5 } from '../mocks/priority';
import { publishNewRun } from '../mocks/handlers';
import { server } from '../test/setup';
import { Providers, pressTab, recordRequests, renderApp, testQueryClient } from '../test/render';
import { PriorityManagement, PrioritySummary } from './api-detail/priority';
import { ApiTable } from './flows/panel';
import { readInventoryParams } from './inventory/params';
import { exportQuery } from './inventory/export';
import { inventoryCsv } from '../mocks/inventoryCsv';
import { inventoryXlsx } from '../mocks/inventoryXlsx';
import { formatDate } from '../components/values';
import { byGrade, priorityCells } from '../mocks/inventoryPriority';

it('reads the v4 matrix, floor, evidence and unknowns from the selected run', async () => {
  publishNewRun('v4');
  const api = API_DETAILS.find(a => a.api_key === 'order-service:POST:/api/orders')!;
  const run = 'run-20261106-1100';
  renderApp('/inventory?run_id=' + run + '&priority_grade=P3');
  const path = await screen.findByRole('link', { name: api.path_template });
  const row = path.closest('tr')!;
  expect(row.querySelector('[data-priority]')).toHaveTextContent(/^P3$/);
  fireEvent.click(path);
  await screen.findByLabelText('Key Facts');
  fireEvent.click(detail().getByRole('button', { name: 'Why' }));
  const panel = screen;
  expect(await panel.findByText('Medium impact × Unconfirmed → P3')).toBeInTheDocument();
  expect(panel.getByText('P3 floor (Asset maintenance)')).toBeInTheDocument();
  expect(panel.getByText('API-linked DB write', { selector: 'dt' })).toBeInTheDocument();
  expect(panel.getByText('External reachability')).toBeInTheDocument();
  expect(panel.getByText(/OrderService\.java:41/)).toBeInTheDocument();
  expect(panel.queryByText('Grade rules')).toBeNull();
});

it('shows P5 from the selected ladder run, with its stored reason and the scope of the checks', async () => {
  publishNewRun('v5');
  renderApp('/inventory?run_id=run-20261106-1100&priority_grade=P5');
  const link = await screen.findByRole('link', { name: '/api/products' });
  expect(link.closest('tr')!.querySelector('[data-priority]')).toHaveTextContent(/^P5$/);
  fireEvent.click(link);
  await screen.findByLabelText('Key Facts');
  fireEvent.click(detail().getByRole('button', { name: 'Why' }));
  expect(await screen.findByText('Checks in this assessment')).toBeInTheDocument();
  expect(screen.getByText('Applicable checks completed without a higher-grade reason')).toBeInTheDocument();
  expect(screen.getAllByText('Outside assessment scope')).toHaveLength(2);
  expect(screen.queryByText('Impact × reachability')).toBeNull();
  const order = API_DETAILS.find(a => a.path_template === '/api/products')!;
  const rows = [{ ...order, priority: mockPriorityV5(order.api_key) }];
  expect(inventoryCsv(rows, 'en', 0)).toContain('P5,evaluated,P5_CHECKS_COMPLETE,api-priority-v5');
  expect(new TextDecoder().decode(inventoryXlsx(rows, 'en', 0))).toContain('Applicable checks completed');
});

it('renders the stored P4 follow-up and a missing P1 observation count without substituting zero', () => {
  const p = structuredClone(mockPriorityV5('order-service:POST:/api/orders'));
  if (!p.assessment || !('checks' in p.assessment)) throw new Error('Missing ladder fixture');
  p.grade = 'P4';
  p.matched_rules = p.assessment.applied_rules = ['P4_CHECK_REACHABILITY'];
  manage(p);
  expect(screen.getByText('Follow-up checks')).toBeInTheDocument();
  expect(screen.getByText('Check external reachability')).toBeInTheDocument();
  cleanup();
  p.grade = 'P1';
  p.matched_rules = p.assessment.applied_rules = ['P1_URL_LONG_CREDENTIAL'];
  p.assessment.sort.o_event_count = null;
  manage(p);
  expect(screen.getByText('Distinct delivery events').nextElementSibling).toHaveTextContent('Unconfirmed');
});

it('shows the decisive v4 rule in the summary and localizes saved workbook facts', () => {
  const p = structuredClone(ORDER_PRIORITY_V4);
  p.grade = 'P1';
  p.matched_rules = ['V4_MATRIX', 'P1_URL_LONG_CREDENTIAL'];
  p.assessment!.unknowns = ['db_write_unconfirmed'];
  const row = { ...API_DETAILS[0]!, priority: p };
  render(<Providers client={testQueryClient()} lang="ko"><PrioritySummary priority={p} onDetails={vi.fn()} /></Providers>);
  expect(screen.getByText('URL, 장기 자격증명')).toBeInTheDocument();
  expect(screen.queryByText(/→ P3/)).toBeNull();
  const cells = priorityCells(row, 'ko');
  expect(cells[3]).toBe('URL, 장기 자격증명, 중간 × 미확인 → P3');
  expect(cells[5]).toBe('API에 연결된 DB 쓰기');
});

it('renders observation times in local time and keeps an unfamiliar stored rule readable', () => {
  const p = structuredClone(mockPriorityV5('order-service:POST:/api/orders'));
  if (!p.assessment || !('checks' in p.assessment)) throw new Error('Missing ladder fixture');
  p.grade = 'P1';
  p.matched_rules = p.assessment.applied_rules = ['P1_NEW_RULE' as (typeof p.assessment.applied_rules)[number]];
  const seen = '2026-01-02T01:45:00Z', from = '2026-01-01T00:00:00Z', to = '2026-01-03T00:00:00Z';
  p.assessment.sort.o_last_seen_at = seen;
  p.quality.log_window = { from, to };
  render(<Providers client={testQueryClient()} lang="ko"><PriorityManagement priority={p} runId="run" /></Providers>);
  expect(screen.getByText('P1_NEW_RULE')).toBeVisible();
  for (const instant of [seen, from, to]) {
    const el = document.querySelector(`time[datetime="${instant}"]`);
    expect(el).toHaveTextContent(formatDate(instant));
  }
});

it('keeps missing v4 grades separate from P4 in screen and exports', () => {
  const a = { ...API_DETAILS[0]!, priority: UNASSESSED_V4 };
  const b = { ...API_DETAILS[1]!, priority: ORDER_PRIORITY_V4 };
  manage(UNASSESSED_V4);
  expect(screen.getByLabelText('Unassessed')).toHaveTextContent(/^—$/);
  expect(screen.queryByText('P4')).toBeNull();
  expect(inventoryCsv([a], 'en', 0)).toContain('—,unassessed');
  const workbook = new TextDecoder().decode(inventoryXlsx([a, b], 'en', 0));
  expect(workbook).toContain('Medium impact × Unconfirmed → P3');
  expect(workbook).toContain('Not assigned in v4 runs');
  expect(workbook).not.toContain('the grade is final');
});

it('explains the stored direction of an authentication conflict and separates a declared response from an observation', () => {
  const priority = structuredClone(ORDER_PRIORITY_V4);
  const assessment = priority.assessment!;
  priority.matched_rules = assessment.applied_rules = ['V4_MATRIX', 'P3_AUTH_CONFLICT'];
  assessment.auth_conflict_direction = 'code_stricter';
  assessment.code_anonymous = false;
  assessment.spec_anonymous = true;
  assessment.sensitive_response = ['declared'];
  render(<Providers client={testQueryClient()} lang="ko"><PriorityManagement priority={priority} runId="v4" /></Providers>);
  expect(screen.getByText('코드의 인증 요구가 명세보다 엄격함')).toBeInTheDocument();
  expect(screen.getByText('익명 허용')).toBeInTheDocument();
  expect(screen.getByText('익명 접근 제한')).toBeInTheDocument();
  expect(screen.getByText('계약에 선언됨')).toBeInTheDocument();
  expect(screen.queryByText('전달 관측')).toBeNull();
  expect(screen.getByText('외부 도달성')).toBeInTheDocument();
});

it('uses the stored intra-grade order for the workbook, including unknown measurements and stable ties', () => {
  const makeRow = (id: string, changes: Partial<NonNullable<ApiPriority['assessment']>['sort']>) => {
    const p = structuredClone(ORDER_PRIORITY_V4);
    Object.assign(p.assessment!.sort, changes);
    return { ...API_DETAILS[0]!, api_key: id, priority: p };
  };
  const unknown = makeRow('unknown', { calls: null, db_write: null }), measured = makeRow('zero', { calls: 0 });
  const x = makeRow('a', { calls: 3 }), y = makeRow('b', { calls: 3 });
  expect(byGrade([unknown, y, measured, x]).map(a => a.api_key)).toEqual(['a', 'b', 'zero', 'unknown']);
});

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
  const params = listRequests(requests()).at(-1)!.searchParams;
  expect([params.get('priority_grade'), params.get('priority_status'), params.get('sort'), params.get('run_id')]).toEqual(['P2,P3', 'provisional', 'priority', RUN]);
  // The whole-run grade counts are in the Management Priority filter (the count row shows states since 12-06).
  fireEvent.keyDown(within(screen.getByLabelText('Filters')).getByRole('button', { name: /^Management Priority/ }), { key: 'Enter' });
  expect(await screen.findByRole('menuitemcheckbox', { name: /^P1/ })).toHaveTextContent('7');
  expect(screen.getByRole('menuitemcheckbox', { name: /^P2/ })).toHaveTextContent('63');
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
  expect(detail().getByLabelText('Unassessed')).toHaveTextContent('—');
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
