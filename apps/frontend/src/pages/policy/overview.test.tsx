// Asset snapshot Overview replaces the retired compliance/trend/date-filter screen.
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { expect, it } from 'vitest';
import type { AssetOverview, ApiListItem } from '../../api/types';
import { EMPTY_ANALYSIS_COUNTS } from '../../api/analysis';
import { API_DETAILS, toListItem } from '../../mocks/data';
import { server } from '../../test/setup';
import { publishNewRun } from '../../mocks/handlers';
import { hintOf, recordRequests, renderApp } from '../../test/render';

const RUN = 'run-20261106-0900';
function snapshot(run = RUN): AssetOverview {
  return { assessment_score: { score: null, evaluated: 0, satisfied: 0, excluded: 0, status: 'not_assessed' }, metric_history: [], state: 'ready', run: { run_id: run, finished_at: '2026-01-10T09:00:00Z', input_scope: null, priority_rule_version: 'api-priority-v1' },
    counts: { apis: 12, services: 3, sensitive_apis: 4, exposed_apis: 8, bypass_apis: 0,
      by_status: { documented: 5, not_in_spec: 2, shadow: 1, unknown: 4 },
      by_analysis: { pending: 1, running: 1, completed: 2, partial: 2, failed: 1, unknown: 4, not_analyzed: 1 },
      by_priority: { P1: 1, P2: 3, P3: 4, P4: 1, unassessed: 3 },
      by_priority_status: { evaluated: 4, provisional: 5, unassessed: 3 }, hidden: { gateway_probe: 0, external_target: 0 } },
    source_counts: { code: 9, spec: 8, log: 10, unknown: 1 },
    exposure_counts: { public: 2, partner: 3, internal: 6, unknown: 1 },
    access_scope_counts: { public: 1, partner: 2, internal: 3, unknown: 6 },
    log_window: { start: '2026-01-10T08:00:00Z', end: '2026-01-10T09:00:00Z' } };
}
function topApis(): ApiListItem[] {
  return API_DETAILS.slice(0, 5).map((api, i) => {
    const priority = structuredClone(api.priority);
    priority.grade = i === 0 ? 'P1' : i < 4 ? 'P2' : 'P3';
    priority.status = i === 0 ? 'evaluated' : 'provisional'; priority.provisional = i !== 0;
    priority.rule_version = 'api-priority-v1'; priority.evidence_version = 'priority-evidence-v1';
    priority.signals = { S: i < 4 ? true : null, E: true, O: i === 0 ? true : null, H: null, U: null, M: null, D: null };
    priority.matched_rules = i === 0 ? ['P1_EXTERNAL_HTTP_SENSITIVE'] : i < 4 ? ['P2_SENSITIVE_EXTERNAL'] : ['P3_EXTERNAL'];
    priority.missing_inputs = ['H', 'U', 'M', 'D'];
    priority.reasons = [{ code: priority.matched_rules[0]!, signals: i === 0 ? ['O'] : i < 4 ? ['S', 'E'] : ['E'], evidence_ids: [] }];
    priority.quality = { ...priority.quality, status: 'partial', sources: { code: 'unknown', spec: 'unknown', log: 'partial' } };
    return { ...toListItem(api), priority };
  });
}
function answer(body = snapshot()) {
  server.use(http.get('/api/v1/overview/assets', () => HttpResponse.json(body)),
    http.get('/api/v1/apis', () => HttpResponse.json({ items: topApis(), total: body.counts.apis, next_cursor: null })));
}
const ready = () => screen.findByRole('link', { name: 'API Assets: 12' });
const assetsRequests = (urls: URL[]) => urls.filter(u => u.pathname === '/api/v1/overview/assets');
const noLegacyRequests = (urls: URL[]) => expect(urls.some(u => /overview\/(policy-summary|top-apis|traffic-by-scope)|\/policies|\/findings|\/assessments/.test(u.pathname))).toBe(false);

it('shows stored asset counts and priority with no compliance claim or global filters', async () => {
  answer(); const requests = recordRequests(); renderApp('/overview'); await ready();
  for (const name of ['Priority P1 + P2: 4', 'External Access APIs: 3', 'Sensitive APIs: 4']) expect(screen.getByRole('link', { name })).toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'External Access APIs: 3' }))
    .toHaveAttribute('href', expect.stringContaining('access_scope=public,partner'));
  expect(within(screen.getByRole('list', { name: 'Access Scope' })).getByRole('link', { name: 'Partner: 2' }))
    .toHaveAttribute('href', expect.stringContaining('access_scope=partner'));
  expect(screen.queryByText('Services: 3')).toBeNull();
  expect(screen.getByRole('list', { name: 'Priority Distribution' }).children).toHaveLength(5);
  expect(within(screen.getByRole('list', { name: 'Priority Distribution' })).getByRole('listitem', { name: 'P1: 1' })).toBeInTheDocument();
  expect(screen.queryByRole('img', { name: /Compliance score/i })).toBeNull();
  for (const name of ['Date range', 'Severity', 'Framework']) expect(screen.queryByRole('combobox', { name })).toBeNull();
  expect(document.querySelector('main')).not.toHaveTextContent(/Compliance Score|Non-Compliant APIs|Detected VS Closed|Traffic by Access Scope/);
  noLegacyRequests(requests());
});

it('plots confirmed Public and Partner history on the external access card', async () => {
  const current = { run_id: RUN, finished_at: '2026-01-10T09:00:00Z', apis: 12, priority_p1_p2: 4,
    external_apis: 8, external_access_apis: 3, sensitive_apis: 4 };
  answer({ ...snapshot(), metric_history: [
    { ...current, run_id: 'prior-run', finished_at: '2026-01-09T09:00:00Z', external_access_apis: 0 }, current,
  ] });
  renderApp('/overview'); await ready();
  const chart = screen.getByRole('img', { name: 'External Access APIs: Completed analysis history' });
  expect(Array.from(chart.querySelectorAll('circle'), p => p.getAttribute('aria-label')?.split(': ').at(-1)))
    .toEqual(['0', '3']);
});

it('shows estimated outside access apart from the confirmed count, and only when it is more', async () => {
  answer({ ...snapshot(), access_scope_counts: { public: 0, partner: 0, internal: 0, unknown: 12 }, exposure_counts: { public: 4, partner: 1, internal: 0, unknown: 7 } });
  renderApp('/overview'); await ready();
  expect(screen.getByRole('link', { name: 'External Access APIs: 0' })).toBeVisible();
  expect(screen.getByRole('link', { name: '5 estimated, not confirmed' })).toHaveAttribute('href', expect.stringContaining('exposure=public,partner'));
});

it('hides the estimate when confirmed access already covers it', async () => {
  answer({ ...snapshot(), exposure_counts: { public: 1, partner: 1, internal: 9, unknown: 1 } });
  renderApp('/overview'); await ready();
  expect(screen.queryByRole('link', { name: /estimated, not confirmed/ })).toBeNull();
});

it('treats all APIs from older summaries as unknown', async () => {
  const { access_scope_counts: _missing, ...legacy } = snapshot();
  server.use(http.get('/api/v1/overview/assets', () => HttpResponse.json(legacy)));
  renderApp('/overview'); await ready();
  expect(screen.getByRole('link', { name: 'External Access APIs: 0' })).toBeVisible();
  expect(within(screen.getByRole('list', { name: 'Access Scope' })).getByRole('link', { name: 'Unknown: 12' }))
    .toHaveAttribute('href', expect.stringContaining('access_scope=unknown'));
});

it('removes secondary source/status cards, log footer and Overview navigation to assessments or flows', async () => {
  answer(); renderApp('/overview'); await ready();
  const main = document.querySelector('main')!;
  expect(within(main).queryByRole('heading', { name: 'API Sources' })).toBeNull();
  expect(within(main).queryByRole('heading', { name: 'Code/Spec Analysis Status' })).toBeNull();
  expect(main).not.toHaveTextContent('Stored Log Analysis Window');
  expect(main.querySelector('a[href^="/assessments"], a[href^="/flows"]')).toBeNull();
  expect(within(main).getByRole('heading', { name: 'Assessments Score' })).toBeVisible();
  expect(screen.getByRole('button', { name: 'SADE AI' })).toBeVisible();
});

it('shows the selected analysis completion time rather than raw run IDs or page refresh time', async () => {
  answer(snapshot('historic-run')); renderApp('/overview?run_id=historic-run'); await ready();
  const main = document.querySelector('main')!;
  const header = within(main).getByRole('heading', { name: 'Overview' }).closest('header')!.parentElement!;
  expect(header).toHaveTextContent('Analysis completed at:');
  expect(header).not.toHaveTextContent('historic-run');
  expect(header.querySelector('time')).toHaveAttribute('datetime', '2026-01-10T09:00:00Z');
  expect(await hintOf(within(header).getByText(/Analysis completed at:/))).toContain('not a live collection or page refresh time');
});

it('hides provisional metadata and preserves unassessed and stored grades', async () => {
  answer(); renderApp('/overview'); await ready();
  expect(document.querySelector('main')).not.toHaveTextContent('Provisional');
  expect(within(screen.getByRole('list', { name: 'Priority Distribution' })).getByRole('link', { name: 'Unassessed: 3' })).toHaveAttribute('href', expect.stringContaining('priority_status=unassessed'));
  expect(screen.getByRole('link', { name: 'Priority P1 + P2: 4' })).toHaveAttribute('href', expect.stringContaining('priority_grade=P1,P2'));
});

it('requests Top5 from the same run using server priority order and pins API/Inventory links', async () => {
  answer(); const requests = recordRequests(); renderApp('/overview'); await ready();
  const table = await screen.findByRole('table', { name: 'Priority APIs' });
  expect(within(table).getAllByRole('row')).toHaveLength(6);
  const asked = requests().find(u => u.pathname === '/api/v1/apis')!.searchParams;
  expect([asked.get('run_id'), asked.get('sort'), asked.get('limit'), asked.get('priority_status')]).toEqual([RUN, 'priority', '5', 'evaluated,provisional']);
  for (const link of within(table).getAllByRole('link')) expect(link).toHaveAttribute('href', expect.stringContaining('run_id=' + RUN));
  expect(within(table).getByText('P1')).toBeInTheDocument();
  expect(within(table).getByText('External HTTP, Sensitive')).toBeVisible();
  expect(within(table).getAllByText('External access, Sensitive')).toHaveLength(3);
  for (const service of within(table).getAllByRole('link').filter(a => a.getAttribute('href')!.startsWith('/inventory'))) {
    expect(new URL(service.getAttribute('href')!, window.location.origin).searchParams.get('service')).toBe(service.textContent);
  }
  expect(screen.getByRole('link', { name: 'View Inventory' })).toHaveAttribute('href', expect.stringContaining('run_id=' + RUN));
});

it('shows no made-up score or trend before real assessments and history exist', async () => {
  answer(); renderApp('/overview'); await ready();
  const main = document.querySelector('main')!;
  const score = within(main).getByRole('heading', { name: 'Assessments Score' }).closest('section')!;
  expect(within(score).getByText('Not assessed yet')).toBeVisible();
  expect(score).not.toHaveTextContent(/\d+%|items satisfied/);
  // With fewer than two completed analyses no trend is drawn and nothing stands in for it.
  expect(within(main).queryByText('Trend appears after two completed analyses.')).toBeNull();
  expect(within(main).queryByRole('img', { name: /history|preview/i })).toBeNull();
});

it('says no API is graded yet instead of listing unassessed APIs in Top5', async () => {
  answer(); server.use(http.get('/api/v1/apis', () => HttpResponse.json({ items: [], total: 0, next_cursor: null })));
  renderApp('/overview'); await ready();
  expect(await screen.findByText('No Graded APIs')).toBeVisible();
  expect(screen.queryByText('No APIs in This Run')).toBeNull();
});

it('reads an explicit historical run and its completion time without latest/date fallback', async () => {
  answer(snapshot('historic-run')); const requests = recordRequests(); renderApp('/overview?run_id=historic-run&from=2026-11-01&to=2026-11-15'); await ready();
  await screen.findByRole('table', { name: 'Priority APIs' });
  expect(document.querySelector('main')).not.toHaveTextContent('historic-run');
  expect(document.querySelector('main time[datetime="2026-01-10T09:00:00Z"]')).toBeInTheDocument();
  for (const url of requests().filter(u => u.pathname === '/api/v1/apis' || u.pathname === '/api/v1/overview/assets')) {
    expect(url.searchParams.get('run_id')).toBe('historic-run');
    expect(url.searchParams.has('from') || url.searchParams.has('to')).toBe(false);
  }
});

it('does not substitute latest when the requested historical run is missing', async () => {
  server.use(http.get('/api/v1/overview/assets', () => HttpResponse.json({ title: 'Run not found', status: 404 }, { status: 404 })));
  const requests = recordRequests(); renderApp('/overview?run_id=missing');
  expect(await screen.findByRole('alert')).toHaveTextContent('404');
  expect(screen.queryByLabelText('Asset Snapshot Counts')).toBeNull();
  expect(assetsRequests(requests()).every(u => u.searchParams.get('run_id') === 'missing')).toBe(true);
  expect(requests().some(u => u.pathname === '/api/v1/apis')).toBe(false);
});

it('rejects an explicitly empty run before requesting latest assets or Top5', async () => {
  const requests = recordRequests(); renderApp('/overview?run_id=');
  expect(await screen.findByRole('alert')).toHaveTextContent('422');
  expect(screen.queryByLabelText('Asset Snapshot Counts')).toBeNull();
  expect(requests().some(u => u.pathname === '/api/v1/overview/assets' || u.pathname === '/api/v1/apis')).toBe(false);
});

it('keeps an explicitly selected snapshot when a newer latest run becomes available', async () => {
  answer(snapshot('historic-run')); const requests = recordRequests(), view = renderApp('/overview?run_id=historic-run'); await ready();
  fireEvent.click(within(screen.getByRole('navigation', { name: 'Main navigation' })).getByRole('button', { name: 'APIs' }));
  await waitFor(() => expect(screen.getByRole('link', { name: /^Inventory/ })).toHaveTextContent('22'));
  publishNewRun();
  await view.client.invalidateQueries({ queryKey: ['status', 'latest'] });
  await screen.findByText('New results are available.');
  expect(screen.getByRole('link', { name: 'API Assets: 12' })).toBeInTheDocument();
  expect(assetsRequests(requests()).every(u => u.searchParams.get('run_id') === 'historic-run')).toBe(true);
});

it('rejects a response for the wrong run instead of silently mixing assets', async () => {
  answer(snapshot('different-run')); renderApp('/overview?run_id=historic-run');
  expect(await screen.findByRole('alert')).toHaveTextContent('Could not load');
  expect(screen.queryByRole('link', { name: 'API Assets: 12' })).toBeNull();
});

it('shows a normal setup state with no completed run and never asks for Top5', async () => {
  const data = snapshot(); data.state = 'no_completed_run'; data.run = null;
  data.counts = { apis: 0, services: 0, sensitive_apis: 0, exposed_apis: 0, bypass_apis: 0,
    by_status: { documented: 0, not_in_spec: 0, shadow: 0, unknown: 0 }, by_analysis: { ...EMPTY_ANALYSIS_COUNTS },
    by_priority: { P1: 0, P2: 0, P3: 0, P4: 0, unassessed: 0 }, by_priority_status: { evaluated: 0, provisional: 0, unassessed: 0 }, hidden: { gateway_probe: 0, external_target: 0 } };
  data.source_counts = { code: 0, spec: 0, log: 0, unknown: 0 }; data.log_window = null;
  data.exposure_counts = data.access_scope_counts = { public: 0, partner: 0, internal: 0, unknown: 0 };
  server.use(http.get('/api/v1/status', () => HttpResponse.json({ run: null, inputs: {}, results_stale: false, counts: data.counts })));
  answer(data); const requests = recordRequests(); renderApp('/overview');
  const setup = (await screen.findByText('No Completed Analysis')).closest('section')!;
  expect(within(setup).getByRole('link', { name: 'Connect data' })).toHaveAttribute('href', '/logs');
  expect(screen.queryByLabelText('Asset Snapshot Counts')).toBeNull();
  expect(requests().some(u => u.pathname === '/api/v1/apis')).toBe(false);
});

it('keeps a completed zero-API run distinct from no completed analysis', async () => {
  const data = snapshot();
  data.counts = { apis: 0, services: 0, sensitive_apis: 0, exposed_apis: 0, bypass_apis: 0,
    by_status: { documented: 0, not_in_spec: 0, shadow: 0, unknown: 0 }, by_analysis: { ...EMPTY_ANALYSIS_COUNTS },
    by_priority: { P1: 0, P2: 0, P3: 0, P4: 0, unassessed: 0 }, by_priority_status: { evaluated: 0, provisional: 0, unassessed: 0 }, hidden: { gateway_probe: 0, external_target: 0 } };
  data.source_counts = { code: 0, spec: 0, log: 0, unknown: 0 }; data.exposure_counts = data.access_scope_counts = { public: 0, partner: 0, internal: 0, unknown: 0 }; data.log_window = null; answer(data);
  server.use(http.get('/api/v1/apis', () => HttpResponse.json({ items: [], total: 0, next_cursor: null })));
  renderApp('/overview'); await screen.findByRole('link', { name: 'API Assets: 0' });
  expect(screen.queryByText('No Completed Analysis')).toBeNull();
  expect(await screen.findByText('No APIs in This Run')).toBeInTheDocument();
  expect(screen.queryByText(/No log window recorded for this run./)).toBeNull();
});

it('separates loading from empty and makes failed asset requests retryable', async () => {
  let fail = true;
  server.use(http.get('/api/v1/overview/assets', () => fail ? HttpResponse.json({ title: 'Storage error', status: 500 }, { status: 500 }) : HttpResponse.json(snapshot())));
  renderApp('/overview');
  expect(screen.queryByText('No Completed Analysis')).toBeNull();
  expect(await screen.findByRole('alert')).toHaveTextContent('500');
  fail = false; fireEvent.click(screen.getByRole('button', { name: 'Try Again' })); await ready();
});

it('keeps asset cards after a Top5 failure and shows its error separately', async () => {
  answer(); server.use(http.get('/api/v1/apis', () => HttpResponse.json({ title: 'List error', status: 500 }, { status: 500 })));
  renderApp('/overview'); await ready();
  expect(await screen.findByRole('alert')).toHaveTextContent('priority APIs');
  expect(screen.getByRole('list', { name: 'Priority Distribution' })).toBeInTheDocument();
});

it('keeps unknown sources and legacy analysis unknown without inventing a safe percentage', async () => {
  const data = snapshot(); data.counts.by_analysis = { ...EMPTY_ANALYSIS_COUNTS, unknown: 12 };
  data.source_counts = { code: 0, spec: 0, log: 0, unknown: 12 }; answer(data);
  renderApp('/overview'); await ready();
  expect(screen.queryByRole('heading', { name: 'API Sources' })).toBeNull();
  expect(screen.queryByRole('heading', { name: 'Code/Spec Analysis Status' })).toBeNull();
  expect(screen.queryByText(/100%|Compliant APIs/)).toBeNull();
});

it('localizes snapshot scope and labels in Korean', async () => {
  answer(); renderApp('/overview', { lang: 'ko' });
  expect(await screen.findByRole('link', { name: 'API 자산: 12' })).toBeInTheDocument();
  expect(screen.getByText(/최근 분석 완료:/)).toBeVisible();
  expect(screen.queryByText('미리보기')).toBeNull();
  expect(screen.getByRole('list', { name: '접근 범위' })).toBeInTheDocument();
  expect(await screen.findByRole('list', { name: '민감정보 유형' })).toBeVisible();
});
