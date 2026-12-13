// Fake /api/v1 that follows api.md: run_id, filters, sort, cursor paging and problem+json errors.
import { delay } from 'msw';
import { http, HttpResponse } from 'msw/http';
import { decodeApiRef, encodeApiRef } from '../api/client';
import {
  ACCESS_SCOPES,
  API_STATUSES, API_STATES, MATRIX_PRIORITY_VERSION, LADDER_PRIORITY_VERSION,
  AUTH_SUMMARIES,
  EXTERNALS,
  EXPOSURES,
  SORT_KEYS,
  SOURCES,
  SOURCE_FILTERS,
  PRIORITY_GRADES, PRIORITY_STATUSES,
  type SortKey,
  type FlowEdge,
  type FlowExplore,
  type DataFlows,
  type FlowGraph,
  type FlowNode,
  type SourceName,
  type TraceItem,
  type ApiDetail,
  type Job,
  type Page,
  type Problem,
  type StatusResponse,
  type AssetOverview,
  type Assessments,
  type FrameworkChecks,
  type ClientIpItem,
} from '../api/types';
import { API_DETAILS, HIDDEN_DETAILS, SERVICE_ITEMS, ago, toListItem } from './data';
import { HIDDEN_KINDS, ROW_KINDS } from '../api/types';
import { inventoryCsv } from './inventoryCsv';
import { comparePriorityTies } from './inventoryPriority';
import { mockPriorityV4, mockPriorityV5 } from './priority';
import { inventoryXlsx, XLSX_TYPE } from './inventoryXlsx';
import { DATA_FLOWS, FLOW_DATASETS, type FlowDatasetName } from './flow';
import { analysisState, ANALYSIS_STATES, EMPTY_ANALYSIS_COUNTS } from '../api/analysis';
import { logHandlers, resetLogMocks } from './logs';
import { overviewHandlers, resetOverviewMocks } from './overview';
import { policyHandlers, resetPolicyMocks, settingsHandlers } from './policy';
import { scopeHandlers } from './scope';
import { mockClientIpPage } from './client-ips';
import { aiHandlers, resetAIMocks } from './ai';
import { notificationHandlers, resetNotificationMocks } from './notifications';
import { codeSourceHandlers, resetCodeSourceMocks } from './code-sources';
import frameworkChecks from './backend/framework-checks.json';
import apiImpact from './backend/api-impact.json';

// Same rule as services/framework_checks.score: good out of good and vulnerable checks.
function mockCheckScore() {
  const s = frameworkChecks.summary, evaluated = s.pass + s.fail;
  return { score: evaluated ? s.pass / evaluated * 100 : null, evaluated, satisfied: s.pass,
    excluded: s.unknown + s.manual + s.not_applicable + 0, status: evaluated ? 'ready' as const : 'not_assessed' as const };
}

const BASE = '/api/v1';
// Pages are cut at 8 rows so "Load more" shows up with ~20 fake APIs. Real limit default is 50.
const MOCK_PAGE_MAX = 8;
const LATENCY_MS = 150;

interface MockState {
  clientIps: Map<string, ClientIpItem[]>;
  owners: Map<string, ApiDetail['owner_assignment']>;
  runs: { run_id: string; finished_at: string; input_scope?: string | null; priority_rule_version?: string | null }[];
  stale: boolean;
  // Why the newest analysis failed (GET /status analysis_failure); null when it did not.
  failure: StatusResponse['analysis_failure'];
  analysisRequestedAt: number | null;
  jobPolls: Map<string, { polls: number; created: string; started?: string; finished?: string }>;
  // Flow data a test can swap (a big graph, an empty trace list like today's backend).
  flow: Omit<FlowGraph, 'truncated'>;
  flowTruncated: boolean;
  traces: TraceItem[];
}

// Which fake Flow data the API answers with (?flow=<name> in the browser).
let flowDataset: FlowDatasetName = 'sample';

export const mockState: MockState = createState();

function createState(): MockState {
  const flow = FLOW_DATASETS[flowDataset]();
  return {
    clientIps: new Map(),
    owners: new Map(API_DETAILS.map(api => [api.api_key, { ...api.owner_assignment, owners: [...api.owner_assignment.owners] }])),
    runs: [{ run_id: 'run-20261106-0900', finished_at: ago(5) }],
    stale: false,
    failure: null,
    analysisRequestedAt: null,
    jobPolls: new Map(),
    flow: flow.graph,
    flowTruncated: false,
    traces: flow.traces,
  };
}

export function resetMockState() {
  flowDataset = 'sample';
  Object.assign(mockState, createState());
  resetLogMocks();
  resetPolicyMocks();
  resetOverviewMocks();
  resetAIMocks();
  resetNotificationMocks();
  resetCodeSourceMocks();
}

export function chooseFlowDataset(name: FlowDatasetName) {
  flowDataset = name;
  const flow = FLOW_DATASETS[name]();
  Object.assign(mockState, { flow: flow.graph, traces: flow.traces });
}

// Makes a newer run the latest one, as if mapping had just finished.
export function publishNewRun(version: 'v4' | 'v5' = 'v5') {
  const n = mockState.runs.length + 1;
  mockState.runs.push({ run_id: `run-20261106-${String(900 + n * 100).padStart(4, '0')}`, finished_at: new Date().toISOString(), priority_rule_version: 'api-priority-' + version });
  mockState.stale = false;
  mockState.failure = null;
  mockState.analysisRequestedAt = null;
}

export function markStale(stale = true) {
  mockState.stale = stale;
}

// The newest analysis failed after the shown run: the inputs are newer, and /status says why.
export function markAnalysisFailed(failure: NonNullable<StatusResponse['analysis_failure']>) {
  mockState.stale = true;
  mockState.failure = failure;
  mockState.analysisRequestedAt = null;
}

const latestRun = () => mockState.runs.at(-1)!;

function priorityInRun(api: ApiDetail, run: MockState['runs'][number]) {
  if (run.priority_rule_version === LADDER_PRIORITY_VERSION) return { ...api, priority: mockPriorityV5(api.api_key) };
  return run.priority_rule_version === MATRIX_PRIORITY_VERSION ? { ...api, priority: mockPriorityV4(api.api_key) } : api;
}

function problem(status: number, title: string, detail: string, extra: Partial<Problem> = {}) {
  return HttpResponse.json<Problem>(
    { type: 'about:blank', title, status, detail, instance: undefined, ...extra },
    { status, headers: { 'Content-Type': 'application/problem+json' } },
  );
}

// Resolves run_id like the backend: missing = latest, unknown = 404.
function resolveRun(url: URL) {
  const asked = url.searchParams.get('run_id');
  if (!asked) return { run: latestRun() };
  const run = mockState.runs.find(r => r.run_id === asked);
  return run ? { run } : { error: problem(404, 'Run not found', `No completed run ${asked}`) };
}

const runHeaders = (runId: string) => ({ 'SADE-Run-Id': runId });

const facet = (values: (string | null)[]) => {
  const counts = new Map<string, number>();
  for (const v of values) if (v !== null) counts.set(v, (counts.get(v) ?? 0) + 1);
  return [...counts].map(([value, count]) => ({ value, count })).sort((x, y) => y.count - x.count || (x.value < y.value ? -1 : 1));
};
const list = (url: URL, key: string) => url.searchParams.get(key)?.split(',').filter(Boolean) ?? [];
// The latest log call among some APIs; null when none was called.
const latestSeen = (apis: { usage: { last_seen: string | null } }[]) =>
  apis.map(a => a.usage.last_seen).filter((s): s is string => !!s).sort((x, y) => Date.parse(y) - Date.parse(x))[0] ?? null;

function parseLimit(url: URL): number | Response {
  const raw = url.searchParams.get('limit');
  if (raw === null) return 50;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 500) {
    return problem(422, 'Validation error', 'limit must be 1 to 500', { errors: [{ loc: ['query', 'limit'], msg: 'between 1 and 500' }] });
  }
  return n;
}

// The cursor carries the run, the query (filters + sort) and the offset, so it cannot be reused with other conditions.
interface Cursor {
  run: string;
  query: string;
  offset: number;
}
const encodeCursor = (c: Cursor) => btoa(JSON.stringify(c));
function decodeCursor(raw: string): Cursor | null {
  try {
    const c = JSON.parse(atob(raw)) as Cursor;
    return typeof c.offset === 'number' ? c : null;
  } catch {
    return null;
  }
}

// withTotal: /apis also says how many rows match and takes ?offset= for page numbers (not with a cursor).
function paginate<T>(url: URL, runId: string, rows: T[], withTotal = false): Response {
  const limit = parseLimit(url);
  if (limit instanceof Response) return limit;
  const params = new URLSearchParams(url.searchParams);
  for (const k of ['cursor', 'run_id', 'limit', 'offset']) params.delete(k);
  params.sort();
  const query = params.toString();
  let offset = 0;
  const raw = url.searchParams.get('cursor');
  if (withTotal && url.searchParams.has('offset')) {
    offset = Number(url.searchParams.get('offset'));
    if (!Number.isInteger(offset) || offset < 0) return problem(422, 'Invalid offset', 'offset must be 0 or more');
    if (offset && raw) return problem(422, 'Invalid offset', 'use cursor or offset, not both');
  }
  if (raw) {
    const cursor = decodeCursor(raw);
    if (!cursor) return problem(400, 'Invalid cursor', 'The cursor could not be read');
    if (cursor.run !== runId || cursor.query !== query) {
      return problem(400, 'Cursor mismatch', 'The cursor was made for another run or other filters');
    }
    offset = cursor.offset;
  }
  // An asked-for limit is honoured (Inventory asks for 50); without one, small pages keep paging in use.
  const size = url.searchParams.has('limit') ? limit : Math.min(limit, MOCK_PAGE_MAX);
  const items = rows.slice(offset, offset + size);
  const next = offset + size < rows.length ? encodeCursor({ run: runId, query, offset: offset + size }) : null;
  return HttpResponse.json<Page<T>>({ items, next_cursor: next, ...(withTotal ? { total: rows.length } : {}) }, { headers: runHeaders(runId) });
}

// v1.6 sort order (api.md 3장): category keys put the values to watch first; text keys go
// alphabetically; calls and last_seen smallest and earliest first; '-' reverses. Empty Base URLs and
// not-analyzed sensitive data stay last either way. Ties always end on api_key.
const WATCH_FIRST = {
  external: ['public', 'unknown', 'none'],
  auth: ['none', 'mismatch', 'unknown', 'required'],
  status: ['shadow', 'not_in_spec', 'unknown', 'documented'],
} as const;
const rank = (order: readonly string[], v: string) => order.indexOf(v);
const time = (v: string | null) => (v ? Date.parse(v) : -Infinity);

function compareBy(key: SortKey): (x: ApiDetail, y: ApiDetail) => number {
  switch (key) {
    case 'priority':
      return (x, y) => (x.priority?.grade ?? '').localeCompare(y.priority?.grade ?? '');
    case 'path':
      return (x, y) => x.path_template.localeCompare(y.path_template) || x.method.localeCompare(y.method);
    case 'service':
      return (x, y) => x.service.localeCompare(y.service) || x.path_template.localeCompare(y.path_template);
    case 'base_url':
      return (x, y) => (x.base_urls[0]?.url ?? '').localeCompare(y.base_urls[0]?.url ?? '');
    case 'external':
      return (x, y) => rank(WATCH_FIRST.external, x.external) - rank(WATCH_FIRST.external, y.external);
    case 'access_scope':
      return (x, y) => rank(ACCESS_SCOPES, x.access_scope ?? 'unknown') - rank(ACCESS_SCOPES, y.access_scope ?? 'unknown');
    case 'auth':
      return (x, y) => rank(WATCH_FIRST.auth, x.access.auth_summary) - rank(WATCH_FIRST.auth, y.access.auth_summary);
    case 'status':
      return (x, y) => rank(API_STATES, x.state.value ?? 'none') - rank(API_STATES, y.state.value ?? 'none');
    case 'sensitive':
      return (x, y) => y.sensitive_labels.length - x.sensitive_labels.length;
    case 'calls':
      return (x, y) => x.usage.calls - y.usage.calls;
    case 'last_seen':
      return (x, y) => time(x.usage.last_seen) - time(y.usage.last_seen);
  }
}
// Rows that stay at the end whichever way the column is sorted.
const lastAlways = (key: SortKey, a: ApiDetail) =>
  (key === 'priority' && !a.priority?.grade) ||
  (key === 'access_scope' && (a.access_scope ?? 'unknown') === 'unknown') ||
  (key === 'base_url' && a.base_urls.length === 0) || (key === 'sensitive' && a.sensitive_state === 'not_analyzed');

const rowKind = (a: ApiDetail) => (a.external_target ? 'external_target' : a.observation_reason ? 'observation' : a.gateway_probe ? 'gateway_probe' : 'api');
const hiddenCounts = () => Object.fromEntries(HIDDEN_KINDS.map(k => [k, HIDDEN_DETAILS.filter(a => rowKind(a) === k).length])) as StatusResponse['counts']['hidden'];

function filterApis(url: URL, run: MockState['runs'][number]): ApiDetail[] | Response {
  const accessScope = list(url, 'access_scope');
  if (accessScope.some(scope => !['public', 'internal', 'partner', 'unknown'].includes(scope)))
    return problem(422, 'Validation error', 'Invalid access scope filter');
  const grades = list(url, 'priority_grade'), assessments = list(url, 'priority_status');
  if (grades.some(v => !(PRIORITY_GRADES as readonly string[]).includes(v)) || assessments.some(v => !(PRIORITY_STATUSES as readonly string[]).includes(v)))
    return problem(422, 'Validation error', 'Invalid priority filter');
  const status = list(url, 'status');
  const state = list(url, 'state');
  const source = list(url, 'source');
  const external = list(url, 'external');
  const exposure = list(url, 'exposure');
  const auth = list(url, 'auth');
  const usage = list(url, 'usage');
  const label = list(url, 'label');
  // Like the backend: APIs only unless ?kind= names other row kinds; one comma-separated kind filter.
  const kinds = list(url, 'kind');
  if (url.searchParams.getAll('kind').length > 1 || kinds.some(v => !(ROW_KINDS as readonly string[]).includes(v)))
    return problem(422, 'Validation error', 'Invalid kind filter');
  const shown = (kinds.length ? [...API_DETAILS, ...HIDDEN_DETAILS].filter(a => kinds.includes(rowKind(a))) : API_DETAILS).map(api => priorityInRun(api, run));
  const bad =
    usage.find(s => !['ok', 'not_called', 'no_logs_for_service', 'undetermined', 'route_not_found', 'gateway_not_called', 'gateway_scope_incomplete'].includes(s)) ??
    status.find(s => !(API_STATUSES as readonly string[]).includes(s)) ??
    source.find(s => !(SOURCE_FILTERS as readonly string[]).includes(s)) ??
    exposure.find(s => !(EXPOSURES as readonly string[]).includes(s)) ??
    external.find(s => !(EXTERNALS as readonly string[]).includes(s)) ??
    auth.find(s => !(AUTH_SUMMARIES as readonly string[]).includes(s));
  if (bad) return problem(422, 'Validation error', `Unknown filter value ${bad}`);
  const service = list(url, 'service');
  const method = list(url, 'method').map(m => m.toUpperCase());
  const sensitive = url.searchParams.get('sensitive');
  const q = url.searchParams.get('q')?.trim().toLowerCase();
  const sort = url.searchParams.get('sort') ?? 'priority';
  const desc = sort.startsWith('-');
  const key = (desc ? sort.slice(1) : sort) as SortKey;
  if (!(SORT_KEYS as readonly string[]).includes(key)) return problem(422, 'Validation error', `Unknown sort ${sort}`);

  const rows = shown.filter(
    a =>
      (!grades.length || grades.includes(a.priority?.grade ?? '')) &&
      (!assessments.length || assessments.includes(a.priority?.status ?? 'unassessed')) &&
      (!service.length || service.includes(a.service)) &&
      (!method.length || method.includes(a.method)) &&
      (!status.length || status.includes(a.status)) &&
      (!state.length || state.includes(a.state.value ?? 'none')) &&
      (!source.length || source.some(s => s === 'unknown' ? !SOURCES.some(k => a.sources[k]) : a.sources[s as keyof typeof a.sources])) &&
      (!external.length || external.includes(a.external)) &&
      (!exposure.length || exposure.includes(a.exposure ?? 'unknown')) &&
      (!accessScope.length || accessScope.includes(a.access_scope ?? 'unknown')) &&
      (!auth.length || auth.includes(a.access.auth_summary)) &&
      (!usage.length || usage.includes(a.usage.reason)) &&
      (!label.length || a.sensitive_labels.some(l => label.includes(l))) &&
      (url.searchParams.get('gateway_bypass') !== 'true' || a.gateway_bypass === true) &&
      (sensitive === null || (sensitive === 'true' ? a.sensitive_labels.length > 0 : a.sensitive_labels.length === 0 && analysisState(a) === 'completed')) &&
      (!url.searchParams.get('analysis_status') || url.searchParams.get('analysis_status') === analysisState(a)) &&
      (!q ||
        a.path_template.toLowerCase().includes(q) ||
        a.method.toLowerCase().includes(q) ||
        a.sensitive_labels.some(l => l.toLowerCase().includes(q)) ||
        a.base_urls.some(b => b.url.toLowerCase().includes(q))),
  );
  const by = compareBy(key);
  return rows.sort(
    (x, y) =>
      Number(lastAlways(key, x)) - Number(lastAlways(key, y)) ||
      (desc ? -by(x, y) : by(x, y)) ||
      (key === 'priority' ? comparePriorityTies(x, y) : 0) ||
      x.api_key.localeCompare(y.api_key),
  );
}

// run and counts follow the run asked for (run_id) or the latest. inputs and results_stale are always current.
function statusBody(run: MockState['runs'][number]): StatusResponse {
  const by_status = Object.fromEntries(API_STATUSES.map(s => [s, API_DETAILS.filter(a => a.status === s).length])) as StatusResponse['counts']['by_status'];
  const by_priority = { P1: 0, P2: 0, P3: 0, P4: 0, P5: 0, unassessed: 0 };
  const by_priority_status = { evaluated: 0, provisional: 0, unassessed: 0 };
  for (const api of API_DETAILS) {
    const p = priorityInRun(api, run).priority;
    by_priority[p?.grade ?? 'unassessed']++;
    by_priority_status[p?.status ?? 'unassessed']++;
  }
  return {
    run: { ...run, input_scope: run.input_scope ?? null, priority_rule_version: run.priority_rule_version ?? null },
    inputs: {
      code: { connected: true, updated_at: ago(8) },
      spec: { connected: true, updated_at: ago(2 * 24 * 60) },
      log: { connected: true, updated_at: null },
    },
    results_stale: mockState.stale,
    analysis: null,
    analysis_failure: mockState.failure ?? null,
    counts: {
      apis: API_DETAILS.length,
      services: SERVICE_ITEMS.length,
      sensitive_apis: API_DETAILS.filter(a => a.sensitive_labels.length).length,
      exposed_apis: API_DETAILS.filter(a => a.external === 'public').length,
      bypass_apis: API_DETAILS.filter(a => a.gateway_bypass === true).length,
      by_status,
      by_state: Object.fromEntries(API_STATES.map(s => [s, API_DETAILS.filter(a => (a.state.value ?? 'none') === s).length])) as StatusResponse['counts']['by_state'],
      by_priority, by_priority_status,
      by_analysis: { ...EMPTY_ANALYSIS_COUNTS, ...Object.fromEntries(ANALYSIS_STATES.map(state => [state, API_DETAILS.filter(a => analysisState(a) === state).length])) },
      hidden: hiddenCounts(),
    },
  };
}

// job-demo walks queued -> running -> done over successive polls; job-fail ends in failed.
function jobBody(id: string): Job | null {
  if (id !== 'job-demo' && id !== 'job-fail') return null;
  const now = new Date().toISOString();
  const job = mockState.jobPolls.get(id) ?? { polls: 0, created: now };
  job.polls += 1;
  const n = job.polls;
  if (n >= 2) job.started ??= now;
  if (n >= 4) job.finished ??= now;
  mockState.jobPolls.set(id, job);
  const base = {
    kind: 'code_scan',
    error: null,
    result_ref: null,
    created_at: job.created,
    started_at: job.started ?? null,
    finished_at: job.finished ?? null,
  };
  if (n === 1) return { ...base, status: 'queued', stage: null, progress: null };
  if (n < 4) return { ...base, status: 'running', stage: ['clone', 'parse'][n - 2]!, progress: (n - 1) * 0.3 };
  return id === 'job-demo'
    ? { ...base, status: 'done', stage: 'save', progress: 1, result_ref: 'scan-0007' }
    : { ...base, status: 'failed', stage: 'parse', progress: 0.6, error: 'Repository could not be cloned' };
}

// /flow and /flow/explore (api.md 3장, 11-06 rules).
function parseLayers(url: URL): SourceName[] | Response {
  const asked = list(url, 'layers');
  const bad = asked.filter(l => !(SOURCES as readonly string[]).includes(l));
  if (bad.length) return problem(422, 'Validation error', `Unknown layer ${bad.join(', ')}`, { errors: [{ loc: ['query', 'layers'], msg: 'code, spec or log' }] });
  return asked.length ? (asked as SourceName[]) : [...SOURCES];
}

// Keeps the chosen layers' nodes and edges. Both ends of a kept edge stay even if their own layer is off.
// unresolved is only sent when code is chosen.
function filterFlow(layers: SourceName[]) {
  const { nodes, edges, unresolved, layers: byLayer } = mockState.flow;
  const nodeIds = new Set(layers.flatMap(l => byLayer[l].nodes));
  const edgeIds = new Set(layers.flatMap(l => byLayer[l].edges));
  const keptEdges = edges.filter(e => edgeIds.has(e.id));
  for (const e of keptEdges) nodeIds.add(e.source).add(e.target);
  return {
    nodes: nodes.filter(n => nodeIds.has(n.id)),
    edges: keptEdges,
    unresolved: layers.includes('code') ? unresolved.filter(u => nodeIds.has(u.from)) : [],
    layers: byLayer,
  };
}

// Walks one direction from focus for depth steps. Returns the nodes reached and the edges walked.
function walk(focus: string, edges: FlowEdge[], depth: number, down: boolean) {
  const seen = new Set([focus]);
  const used = new Set<FlowEdge>();
  let frontier = [focus];
  for (let step = 0; step < depth && frontier.length; step++) {
    const next: string[] = [];
    for (const e of edges) {
      const [from, to] = down ? [e.source, e.target] : [e.target, e.source];
      if (!frontier.includes(from)) continue;
      used.add(e);
      if (!seen.has(to)) {
        seen.add(to);
        next.push(to);
      }
    }
    frontier = next;
  }
  return { seen, used };
}

const TRACE_PAGE = 3;

export const handlers = [
  http.get(`${BASE}/sources/code/auth`, () => HttpResponse.json({ required: false, authenticated: true })),
  ...aiHandlers,
  ...notificationHandlers,
  ...codeSourceHandlers,
  http.get(`${BASE}/assessment-evidence/availability`, () => HttpResponse.json({ enabled: false })),
  // Log Sources (/api/logs and /api/v1/inputs/log) come before the /api/v1 catch-all below.
  ...logHandlers,
  ...policyHandlers,
  ...overviewHandlers,
  ...scopeHandlers,
  ...settingsHandlers,
  http.get(`${BASE}/assessments`, ({ request }) => {
    const url = new URL(request.url), asked = url.searchParams.get('run_id'), ref = url.searchParams.get('api_ref');
    if (url.searchParams.has('from') || url.searchParams.has('to') ||
        (asked !== null && (!asked.length || asked.length > 200))) return problem(422, 'Invalid assessment target', 'Invalid query');
    const run = asked !== null ? mockState.runs.find(r => r.run_id === asked) : latestRun();
    if (asked !== null && !run) return problem(404, 'Run not found', 'Run is not available');
    if (ref !== null) {
      const decoded = decodeApiRef(ref);
      if (!ref.length || ref.length > 2000 || decoded === null || encodeApiRef(decoded) !== ref) return problem(422, 'Invalid API Link', 'api_ref is not canonical');
      if (!run || !API_DETAILS.some(a => a.api_ref === ref)) {
        const response = problem(404, 'API Not Found', 'API is not available in this run');
        if (run) response.headers.set('SADE-Run-Id', run.run_id);
        return response;
      }
    }
    const body: Assessments = { run: run ? { ...run, input_scope: run.input_scope ?? null, priority_rule_version: run.priority_rule_version ?? null } : null,
      api_ref: ref, score: { score: null, evaluated: 0, satisfied: 0, excluded: 0, status: 'not_assessed' }, readiness: { framework: 'not_configured', model: 'not_connected', execution: 'not_started' }, history: [], results: [] };
    return HttpResponse.json(body, { headers: run ? runHeaders(run.run_id) : {} });
  }),
  // Real backend answers: services/impact.py run on the mock flow graph for each mock API (no run in them).
  http.get(`${BASE}/apis/:apiRef/impact`, ({ request, params }) => {
    const asked = new URL(request.url).searchParams.get('run_id');
    const run = asked !== null ? mockState.runs.find(r => r.run_id === asked) : latestRun();
    if (!run) return problem(404, 'Run not found', 'Run is not available');
    const ref = String(params.apiRef), found = (apiImpact as Record<string, unknown>)[ref];
    if (!found) return problem(404, 'API Not Found', 'API is not available in this run');
    return HttpResponse.json({ ...(found as object), run: { ...run, input_scope: run.input_scope ?? null, priority_rule_version: run.priority_rule_version ?? null } }, { headers: runHeaders(run.run_id) });
  }),
  // A real backend answer: services/framework_checks.py run on the mock API_DETAILS (no run in it; added here).
  http.get(`${BASE}/framework-checks`, ({ request }) => {
    const asked = new URL(request.url).searchParams.get('run_id');
    const run = asked !== null ? mockState.runs.find(r => r.run_id === asked) : latestRun();
    if (asked !== null && !run) return problem(404, 'Run not found', 'Run is not available');
    const body = { ...frameworkChecks, run: run ? { ...run, input_scope: run.input_scope ?? null, priority_rule_version: run.priority_rule_version ?? null } : null } as FrameworkChecks;
    return HttpResponse.json(body, { headers: run ? runHeaders(run.run_id) : {} });
  }),
  http.get(`${BASE}/overview/assets`, ({ request }) => {
    const url = new URL(request.url), asked = url.searchParams.get('run_id');
    if (url.searchParams.has('from') || url.searchParams.has('to')) return problem(422, 'Validation error', 'Date filters are not supported');
    const run = asked ? mockState.runs.find(r => r.run_id === asked) : latestRun();
    if (asked && !run) return problem(404, 'Run not found', 'Run is not available');
    const body: AssetOverview = run ? {
      state: 'ready', run: { ...run, input_scope: run.input_scope ?? null, priority_rule_version: run.priority_rule_version ?? null },
      counts: statusBody(run).counts, assessment_score: mockCheckScore(), metric_history: [],
      access_scope_counts: API_DETAILS.reduce((counts, api) => {
        counts[api.access_scope ?? 'unknown'] += 1;
        return counts;
      }, { public: 0, partner: 0, internal: 0, unknown: 0 }),
      exposure_counts: {
        public: API_DETAILS.filter(a => a.exposure === 'public').length,
        partner: API_DETAILS.filter(a => a.exposure === 'partner').length,
        internal: API_DETAILS.filter(a => a.exposure === 'internal').length,
        unknown: API_DETAILS.filter(a => !a.exposure || a.exposure === 'unknown').length,
      },
      source_counts: {
        code: API_DETAILS.filter(a => a.sources.code).length,
        spec: API_DETAILS.filter(a => a.sources.spec).length,
        log: API_DETAILS.filter(a => a.sources.log).length,
        unknown: API_DETAILS.filter(a => !a.sources.code && !a.sources.spec && !a.sources.log).length,
      }, log_window: null,
    } : { state: 'no_completed_run', run: null, assessment_score: { score: null, evaluated: 0, satisfied: 0, excluded: 0, status: 'not_assessed' }, metric_history: [], counts: {
      apis: 0, services: 0, sensitive_apis: 0, exposed_apis: 0, bypass_apis: 0,
      by_status: { documented: 0, not_in_spec: 0, shadow: 0, unknown: 0 },
      by_state: { shadow: 0, zombie: 0, none: 0 },
      by_analysis: { ...EMPTY_ANALYSIS_COUNTS },
      by_priority: { P1: 0, P2: 0, P3: 0, P4: 0, P5: 0, unassessed: 0 },
      by_priority_status: { evaluated: 0, provisional: 0, unassessed: 0 },
      hidden: { gateway_probe: 0, external_target: 0, observation: 0 },
    }, source_counts: { code: 0, spec: 0, log: 0, unknown: 0 }, access_scope_counts: { public: 0, partner: 0, internal: 0, unknown: 0 }, exposure_counts: { public: 0, partner: 0, internal: 0, unknown: 0 }, log_window: null };
    return HttpResponse.json(body, { headers: run ? runHeaders(run.run_id) : {} });
  }),
  http.get(`${BASE}/flow/client-ips`, ({ request }) => {
    const url = new URL(request.url);
    const runId = url.searchParams.get('run_id'), nodeId = url.searchParams.get('node_id');
    if (!runId || runId.length > 200 || !nodeId || nodeId.length > 2000) return problem(422, 'Validation error', 'Explicit run_id and node_id are required');
    if (!mockState.runs.some(run => run.run_id === runId)) return problem(404, 'Run not found', 'Run is not available');
    const node = mockState.flow.nodes.find(n => n.id === nodeId && n.type === 'clients');
    if (!node) return problem(404, 'Node not found', 'Client node is not available in this run');
    return mockClientIpPage(url, runId, node, mockState.clientIps.get(JSON.stringify([runId, nodeId])) ?? []);
  }),
  http.get(`${BASE}/status`, async ({ request }) => {
    await delay(LATENCY_MS);
    const requestedAt = mockState.analysisRequestedAt;
    let analysis: StatusResponse['analysis'] = null;
    if (requestedAt !== null) {
      const elapsed = Date.now() - requestedAt;
      if (elapsed >= 6_000) publishNewRun();
      else if (elapsed >= 3_000) analysis = { state: 'running', started_at: new Date(requestedAt + 3_000).toISOString() };
      else analysis = { state: 'queued', started_at: null };
    }
    const { run, error } = resolveRun(new URL(request.url));
    if (error) return error;
    return HttpResponse.json({ ...statusBody(run), analysis }, { headers: runHeaders(run.run_id) });
  }),
  http.post(`${BASE}/analysis/retry`, async () => {
    await delay(LATENCY_MS);
    if (mockState.stale && mockState.analysisRequestedAt === null) {
      mockState.analysisRequestedAt = Date.now();
      mockState.failure = null;
    }
    return new HttpResponse(null, { status: 204 });
  }),

  http.get(`${BASE}/apis`, async ({ request }) => {
    await delay(LATENCY_MS);
    const url = new URL(request.url);
    const { run, error } = resolveRun(url);
    if (error) return error;
    const rows = filterApis(url, run);
    if (rows instanceof Response) return rows;
    return paginate(url, run.run_id, rows.map(toListItem), true);
  }),

  // The CSV of the filtered list (#119). Same columns and words as the backend (services/inventory_csv.py).
  http.get(`${BASE}/apis/export`, async ({ request }) => {
    await delay(LATENCY_MS);
    const url = new URL(request.url);
    const { run, error } = resolveRun(url);
    if (error) return error;
    const rows = filterApis(url, run);
    if (rows instanceof Response) return rows;
    const lang = url.searchParams.get('lang') === 'ko' ? 'ko' : 'en';
    const offset = Number(url.searchParams.get('utc_offset') ?? 0);
    const xlsx = url.searchParams.get('format') === 'xlsx';
    const body = xlsx ? inventoryXlsx(rows, lang, offset) : inventoryCsv(rows, lang, offset);
    return new HttpResponse(body, {
      headers: {
        ...runHeaders(run.run_id),
        'Content-Type': xlsx ? XLSX_TYPE : 'text/csv; charset=utf-8',
        'Content-Disposition': `attachment; filename*=UTF-8''sade-inventory-${run.run_id}.${xlsx ? 'xlsx' : 'csv'}`,
      },
    });
  }),

  http.get(`${BASE}/apis/facets`, async ({ request }) => {
    await delay(LATENCY_MS);
    const { run, error } = resolveRun(new URL(request.url));
    if (error) return error;
    return HttpResponse.json(
      {
        labels: facet(API_DETAILS.flatMap(a => a.sensitive_labels)),
        methods: facet(API_DETAILS.map(a => a.method)),
        usage: facet(API_DETAILS.map(a => a.usage.reason)),
        kinds: facet([...API_DETAILS, ...HIDDEN_DETAILS].map(rowKind)),
        observation_reasons: facet(HIDDEN_DETAILS.flatMap(a => a.observation_reason ? [a.observation_reason] : [])),
      },
      { headers: runHeaders(run.run_id) },
    );
  }),

  // Same answers as the backend: labels by APIs (most first), and one label's APIs by service and path.
  http.get(`${BASE}/sensitive/types`, async ({ request }) => {
    await delay(LATENCY_MS);
    const { run, error } = resolveRun(new URL(request.url));
    if (error) return error;
    const items = [...new Set(API_DETAILS.flatMap(a => a.sensitive_labels))].map(label => {
      const apis = API_DETAILS.filter(a => a.sensitive_labels.includes(label));
      return { label, apis: apis.length, services: new Set(apis.map(a => a.service)).size, last_seen: latestSeen(apis) };
    });
    items.sort((x, y) => y.apis - x.apis || (x.label < y.label ? -1 : 1));
    return HttpResponse.json({ items }, { headers: runHeaders(run.run_id) });
  }),

  http.get(`${BASE}/sensitive/types/:label`, async ({ request, params }) => {
    await delay(LATENCY_MS);
    const { run, error } = resolveRun(new URL(request.url));
    if (error) return error;
    const label = String(params.label);
    const order = (a: (typeof API_DETAILS)[number]) => [a.service, a.path_template, a.method].join('\u0000');
    const apis = API_DETAILS.filter(a => a.sensitive_labels.includes(label)).sort((x, y) => (order(x) < order(y) ? -1 : 1));
    const services: { service: string; apis: { api_ref: string; method: string; path_template: string; last_seen: string | null }[] }[] = [];
    for (const a of apis) {
      if (services.at(-1)?.service !== a.service) services.push({ service: a.service, apis: [] });
      services.at(-1)!.apis.push({ api_ref: a.api_ref, method: a.method, path_template: a.path_template, last_seen: a.usage.last_seen });
    }
    return HttpResponse.json({ label, apis: apis.length, last_seen: latestSeen(apis), services }, { headers: runHeaders(run.run_id) });
  }),

  http.get(`${BASE}/apis/:apiRef`, async ({ request, params }) => {
    await delay(LATENCY_MS);
    const url = new URL(request.url);
    const { run, error } = resolveRun(url);
    if (error) return error;
    const apiKey = decodeApiRef(String(params.apiRef));
    if (apiKey === null) return problem(400, 'Invalid api_ref', 'api_ref is not base64url of an api_key');
    // Rows left out of the list keep their details (Flow's External edge links to them).
    const api = [...API_DETAILS, ...HIDDEN_DETAILS].find(a => a.api_key === apiKey);
    if (!api) return problem(404, 'API not found', `${apiKey} is not in run ${run.run_id}`);
    return HttpResponse.json({ ...priorityInRun(api, run), owner_assignment: mockState.owners.get(apiKey) ?? api.owner_assignment },
      { headers: runHeaders(run.run_id) });
  }),

  http.put(`${BASE}/apis/:apiRef/owners`, async ({ request, params }) => {
    await delay(LATENCY_MS);
    const apiKey = decodeApiRef(String(params.apiRef));
    if (apiKey === null) return problem(400, 'Invalid api_ref', 'api_ref is not base64url of an api_key');
    const api = API_DETAILS.find(a => a.api_key === apiKey);
    if (!api) return problem(404, 'API not found', `${apiKey} is not in the latest run`);
    const body = await request.json().catch(() => null);
    if (!body || typeof body !== 'object') return problem(422, 'Invalid owners', 'Expected an owner update');
    const update = body as Record<string, unknown>;
    if (update.run_id !== latestRun().run_id) return problem(409, 'Run changed', 'Refresh the latest analysis');
    const current = mockState.owners.get(apiKey) ?? api.owner_assignment;
    if (update.base_version !== current.version) return problem(409, 'Owners changed', 'Refresh before saving');
    if (update.mode !== 'manual' && update.mode !== 'automatic' && update.mode !== 'codeowners') return problem(422, 'Invalid owners', 'Unknown owner mode');
    if (!Array.isArray(update.owners) || update.owners.length > 20 || update.owners.some(owner =>
      typeof owner !== 'string' || !owner.trim() || /\s/.test(owner.trim()) || owner.length > 200)) {
      return problem(422, 'Invalid owners', 'Owner handles must be nonempty strings without spaces');
    }
    const requested = update.owners.map(owner => (owner as string).trim());
    if (new Set(requested).size !== requested.length || update.mode !== 'manual' && requested.length) {
      return problem(422, 'Invalid owners', 'Owner handles must be unique');
    }
    const candidates = api.code?.owner_candidates;
    if (update.mode !== 'manual' && !candidates) return problem(409, 'No automatic owner evidence', 'Cannot restore automatic owners');
    const codeowners = [...new Set(candidates?.map(candidate => candidate.handle) ?? [])];
    const lastLogin = api.code?.last_change?.author_login;
    const owners = update.mode !== 'manual'
      ? codeowners.length ? codeowners : lastLogin ? [`@${lastLogin}`] : [] : requested;
    const source = update.mode === 'manual' ? 'manual' : codeowners.length ? 'codeowners' : lastLogin ? 'last_editor' : 'none';
    const saved: ApiDetail['owner_assignment'] = { owners, source,
      version: current.version + 1, updated_at: new Date().toISOString() };
    mockState.owners.set(apiKey, saved);
    return HttpResponse.json(saved);
  }),

  http.get(`${BASE}/services`, async ({ request }) => {
    await delay(LATENCY_MS);
    const url = new URL(request.url);
    const { run, error } = resolveRun(url);
    if (error) return error;
    return paginate(url, run.run_id, SERVICE_ITEMS);
  }),

  http.get(`${BASE}/flow`, async ({ request }) => {
    await delay(LATENCY_MS);
    const url = new URL(request.url);
    const { run, error } = resolveRun(url);
    if (error) return error;
    const layers = parseLayers(url);
    if (layers instanceof Response) return layers;
    const body: FlowGraph = { ...filterFlow(layers), truncated: mockState.flowTruncated };
    return HttpResponse.json(body, { headers: runHeaders(run.run_id) });
  }),

  http.get(`${BASE}/flow/data-flows`, async ({ request }) => {
    await delay(LATENCY_MS);
    const { run, error } = resolveRun(new URL(request.url));
    if (error) return error;
    const body: DataFlows = { flow_available: true, types: DATA_FLOWS };
    return HttpResponse.json(body, { headers: runHeaders(run.run_id) });
  }),

  // /flow/table-reach: each table's APIs from the mapping, and external callers one call up.
  http.get(`${BASE}/flow/table-reach`, async ({ request }) => {
    await delay(LATENCY_MS);
    const url = new URL(request.url);
    const { run, error } = resolveRun(url);
    if (error) return error;
    const node = url.searchParams.get('node') ?? '';
    const layers = parseLayers(url);
    if (layers instanceof Response) return layers;
    const graph = filterFlow(layers);
    if (!graph.nodes.some(n => n.id === node)) return problem(404, 'Node not found', `${node} is not a database node of this run`);
    const byKey = new Map(API_DETAILS.map(a => [a.api_key, a]));
    const reachApi = (a: (typeof API_DETAILS)[number]) => ({ api_ref: a.api_ref, method: a.method, path: a.path_template, service: a.service, external: a.external === 'public' });
    const tables = new Map<string, { schema: string | null; name: string; operations: Set<string>; labels: Set<string>; keys: Set<string> }>();
    for (const e of graph.edges.filter(e => e.target === node && e.kind === 'database')) {
      for (const tb of e.tables) {
        const k = `${tb.schema ?? ''}.${tb.name}`;
        const row = tables.get(k) ?? { schema: tb.schema, name: tb.name, operations: new Set(), labels: new Set(), keys: new Set() };
        if (tb.operation) row.operations.add(tb.operation);
        e.labels.forEach(l => row.labels.add(l));
        tb.by_api.forEach(key => row.keys.add(key));
        tables.set(k, row);
      }
    }
    const body = { node, tables: [...tables.values()].map(tb => {
      const direct = [...tb.keys].flatMap(k => byKey.get(k) ?? []);
      const entries = direct.flatMap(api => graph.edges.flatMap(e => e.apis.filter(c => c.to_api === api.api_key && c.from_api && !tb.keys.has(c.from_api))
        .flatMap(c => { const caller = byKey.get(c.from_api!); return caller && caller.external === 'public' ? [{ ...reachApi(caller), via: reachApi(api), calls: 1 }] : []; })));
      return { schema: tb.schema, name: tb.name, operations: [...tb.operations].sort(), labels: [...tb.labels].sort(), apis: direct.map(reachApi),
        unidentified_apis: [...tb.keys].filter(k => !byKey.has(k)).length, external_entries: entries };
    }) };
    return HttpResponse.json(body, { headers: runHeaders(run.run_id) });
  }),

  http.get(`${BASE}/flow/explore`, async ({ request }) => {
    await delay(LATENCY_MS);
    const url = new URL(request.url);
    const { run, error } = resolveRun(url);
    if (error) return error;
    const layers = parseLayers(url);
    if (layers instanceof Response) return layers;
    const focus = url.searchParams.get('focus');
    const direction = url.searchParams.get('direction') ?? 'both';
    const depth = Number(url.searchParams.get('depth') ?? 2);
    if (!focus) return problem(422, 'Validation error', 'focus is required', { errors: [{ loc: ['query', 'focus'], msg: 'required' }] });
    if (!['upstream', 'downstream', 'both'].includes(direction)) {
      return problem(422, 'Validation error', 'direction must be upstream, downstream or both', { errors: [{ loc: ['query', 'direction'], msg: 'invalid' }] });
    }
    if (!Number.isInteger(depth) || depth < 1 || depth > 5) {
      return problem(422, 'Validation error', 'depth must be 1 to 5', { errors: [{ loc: ['query', 'depth'], msg: 'between 1 and 5' }] });
    }
    const graph = filterFlow(layers);
    if (!graph.nodes.some(n => n.id === focus)) return problem(404, 'Node not found', `${focus} is not in the graph for these layers`);

    // both = upstream and downstream walked separately, so sibling branches never come in.
    const parts = [
      ...(direction !== 'upstream' ? [walk(focus, graph.edges, depth, true)] : []),
      ...(direction !== 'downstream' ? [walk(focus, graph.edges, depth, false)] : []),
    ];
    const nodeIds = new Set(parts.flatMap(p => [...p.seen]));
    const edges = new Set(parts.flatMap(p => [...p.used]));

    const cursor = url.searchParams.get('traces_cursor');
    let offset = 0;
    if (cursor) {
      const [cFocus, cOffset] = atob(cursor).split('|');
      if (cFocus !== `${run.run_id}/${focus}`) return problem(400, 'Invalid cursor', 'traces_cursor belongs to another run or focus');
      offset = Number(cOffset);
    }
    const matching = mockState.traces.filter(t => t.path.includes(focus));
    const page = matching.slice(offset, offset + TRACE_PAGE);
    const nextOffset = offset + TRACE_PAGE;
    const body: FlowExplore = {
      focus,
      graph: {
        nodes: graph.nodes.filter((n: FlowNode) => nodeIds.has(n.id)),
        edges: graph.edges.filter(e => edges.has(e)),
        unresolved: graph.unresolved.filter(u => nodeIds.has(u.from)),
        truncated: mockState.flowTruncated,
      },
      traces: { items: page, next_cursor: nextOffset < matching.length ? btoa(`${run.run_id}/${focus}|${nextOffset}`) : null },
    };
    return HttpResponse.json(body, { headers: runHeaders(run.run_id) });
  }),

  http.get(`${BASE}/jobs/:jobId`, async ({ params }) => {
    await delay(LATENCY_MS);
    const job = jobBody(String(params.jobId));
    return job ? HttpResponse.json(job) : problem(404, 'Job not found', `No job ${String(params.jobId)}`);
  }),

  http.all(`${BASE}/*`, ({ request }) =>
    problem(404, 'Not found', `The fake API has no ${request.method} ${new URL(request.url).pathname}`),
  ),
];
