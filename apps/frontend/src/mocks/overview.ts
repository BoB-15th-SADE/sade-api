// Fake Overview endpoints until the backend answers them: /overview/policy-summary, /overview/top-apis and
// /overview/traffic-by-scope. Numbers follow the date range (and the severity filter for the summary), so
// the Overview filters visibly change what is shown.
import { delay } from 'msw';
import { http, HttpResponse } from 'msw/http';
import type { OwaspSummary, PolicySummary, SeverityCounts, TopApi, TopApis, TrafficByScope, TrafficScope } from '../api/policy';
import { API_DETAILS } from './data';

const BASE = '/api/v1';
const LATENCY_MS = 120;
const DAY = 86_400_000;

type Sev = keyof SeverityCounts;
const SEVS: Sev[] = ['critical', 'high', 'medium', 'low'];

// The catalog's category ids and labels (POLICY_CATEGORIES) in catalog order, each with its main OWASP API
// Top 10 2023 item (egress has none, so the dash shows) and its findings in 30 days by severity.
const CATEGORY_DATA: Record<string, { label: string; owasp: string | null; base: Record<Sev, number> }> = {
  auth: { label: 'Authentication & Access', owasp: 'API2:2023', base: { critical: 2, high: 5, medium: 3, low: 1 } },
  data: { label: 'Sensitive Data Exposure', owasp: 'API3:2023', base: { critical: 3, high: 4, medium: 2, low: 0 } },
  inventory: { label: 'Inventory Management', owasp: 'API9:2023', base: { critical: 0, high: 1, medium: 6, low: 4 } },
  exposure: { label: 'Exposed Admin / Debug / Config', owasp: 'API8:2023', base: { critical: 1, high: 2, medium: 0, low: 2 } },
  headers: { label: 'Security Headers & Cookies', owasp: 'API8:2023', base: { critical: 0, high: 2, medium: 7, low: 3 } },
  availability: { label: 'Rate Limiting & Availability', owasp: 'API4:2023', base: { critical: 0, high: 0, medium: 2, low: 3 } },
  egress: { label: 'Data Egress', owasp: null, base: { critical: 2, high: 3, medium: 1, low: 0 } },
};
// How many APIs a finding of each severity makes non-compliant (all four: 12 of the 22 fake APIs).
const NON_COMPLIANT_BY_SEV: Record<Sev, number> = { critical: 3, high: 4, medium: 3, low: 2 };

// OWASP API Top 10 2023 with the live backend's policy count per item (built-in policies, needs_data ones
// included), and the policies with no OWASP item. Counts come from the categories' main item above.
const OWASP: [string, string, number][] = [
  ['API1:2023', 'Broken Object Level Authorization', 0],
  ['API2:2023', 'Broken Authentication', 5],
  ['API3:2023', 'Broken Object Property Level Authorization', 4],
  ['API4:2023', 'Unrestricted Resource Consumption', 2],
  ['API5:2023', 'Broken Function Level Authorization', 0],
  ['API6:2023', 'Unrestricted Access to Sensitive Business Flows', 0],
  ['API7:2023', 'Server Side Request Forgery', 0],
  ['API8:2023', 'Security Misconfiguration', 15],
  ['API9:2023', 'Improper Inventory Management', 4],
  ['API10:2023', 'Unsafe Consumption of APIs', 0],
];
const UNMAPPED_POLICIES = 3;

// Labels of the 19 built-in data types (TYPE_DEFS in ./policy.ts) and how many fake APIs carry each.
const DATATYPES: [string, number][] = [
  ['NAME', 9], ['EMAIL', 11], ['PHONE', 8], ['ADDRESS', 5], ['RRN', 2], ['FOREIGN_ID', 0], ['CI', 3], ['DI', 1],
  ['DRIVER_LICENSE', 0], ['PASSPORT', 1], ['BIRTH_DATE', 4], ['ACCOUNT_NO', 3], ['CARD_NO', 2], ['PASSWORD', 4],
  ['ACCESS_TOKEN', 7], ['REFRESH_TOKEN', 3], ['API_KEY', 2], ['SESSION_COOKIE', 6], ['SECRET', 1],
];

const problem = (status: number, title: string, detail: string) =>
  HttpResponse.json({ type: 'about:blank', title, status, detail }, { status, headers: { 'Content-Type': 'application/problem+json' } });

// A fixed wave, so the same range always draws the same picture.
const wave = (i: number, seed: number) => 3 + 2 * Math.sin(i / 3 + seed) + ((i * 7 + seed) % 3) / 2;

// Splits total over days, following the wave.
function spread(total: number, days: number, seed: number): number[] {
  const weights = Array.from({ length: days }, (_, i) => wave(i, seed));
  const sum = weights.reduce((a, b) => a + b, 0);
  const out = weights.map(w => Math.floor((total * w) / sum));
  let left = total - out.reduce((a, b) => a + b, 0);
  for (let i = 0; left > 0; i = (i + 1) % days, left--) out[(i * 5 + seed) % days]! += 1;
  return out;
}

// A daily level that wanders a little and ends on value.
const drift = (value: number, days: number, seed: number) =>
  Array.from({ length: days }, (_, i) => (i === days - 1 ? value : Math.max(0, Math.round(value + (wave(i, seed) - 3) * Math.ceil(value / 10) + (days - 1 - i) / 10))));

// A running total that ends on value.
function cumulative(value: number, days: number, seed: number): number[] {
  let run = 0;
  return spread(value, days, seed).map(n => (run += n));
}

// Every UTC date from from to to, both ends included: 30 days give 31 dates, as on the backend.
function utcDays(fromIso: string, toIso: string): string[] {
  const first = Math.floor(Date.parse(fromIso) / DAY), last = Math.floor(Date.parse(toIso) / DAY);
  return Array.from({ length: Math.min(367, Math.max(1, last - first + 1)) }, (_, i) => new Date((first + i) * DAY).toISOString().slice(0, 10));
}

const bySev = (n: (s: Sev) => number): SeverityCounts => ({ critical: n('critical'), high: n('high'), medium: n('medium'), low: n('low') });
const sumCounts = (rows: { counts: SeverityCounts }[]) => bySev(s => rows.reduce((a, r) => a + r.counts[s], 0));
const totalOf = (c: SeverityCounts) => SEVS.reduce((a, s) => a + c[s], 0);

export function policySummary(fromIso: string, toIso: string, sevs: Sev[]): PolicySummary {
  const dates = utcDays(fromIso, toIso), days = dates.length;
  // Longer ranges find more, but not in proportion: the same problems keep showing up.
  const scale = ((days - 1 || 1) / 30) ** 0.6;
  const all = Object.entries(CATEGORY_DATA).map(([key, data]) => {
    const counts = bySev(s => (sevs.includes(s) ? Math.round(data.base[s] * scale) : 0));
    return { key, label: data.label, owasp: data.owasp, counts, total: totalOf(counts) };
  });
  // Like the backend: only categories with open findings.
  const by_category = all.filter(c => c.total > 0);
  const by_owasp: OwaspSummary[] = OWASP.map(([owasp, title, policies]) => {
    const counts = sumCounts(all.filter(c => c.owasp === owasp));
    return { owasp, title, policies, counts, total: totalOf(counts) };
  });
  const unmapped = sumCounts(all.filter(c => c.owasp === null));
  const detected = by_category.reduce((a, c) => a + c.total, 0);
  const closed = Math.round(detected * 0.55);
  const total = API_DETAILS.length;
  const nonCompliant = Math.min(total, sevs.reduce((a, s) => a + NON_COMPLIANT_BY_SEV[s], 0));
  const compliant = total - nonCompliant;
  const open = detected - closed;
  const detectedDaily = spread(detected, days, 1), closedDaily = spread(closed, days, 2);
  const ncSeries = drift(nonCompliant, days, 3).map(n => Math.min(total, n));
  return {
    from: fromIso,
    to: toIso,
    days: dates,
    score: { compliant, total, percent: total ? Math.round((compliant / total) * 1000) / 10 : null },
    kpis: {
      non_compliant_apis: { value: nonCompliant, series: ncSeries },
      open_findings: { value: open, series: drift(open, days, 4) },
      compliant_apis: { value: compliant, series: ncSeries.map(n => total - n) },
      closed_findings: { value: closed, series: cumulative(closed, days, 5) },
    },
    by_category,
    detected_vs_closed: {
      detected,
      closed,
      series: dates.map((date, i) => ({ date, detected: detectedDaily[i]!, closed: closedDaily[i]! })),
    },
    datatypes: DATATYPES.map(([type, apis]) => ({ type, apis })),
    by_owasp,
    unmapped: { policies: UNMAPPED_POLICIES, counts: unmapped, total: totalOf(unmapped) },
  };
}

// The range from and to, or the last 30 days; null when they are not ISO times.
function range(url: URL): { from: string; to: string; days: number } | null {
  const to = url.searchParams.get('to') ?? new Date().toISOString();
  const from = url.searchParams.get('from') ?? new Date(Date.parse(to) - 30 * DAY).toISOString();
  if (Number.isNaN(Date.parse(from)) || Number.isNaN(Date.parse(to))) return null;
  return { from, to, days: Math.max(1, (Date.parse(to) - Date.parse(from)) / DAY) };
}

// Fake APIs with their calls from data.ts usage, scaled by days. APIs without 5xx in the fake data get a few
// on a fixed pattern, so Most Failing has rows.
export function topApis(days: number): TopApi[] {
  const scale = days / 30;
  return API_DETAILS.filter(a => a.usage.calls > 0).map((a, i) => {
    const calls = Math.round(a.usage.calls * scale);
    const counted = Object.entries(a.usage.status_counts ?? {}).filter(([code]) => code.startsWith('5')).reduce((n, [, c]) => n + c, 0);
    const rate = counted ? counted / a.usage.calls : i % 4 === 1 ? 0.064 : i % 5 === 2 ? 0.012 : 0;
    const errors = Math.round(calls * rate);
    const exposure = a.exposure === 'unknown' ? null : (a.exposure as TrafficScope);
    return { api_ref: a.api_ref, method: a.method, path: a.path_template, service: a.service, calls, errors_5xx: errors, error_rate: calls ? errors / calls : 0, exposure, open_findings: i < 5 ? (i % 3) + 1 : 0 };
  });
}

const CLIENTS: { ip: string; scope: TrafficScope; share: number; partner_name: string | null }[] = [
  { ip: '203.0.113.24', scope: 'public', share: 0.21, partner_name: null },
  { ip: '10.0.3.15', scope: 'internal', share: 0.17, partner_name: null },
  { ip: '198.51.100.10', scope: 'partner', share: 0.12, partner_name: 'PG Partner' },
  { ip: '203.0.113.77', scope: 'public', share: 0.08, partner_name: null },
  { ip: '10.0.7.42', scope: 'internal', share: 0.06, partner_name: null },
  { ip: '192.168.4.20', scope: 'internal', share: 0.03, partner_name: null },
];

export function trafficByScope(from: string, to: string, days: number): TrafficByScope {
  const apis = topApis(days);
  const total = apis.reduce((n, a) => n + a.calls, 0);
  // APIs with no known scope count as internal here.
  const of = (scope: TrafficScope) => apis.filter(a => (a.exposure ?? 'internal') === scope).reduce((n, a) => n + a.calls, 0);
  // Always public, partner, internal; percents add up to 100 (all 0 without calls), as on the backend.
  const scopes = (['public', 'partner', 'internal'] as const).map(scope => ({ scope, calls: of(scope), percent: total ? Math.round((of(scope) / total) * 1000) / 10 : 0 }));
  if (total) scopes[2]!.percent = Math.round((100 - scopes[0]!.percent - scopes[1]!.percent) * 10) / 10;
  return {
    from, to, total_calls: total, scopes, truncated: false,
    top_clients: CLIENTS.slice(0, 5).map(c => ({ ip: c.ip, scope: c.scope, calls: Math.round(total * c.share), partner_name: c.partner_name })),
  };
}

export const overviewHandlers = [
  http.get(`${BASE}/overview/policy-summary`, async ({ request }) => {
    await delay(LATENCY_MS);
    const url = new URL(request.url);
    const to = url.searchParams.get('to') ?? new Date().toISOString();
    const from = url.searchParams.get('from') ?? new Date(Date.parse(to) - 30 * DAY).toISOString();
    if (Number.isNaN(Date.parse(from)) || Number.isNaN(Date.parse(to))) return problem(422, 'Validation error', 'from and to must be ISO times');
    // Comma separated as on /findings (repeated also works); none means every severity.
    const asked = url.searchParams.getAll('severity').flatMap(s => s.split(',')).map(s => s.trim()).filter(Boolean);
    const bad = asked.find(s => !(SEVS as string[]).includes(s));
    if (bad) return problem(422, 'Validation error', `Unknown severity ${bad}`);
    return HttpResponse.json(policySummary(from, to, asked.length ? (asked as Sev[]) : SEVS));
  }),
  http.get(`${BASE}/overview/top-apis`, async ({ request }) => {
    await delay(LATENCY_MS);
    const url = new URL(request.url), r = range(url);
    if (!r) return problem(422, 'Validation error', 'from and to must be ISO times');
    const by = url.searchParams.get('by') ?? 'calls';
    if (by !== 'calls' && by !== 'errors') return problem(422, 'Validation error', 'by must be calls or errors');
    const limit = Math.min(50, Math.max(1, Number(url.searchParams.get('limit') ?? 5) || 5));
    // Like the backend: counts cover the whole analysis period (the fake's 30 days), whatever from and to say.
    const rows = topApis(30);
    const counts_to = new Date().toISOString(), counts_from = new Date(Date.now() - 30 * DAY).toISOString();
    // By errors lists only APIs with at least one 5xx.
    const items = by === 'calls' ? rows.sort((a, b) => b.calls - a.calls) : rows.filter(a => a.errors_5xx > 0).sort((a, b) => b.errors_5xx - a.errors_5xx);
    return HttpResponse.json({ by, from: r.from, to: r.to, counts_from, counts_to, items: items.slice(0, limit) } satisfies TopApis);
  }),
  http.get(`${BASE}/overview/traffic-by-scope`, async ({ request }) => {
    await delay(LATENCY_MS);
    const r = range(new URL(request.url));
    if (!r) return problem(422, 'Validation error', 'from and to must be ISO times');
    return HttpResponse.json(trafficByScope(r.from, r.to, r.days));
  }),
];

// Nothing to reset yet: the answer is worked out from the query alone.
export const resetOverviewMocks = () => {};
