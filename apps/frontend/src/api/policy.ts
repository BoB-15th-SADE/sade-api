// Policy tab endpoints (contract v0 from the Backend session). Typed by hand until they reach openapi.json.
import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient, type QueryKey } from '@tanstack/react-query';
import { apiGet, request, ApiError, type Query } from './client';
import type { components } from './schema.gen';
import { useLang } from '../i18n/i18n';

export type RuleMode = 'field' | 'value';
export interface SensitiveRule { id: string; mode: RuleMode; names: string[]; pattern: string | null; enabled: boolean; builtin: boolean;
  exact?: boolean; modified?: boolean; default_names?: string[]; default_pattern?: string | null; validator?: string | null }
// Data impact of a type for API priority: impact is what priority uses, default_impact the built-in level.
export type DataImpact = 'high' | 'medium' | 'low';
export interface SensitiveType { id: string; label: string; category: string; enabled?: boolean; builtin?: boolean; rules?: SensitiveRule[]; impact?: DataImpact; default_impact?: DataImpact }
// The backend on dev-v2 still answers read_only: true without version or rules; the editor stays off then.
// Saved field rules reach CSV, streams and code/spec classification; value rules apply only where values exist.
export const RULE_ENGINES = ['csv_upload', 'syslog', 'kafka', 'code_scan'] as const;
export type RuleEngine = (typeof RULE_ENGINES)[number];
export interface SensitiveRules {
  version?: number; read_only: boolean; types: SensitiveType[];
  applies_to?: RuleEngine[]; not_applied_to?: RuleEngine[];
}
// GET /rules/sensitive/applied: which rules version each engine runs now, and rules an engine cannot use.
export type EngineState = 'synced' | 'pending' | 'not_written' | 'not_connected';
export interface RulesApplied {
  rules_version: number; current: string;
  engines: { engine: RuleEngine; state: EngineState; version: string | null }[];
  skipped: { rule: string; engines: RuleEngine[]; reason: string }[];
}
// exact (field rules): the names match only as written (case, - and _ ignored), not variants such as userEmail.
export interface CustomRule { type_id: string; mode: RuleMode; names: string[]; pattern: string | null; enabled: boolean; exact?: boolean }
export type BuiltinRuleOverride = Pick<CustomRule, 'names' | 'pattern' | 'enabled' | 'exact'>;
export interface SensitiveRulesPut { base_version: number; enabled_types: string[]; custom_rules: CustomRule[]; impacts?: Record<string, DataImpact>;
  builtin_overrides?: Record<string, BuiltinRuleOverride> }
export interface RuleTest { mode: RuleMode; names?: string[]; pattern?: string; sample: string; builtin_rule_id?: string }
export interface RuleTestResult { matched: boolean; matches: string[] }

export type Settings = components['schemas']['Settings'];
export type PartnerIp = components['schemas']['PartnerIp'];
export type Scope = 'public' | 'partner' | 'internal';
// While internal_networks is empty the backend treats these private ranges as internal (applied: true).
export interface ScopeDefaults { default_internal_networks: string[]; applied: boolean }
export interface ScopeTest { client_ip: string; forwarded_for?: string[] }
export interface ScopeTestResult { scope: Scope; matched: string | null; effective_ip: string }

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];
// availability, data_needed, akto_ref and owasp come with the Akto-based catalog; older backends leave them out.
export interface Policy {
  id: string; name: string; severity: Severity; category: string; enabled: boolean; builtin: boolean; yaml: string;
  // needs_data and unsupported policies are always off; the backend answers 422 when one is switched on.
  availability?: 'ready' | 'needs_data' | 'unsupported'; data_needed?: string[]; akto_ref?: string | null; owasp?: string | null;
  // 'akto' policies keep the Akto template text as their YAML.
  format?: 'sade' | 'akto'; unsupported_reason?: string | null;
  // Text for the Findings detail panel; a block is hidden while its text is missing.
  summary?: string; impact?: string; remediation?: string;
  // Built-in policies edited away from their original; default_yaml is that original (proposed to the Backend).
  modified?: boolean; default_yaml?: string | null;
  // Policies with weak evidence start off; off_reason (in the request language) says why.
  default_enabled?: boolean; off_reason?: string | null;
}
// Category ids in catalog order, with names that stay English in both languages.
export const POLICY_CATEGORIES: [string, string][] = [
  ['auth', 'Authentication & Access'],
  ['data', 'Sensitive Data Exposure'],
  ['inventory', 'Inventory Management'],
  ['exposure', 'Exposed Admin / Debug / Config'],
  ['headers', 'Security Headers & Cookies'],
  ['availability', 'Rate Limiting & Availability'],
  ['egress', 'Data Egress'],
];
// Policies grouped by category: catalog order first, then any category the catalog does not name.
export function byCategory(items: Policy[]): { id: string; label: string; items: Policy[] }[] {
  const known = new Map(POLICY_CATEGORIES);
  const ids = [...POLICY_CATEGORIES.map(([id]) => id), ...new Set(items.map(p => p.category).filter(c => !known.has(c)))];
  return ids.map(id => ({ id, label: known.get(id) ?? id, items: items.filter(p => p.category === id) })).filter(g => g.items.length);
}
export const needsData = (p: Policy) => p.availability === 'needs_data';
export const unsupported = (p: Policy) => p.availability === 'unsupported';
// Policies that can never be switched on today.
export const lockedOff = (p: Policy) => needsData(p) || unsupported(p);
export interface Policies { items: Policy[] }
export interface PolicyPut { enabled?: boolean; yaml?: string }
export interface Validation { valid: boolean; errors: { line: number; msg: string }[] }
export interface PolicyRun { run_at: string; policies: number; findings: number }

export const FINDING_STATUSES = ['open', 'acknowledged', 'resolved'] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];
// API labels read "GET /path"; flows read "source → destination" with method and path null.
// method and path stay optional so older answers and the Overview's own targets still fit.
export interface FindingTarget { kind: 'api' | 'flow'; ref: string; label: string; method?: string | null; path?: string | null }
export interface Finding {
  id: string;
  policy_id: string;
  policy_name: string;
  category: string;
  owasp: string | null;
  severity: Severity;
  target: FindingTarget;
  evidence: string;
  // Empty for flows.
  response_codes: number[];
  first_seen: string;
  last_seen: string;
  status: FindingStatus;
  status_changed_at: string | null;
  // How a resolved finding was closed, and how often it came back. Not sent by the backend yet.
  resolution?: 'target_removed' | 'no_longer_detected' | 'manual' | null;
  reopen_count?: number;
  // The policy's text for the detail panel; null when the policy left the catalog, missing in older answers.
  policy?: FindingPolicyText | null;
}
export interface FindingPolicyText { summary: string; impact: string; remediation: string }
// total and counts follow every filter of the query.
export interface Findings { items: Finding[]; next_cursor: string | null; counts: Record<Severity, number>; total: number }
// The only sorts the backend knows; other columns are not sortable.
export const FINDING_SORTS = ['severity', 'first_seen', 'last_seen', 'category'] as const;
export type FindingSort = (typeof FINDING_SORTS)[number];
export type SortOrder = 'asc' | 'desc';
// status, category, severity and policy also take comma separated lists.
export interface FindingsQuery {
  severity?: string; policy?: string; q?: string; status?: string; category?: string; sort?: FindingSort; order?: SortOrder;
}

// Security checks for one API, fail first then severity. total is pass + fail; not_applicable and needs_data stay out.
// 404 means no result run or no such API yet.
export type CheckStatus = 'pass' | 'fail' | 'not_applicable' | 'needs_data';
export interface CheckItem {
  policy_id: string; name: string; category: string; severity: Severity; status: CheckStatus; evidence: string | null; finding_id: string | null;
}
export interface Checks { api: { ref: string; method: string; path: string; label: string }; passed: number; total: number; items: CheckItem[] }

// from and to are null when nothing was asked for and no logs are stored; buckets is empty then.
export interface Timeline { bucket_seconds: number; from: string | null; to: string | null; buckets: { t: string; calls: number; errors: number }[] }

const key = (path: string, query?: Query): QueryKey => ['policy', path, query];

// Paths whose policy names and texts come back in the screen language (?lang=en|ko, default en).
// Older backends ignore the parameter, so the screen still works there.
const LANG_PATHS = ['/policies', '/policies/checks', '/findings', '/overview/policy-summary'];
export const withLang = (path: string, query: Query | undefined, lang: string): Query | undefined =>
  LANG_PATHS.includes(path) ? { ...query, lang } : query;

export function usePolicyGet<T>(path: string, query?: Query) {
  const q = withLang(path, query, useLang().lang);
  return useQuery({ queryKey: key(path, q), queryFn: ({ signal }) => apiGet<T>(path, q, signal) });
}

// Writes refresh every policy query. A 409 means someone saved first, so the screen reloads the new version.
export function usePolicyWrite<T, V>(method: string, path: string | ((v: V) => string), refresh = true, toBody: (v: V) => unknown = v => v) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: async (v: V) => (await request<T>(method, typeof path === 'string' ? path : path(v), { body: toBody(v) })).data,
    onSuccess: () => { if (refresh) void client.invalidateQueries({ queryKey: ['policy'] }); },
    onError: error => { if (isConflict(error)) void client.invalidateQueries({ queryKey: ['policy'] }); },
  });
}

// Every /findings read goes through here, so the shared parameter (lang) is added in one place.
// lang sits in the query key too, so switching the language asks again.
const getFindings = (query: Query, lang: string, signal?: AbortSignal) => apiGet<Findings>('/findings', withLang('/findings', query, lang), signal);

export function useFindings(query: FindingsQuery, limit = 50) {
  const { lang } = useLang();
  return useInfiniteQuery({
    queryKey: ['policy', '/findings', query, limit, lang],
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) => getFindings({ ...query, limit, cursor: pageParam ?? undefined }, lang, signal),
    getNextPageParam: last => last.next_cursor,
    // Rows stay on screen while a new sort, filter or search loads.
    placeholderData: keepPreviousData,
  });
}

// One numbered page of findings (offset paging; the backend refuses cursor and offset together).
export function useFindingsPage(query: FindingsQuery, page: { limit: number; offset: number }) {
  const { lang } = useLang();
  return useQuery({
    queryKey: ['policy', '/findings', query, page, lang],
    queryFn: ({ signal }) => getFindings({ ...query, ...page }, lang, signal),
    placeholderData: keepPreviousData,
  });
}

// The answer is the finding again, in the screen language, so the open panel keeps its language.
export function useFindingStatus() {
  const { lang } = useLang();
  return usePolicyWrite<Finding, { id: string; status: FindingStatus }>('PATCH', v => `/findings/${encodeURIComponent(v.id)}?lang=${lang}`, true, v => ({ status: v.status }));
}

// enabled: false holds the request until the screen shows the checks (a tab opens).
export function useChecks(apiRef: string, enabled = true) {
  const q = withLang('/policies/checks', { api_ref: apiRef }, useLang().lang)!;
  return useQuery({ queryKey: key('/policies/checks', q), queryFn: ({ signal }) => apiGet<Checks>('/policies/checks', q, signal), enabled });
}

export const isConflict = (e: unknown) => e instanceof ApiError && e.status === 409;

// Field names come one per line or comma separated: "cust_eml, receiver_email".
export const splitNames = (text: string) => [...new Set(text.split(/[,\n]/).map(s => s.trim()).filter(Boolean))];

// ---------- Overview compliance summary (GET /overview/policy-summary, from the Backend session) ----------
// from and to are ISO times; severity is a comma separated list, as on /findings, and is left out for all severities.
export interface SummaryQuery { from: string; to: string; severity?: string }
export interface Kpi { value: number; series: number[] }
export interface SeverityCounts { critical: number; high: number; medium: number; low: number }
// by_category lists only categories with open findings.
export interface CategorySummary { key: string; label: string; owasp: string | null; counts: SeverityCounts; total: number }
// One OWASP API Top 10 2023 item; policies is how many policies check it (0: SADE cannot check it).
export interface OwaspSummary { owasp: string; title: string; policies: number; counts: SeverityCounts; total: number }
export interface PolicySummary {
  from: string; to: string;
  // UTC dates (YYYY-MM-DD) every series follows; empty, like every series, when there is nothing yet.
  days: string[];
  // percent is 0 to 100, null when there are no APIs to score.
  score: { compliant: number; total: number; percent: number | null };
  kpis: { non_compliant_apis: Kpi; open_findings: Kpi; compliant_apis: Kpi; closed_findings: Kpi };
  by_category: CategorySummary[];
  detected_vs_closed: { detected: number; closed: number; series: { date: string; detected: number; closed: number }[] };
  datatypes: { type: string; apis: number }[];
  // Always the 10 items in order, and the policies no OWASP item covers (policies counts needs_data ones too; 0 means
  // SADE does not check the item). Older backends leave both out.
  by_owasp?: OwaspSummary[];
  unmapped?: { policies: number; counts: SeverityCounts; total: number };
}

// The last answer stays on screen while a new filter loads, so the page does not jump.
export function usePolicySummary(query: SummaryQuery) {
  const path = '/overview/policy-summary', q: Query = { ...query };
  return useQuery({ queryKey: key(path, q), queryFn: ({ signal }) => apiGet<PolicySummary>(path, q, signal), placeholderData: prev => prev });
}

// ---------- Overview traffic (GET /overview/top-apis and /overview/traffic-by-scope, from the Backend session) ----------
export type TrafficScope = 'public' | 'partner' | 'internal';
export interface RangeQuery { from: string; to: string }
// error_rate is 0 to 1; exposure is null when the access scope is not known.
export interface TopApi {
  api_ref: string; method: string; path: string; service: string | null;
  calls: number; errors_5xx: number; error_rate: number; exposure: TrafficScope | null; open_findings: number;
}
// calls and errors cover the whole analysis period counts_from..counts_to, not from..to (those are only echoed).
export interface TopApis { by: 'calls' | 'errors'; from: string; to: string; counts_from: string | null; counts_to: string | null; items: TopApi[] }
export interface TrafficByScope {
  from: string; to: string; total_calls: number;
  scopes: { scope: TrafficScope; calls: number; percent: number }[];
  top_clients: { ip: string; scope: TrafficScope; calls: number; partner_name: string | null }[];
  // True past 100k distinct client IPs: top_clients may then miss some.
  truncated?: boolean;
}

export const useTopApis = (by: TopApis['by'], range: RangeQuery) => usePolicyGet<TopApis>('/overview/top-apis', { by, ...range, limit: 5 });
export const useTrafficByScope = (range: RangeQuery) => usePolicyGet<TrafficByScope>('/overview/traffic-by-scope', { ...range });
