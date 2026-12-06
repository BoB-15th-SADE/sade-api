// Inventory state kept in the address (#/inventory?external=public&sensitive=true&sort=external), so
// reload and Back show the same list. Lists are comma separated; unknown values are dropped.
import {
  ACCESS_SCOPES,
  API_STATUSES,
  AUTH_SUMMARIES,
  EXTERNALS,
  EXPOSURES,
  SORT_KEYS,
  SOURCE_FILTERS,
  API_STATES,
  type ApiStateValue,
  PRIORITY_GRADES, PRIORITY_STATUSES, ROW_KINDS,
  type AccessScope,
  type PriorityGrade, type PriorityStatus, type RowKind,
  type ApiListQuery,
  type ApiSort,
  type ApiStatus,
  type AuthSummary,
  type External,
  type Exposure,
  type SortKey,
  type SourceFilter,
  type UsageReason,
} from '../../api/types';
import { ANALYSIS_STATES, type AnalysisState } from '../../api/analysis';

export const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', '*'] as const;

export interface InventoryFilters {
  priority_grade: PriorityGrade[];
  priority_status: PriorityStatus[];
  service: string[];
  external: External[];
  access_scope: AccessScope[];
  exposure: Exposure[];
  sensitive: boolean | undefined;
  analysis_status: AnalysisState | undefined;
  auth: AuthSummary[];
  status: ApiStatus[];
  source: SourceFilter[];
  method: string[];
  usage: UsageReason[];
  label: string[];
  gateway_bypass: boolean;
  state: ApiStateValue[];
  // Empty: APIs only (the server's default). Rows that are not APIs show only when picked here.
  kind: RowKind[];
}

export const FILTER_KEYS = [
  'priority_grade', 'priority_status',
  'service', 'external', 'access_scope', 'exposure', 'sensitive', 'analysis_status', 'auth', 'status', 'source', 'method', 'usage', 'label',
  'gateway_bypass', 'state', 'kind', 'q', 'added_since_run_id', 'added_since_scan_id',
] as const;

const listOf = <T extends string>(v: string | null, allowed?: readonly T[]): T[] =>
  (v ?? '').split(',').filter((x): x is T => x !== '' && (!allowed || (allowed as readonly string[]).includes(x)));

// The server orders stored priority, with stable API keys and unassessed rows last.
export const DEFAULT_SORT: ApiSort = 'priority';
// Rows per request (api.md 1장 list default).
export const PAGE_SIZE = 50;

export function readSort(v: string | null): ApiSort {
  const key = v?.startsWith('-') ? v.slice(1) : v;
  return key && (SORT_KEYS as readonly string[]).includes(key) ? (v as ApiSort) : DEFAULT_SORT;
}

// Old addresses with tabs (?tab=shadow, ?tab=sensitive, from Overview and Flows) open the same
// rows as a filter.
export function readInventoryParams(p: URLSearchParams) {
  const tab = p.get('tab');
  const sensitive = p.get('sensitive');
  const filters: InventoryFilters = {
    priority_grade: listOf(p.get('priority_grade'), PRIORITY_GRADES),
    priority_status: listOf(p.get('priority_status'), PRIORITY_STATUSES),
    service: listOf(p.get('service')),
    external: listOf(p.get('external'), EXTERNALS),
    access_scope: listOf(p.get('access_scope'), ACCESS_SCOPES),
    exposure: listOf(p.get('exposure'), EXPOSURES),
    sensitive: sensitive === 'true' || tab === 'sensitive' ? true : sensitive === 'false' ? false : undefined,
    analysis_status: listOf(p.get('analysis_status'), ANALYSIS_STATES)[0],
    auth: listOf(p.get('auth'), AUTH_SUMMARIES),
    // Spec Status and Calls left the screen (12-06 meeting). An old address keeps no filter the bar cannot show:
    // its Shadow (?tab=shadow, ?status=shadow) opens the State filter, the rest is dropped.
    status: [],
    source: listOf(p.get('source'), SOURCE_FILTERS),
    method: listOf(p.get('method'), METHODS),
    usage: [],
    label: listOf(p.get('label')),
    gateway_bypass: p.get('gateway_bypass') === 'true',
    state: [...new Set([...listOf(p.get('state'), API_STATES),
      ...(tab === 'shadow' || listOf(p.get('status'), API_STATUSES).includes('shadow') ? (['shadow'] as const) : [])])],
    kind: listOf(p.get('kind'), ROW_KINDS),
  };
  const sort = readSort(p.get('sort'));
  const q = p.get('q')?.trim() || undefined;
  const query: ApiListQuery = {
    priority_grade: filters.priority_grade.length ? filters.priority_grade : undefined,
    priority_status: filters.priority_status.length ? filters.priority_status : undefined,
    scan_id: p.get('scan_id')?.trim() || undefined,
    added_since_run_id: p.get('added_since_run_id')?.trim() || undefined,
    added_since_scan_id: p.get('added_since_scan_id')?.trim() || undefined,
    service: filters.service.length ? filters.service : undefined,
    external: filters.external.length ? filters.external : undefined,
    access_scope: filters.access_scope.length ? filters.access_scope : undefined,
    exposure: filters.exposure.length ? filters.exposure : undefined,
    sensitive: filters.sensitive,
    analysis_status: filters.analysis_status,
    auth: filters.auth.length ? filters.auth : undefined,
    status: filters.status.length ? filters.status : undefined,
    source: filters.source.length ? filters.source : undefined,
    method: filters.method.length ? filters.method : undefined,
    usage: filters.usage.length ? filters.usage : undefined,
    label: filters.label.length ? filters.label : undefined,
    gateway_bypass: filters.gateway_bypass || undefined,
    state: filters.state.length ? filters.state : undefined,
    kind: filters.kind.length ? filters.kind : undefined,
    q,
    sort,
    limit: PAGE_SIZE,
  };
  return { filters, sort, q, query };
}

// Clicking a column title: first click sorts that column (values to watch first), the next click
// reverses it, the next goes back.
export const nextSort = (current: ApiSort, key: SortKey): ApiSort => (current === key ? (`-${key}` as ApiSort) : key);

export const sortOf = (current: ApiSort, key: SortKey): 'asc' | 'desc' | null =>
  current === key ? 'asc' : current === `-${key}` ? 'desc' : null;
