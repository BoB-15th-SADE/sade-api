// Response types for SADE backend API v1. They come from the backend's OpenAPI snapshot
// (apps/backend/openapi.json, api.md v1.6.3) through schema.gen.ts, which `npm run api-types` makes and
// `npm test` checks. This file only gives the generated types the names the screens use.
// Written by hand here, with the reason:
// - value lists (API_STATUSES, SOURCES...): the screens loop over them at run time; each is checked
//   below against its generated type, so a value added or dropped in the snapshot fails the build
// - Page<T>: one generic for every paged answer; checked against ApiPage, ServicePage and TracePage
// - ApiListQuery: the Inventory filters as the screen keeps them (lists); the API takes comma strings
// - Job, JobAccepted: /jobs is not in the snapshot yet (jobs.md)
import type { components, operations, paths } from './schema.gen';

type Schemas = components['schemas'];
// The 200 JSON answer of a GET path.
type Ok<P extends keyof paths> = paths[P] extends { get: { responses: { 200: { content: { 'application/json': infer R } } } } } ? R : never;
// True only when A and B are the same type; the checks below fail to compile otherwise.
type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;
const same = <A, B>(ok: Same<A, B>) => ok;

// ---------- answers ----------
export type StatusResponse = Ok<'/api/v1/status'>;
export type AssetOverview = Ok<'/api/v1/overview/assets'>;
export type AssessmentScore = AssetOverview['assessment_score'];
export type MetricHistoryPoint = AssetOverview['metric_history'][number];
export type SensitiveTypes = Ok<'/api/v1/sensitive/types'>;
export type Assessments = Ok<'/api/v1/assessments'>;
export type FrameworkChecks = Ok<'/api/v1/framework-checks'>;
export type ApiImpact = Ok<'/api/v1/apis/{api_ref}/impact'>;
export type ImpactStep = ApiImpact['upstream'][number];
export type FrameworkCheck = FrameworkChecks['areas'][number]['items'][number]['checks'][number];
export type CheckFinding = FrameworkCheck['findings'][number];
export type CheckStatus = FrameworkCheck['status'];
export type CheckRule = FrameworkCheck['rules'][number];
// Older responses may omit the Fastify evidence fields.
type DetailResult = Ok<'/api/v1/apis/{api_ref}'>;
type ScopeKeys = 'observation_reason' | 'access_scope' | 'access_scope_evidence' | 'external_access_unconfirmed' | 'auth_evidence';
export type ApiDetail = Omit<DetailResult, ScopeKeys | 'response_evidence' | 'deployment_evidence'> &
  Partial<Pick<DetailResult, ScopeKeys | 'response_evidence' | 'deployment_evidence'>>;
export type AccessScope = DetailResult['access_scope'];
export type AccessScopeEvidence = Schemas['ApiAccessScopeEvidence'];
export type AuthFinding = Schemas['ApiAuthDeclaration'] | Schemas['ApiAuthCheck'];
export type FlowGraph = Ok<'/api/v1/flow'>;
export type FlowExplore = Ok<'/api/v1/flow/explore'>;
export type TableReach = Ok<'/api/v1/flow/table-reach'>;
export type DataFlows = Ok<'/api/v1/flow/data-flows'>;
export type DataFlowType = Schemas['DataFlowType'];
export type DataFlowRow = Schemas['DataFlowRow'];
export type MissedFields = Schemas['MissedFields'];
export type MissedField = Schemas['MissedField'];
export type DataFlowTable = Schemas['DataFlowTable'];
export type PrivacySink = Schemas['PrivacySink'];
export type PrivacyTrace = Schemas['PrivacyTrace'];
export type Problem = Schemas['Problem'];

// ---------- parts ----------
export type RunRef = Schemas['RunRef'];
export type InputState = Schemas['InputState'];
export type Sources = Schemas['Sources'];
type ListResult = Schemas['ApiListItem'];
export type ApiListItem = Omit<ListResult, ScopeKeys> & Partial<Pick<ListResult, ScopeKeys>>;
export type ApiPriority = Schemas['ApiPriority'];
export type PriorityGrade = NonNullable<ApiPriority['grade']>;
export type PriorityStatus = ApiPriority['status'];
export type ApiAccess = Schemas['Access'];
export type BaseUrl = Schemas['BaseUrl'];
export type ApiUsage = Schemas['UsageSummary'];
export type ApiUsageDetail = Schemas['Usage'];
export type ApiField = Schemas['ApiField'];
export type ApiMismatch = Schemas['Mismatch'];
export type SourceLocation = Schemas['SourceLocation'];
export type CodeAccess = Schemas['CodeAccess'];
export type DbAccess = Schemas['DbAccess'];
export type ApiCode = Schemas['ApiCode'];
export type ExternalPath = Schemas['ExternalPath'];
export type ServiceItem = Schemas['ServiceItem'];
export type FlowNode = Schemas['FlowNode'];
export type ClientOrigin = Schemas['ClientOrigin'];
export type ClientIpSnapshot = Schemas['ClientIpSnapshot'];
export type ClientIpItem = Schemas['ClientIpItem'];
export type ClientIpPage = Ok<'/api/v1/flow/client-ips'>;
export type FlowEdge = Schemas['FlowEdge'];
export type EdgeApi = Schemas['EdgeApi'];
export type EdgeTable = Schemas['EdgeTable'];
// A call found in code whose destination could not be decided. It has no edge.
export type FlowUnresolved = Schemas['Unresolved'];
export type UnresolvedDatabaseEvidence = Schemas['UnresolvedDbEvidence'];
export type FlowLayer = Schemas['LayerIds'];
export type TraceItem = Schemas['TraceItem'];
export type ApiFacets = Schemas['ApiFacets'];

// ---------- values ----------
export type SourceName = keyof Sources;
export type SourceFilter = SourceName | 'unknown';
export type ApiStatus = ApiListItem['status'];
export type Auth = Schemas['AuthBySource']['code'];
export type AuthSummary = ApiAccess['auth_summary'];
export type SensitiveState = ApiListItem['sensitive_state'];
export type UsageReason = ApiUsage['reason'];
// v1.4: the one outside-reachability answer. The screen shows it as Access Scope.
export type External = ApiListItem['external'];
export type Exposure = ApiListItem['exposure'];
export type ExposureSource = ApiDetail['exposure_from'][number];
export type FieldDirection = ApiField['direction'];
export type FieldPart = ApiField['part'];
export type FieldType = ApiField['type'];
export type FlowNodeType = FlowNode['type'];
export type FlowEdgeKind = FlowEdge['kind'];
// resolved / candidate come from code; null = seen in logs only.
export type CodeResolution = FlowEdge['code'];
type ExploreParams = operations['explore_flow_api_v1_flow_explore_get']['parameters']['query'];
export type ExploreDirection = NonNullable<ExploreParams['direction']>;
// v1.6 sort keys. A leading '-' reverses. Category keys put the values to watch first.
export type ApiSort = NonNullable<NonNullable<operations['list_apis_api_v1_apis_get']['parameters']['query']>['sort']>;
export type SortKey = Exclude<ApiSort, `-${string}`>;

export const ACCESS_SCOPES = ['public', 'partner', 'internal', 'unknown'] as const;
same<(typeof ACCESS_SCOPES)[number], AccessScope>(true);
export const API_STATUSES = ['documented', 'not_in_spec', 'shadow', 'unknown'] as const;
// state.value of the list filter (GET /apis?state=); none: neither Shadow nor Zombie.
export const API_STATES = ['shadow', 'zombie', 'none'] as const;
export type ApiStateValue = (typeof API_STATES)[number];
export const SOURCES = ['code', 'spec', 'log'] as const;
export const SOURCE_FILTERS = [...SOURCES, 'unknown'] as const satisfies readonly SourceFilter[];
export const AUTH_SUMMARIES = ['required', 'none', 'mismatch', 'unknown'] as const;
export const EXTERNALS = ['public', 'none', 'unknown'] as const;
export const EXPOSURES = ['public', 'partner', 'internal', 'unknown'] as const satisfies readonly Exposure[];
export const USAGE_REASONS = ['ok', 'not_called', 'no_logs_for_service', 'undetermined', 'route_not_found', 'gateway_not_called', 'gateway_scope_incomplete'] as const;
export const SORT_KEYS = ['priority', 'path', 'service', 'base_url', 'external', 'access_scope', 'sensitive', 'auth', 'status', 'calls', 'last_seen'] as const;
export const PRIORITY_GRADES = ['P1', 'P2', 'P3', 'P4', 'P5'] as const satisfies readonly PriorityGrade[];
export const MATRIX_PRIORITY_VERSION = 'api-priority-v4';
export const LADDER_PRIORITY_VERSION = 'api-priority-v5';
export function gradesInRun(version: string | null | undefined): readonly PriorityGrade[] {
  return version === LADDER_PRIORITY_VERSION ? PRIORITY_GRADES : PRIORITY_GRADES.slice(0, 4);
}
export const PRIORITY_STATUSES = ['evaluated', 'provisional', 'unassessed'] as const satisfies readonly PriorityStatus[];
export const FLOW_NODE_TYPES = ['clients', 'host', 'service', 'database', 'external'] as const;
// What an inventory row is (GET /apis?kind=). Only `api` rows are listed and counted unless asked: the others are
// kept for Flow and API details. gateway_probe: the gateway answered it itself and no code or spec declares it;
// external_target: a call our services made to a host outside them.
export const ROW_KINDS = ['api', 'gateway_probe', 'external_target', 'observation'] as const;
export type RowKind = (typeof ROW_KINDS)[number];
export const HIDDEN_KINDS = ['gateway_probe', 'external_target', 'observation'] as const satisfies readonly RowKind[];
same<(typeof HIDDEN_KINDS)[number], keyof Schemas['HiddenCounts']>(true);
export const FLOW_EDGE_KINDS = ['http', 'route', 'database'] as const;
same<(typeof API_STATUSES)[number], ApiStatus>(true);
same<(typeof SOURCES)[number], SourceName>(true);
same<(typeof AUTH_SUMMARIES)[number], AuthSummary>(true);
same<(typeof EXTERNALS)[number], External>(true);
same<(typeof EXPOSURES)[number], Exposure>(true);
same<(typeof USAGE_REASONS)[number], UsageReason>(true);
same<(typeof SORT_KEYS)[number], SortKey>(true);
same<(typeof PRIORITY_GRADES)[number], PriorityGrade>(true);
same<(typeof PRIORITY_STATUSES)[number], PriorityStatus>(true);
same<(typeof FLOW_NODE_TYPES)[number], FlowNodeType>(true);
same<(typeof FLOW_EDGE_KINDS)[number], FlowEdgeKind>(true);

export interface Page<T> {
  items: T[];
  next_cursor: string | null;
}
// The API list also says how many APIs match, for page numbers.
export interface ApiPage extends Page<ApiListItem> {
  total: number;
}
same<Page<ListResult> & Pick<ApiPage, 'total'>, Schemas['ApiPage']>(true);
same<Page<ServiceItem>, Schemas['ServicePage']>(true);
same<Page<TraceItem>, Schemas['TracePage']>(true);

// The Inventory filters as the screen keeps them. The client sends lists as comma strings.
export interface ApiListQuery {
  priority_grade?: PriorityGrade[];
  priority_status?: PriorityStatus[];
  scan_id?: string;
  added_since_run_id?: string;
  added_since_scan_id?: string;
  service?: string[];
  method?: string[];
  status?: ApiStatus[];
  sensitive?: boolean;
  analysis_status?: import('./analysis').AnalysisState;
  source?: SourceFilter[];
  external?: External[];
  access_scope?: AccessScope[];
  exposure?: Exposure[];
  auth?: AuthSummary[];
  usage?: UsageReason[];
  label?: string[];
  gateway_bypass?: true;
  state?: ApiStateValue[];
  kind?: RowKind[];
  q?: string;
  sort?: ApiSort;
  limit?: number;
}

// GET /jobs/{job_id} (jobs.md). Not in the backend snapshot yet.
export type JobStatus = 'queued' | 'running' | 'done' | 'failed' | 'superseded';
export interface Job {
  kind: string;
  status: JobStatus;
  stage: string | null;
  progress: number | null;
  error: string | null;
  result_ref: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}
export interface JobAccepted {
  job_id: string;
}
