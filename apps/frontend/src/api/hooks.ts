// Data hooks. Screens use these and never call fetch themselves.
// Result hooks take the pinned runId explicitly so every result request carries run_id.
import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ApiError, apiGet, request } from './client';
import { latestStatusQuery } from './run';
import { validAssessmentScore } from './assessment-score';
import type {
  DataFlows,
  TableReach,
  ExploreDirection,
  FlowExplore,
  FlowGraph,
  ClientIpPage,
  SourceName,
  ApiDetail,
  ApiListItem,
  ApiPage,
  ApiFacets,
  ApiListQuery,
  Job,
  JobAccepted,
  JobStatus,
  Page,
  ServiceItem,
  StatusResponse,
  AssetOverview,
  Assessments,
  FrameworkChecks,
  ApiImpact,
  SensitiveTypes,
} from './types';

export const JOB_POLL_MS = 2_000;
// jobs.md: polling stops at done or failed. superseded also never changes again, so it stops too.
const JOB_FINAL: ReadonlySet<JobStatus> = new Set(['done', 'failed', 'superseded']);

// Status of the pinned run (counts, inputs). runId null means no completed run yet: read the latest.
export function useStatus(runId: string | null) {
  return useQuery<StatusResponse>(
    runId === null
      ? latestStatusQuery
      : {
          queryKey: ['status', runId],
          queryFn: ({ signal }) => apiGet<StatusResponse>('/status', { run_id: runId }, signal),
        },
  );
}

// Stored selected-run snapshot, without current freshness or global date filters.
export function useAssetOverview(runId: string | null, enabled = true) {
  return useQuery({
    queryKey: ['asset-overview', runId],
    enabled,
    queryFn: async ({ signal }) => {
      const data = await apiGet<AssetOverview>('/overview/assets', { run_id: runId }, signal);
      if (runId !== null && data.run?.run_id !== runId) throw new Error('The asset summary does not match the selected analysis.');
      const scope = data.access_scope_counts ?? { public: 0, partner: 0, internal: 0, unknown: data.counts.apis };
      if (!scope || !['public', 'partner', 'internal', 'unknown'].every(key => {
        const value = scope[key as keyof typeof scope];
        return Number.isInteger(value) && value >= 0;
      }) || Object.values(scope).reduce((sum, value) => sum + value, 0) !== data.counts.apis) {
        throw new ApiError('invalid_response', { type: 'about:blank', title: 'Invalid asset scope counts', status: 200 });
      }
      const history = data.metric_history, selectedAt = data.run ? Date.parse(data.run.finished_at) : null;
      if (!validAssessmentScore(data.assessment_score) || !Array.isArray(history) || history.length > 12 ||
          (!data.run && (history.length > 0 || data.assessment_score.status !== 'not_assessed'))) {
        throw new ApiError('invalid_response', { type: 'about:blank', title: 'Invalid assessment summary', status: 200 });
      }
      const ids = new Set<string>();
      let previous: { at: number; id: string } | null = null;
      for (const point of history) {
        const at = Date.parse(point.finished_at);
        if (typeof point.run_id !== 'string' || !point.run_id || ids.has(point.run_id) || !Number.isFinite(at) ||
            selectedAt === null || !Number.isFinite(selectedAt) || at > selectedAt ||
            (at === selectedAt && point.run_id > data.run!.run_id) ||
            (previous && (at < previous.at || (at === previous.at && point.run_id <= previous.id))) ||
            ![point.apis, point.priority_p1_p2, point.external_apis, point.sensitive_apis].every(n => Number.isSafeInteger(n) && n >= 0) ||
            (point.external_access_apis !== undefined && (!Number.isSafeInteger(point.external_access_apis) ||
              point.external_access_apis < 0 || point.external_access_apis > point.apis)) ||
            [point.priority_p1_p2, point.external_apis, point.sensitive_apis].some(n => n > point.apis)) {
          throw new ApiError('invalid_response', { type: 'about:blank', title: 'Invalid metric history', status: 200 });
        }
        ids.add(point.run_id); previous = { at, id: point.run_id };
      }
      const last = history.at(-1);
      if (last && (last.run_id !== data.run?.run_id || Date.parse(last.finished_at) !== selectedAt ||
          last.apis !== data.counts.apis || last.priority_p1_p2 !== data.counts.by_priority.P1 + data.counts.by_priority.P2 ||
          last.external_apis !== data.counts.exposed_apis || last.sensitive_apis !== data.counts.sensitive_apis ||
          (last.external_access_apis !== undefined && last.external_access_apis !== scope.public + scope.partner))) {
        throw new ApiError('invalid_response', { type: 'about:blank', title: 'Invalid metric history', status: 200 });
      }
      return { ...data, access_scope_counts: scope };
    },
  });
}

// Server-wide label aggregation for this selected run; never derive it from one API page.
export function useSensitiveTypes(runId: string) {
  return useQuery({
    queryKey: ['sensitive-types', runId],
    queryFn: ({ signal }) => apiGet<SensitiveTypes>('/sensitive/types', { run_id: runId }, signal),
  });
}

// Current readiness for a precisely scoped target. Never reuse another run/API response.
export function useAssessments(runId: string | null, apiRef: string | null = null) {
  return useQuery({
    queryKey: ['assessments', runId, apiRef],
    queryFn: async ({ signal }) => {
      if ((runId !== null && (!runId.length || runId.length > 200)) ||
          (apiRef !== null && (!apiRef.length || apiRef.length > 2000))) {
        throw new ApiError('problem', { type: 'about:blank', title: 'Invalid assessment target', status: 422 });
      }
      const data = await apiGet<Assessments>('/assessments', { run_id: runId, api_ref: apiRef }, signal);
      if (!data || !validAssessmentScore(data.score) || (runId !== null && data.run?.run_id !== runId) ||
          (data.run !== null && (typeof data.run?.run_id !== 'string' || !data.run.run_id)) ||
          data.api_ref !== apiRef || (apiRef !== null && data.run === null) ||
          data.readiness?.framework !== 'not_configured' || data.readiness?.model !== 'not_connected' ||
          data.readiness?.execution !== 'not_started' ||
          !Array.isArray(data.history) || data.history.length !== 0 ||
          !Array.isArray(data.results) || data.results.length !== 0) {
        throw new ApiError('invalid_response', { type: 'about:blank', title: 'Invalid assessment response', status: 200 });
      }
      return data;
    },
  });
}

// Who calls one API and what it reaches, from the run's flow graph. Fetched only when the user opens it.
export function useApiImpact(runId: string | null, apiRef: string, enabled: boolean) {
  return useQuery({
    queryKey: ['api-impact', runId, apiRef], enabled,
    queryFn: ({ signal }) => apiGet<ApiImpact>('/apis/' + apiRef + '/impact', { run_id: runId }, signal),
  });
}

// Framework checks judged by fixed rules from the run's facts (no model call).
export function useFrameworkChecks(runId: string | null) {
  return useQuery({
    queryKey: ['framework-checks', runId],
    queryFn: async ({ signal }) => {
      // An empty or oversized run id is refused here, never replaced by the latest run.
      if (runId !== null && (!runId.length || runId.length > 200)) {
        throw new ApiError('problem', { type: 'about:blank', title: 'Invalid assessment target', status: 422 });
      }
      const data = await apiGet<FrameworkChecks>('/framework-checks', { run_id: runId }, signal);
      if (!data || !Array.isArray(data.areas) || (runId !== null && data.run?.run_id !== runId)) {
        throw new ApiError('invalid_response', { type: 'about:blank', title: 'Invalid framework checks response', status: 200 });
      }
      return data;
    },
  });
}

// Filters and sort are part of the key, so changing them starts again from the first page.
export function useApis(runId: string, filters: ApiListQuery) {
  return useInfiniteQuery({
    queryKey: ['apis', runId, filters],
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) =>
      apiGet<Page<ApiListItem>>(
        '/apis',
        { ...filters, run_id: runId, cursor: pageParam },
        signal,
      ),
    getNextPageParam: last => last.next_cursor,
    // A new sort or filter keeps the old rows (and the column titles) on screen until the new ones come.
    placeholderData: keepPreviousData,
  });
}

// One numbered page of the API list (Inventory). page counts from 1.
export function useApiPage(runId: string, filters: ApiListQuery, page: number, size: number) {
  return useQuery({
    queryKey: ['apis', runId, filters, 'page', page, size],
    queryFn: ({ signal }) =>
      apiGet<ApiPage>('/apis', { ...filters, run_id: runId, limit: size, offset: (page - 1) * size }, signal),
    // A new page, sort or filter keeps the old rows (and the column titles) on screen until the new ones come.
    placeholderData: keepPreviousData,
  });
}

const apiDetailQuery = (runId: string, apiRef: string) => ({
  queryKey: ['api', runId, apiRef],
  queryFn: ({ signal }: { signal: AbortSignal }) =>
    apiGet<ApiDetail>(`/apis/${encodeURIComponent(apiRef)}`, { run_id: runId }, signal),
});

export function useApiDetail(runId: string, apiRef: string, enabled = true) {
  return useQuery({ ...apiDetailQuery(runId, apiRef), enabled });
}

export function useSaveApiOwners(runId: string, apiRef: string) {
  const queries = useQueryClient();
  return useMutation({
    mutationFn: async ({ mode, owners, baseVersion }: {
      mode: 'automatic' | 'codeowners' | 'manual'; owners: string[]; baseVersion: number;
    }) => (await request('PUT', `/apis/${encodeURIComponent(apiRef)}/owners`, {
      body: { run_id: runId, base_version: baseVersion, mode, owners },
    })).data,
    onSuccess: () => queries.invalidateQueries({ queryKey: ['api', runId, apiRef] }),
    onError: () => queries.invalidateQueries({ queryKey: ['api', runId, apiRef] }),
  });
}

// Every matching API for one query, all pages read (500 per request).
// Flows enables filtered highlights on selection; Coverage reads the whole list.
export function useAllApis(runId: string, query: Omit<ApiListQuery, 'limit'>, enabled = true) {
  return useQuery({
    queryKey: ['apis-all', runId, query],
    enabled,
    queryFn: async ({ signal }) => {
      const items: ApiListItem[] = [];
      const seen = new Set<string>();
      let cursor: string | null = null;
      do {
        const page: Page<ApiListItem> = await apiGet('/apis', { ...query, run_id: runId, cursor, limit: 500 }, signal);
        items.push(...page.items);
        cursor = page.next_cursor;
        if (cursor && seen.has(cursor)) throw new Error('Repeated API page cursor');
        if (cursor) seen.add(cursor);
      } while (cursor);
      return items;
    },
  });
}

// Service names for the Inventory filter. Reads every page; the list is small (one row per service).
// Values the Inventory filters can take in the run, with how many APIs have each.
export function useApiFacets(runId: string) {
  return useQuery({
    queryKey: ['api-facets', runId],
    queryFn: ({ signal }) => apiGet<ApiFacets>('/apis/facets', { run_id: runId }, signal),
  });
}

export function useServices(runId: string) {
  return useQuery({
    queryKey: ['services', runId],
    queryFn: async ({ signal }) => {
      const items: ServiceItem[] = [];
      let cursor: string | null = null;
      do {
        const page: Page<ServiceItem> = await apiGet('/services', { run_id: runId, cursor, limit: 500 }, signal);
        items.push(...page.items);
        cursor = page.next_cursor;
      } while (cursor);
      return items;
    },
  });
}

// layers undefined = every layer (the API default). The screen keeps at least one layer on,
// because an empty list would be dropped from the URL and read as "all".
export function useFlow(runId: string, layers: readonly SourceName[] | undefined) {
  return useQuery({
    queryKey: ['flow', runId, layers ?? 'all'],
    queryFn: ({ signal }) => apiGet<FlowGraph>('/flow', { run_id: runId, layers }, signal),
    // Keep the old graph on screen while another layer set loads.
    placeholderData: keepPreviousData,
  });
}

// Per sensitive data type: where it is received, returned, passed on, stored, sent out and logged (computed per request).
export function useDataFlows(runId: string, enabled = true) {
  return useQuery({
    queryKey: ['flow-data-flows', runId],
    queryFn: ({ signal }) => apiGet<DataFlows>('/flow/data-flows', { run_id: runId }, signal),
    enabled,
  });
}

// One server page, never an eager full-address download or an appended list.
export function useClientIps(runId: string, nodeId: string, q: string, cursor: string | null) {
  return useQuery({
    queryKey: ['flow-client-ips', runId, nodeId, q, 20, cursor],
    queryFn: async ({ signal }) => {
      const page = await apiGet<ClientIpPage>('/flow/client-ips', { run_id: runId, node_id: nodeId, q, limit: 20, cursor }, signal);
      if (page.run_id !== runId || page.node_id !== nodeId || page.items.length > 20 ||
          new Set(page.items.map(row => row.ip)).size !== page.items.length ||
          (page.next_cursor !== null && page.next_cursor === cursor)) {
        throw new Error('Invalid source IP page.');
      }
      return page;
    },
    retry: false,
  });
}

export interface ExploreQuery {
  focus: string;
  direction: ExploreDirection;
  depth: number;
  layers: readonly SourceName[] | undefined;
}

// Pages walk the trace list (traces_cursor). The graph is the same on every page; screens read page 1.
export function useFlowExplore(runId: string, q: ExploreQuery, enabled = true) {
  return useInfiniteQuery({
    queryKey: ['flow-explore', runId, q],
    enabled,
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) =>
      apiGet<FlowExplore>(
        '/flow/explore',
        { run_id: runId, focus: q.focus, direction: q.direction, depth: q.depth, layers: q.layers, traces_cursor: pageParam },
        signal,
      ),
    getNextPageParam: last => last.traces.next_cursor,
    placeholderData: keepPreviousData,
  });
}

export function useJob(jobId: string | null) {
  return useQuery({
    queryKey: ['job', jobId],
    enabled: jobId !== null,
    queryFn: ({ signal }) => apiGet<Job>(`/jobs/${encodeURIComponent(jobId!)}`, undefined, signal),
    refetchInterval: q => (q.state.data && JOB_FINAL.has(q.state.data.status) ? false : JOB_POLL_MS),
  });
}

// POST that answers 202 + { job_id }. Pair with useJob(mutation.data ?? null).
export function useStartJob(path: string) {
  return useMutation({
    mutationFn: async (body: unknown) => {
      const res = await request<JobAccepted>('POST', path, { body });
      if (res.status !== 202 || typeof res.data?.job_id !== 'string') {
        throw new ApiError('invalid_response', {
          type: 'about:blank',
          title: 'Unexpected response',
          status: res.status,
          detail: `Expected 202 with job_id from ${path}`,
        });
      }
      return res.data.job_id;
    },
  });
}

// The APIs that reach each table of a database node, directly or through calls, and which are external.
export function useTableReach(runId: string, nodeId: string, enabled = true) {
  return useQuery({
    queryKey: ['table-reach', runId, nodeId], enabled, retry: false,
    queryFn: ({ signal }) => apiGet<TableReach>('/flow/table-reach', { run_id: runId, node: nodeId }, signal),
  });
}
