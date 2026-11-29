import { apiGet, request } from '../../api/client';
import type { components } from '../../api/schema.gen';
import type { Lang } from '../../i18n/i18n';

export interface RedCheckTarget {
  method: string;
  path: string;
  service?: string;
}

type Schema = components['schemas'];
export type Catalog = Schema['RedCheckCatalog'];
export type Environment = Schema['TestEnvironment'];
export type RegisteredApi = Schema['TestAPI'];
export type Category = Schema['TestScenario']['category'];
export type RunResult = Schema['RedCheckRun'];
export type Verdict = RunResult['verdict'];
export const runsKey = ['red-check-runs'] as const;
export const detailKey = (id: string) => ['red-check-run', id] as const;
export type Answer = Schema['Reply'];
type RunSelection = Omit<Schema['RunInput'], 'request_id'>;

export function getCatalog(signal: AbortSignal) {
  return apiGet<Catalog>('/red-checks/catalog', undefined, signal);
}

export function getRuns(offset: number, limit: number, verdict: Verdict | undefined, target: RedCheckTarget | null, signal: AbortSignal) {
  return apiGet<Schema['RedCheckHistory']>('/red-checks/runs', { offset, limit, verdict, ...target }, signal);
}

export function getRun(id: string, signal: AbortSignal) {
  return apiGet<RunResult>('/red-checks/runs/' + encodeURIComponent(id), undefined, signal);
}

export async function runCheck(selection: RunSelection) {
  const response = await request<RunResult>('POST', '/red-checks/runs', {
    body: { ...selection, request_id: crypto.randomUUID() },
  });
  return response.data;
}

export async function askAboutRun(runId: string, question: string, language: Lang) {
  const response = await request<Answer>('POST', '/red-checks/runs/' + encodeURIComponent(runId) + '/questions', {
    body: { question, language },
  });
  return response.data;
}

export function inventoryMatches(environments: Environment[], target: RedCheckTarget) {
  return environments.flatMap(environment => environment.apis
    .filter(api => api.method.toUpperCase() === target.method.toUpperCase()
      && api.path === target.path && api.service === target.service)
    .map(api => ({ environment, api })));
}
