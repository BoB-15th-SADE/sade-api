import type { ApiListItem, StatusResponse } from './types';

export const ANALYSIS_STATES = ['failed', 'running', 'pending', 'partial', 'unknown', 'not_analyzed', 'completed'] as const;
export type AnalysisState = typeof ANALYSIS_STATES[number];
export const EMPTY_ANALYSIS_COUNTS = { pending: 0, running: 0, completed: 0, partial: 0, failed: 0, unknown: 0, not_analyzed: 0 } satisfies StatusResponse['counts']['by_analysis'];

export function analysisState(a: Pick<ApiListItem, 'sensitive_state'> & Partial<Pick<ApiListItem, 'sensitive_analysis' | 'sources'>>): AnalysisState {
  const statuses = (['code', 'spec'] as const)
    .filter(source => a.sources ? a.sources[source] : a.sensitive_analysis?.[source])
    .map(source => a.sensitive_analysis?.[source]?.status ?? 'unknown');
  return ANALYSIS_STATES.find(state => statuses.includes(state)) ??
    (a.sensitive_state === 'not_analyzed' ? 'not_analyzed' : 'unknown');
}
