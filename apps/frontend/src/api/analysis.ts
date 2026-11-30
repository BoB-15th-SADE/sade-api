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

// Classification looked at this API, so a field or API with no label has none: it finished, or it is partial only
// because some declarations elsewhere could not be read while every API of each source was processed.
export function analysisCovered(a: Pick<ApiListItem, 'sensitive_state'> & Partial<Pick<ApiListItem, 'sensitive_analysis' | 'sources'>>): boolean {
  const state = analysisState(a);
  if (state === 'completed') return true;
  if (state !== 'partial') return false;
  return (['code', 'spec'] as const)
    .filter(source => a.sources ? a.sources[source] : a.sensitive_analysis?.[source])
    .every(source => {
      const run = a.sensitive_analysis?.[source];
      return run?.status === 'completed' || (run?.status === 'partial' && run.apis_unprocessed === 0);
    });
}
