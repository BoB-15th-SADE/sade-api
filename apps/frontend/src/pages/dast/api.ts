// DAST test runs: the checks list, allowed QA addresses, starting a run and reading runs (backend services/dast_batch).
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiGet, request } from '../../api/client';
import type { DastCheck, DastOrigins, DastTestInput, DastTestRun, DastTestRuns } from '../../api/types';

const POLL_MS = 2000;

export function useDastChecks() {
  return useQuery({ queryKey: ['dast', 'checks'], queryFn: ({ signal }) => apiGet<DastCheck[]>('/dast/checks', undefined, signal), staleTime: Infinity });
}

export function useDastOrigins() {
  return useQuery({ queryKey: ['dast', 'origins'], queryFn: ({ signal }) => apiGet<DastOrigins>('/dast/origins', undefined, signal) });
}

export function useDastTests() {
  return useQuery({
    queryKey: ['dast', 'tests'],
    queryFn: ({ signal }) => apiGet<DastTestRuns>('/dast/tests', { limit: 50 }, signal),
    refetchInterval: q => (q.state.data?.items.some(r => r.state === 'running') ? POLL_MS : false),
  });
}

export function useDastTest(id: string) {
  return useQuery({
    queryKey: ['dast', 'test', id],
    queryFn: ({ signal }) => apiGet<DastTestRun>('/dast/tests/' + encodeURIComponent(id), undefined, signal),
    refetchInterval: q => (q.state.data?.state === 'running' ? POLL_MS : false),
  });
}

export function useStartDastTest() {
  const queries = useQueryClient();
  return useMutation({
    mutationFn: async (body: DastTestInput) => (await request<DastTestRun>('POST', '/dast/tests', { body })).data,
    onSuccess: () => void queries.invalidateQueries({ queryKey: ['dast', 'tests'] }),
  });
}

// The short code of a category: "Security Misconfiguration (SM)" → SM; "SADE Code Checks" → SADE.
export const categoryCode = (category: string) => /\(([^)]+)\)\s*$/.exec(category)?.[1] ?? category.split(' ')[0]!;
