import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { apiGet, type ApiError } from './client';
import type { StatusResponse } from './types';

// When idle, check for changes made outside this page.
export const STATUS_POLL_MS = 30_000;
const ANALYSIS_POLL_MS = 3_000;

// /status without run_id: the latest completed run. Used to pin a run and to notice newer ones.
export const latestStatusQuery = {
  queryKey: ['status', 'latest'] as const,
  queryFn: ({ signal }: { signal: AbortSignal }) => apiGet<StatusResponse>('/status', undefined, signal),
};

// The run every result query reads. Normally fixed until adopt(); a log deletion adopts its new run.
export type RunState =
  | { kind: 'loading' }
  | { kind: 'error'; error: ApiError; retry: () => void }
  | { kind: 'ready'; runId: string | null };

interface RunContextValue {
  run: RunState;
  latest: StatusResponse | undefined;
  // The latest /status points at another run than the pinned one.
  hasNewer: boolean;
  adopt: () => Promise<void>;
  watchNextRun: (fromRunId: string) => void;
}

const RunContext = createContext<RunContextValue | null>(null);

export function RunProvider({ children }: { children: ReactNode }) {
  const [watchingFrom, setWatchingFrom] = useState<string | null>(null);
  const status = useQuery({
    ...latestStatusQuery,
    refetchInterval: query => {
      if (watchingFrom !== null) return 1_000;
      return query.state.data?.analysis ? ANALYSIS_POLL_MS : STATUS_POLL_MS;
    },
  });
  useEffect(() => {
    if (watchingFrom === null) return;
    const timeout = setTimeout(() => setWatchingFrom(null), 120_000);
    return () => clearTimeout(timeout);
  }, [watchingFrom]);
  const [pinned, setPinned] = useState<StatusResponse['run'] | undefined>(undefined);
  const nextRun = status.data?.run;
  if (status.data && (pinned === undefined || (pinned === null && nextRun) ||
      (pinned?.input_scope && nextRun?.input_scope === pinned.input_scope && nextRun.run_id !== pinned.run_id) ||
      (watchingFrom !== null && nextRun && nextRun.run_id !== watchingFrom))) {
    setPinned(nextRun ?? null);
    if (watchingFrom !== null && nextRun?.run_id !== watchingFrom) setWatchingFrom(null);
  }

  const { refetch } = status;
  const adopt = useCallback(async () => {
    const next = await refetch();
    if (next.data) setPinned(next.data.run ?? null);
  }, [refetch]);
  const watchNextRun = useCallback((fromRunId: string) => setWatchingFrom(fromRunId), []);

  const value = useMemo<RunContextValue>(() => {
    const latestRunId = status.data ? (status.data.run?.run_id ?? null) : undefined;
    let run: RunState;
    if (pinned !== undefined) run = { kind: 'ready', runId: pinned?.run_id ?? null };
    else if (status.error) run = { kind: 'error', error: status.error as ApiError, retry: () => void refetch() };
    else run = { kind: 'loading' };
    return {
      run,
      latest: status.data,
      hasNewer: pinned !== undefined && latestRunId !== undefined && latestRunId !== (pinned?.run_id ?? null),
      adopt,
      watchNextRun,
    };
  }, [status.data, status.error, pinned, refetch, adopt, watchNextRun]);

  return <RunContext.Provider value={value}>{children}</RunContext.Provider>;
}

export function useRun(): RunContextValue {
  const ctx = useContext(RunContext);
  if (!ctx) throw new Error('useRun needs <RunProvider>');
  return ctx;
}
