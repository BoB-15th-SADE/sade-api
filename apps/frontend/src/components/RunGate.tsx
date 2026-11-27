import type { ReactNode } from 'react';
import { useRun } from '../api/run';
import { Empty, ErrorState, Loading } from './states';

// Renders children only once a run is pinned, so result screens always have a run_id to send.
// `flush`: the gate sits directly on the page rather than inside a card.
export function RunGate({ what, children, flush = false }: { what: string; children: (runId: string) => ReactNode; flush?: boolean }) {
  const { run } = useRun();
  if (run.kind === 'loading') return <Loading />;
  if (run.kind === 'error') return <ErrorState error={run.error} what={what} onRetry={run.retry} flush={flush} />;
  if (run.runId === null) {
    return <Empty title="No Results Yet" text="Results appear after the first mapping run finishes. Overview shows which inputs are connected." />;
  }
  return <>{children(run.runId)}</>;
}
