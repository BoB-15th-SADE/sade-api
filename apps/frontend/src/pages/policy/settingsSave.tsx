// Saving /settings, shared by the screens that edit it (Access Scope, Settings). PATCH changes only the fields sent.
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { request } from '../../api/client';
import { useJob } from '../../api/hooks';
import { useRun } from '../../api/run';
import type { JobAccepted } from '../../api/types';
import { isConflict, type Settings } from '../../api/policy';
import { useT } from '../../i18n/i18n';

// What the last save here led to: a new settings version (200), or a mapping job to follow (202).
export type Saved = { version: number | null; jobId: string | null };

export function useSaveSettings() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: async (body: Record<string, unknown>): Promise<Saved> => {
      const res = await request<Settings | JobAccepted>('PATCH', '/settings', { body });
      if (res.status === 202) {
        const fromBody = (res.data as Partial<JobAccepted> | undefined)?.job_id;
        const fromHeader = res.headers.get('Location')?.split('/').filter(Boolean).pop();
        return { version: null, jobId: fromBody ?? fromHeader ?? null };
      }
      return { version: (res.data as Settings).version, jobId: null };
    },
    onSuccess: () => void client.invalidateQueries({ queryKey: ['policy'] }),
    onError: e => { if (isConflict(e)) void client.invalidateQueries({ queryKey: ['policy'] }); },
  });
}

// The lines that name what changed. Access Scope keeps its scope wording; other screens pass their own.
export interface OutcomeWords { done: string; running: string; stale: string }
const SCOPE_WORDS: OutcomeWords = {
  done: 'Saved. Results now use the new scopes.',
  running: 'Saved. Recalculating the results with the new scopes ({status}).',
  stale: 'Results are being recalculated with the new scopes.',
};

// One line on what happens after saving: the mapping job when there is one, else whether results are being recalculated.
export function SaveOutcome({ saved, version, words = SCOPE_WORDS }: { saved: Saved; version: number; words?: OutcomeWords }) {
  const t = useT(), job = useJob(saved.jobId), { latest } = useRun();
  if (saved.jobId) {
    const status = job.data?.status;
    const [tone, text] =
      status === 'done' ? ['text-ok', t(words.done)]
      : status === 'failed' ? ['text-danger', t('Saved, but recalculating the results failed: {error}', { error: job.data?.error ?? '—' })]
      : status === 'superseded' ? ['text-muted-foreground', t('Saved. A newer save replaced this recalculation.')]
      : ['text-amber', t(words.running, { status: job.data ? (job.data.stage ?? job.data.status) : t('queued') })];
    return <span role="status" className={`mr-auto text-[14px] ${tone}`} data-job={saved.jobId}>{text}</span>;
  }
  return <span role="status" className="mr-auto text-[14px] text-ok">
    {t('Saved as settings version {v}.', { v: version })}{latest?.results_stale ? ` ${t(words.stale)}` : ''}
  </span>;
}
