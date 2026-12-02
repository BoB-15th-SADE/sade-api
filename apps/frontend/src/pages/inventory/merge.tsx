// Names that look like another service: a spec uploaded under a domain, a log under a container name. SADE never
// merges them on its own; this card shows each one with how many of its APIs match, and merges it on one click
// (a settings merge rule, then a new analysis the page switches to when it is done).
import { useEffect, useState } from 'react';
import { useJob, useServices } from '../../api/hooks';
import { useRun } from '../../api/run';
import { usePolicyGet, type Settings } from '../../api/policy';
import { ErrorState } from '../../components/states';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { useSaveSettings } from '../policy/settingsSave';

const KEPT_KEY = 'sade.kept-apart';
type Candidate = { alias: string; from: 'spec' | 'log'; service: string; display: string; shared: number; total: number; examples: string[] };

function readKept(): string[] {
  try { return JSON.parse(localStorage.getItem(KEPT_KEY) ?? '[]') as string[]; } catch { return []; }
}

export function SameServiceCard({ runId }: { runId: string }) {
  const t = useT(), { adopt } = useRun();
  const services = useServices(runId), settings = usePolicyGet<Settings>('/settings'), save = useSaveSettings();
  const [kept, setKept] = useState<string[]>(readKept);
  const [merging, setMerging] = useState<{ alias: string; jobId: string | null } | null>(null);
  const job = useJob(merging?.jobId ?? null);
  const finished = job.data?.status === 'done';
  useEffect(() => { if (finished) void adopt().then(() => setMerging(null)); }, [finished, adopt]);

  const rules = settings.data?.service_aliases ?? [];
  const candidates: Candidate[] = (services.data ?? []).flatMap(s => {
    const best = s.alias_suggestions?.[0];
    if (!best || rules.some(r => r.alias === s.service)) return [];
    return [{ alias: s.service, from: (best.spec_apis != null ? 'spec' : 'log') as Candidate['from'], service: best.service, display: best.display,
      shared: best.shared_apis, total: best.spec_apis ?? best.log_apis ?? best.shared_apis, examples: best.examples }];
  }).filter(c => !kept.includes(`${c.alias}>${c.service}`));
  if (!candidates.length || !settings.data) return null;

  const keepApart = (c: Candidate) => {
    const next = [...kept, `${c.alias}>${c.service}`];
    setKept(next);
    try { localStorage.setItem(KEPT_KEY, JSON.stringify(next)); } catch { /* Storage may be unavailable. */ }
  };
  const merge = (c: Candidate) => save.mutate(
    { base_version: settings.data!.version, service_aliases: [...rules, { alias: c.alias, service: c.service }] },
    { onSuccess: saved => setMerging({ alias: c.alias, jobId: saved.jobId }) });

  return (
    <section className="rounded-lg border border-primary-soft bg-card" aria-labelledby="same-service-title">
      <header className="flex flex-wrap items-baseline gap-x-3 gap-y-1 border-b border-line px-5 py-3.5">
        <h2 id="same-service-title" className="text-[15px] font-bold">{t('{n} names look like another service', { n: candidates.length })}</h2>
        <p className="text-[13.5px] text-muted-foreground">{t('They are counted apart until you merge them. SADE does not merge them on its own.')}</p>
      </header>
      <ul className="m-0 list-none p-0">
        {candidates.map(c => {
          const busy = merging?.alias === c.alias, share = Math.round((c.shared / Math.max(c.total, 1)) * 100);
          return (
            <li key={c.alias} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-6 gap-y-2 border-b border-line px-5 py-3.5 last:border-b-0 max-[760px]:grid-cols-1">
              <div className="min-w-0">
                <div className="flex min-w-0 flex-wrap items-center gap-2 text-[14.5px]">
                  <span className="rounded-sm bg-tag-bg px-1.5 text-xs text-muted-foreground">{t(c.from === 'spec' ? 'Spec' : 'Log')}</span>
                  <span className="truncate font-mono font-medium" title={c.alias}>{c.alias}</span>
                  <span className="text-faint" aria-hidden>→</span><span className="sr-only">{t('into')}</span>
                  <span className="font-mono font-medium text-primary-text">{c.display}</span>
                </div>
                <div className="mt-1.5 flex items-center gap-3">
                  <span className="h-1.5 w-28 flex-none overflow-hidden rounded-full bg-sunk" aria-hidden>
                    <span className={cn('block h-full rounded-full', share >= 90 ? 'bg-brand' : 'bg-amber')} style={{ width: `${share}%` }} />
                  </span>
                  <span className="text-[13.5px] text-muted-foreground tabular-nums">
                    {t('{n} of its {total} APIs match', { n: c.shared, total: c.total })}
                  </span>
                </div>
                {c.examples.length > 0 && <p className="mt-1 truncate font-mono text-[12.5px] text-faint" title={c.examples.join('\n')}>{c.examples.join(', ')}</p>}
              </div>
              <div className="flex items-center gap-2">
                {busy ? <span className="text-[13.5px] text-muted-foreground" role="status">{t('Merging, the results update when the analysis is done')}</span> : <>
                  <Button operatorOnly type="button" size="sm" disabled={!!merging || save.isPending} onClick={() => merge(c)}>
                    {t('Merge into {service}', { service: c.display })}
                  </Button>
                  <Button operatorOnly type="button" size="sm" variant="ghost" disabled={!!merging} onClick={() => keepApart(c)}>{t('Keep apart')}</Button>
                </>}
              </div>
            </li>
          );
        })}
      </ul>
      {save.error && <div className="border-t border-line px-5 py-3"><ErrorState error={save.error} what="settings" flush /></div>}
    </section>
  );
}
