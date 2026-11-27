// Data Types: where the saved rules take effect, engine by engine, and whether results are being recalculated.
import { useQuery } from '@tanstack/react-query';
import { apiGet } from '../../api/client';
import { RULE_ENGINES, type EngineState, type RuleEngine, type RulesApplied, type SensitiveRules } from '../../api/policy';
import { useRun } from '../../api/run';
import { Section } from '../../components/section';
import { ErrorState } from '../../components/states';
import { Tag, type Tone } from '../../components/values';
import { useLang, useT } from '../../i18n/i18n';
import { SampleBadge } from './sample';

// Engine names are product names and stay English.
export const ENGINE_LABEL: Record<RuleEngine, string> = { csv_upload: 'CSV upload', syslog: 'Syslog', kafka: 'Kafka', code_scan: 'Code scan' };
const ENGINE_KO: Record<RuleEngine, string> = { csv_upload: 'CSV 업로드', syslog: 'Syslog', kafka: 'Kafka', code_scan: '코드 스캔' };
// Meanings follow the backend (policy_models.py AppliedEngine).
const STATE_VIEW: Record<EngineState, { label: string; tone: Tone; hint: string }> = {
  synced: { label: 'Applied', tone: 'ok', hint: 'This engine runs the saved rules.' },
  pending: { label: 'Applying', tone: 'amber', hint: 'This engine still runs an earlier version of the rules and is being updated.' },
  not_written: { label: 'Nothing to apply to', tone: 'neutral', hint: 'There is nothing here for the rules to apply to yet: no stream set up, or no code scan or uploaded spec to check.' },
  not_connected: { label: 'Saved rules not used', tone: 'neutral', hint: 'Saved rules do not reach this engine; it uses only the built-in rules.' },
};
const POLL_MS = 4000;

export function RulesAppliedSection({ rules, saved }: { rules: SensitiveRules; saved: boolean }) {
  const t = useT();
  const ko = useLang().lang === 'ko';
  const { latest } = useRun();
  // Same query key family as the other policy reads, so a save refreshes it too. Polls while an engine is applying.
  const applied = useQuery({
    queryKey: ['policy', '/rules/sensitive/applied'],
    queryFn: ({ signal }) => apiGet<RulesApplied>('/rules/sensitive/applied', undefined, signal),
    refetchInterval: q => (q.state.data?.engines.some(e => e.state === 'pending') ? POLL_MS : false),
  });
  const notUsed = new Set(rules.not_applied_to ?? []);
  const byEngine = new Map((applied.data?.engines ?? []).map(e => [e.engine, e]));
  const stale = latest?.results_stale ?? false;

  return (
    <Section title={t('Where these rules apply')} aside={<SampleBadge path="/rules/sensitive/applied" />}>
      {saved && <p role="status" className={stale
        ? 'border-b border-line bg-amber-bg px-5 py-2.5 text-[14px] text-amber'
        : 'border-b border-line px-5 py-2.5 text-[14px] text-ok'}>
        {t(stale ? 'Saved. Results are being recalculated with these rules; the screens show the previous results until then.' : 'Saved. The current results already use these rules.')}
      </p>}
      {applied.error ? <ErrorState error={applied.error} what="rule status" onRetry={() => void applied.refetch()} /> :
        <ul aria-label={t('Rule status by engine')} className="m-0 grid list-none grid-cols-4 p-0 max-[1100px]:grid-cols-2 max-[640px]:grid-cols-1">
          {RULE_ENGINES.map(engine => {
            const e = byEngine.get(engine);
            const view = notUsed.has(engine) ? null : e ? STATE_VIEW[e.state] : undefined;
            return (
              <li key={engine} className="flex min-h-[76px] flex-col gap-1.5 border-l border-line px-5 py-3 first:border-l-0 max-[1100px]:border-t max-[1100px]:border-l-0" data-engine={engine}>
                <span className="text-[14px] text-muted-foreground">{ko ? ENGINE_KO[engine] : ENGINE_LABEL[engine]}</span>
                {view === null
                  ? <Tag tone="neutral" hint={t('This engine uses only the built-in rules for now; saved rules do not reach it yet.')}>{t('Built-in rules only')}</Tag>
                  : view === undefined
                    ? <span className="text-[14px] text-muted-foreground">{applied.isLoading ? t('Loading…') : '—'}</span>
                    : <span className="flex flex-wrap items-center gap-2">
                        <Tag tone={view.tone} hint={t(view.hint)}>{t(view.label)}</Tag>
                      </span>}
              </li>
            );
          })}
        </ul>}
      {!!applied.data?.skipped.length && <ul aria-label={t('Rules an engine cannot use')} className="m-0 list-none border-t border-line px-5 py-2.5 text-[14px] text-muted-foreground">
        {applied.data.skipped.map((s, i) => <li key={i}>
          {t('{rule} is not used by {engines}: {reason}', { rule: s.rule, engines: s.engines.map(x => ENGINE_LABEL[x] ?? x).join(', '), reason: s.reason })}
        </li>)}
      </ul>}
    </Section>
  );
}
