import { useMemo, useState } from 'react';
import { ChevronDown } from 'lucide-react';
import { useFrameworkChecks } from '../../api/hooks';
import type { CheckRule, FrameworkCheck, FrameworkChecks } from '../../api/types';
import { Section as Card } from '../../components/section';
import { ErrorState, Loading } from '../../components/states';
import { useT } from '../../i18n/i18n';
import { CheckRow, GUIDE, type GuideItem, useCheckChats } from './FrameworkChecksView';
import { shortNumber } from './check-copy';

const RANK: Record<CheckRule['severity'], number> = { high: 0, medium: 1, low: 2 };

const allChecks = (data: FrameworkChecks) => data.areas.flatMap(a => a.items.flatMap(i => i.checks));
const severity = (c: FrameworkCheck) => Math.min(...(c.rules ?? []).map(r => RANK[r.severity]), 3);
const failing = (c: FrameworkCheck) => c.counts?.fail ?? 0;

// A rule every target API fails is not a fix per API but a missing setup or habit (no owner data connected, say):
// it is listed once, apart from the fixes, so it does not flood the counts.
const systemic = (c: FrameworkCheck) => !!c.counts && c.counts.targets > 1 && c.counts.fail === c.counts.targets;

// What SADE's rules found: high and medium fixes first, low ones folded, setup problems apart.
function FindingsPanel({ data, runId }: { data: FrameworkChecks; runId: string }) {
  const t = useT(), chats = useCheckChats(runId), [showLow, setShowLow] = useState(false);
  const guide = useMemo(() => new Map<string, GuideItem>((data.standards ?? []).find(s => s.id === GUIDE)?.controls.map(c => [c.id, c]) ?? []), [data]);
  const judged = useMemo(() => allChecks(data).filter(c => (c.rules ?? []).length), [data]);
  const fails = judged.filter(c => c.status === 'fail')
    .sort((a, b) => severity(a) - severity(b) || failing(b) - failing(a) || a.id.localeCompare(b.id));
  const setup = fails.filter(systemic), fixes = fails.filter(c => !systemic(c));
  const urgent = fixes.filter(c => severity(c) < RANK.low), low = fixes.filter(c => severity(c) === RANK.low);
  const unknown = judged.filter(c => c.status === 'unknown').length;
  const apis = new Set(urgent.flatMap(c => c.findings.filter(f => f.status === 'fail').map(f => f.api_ref))).size;
  const tiles: [string, number][] = [
    ['Severity high', urgent.filter(c => severity(c) === RANK.high).length], ['Severity medium', urgent.filter(c => severity(c) === RANK.medium).length], ['APIs to fix', apis],
  ];
  const list = (checks: FrameworkCheck[]) => <ul className="m-0 list-none p-0">{checks.map(c => <CheckRow key={c.id} check={c} runId={runId} chats={chats.get(shortNumber(c.id)) ?? []} guide={guide} />)}</ul>;
  return <div className="flex min-w-0 flex-col gap-5">
    <Card title={t('Fix now')}>
      <div className="grid grid-cols-3 divide-x divide-line border-b border-line">
        {tiles.map(([label, n]) => <div key={label} className="min-w-0 px-5 py-4">
          <span className="block text-xs text-muted-foreground">{t(label)}</span>
          <span className={'mt-2 block text-2xl font-semibold tabular-nums ' + (n && label !== 'APIs to fix' ? 'text-danger' : '')}>{n}</span>
        </div>)}
      </div>
      {urgent.length ? list(urgent) : <p className="m-0 px-5 py-6 text-sm text-muted-foreground">{t('No high or medium finding. Nothing to fix first.')}</p>}
      {low.length > 0 && <>
        <button type="button" aria-expanded={showLow} onClick={() => setShowLow(!showLow)} className="flex w-full items-center gap-2 border-t border-line px-5 py-3 text-left text-sm text-muted-foreground hover:text-foreground">
          <ChevronDown className={'size-4 transition-transform ' + (showLow ? 'rotate-180' : '')} />{t('Low findings ({n})', { n: low.length })}
        </button>
        {showLow && <div className="border-t border-line">{list(low)}</div>}
      </>}
    </Card>
    {setup.length > 0 && <Card title={t('Setup needed')} aside={<span className="text-xs text-muted-foreground">{t('Every API has this, so fix it once rather than per API.')}</span>}>
      {list(setup)}
    </Card>}
    <p className="m-0 text-xs text-muted-foreground">{t('SADE judges each API with {n} rules from the connected code, specifications and logs. Guide and OWASP numbers are references, not a compliance verdict.', { n: judged.length })}
      {unknown > 0 && <> {t('{n} rules could not decide with the connected data yet. Connect logs, specifications or source code to judge them.', { n: unknown })}</>}</p>
  </div>;
}

export function AssessmentViews({ runId }: { runId: string }) {
  const checks = useFrameworkChecks(runId);
  if (checks.isPending) return <Loading />;
  if (checks.isError) return <ErrorState error={checks.error} what="assessments" onRetry={() => void checks.refetch()} />;
  return <FindingsPanel data={checks.data} runId={runId} />;
}

