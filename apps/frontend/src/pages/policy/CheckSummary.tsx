// Every policy against one API, with how many of the checks that could run passed.
// Each check is one compact row: the name on top, Category, Severity and Status pills below, so nothing is cut in a narrow panel.
import { useId, useState } from 'react';
import { ApiError } from '../../api/client';
import { SEVERITIES, useChecks, type CheckItem, type CheckStatus } from '../../api/policy';
import { Icon } from '../../components/Icon';
import { Empty, ErrorState, Loading } from '../../components/states';
import { Hint, Tag } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { Input } from '@/components/ui/input';
import { cn } from '@/lib/utils';
import { categoryName, categoryText } from './FindingParts';
import { Pager, pageRows, usePaged } from './Pager';
import { SampleBadge } from './sample';
import { SeverityTag } from './ui';

// Pass is read from collected data, not verified; the two grey states do not count in the stats.
const STATUS_VIEW: Record<CheckStatus, { label: string; hint: string | null; className: string }> = {
  pass: { label: 'Pass', hint: 'Based on collected data', className: 'font-medium text-ok' },
  fail: { label: 'Fail', hint: null, className: 'font-medium text-danger' },
  not_applicable: { label: 'Not applicable', hint: 'No rule applies to this API', className: 'text-muted-foreground' },
  needs_data: { label: 'Not checked', hint: 'Needs data that is not collected yet', className: 'text-muted-foreground' },
};

const rank = (c: CheckItem) => SEVERITIES.indexOf(c.severity);
// Fail first, then severity, highest first.
const ordered = (items: CheckItem[]) => [...items].sort((a, b) => Number(b.status === 'fail') - Number(a.status === 'fail') || rank(a) - rank(b));

export function checkStats(items: CheckItem[]) {
  const passed = items.filter(c => c.status === 'pass').length;
  const total = passed + items.filter(c => c.status === 'fail').length;
  return { passed, total, pct: total ? Math.round((passed / total) * 100) : 0 };
}

function CheckState({ status }: { status: CheckStatus }) {
  const t = useT(), v = STATUS_VIEW[status];
  const text = <span data-check-status className={cn('inline-flex shrink-0 items-center gap-1 text-[13.5px] whitespace-nowrap', v.className)}>{status === 'fail' && <Icon name="alert" className="size-3.5" />}{t(v.label)}</span>;
  return v.hint ? <Hint hint={t(v.hint)}>{text}</Hint> : text;
}

// Every check row is this tall: one line of name, one line of pills. An opened Fail row grows to show its evidence.
const ROW = 'h-[60px]';

// active: false while the tab is hidden, so nothing is requested until the checks are shown.
export function CheckSummary({ apiRef, endpoint, active = true }: { apiRef: string; endpoint: string; active?: boolean }) {
  const t = useT(), checks = useChecks(apiRef, active), titleId = useId();
  const [query, setQuery] = useState(''), [open, setOpen] = useState<Set<string>>(new Set());
  const items = ordered(checks.data?.items ?? []).map((c, i) => ({ ...c, n: i + 1 }));
  const q = query.trim().toLowerCase();
  // The search matches the category in English and in the screen language.
  const shown = q ? items.filter(c => [c.name, c.policy_id, categoryName(c.category) ?? '', categoryText(t, c.category) ?? ''].some(v => v.toLowerCase().includes(q))) : items;
  // Stats and search cover the full list; only the rows are paged.
  const { passed, total, pct } = checkStats(items);
  const paged = usePaged(shown, q);
  const api = checks.data?.api;
  // 404: no result run yet, or no such API in it. That is an empty state, not a failure.
  const none = checks.error instanceof ApiError && checks.error.status === 404;
  const flip = (id: string) => setOpen(s => { const next = new Set(s); if (next.has(id)) next.delete(id); else next.add(id); return next; });

  return (
    <section aria-labelledby={titleId}>
      <div className="flex flex-col gap-2 px-5 pt-4 pb-3">
        <div>
          <h3 id={titleId} className="flex items-center gap-2 text-[15px] font-semibold">{t('Security Check Summary')}<SampleBadge path="/policies/checks" /></h3>
          <p className="font-mono text-xs text-muted-foreground">{t('for {target}', { target: api ? `${api.method} ${api.path}` : endpoint })}</p>
        </div>
        {checks.data && (total
          ? <>
              <p className="text-[14px]"><strong className="font-semibold tabular-nums">{t('{pct}% passed ({passed} / {total})', { pct, passed, total })}</strong></p>
              <div role="progressbar" aria-label={t('Checks passed')} aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct} className="h-1 overflow-hidden rounded-full bg-danger-bg">
                <div className="h-full rounded-full bg-ok" style={{ width: `${pct}%` }} />
              </div>
            </>
          : <p className="text-[14px] text-muted-foreground">{t('No check could run on the data collected so far.')}</p>)}
        {!!items.length && <label className="mt-1 flex flex-col gap-1 text-[14px]"><span className="sr-only">{t('Search Checks')}</span>
          <Input type="search" placeholder={t('Search Checks')} value={query} onChange={e => setQuery(e.target.value)} />
        </label>}
      </div>
      {checks.isLoading ? <Loading rows={3} /> : none ? <Empty title="No checks for this API yet" text="Checks appear after the policies run on collected data." /> :
        checks.error ? <ErrorState error={checks.error} what="security checks" onRetry={() => void checks.refetch()} /> :
        !items.length ? <Empty title="No checks" text="No policy has been checked against this API yet." /> :
        !shown.length ? <p className="px-5 pb-4 text-[14px] text-muted-foreground">{t('No checks match the search.')}</p> : <>
          <ul aria-label={t('Security checks')} className="m-0 list-none border-t border-line p-0">
            {paged.rows.map(c => {
              const fail = c.status === 'fail', expanded = fail && open.has(c.policy_id);
              const name = <><span className="mr-1 text-muted-foreground tabular-nums">{c.n}.</span>{c.name}</>;
              return (
                <li key={c.policy_id} className={cn('border-b border-line px-5 py-2', !expanded && ROW)}>
                  {fail
                    ? <button type="button" aria-expanded={expanded} title={c.name} className="flex w-full items-center gap-1 text-left text-[14px]" onClick={() => flip(c.policy_id)}>
                        <Icon name="chevron" className={cn('size-3.5 shrink-0 transition-transform', expanded && 'rotate-90')} /><span className="min-w-0 truncate">{name}</span>
                      </button>
                    : <p className="truncate pl-[18px] text-[14px]" title={c.name}>{name}</p>}
                  <div className="mt-1 flex items-center gap-1.5 overflow-hidden pl-[18px]">
                    {/* Only the category pill gives way in a narrow panel; Severity and Status are never cut. */}
                    <span className="min-w-0 shrink overflow-hidden" title={categoryText(t, c.category) ?? undefined}><Tag>{categoryText(t, c.category)}</Tag></span>
                    <span className="shrink-0"><SeverityTag severity={c.severity} /></span><CheckState status={c.status} />
                  </div>
                  {expanded && <div className="mt-2 ml-[18px] rounded-md bg-sunk px-3 py-2 text-[14px] [overflow-wrap:anywhere]">
                    <span className="mb-0.5 block text-xs text-muted-foreground">{t('Evidence')}</span>
                    {c.evidence ?? <span className="text-muted-foreground">{t('No evidence was recorded for this check.')}</span>}
                  </div>}
                </li>
              );
            })}
            {/* Short pages are padded so the pager does not move. */}
            {Array.from({ length: pageRows(paged) - paged.rows.length }, (_, i) => <li key={`pad${i}`} aria-hidden="true" data-pad="" className={cn('border-b border-transparent', ROW)} />)}
          </ul>
          <Pager label={t('Check pages')} page={paged.page} size={paged.size} total={paged.total} setPage={paged.setPage} />
        </>}
    </section>
  );
}
