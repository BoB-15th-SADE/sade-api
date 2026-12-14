import { useMemo, useState } from 'react';
import { Link } from 'react-router';
import { ChevronDown, ExternalLink, MessagesSquare, Sparkles } from 'lucide-react';
import { askAI, useChats, type ChatSummary } from '../../api/ai';
import { useFrameworkChecks } from '../../api/hooks';
import type { CheckStatus, FrameworkCheck, FrameworkChecks } from '../../api/types';
import { ErrorState, Loading } from '../../components/states';
import { Section as Card } from '../../components/section';
import { Method, Tag, type Tone } from '../../components/values';
import { Button } from '@/components/ui/button';
import { useT } from '../../i18n/i18n';
import { ActionCopy } from './ActionCopy';
import { AssessmentEvidenceButton } from './AssessmentEvidence';
import { checkMessage, groupCheckMessage } from './check-copy';

type T = ReturnType<typeof useT>;
type Area = FrameworkChecks['areas'][number];
type Item = Area['items'][number];
const STATUS: Record<CheckStatus, { label: string; tone: Tone; hint: string }> = {
  fail: { label: 'Vulnerable', tone: 'danger', hint: 'SADE found APIs that do not meet this check.' },
  unknown: { label: 'Insufficient evidence', tone: 'amber', hint: 'SADE can check this, but the connected data is not enough. Connect logs, specifications or code.' },
  pass: { label: 'Good', tone: 'ok', hint: 'Every target API met this check in the connected data.' },
  manual: { label: 'Needs review', tone: 'neutral', hint: 'SADE does not judge this check. The company checks it directly.' },
  not_applicable: { label: 'No applicable API', tone: 'neutral', hint: 'No API in the connected data is a target of this check.' },
};
const ORDER: CheckStatus[] = ['fail', 'unknown', 'pass', 'manual', 'not_applicable'];
type Filter = CheckStatus | 'all';
type DecidedBy = FrameworkCheck['decided_by'];
// The catalog in two groups: checks SADE answers from its own evidence, and checks that need the company's records.
const GROUPS: { by: DecidedBy; title: string; note: string }[] = [
  { by: 'sade', title: 'Checked by SADE', note: 'SADE decides these from the connected code, specifications and logs.' },
  { by: 'company', title: 'Needs company records', note: 'Procedures, operating records and settings decide these. For some, SADE lists the APIs to look at.' },
];
const worst = (statuses: CheckStatus[]) => ORDER.find(s => statuses.includes(s)) ?? 'not_applicable';

function countsText(check: FrameworkCheck, t: T) {
  if (!check.counts || !check.counts.targets) return null;
  const c = check.counts;
  return check.status === 'fail' ? t('{fail} of {n} target APIs', { fail: c.fail, n: c.targets })
    : check.status === 'unknown' ? t('{unknown} of {n} target APIs need evidence', { unknown: c.unknown, n: c.targets })
    : t('{n} target APIs', { n: c.targets });
}

// Counts of the statuses that need attention, for an area or item header ("문제 2, 확인 필요 1").
function Tally({ checks }: { checks: FrameworkCheck[] }) {
  const t = useT();
  const parts = (['fail', 'unknown'] as const).map(s => [s, checks.filter(c => c.status === s).length] as const).filter(([, n]) => n);
  if (!parts.length) return null;
  return <span className="text-xs text-muted-foreground">{parts.map(([s, n]) => t(STATUS[s].label) + ' ' + n).join(', ')}</span>;
}

const PAGE = 5;

// The text the copy button copies, shown like a code block so the reader sees what is sent.
function MessageBlock({ title, message, label }: { title: string; message: string; label: string }) {
  return <figure className="m-0 overflow-hidden rounded-md border border-line bg-background">
    <figcaption className="flex items-center gap-3 border-b border-line px-4 py-2">
      <span className="min-w-0 flex-1 truncate text-xs font-medium text-muted-foreground">{title}</span>
      <ActionCopy label={label} message={message} />
    </figcaption>
    <pre className="m-0 max-h-72 overflow-auto px-4 py-3 font-mono text-xs leading-relaxed break-words whitespace-pre-wrap">{message}</pre>
  </figure>;
}

function Pager({ page, pages, total, onPage }: { page: number; pages: number; total: number; onPage: (p: number) => void }) {
  const t = useT();
  if (pages <= 1) return null;
  const from = page * PAGE + 1, to = Math.min(total, (page + 1) * PAGE);
  return <nav aria-label={t('API pages')} className="flex items-center justify-end gap-2 border-t border-line px-4 py-2 text-xs text-muted-foreground">
    <span className="tabular-nums">{t('{from}-{to} of {n}', { from, to, n: total })}</span>
    <Button variant="outline" size="sm" disabled={page === 0} onClick={() => onPage(page - 1)}>{t('Previous')}</Button>
    <Button variant="outline" size="sm" disabled={page >= pages - 1} onClick={() => onPage(page + 1)}>{t('Next')}</Button>
  </nav>;
}

// Ask the chat about a check that needs action, and reopen what was asked before. Nothing runs until the user asks.
function AskAI({ check, chats }: { check: FrameworkCheck; chats: ChatSummary[] }) {
  const t = useT(), id = check.id;
  return <div className="flex shrink-0 flex-wrap items-center justify-end gap-1 py-2.5 pr-5">
    {chats.length > 0 && <Button variant="ghost" size="sm" onClick={() => askAI({ chatId: chats[0]!.id })}>
      <MessagesSquare className="size-3.5" />{t('Earlier conversation ({n})', { n: chats.length })}
    </Button>}
    <Button variant="outline" size="sm" className="border-primary/40 text-primary-text hover:bg-primary-soft" aria-label={t('Ask AI about check {n}', { n: id })} onClick={() => askAI({ checkId: id,
      question: t('Check {n} ({question}): why is it a problem here, and which APIs should we fix first and how?', { n: id, question: check.question }) })}>
      <Sparkles className="size-3.5" />{t('Ask AI')}
    </Button>
  </div>;
}

function CheckRow({ check, runId, chats }: { check: FrameworkCheck; runId: string | null; chats: ChatSummary[] }) {
  const t = useT(), [open, setOpen] = useState(false), [page, setPage] = useState(0);
  // Vulnerable APIs left out of the remediation request; all are in until the user unticks one.
  const [left, setLeft] = useState<Set<string>>(new Set());
  const toggle = (ref: string) => setLeft(prev => { const next = new Set(prev); if (next.has(ref)) next.delete(ref); else next.add(ref); return next; });
  const s = STATUS[check.status], askable = check.status === 'fail' || check.status === 'unknown';
  const failing = check.findings.filter(f => f.status === 'fail');
  const runQuery = runId ? '?run_id=' + encodeURIComponent(runId) : '';
  const summary = countsText(check, t);
  const pages = Math.ceil(check.findings.length / PAGE), shown = check.findings.slice(page * PAGE, (page + 1) * PAGE);
  const chosen = failing.filter(f => !left.has(f.api_ref));
  const message = !check.copy_template || !chosen.length ? null
    : chosen.length === 1 ? checkMessage(check.copy_template, chosen[0]!) : groupCheckMessage(check.copy_template, check, chosen);
  return <li className="border-t border-line first:border-t-0">
    {/* The question row, with "Ask AI" beside it so it is visible without opening the check. */}
    <div className="flex items-start">
    <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} className={'flex min-w-0 flex-1 items-start gap-3 py-3 pl-9 text-left hover:text-primary ' + (askable ? 'pr-3' : 'pr-5')}>
      <span className="w-28 shrink-0 pt-0.5"><Tag tone={s.tone} hint={t(s.hint)}>{t(s.label)}</Tag></span>
      <span className="min-w-0 flex-1">
        <span className="block text-sm leading-relaxed"><span className="mr-2 font-mono text-xs text-muted-foreground">{check.number}</span>{check.question}</span>
        {summary && <span className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">{summary}</span>}
      </span>
      <ChevronDown className={'mt-1 size-4 shrink-0 text-muted-foreground transition-transform ' + (open ? 'rotate-180' : '')} />
    </button>
    {askable && <AskAI check={check} chats={chats} />}
    </div>
    {open && <div className="space-y-4 border-t border-line bg-muted/20 py-4 pr-5 pl-9">
      <AssessmentEvidenceButton checkId={check.id} />
      {check.reason && <p className="m-0 text-sm text-muted-foreground">{check.reason}</p>}
      {check.findings.length > 0 && <div className="overflow-hidden rounded-md border border-line bg-card">
        <ul className="m-0 list-none p-0">{shown.map(f => <li key={f.api_ref} className="flex flex-wrap items-start gap-x-3 gap-y-2 border-t border-line px-4 py-3 first:border-t-0">
          {f.status === 'fail' && check.copy_template
            ? <input type="checkbox" className="mt-1 size-4 shrink-0 accent-[var(--color-primary)]" checked={!left.has(f.api_ref)} onChange={() => toggle(f.api_ref)}
              aria-label={t('Include {api} in the remediation request', { api: f.method + ' ' + f.path })} />
            : check.copy_template && failing.length > 0 && <span className="size-4 shrink-0" aria-hidden />}
          <div className="min-w-0 flex-1 basis-64">
            <p className="m-0 flex items-start gap-2"><Method method={f.method} /><code className="min-w-0 [overflow-wrap:anywhere] text-sm">{f.path}</code></p>
            <p className="mt-1 mb-0 text-xs text-muted-foreground">{f.service}</p>
            <p className="mt-2 mb-0 break-words text-sm">{f.status === 'unknown' && <span className="mr-2 text-xs text-amber">{t('Insufficient evidence')}</span>}{f.evidence}</p>
          </div>
          <div className="flex items-center gap-3">
            <Button asChild variant="ghost" size="sm"><Link to={'/flows?' + (runId ? 'run_id=' + encodeURIComponent(runId) + '&' : '') + 'mode=api&api=' + encodeURIComponent(f.api_ref) + '&impact=1'}>{t('Impact')}</Link></Button>
            <Button asChild variant="ghost" size="sm"><Link to={'/apis/' + f.api_ref + runQuery}>{t('Details')}<ExternalLink className="size-3.5" /></Link></Button>
          </div>
        </li>)}</ul>
        <Pager page={page} pages={pages} total={check.findings.length} onPage={setPage} />
      </div>}
      {failing.length > 0 && check.copy_template && (message
        ? <MessageBlock title={t('Remediation request, {n} of {total} vulnerable APIs selected', { n: chosen.length, total: failing.length })} label={t('Copy the remediation request')} message={message} />
        : <p className="m-0 rounded-md border border-dashed border-line px-4 py-3 text-sm text-muted-foreground">{t('Select the vulnerable APIs to put in the remediation request.')}</p>)}
      <div>
        <h5 className="m-0 text-xs font-semibold text-muted-foreground">{t('Action')}</h5>
        <p className="mt-1 mb-0 text-sm leading-relaxed">{check.action}</p>
        {check.action_details.length > 0 && <ul className="mt-1 mb-0 list-disc space-y-1 pl-5 text-sm leading-relaxed">{check.action_details.map((x, i) => <li key={i}>{x}</li>)}</ul>}
      </div>
      <p className="m-0 text-xs text-muted-foreground">{t('Applies to')}: {check.applies_to}<br />{t('Evidence to check')}: {check.sources.join(', ')}</p>
    </div>}
  </li>;
}

function ItemSection({ group, item, open, onToggle, runId, chats }: { group: DecidedBy; item: Item; open: boolean; onToggle: () => void; runId: string | null; chats: Map<string, ChatSummary[]> }) {
  const t = useT(), status = worst(item.checks.map(c => c.status)), s = STATUS[status];
  // How many checks have the shown status, when it is one to act on.
  const count = status === 'fail' || status === 'unknown' ? item.checks.filter(c => c.status === status).length : 0;
  return <section id={'item-' + group + '-' + item.id} aria-label={item.id + ' ' + item.name} className="border-t border-line first:border-t-0">
    <button type="button" onClick={onToggle} aria-expanded={open} className="flex w-full items-center gap-3 bg-muted/30 px-5 py-2.5 text-left hover:bg-muted/50">
      <ChevronDown className={'size-4 shrink-0 text-muted-foreground transition-transform ' + (open ? '' : '-rotate-90')} />
      <span className="min-w-0 flex-1 text-sm font-semibold">{item.id} {item.name}</span>
      <span className="shrink-0 text-right"><Tag tone={s.tone}>{t(s.label)}{count ? ' ' + count : ''}</Tag></span>
    </button>
    {open && <ul className="m-0 list-none border-t border-line p-0">{item.checks.map(c => <CheckRow key={c.id} check={c} runId={runId} chats={chats.get(c.id) ?? []} />)}</ul>}
  </section>;
}

function FrameworkChecksResults({ data, runId }: { data: FrameworkChecks; runId: string }) {
  const t = useT(), saved = useChats(runId);
  const [filter, setFilter] = useState<Filter>('all');
  const [showChecks, setShowChecks] = useState(false);
  const [closedAreas, setClosedAreas] = useState<Set<string>>(new Set()), [openItems, setOpenItems] = useState<Set<string>>(new Set());
  // Saved conversations by the check they started from, newest first.
  const chats = useMemo(() => {
    const byCheck = new Map<string, ChatSummary[]>();
    for (const c of saved.data?.items ?? []) if (c.check_id) byCheck.set(c.check_id, [...(byCheck.get(c.check_id) ?? []), c]);
    return byCheck;
  }, [saved.data]);
  const areas = useMemo(() => data.areas.map(a => ({ ...a, items: a.items.map(i => ({ ...i, checks: i.checks.filter(c => filter === 'all' || c.status === filter) })).filter(i => i.checks.length) })).filter(a => a.items.length), [data, filter]);
  const total = ORDER.reduce((n, s) => n + data.summary[s], 0);
  const all = data.areas.flatMap(a => a.items.flatMap(i => i.checks));
  const decided = { sade: all.filter(c => c.decided_by === 'sade').length, company: all.filter(c => c.decided_by === 'company').length };
  const itemOpen = (id: string) => filter !== 'all' ? !openItems.has('closed:' + id) : openItems.has(id);
  const toggleItem = (id: string) => setOpenItems(prev => {
    const next = new Set(prev), key = filter !== 'all' ? 'closed:' + id : id;
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });
  const keys = (ids: string[]) => GROUPS.flatMap(g => ids.map(id => g.by + ':' + id));
  const setAll = (open: boolean) => { setClosedAreas(new Set(open ? [] : keys(data.areas.map(a => a.id)))); setOpenItems(new Set(open ? keys(data.areas.flatMap(a => a.items.map(i => i.id))) : [])); setFilter('all'); };
  return <div className="flex min-w-0 flex-col gap-5">
    <Card title={t('Framework checks')} aside={<a href={data.framework.source_url} target="_blank" rel="noreferrer" className="text-xs text-muted-foreground underline">{data.framework.name} ({data.framework.edition})</a>}>
      <div className="grid grid-cols-2 divide-line @min-[700px]:grid-cols-5 @min-[700px]:divide-x" role="group" aria-label={t('Filter checks by result')}>
        {ORDER.map(s => <button key={s} type="button" aria-label={t(STATUS[s].label) + ' ' + data.summary[s]} aria-pressed={showChecks && filter === s} onClick={() => { setShowChecks(true); setFilter(showChecks && filter === s ? 'all' : s); }}
          className={'min-w-0 px-5 py-4 text-left hover:bg-muted/40 ' + (showChecks && filter === s ? 'bg-primary-soft shadow-[inset_0_-3px_0_var(--color-primary)]' : '')}>
          <span className="block text-xs text-muted-foreground">{t(STATUS[s].label)}</span>
          <span className={'mt-2 block text-2xl font-semibold tabular-nums ' + (s === 'fail' && data.summary.fail ? 'text-danger' : '')}>{data.summary[s]}</span>
        </button>)}
      </div>
      <p className="m-0 border-t border-line px-5 py-3 text-xs text-muted-foreground">{t('SADE decides {sade} of {total} checks from collected evidence. The other {company} need company records.', { sade: decided.sade, company: decided.company, total })}</p>
    </Card>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <Button variant="outline" size="sm" aria-expanded={showChecks} aria-controls="framework-check-catalog"
        onClick={() => { setFilter('all'); setShowChecks(!showChecks); }}>
        <ChevronDown className={showChecks ? 'rotate-180' : ''} />
        {t(showChecks ? 'Hide all framework checks' : 'View all framework checks')}
      </Button>
      {showChecks && <div className="flex flex-wrap items-center gap-2">
        <Button variant="ghost" size="sm" onClick={() => setAll(true)}>{t('Expand all')}</Button>
        <Button variant="ghost" size="sm" onClick={() => setAll(false)}>{t('Collapse all')}</Button>
      </div>}
    </div>
    <div id="framework-check-catalog" hidden={!showChecks} className={showChecks ? 'flex flex-col gap-4' : undefined}>
      {showChecks && (areas.length === 0 ? <p className="m-0 py-8 text-center text-sm text-muted-foreground">{t('No checks match this filter.')}</p> :
      GROUPS.map(g => {
        const groupAreas = areas.map(a => ({ ...a, items: a.items.map(i => ({ ...i, checks: i.checks.filter(c => c.decided_by === g.by) })).filter(i => i.checks.length) })).filter(a => a.items.length);
        if (!groupAreas.length) return null;
        const n = groupAreas.reduce((sum, a) => sum + a.items.reduce((m, i) => m + i.checks.length, 0), 0);
        return <section key={g.by} aria-label={t(g.title)} className="flex flex-col gap-3">
          <header>
            <h3 className="m-0 text-base font-semibold">{t(g.title)} <span className="text-muted-foreground tabular-nums">{n}</span></h3>
            <p className="mt-1 mb-0 text-sm text-muted-foreground">{t(g.note)}</p>
          </header>
          {groupAreas.map(area => { const key = g.by + ':' + area.id, open = !closedAreas.has(key), checks = area.items.flatMap(i => i.checks); return <Card key={area.id}>
            <button type="button" aria-expanded={open} onClick={() => setClosedAreas(prev => { const next = new Set(prev); if (next.has(key)) next.delete(key); else next.add(key); return next; })}
              className="flex w-full items-start gap-3 px-5 py-4 text-left hover:bg-muted/30">
              <ChevronDown className={'mt-0.5 size-4 shrink-0 text-muted-foreground transition-transform ' + (open ? '' : '-rotate-90')} />
              <span className="min-w-0 flex-1"><span className="block text-base font-semibold">{area.id} {area.name}</span><span className="mt-1 block text-sm text-muted-foreground">{area.description}</span></span>
              <Tally checks={checks} />
            </button>
            {open && <div className="border-t border-line">{area.items.map(item => <ItemSection key={item.id} group={g.by} item={item} open={itemOpen(g.by + ':' + item.id)} onToggle={() => toggleItem(g.by + ':' + item.id)} runId={runId} chats={chats} />)}</div>}
          </Card>; })}
        </section>;
      }))}
    </div>
  </div>;
}

export function FrameworkChecksView({ runId }: { runId: string }) {
  const checks = useFrameworkChecks(runId);
  if (checks.isPending) return <Loading />;
  if (checks.isError) return <ErrorState error={checks.error} what="assessments" onRetry={() => void checks.refetch()} />;
  return <FrameworkChecksResults data={checks.data} runId={runId} />;
}
