import { useMemo, useState } from 'react';
import { Link } from 'react-router';
import { ChevronDown, ExternalLink, MessagesSquare, Sparkles } from 'lucide-react';
import { askAI, useChats, type ChatSummary } from '../../api/ai';
import type { CheckRule, FrameworkCheck, FrameworkChecks } from '../../api/types';
import { Method } from '../../components/values';
import { Button } from '@/components/ui/button';
import { useT } from '../../i18n/i18n';
import { ActionCopy } from './ActionCopy';
import { checkMessage, groupCheckMessage, shortNumber } from './check-copy';

type T = ReturnType<typeof useT>;
export type GuideItem = FrameworkChecks['standards'][number]['controls'][number];
export const GUIDE = 'api-guide-2026';

export const SEVERITY: Record<CheckRule['severity'], string> = { high: 'Severity high', medium: 'Severity medium', low: 'Severity low' };

// Outside standard numbers a rule maps to, as small chips. A mapping is a reference, not a compliance verdict.
export function StandardChips({ rules }: { rules: CheckRule[] }) {
  const ids = [...new Set(rules.flatMap(r => r.standards.filter(s => s.framework !== GUIDE).map(s => s.control.replace(/:\d{4}$/, ''))))];
  return <>{ids.map(id => <span key={id} className="rounded-sm border border-line px-1.5 py-px font-mono text-[11px] leading-4 text-muted-foreground">OWASP {id}</span>)}</>;
}

function countsText(check: FrameworkCheck, t: T) {
  if (!check.counts || !check.counts.targets) return null;
  const c = check.counts;
  return check.status === 'fail' ? t('{fail} of {n} target APIs', { fail: c.fail, n: c.targets })
    : check.status === 'unknown' ? t('{unknown} of {n} target APIs need evidence', { unknown: c.unknown, n: c.targets })
    : t('{n} target APIs', { n: c.targets });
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
function AskAI({ check, chats, title }: { check: FrameworkCheck; chats: ChatSummary[]; title: string }) {
  const t = useT(), id = shortNumber(check.id);
  return <div className="flex shrink-0 flex-wrap items-center justify-end gap-1 py-2.5 pr-5">
    {chats.length > 0 && <Button variant="ghost" size="sm" onClick={() => askAI({ chatId: chats[0]!.id })}>
      <MessagesSquare className="size-3.5" />{t('Earlier conversation ({n})', { n: chats.length })}
    </Button>}
    <Button variant="outline" size="sm" className="border-primary/40 text-primary-text hover:bg-primary-soft" aria-label={t('Ask AI about check {n}', { n: id })} onClick={() => askAI({ checkId: id,
      question: t('Check {n} ({question}): why is it a problem here, and which APIs should we fix first and how?', { n: id, question: title }) })}>
      <Sparkles className="size-3.5" />{t('Ask AI')}
    </Button>
  </div>;
}

// The guide number a rule maps to (3.4.3 ①) and its item (3.4.3) in the 2026.11 guide.
const guideRefs = (rules: CheckRule[]) => [...new Set(rules.flatMap(r => r.standards.filter(s => s.framework === GUIDE).map(s => s.control)))];

// The remediation request: the finding and its risk, the guide item it breaks, what to change and how to confirm it.
function requestTemplate(rules: CheckRule[], ref: string, item: GuideItem | undefined): string {
  const fix = [...new Set(rules.flatMap(r => r.fix ?? []))], verify = [...new Set(rules.flatMap(r => r.verify ?? []))];
  return ['[API 보안 조치 요청] {method} {path} ({service})', '', '문제: ' + rules.map(r => r.title).join(', '),
    ...rules.flatMap(r => r.risk ? ['- 위험: ' + r.risk] : []), '- SADE가 본 근거: {evidence}', '',
    '근거: 기업 API 보안 관리 안내서 ' + ref + (item ? ' ' + item.name : ''), '',
    '조치:', ...fix.map(x => '- ' + x), '',
    '확인:', ...(verify.length ? verify : ['수정 후 SADE 분석을 다시 실행해 이 항목이 양호로 바뀌는지 확인합니다.']).map(x => '- ' + x)].join('\n');
}

// One finding: the SADE rule that judged it, its severity, the guide number and the APIs it found.
export function CheckRow({ check, runId, chats, guide }: { check: FrameworkCheck; runId: string | null; chats: ChatSummary[]; guide: Map<string, GuideItem> }) {
  const t = useT(), [open, setOpen] = useState(false), [page, setPage] = useState(0);
  // Vulnerable APIs left out of the remediation request; all are in until the user unticks one.
  const [left, setLeft] = useState<Set<string>>(new Set());
  const toggle = (ref: string) => setLeft(prev => { const next = new Set(prev); if (next.has(ref)) next.delete(ref); else next.add(ref); return next; });
  const askable = check.status === 'fail' || check.status === 'unknown', rules = check.rules ?? [];
  const title = rules.map(r => r.title).join(', '), ref = guideRefs(rules)[0] ?? '', item = guide.get(ref.split(' ')[0]!);
  const failing = check.findings.filter(f => f.status === 'fail');
  const runQuery = runId ? '?run_id=' + encodeURIComponent(runId) : '';
  const summary = countsText(check, t);
  const pages = Math.ceil(check.findings.length / PAGE), shown = check.findings.slice(page * PAGE, (page + 1) * PAGE);
  // One request per service: the team that owns the service makes the fix.
  const services = [...new Map(failing.map(f => [f.service, failing.filter(x => x.service === f.service).length])).entries()];
  const [picked, setPicked] = useState<string | null>(null), service = picked ?? services[0]?.[0] ?? '';
  const chosen = failing.filter(f => f.service === service && !left.has(f.api_ref));
  const template = requestTemplate(rules, ref, item);
  const message = !chosen.length ? null
    : chosen.length === 1 ? checkMessage(template, chosen[0]!) : groupCheckMessage(template, service, chosen);
  return <li className="border-t border-line first:border-t-0">
    {/* The finding row, with "Ask AI" beside it so it is visible without opening the finding. */}
    <div className="flex items-start">
    <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} className={'flex min-w-0 flex-1 items-start gap-3 py-3 pl-5 text-left hover:text-primary ' + (askable ? 'pr-3' : 'pr-5')}>
      <span className="w-14 shrink-0 pt-1 text-xs text-muted-foreground">{rules[0] ? t(SEVERITY[rules[0].severity]) : ''}</span>
      <span className="min-w-0 flex-1">
        <span className="block text-sm font-medium leading-relaxed">{title}</span>
        <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
          {summary && <span>{summary}{services.length > 1 ? ', ' + t('{n} services', { n: services.length }) : ''}</span>}
          {ref && <span>{t('Guide')} <span className="font-mono">{ref}</span>{item ? ' ' + item.name : ''}</span>}
          <StandardChips rules={rules} />
        </span>
      </span>
      <ChevronDown className={'mt-1 size-4 shrink-0 text-muted-foreground transition-transform ' + (open ? 'rotate-180' : '')} />
    </button>
    {askable && <AskAI check={check} chats={chats} title={title} />}
    </div>
    {open && <div className="space-y-4 border-t border-line bg-muted/20 py-4 pr-5 pl-5">
      {rules.some(r => r.risk) && <p className="m-0 text-sm"><span className="mr-2 font-semibold">{t('Risk')}</span>{rules.map(r => r.risk).filter(Boolean).join(' ')}</p>}
      {check.findings.length > 0 && <div className="overflow-hidden rounded-md border border-line bg-card">
        <ul className="m-0 list-none p-0">{shown.map(f => <li key={f.api_ref} className="flex flex-wrap items-start gap-x-3 gap-y-2 border-t border-line px-4 py-3 first:border-t-0">
          {f.status === 'fail'
            ? <input type="checkbox" className="mt-1 size-4 shrink-0 accent-[var(--color-primary)]" checked={!left.has(f.api_ref)} onChange={() => toggle(f.api_ref)}
              aria-label={t('Include {api} in the remediation request', { api: f.method + ' ' + f.path })} />
            : failing.length > 0 && <span className="size-4 shrink-0" aria-hidden />}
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
      {services.length > 1 && <div className="flex flex-wrap gap-2" role="group" aria-label={t('Service for the remediation request')}>
        {services.map(([name, n]) => <Button key={name} size="sm" variant={name === service ? 'outline' : 'ghost'} aria-pressed={name === service}
          className={name === service ? 'border-primary/40 bg-primary-soft text-primary-text' : ''} onClick={() => setPicked(name)}>{name} <span className="tabular-nums text-muted-foreground">{n}</span></Button>)}
      </div>}
      {failing.length > 0 && (message
        ? <MessageBlock title={t('Remediation request for {service}, {n} of {total} APIs selected', { service, n: chosen.length, total: failing.filter(f => f.service === service).length })} label={t('Copy the remediation request')} message={message} />
        : <p className="m-0 rounded-md border border-dashed border-line px-4 py-3 text-sm text-muted-foreground">{t('Select the vulnerable APIs to put in the remediation request.')}</p>)}
    </div>}
  </li>;
}

// Saved conversations by the check they started from, newest first.
export function useCheckChats(runId: string) {
  const saved = useChats(runId);
  return useMemo(() => {
    const byCheck = new Map<string, ChatSummary[]>();
    for (const c of saved.data?.items ?? []) if (c.check_id) byCheck.set(c.check_id, [...(byCheck.get(c.check_id) ?? []), c]);
    return byCheck;
  }, [saved.data]);
}
