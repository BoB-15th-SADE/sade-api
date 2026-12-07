// Management priority (demo 11-15): Overview shows only the grade, why, and which sources were used;
// the Management tab lays out every judgement in tables. No "provisional" wording: the grade is what the
// confirmed evidence supports now, and items that could not be checked are listed plainly.
import { MATRIX_PRIORITY_VERSION, LADDER_PRIORITY_VERSION, type ApiDetail, type ApiPriority } from '../../api/types';
import { priorityReason, PriorityBadge, reasonOrder } from '../../components/priority';
import { StoredPriorityDetails } from './priority-stored';
import { LadderPriority } from './priority-ladder';
import { KeyValue, KeyValueList, Section, SectionBody } from '../../components/section';
import { useT } from '../../i18n/i18n';
import { Tag } from '../../components/values';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { Link } from 'react-router';
import { ITEM_WHERE, WHERE_PAGE } from '../coverage';

type Evidence = ApiPriority['evidence'][number];

// Every item the grade looks at. `fill` says what would let us know it; items sharing a fill are listed together.
export const ITEMS: { key: string; label: string; fill: string; reference?: boolean }[] = [
  { key: 'S', label: 'Sensitive data', fill: 'Request/response bodies in logs, or a code scan' },
  { key: 'E', label: 'External access', fill: 'Client IPs in logs' },
  { key: 'public_access', label: 'Public reach', fill: 'Client IPs in logs' },
  { key: 'U', label: 'Credential in URL', fill: 'Request path and query in logs' },
  { key: 'O', label: 'Delivery problem (external HTTP, URL credential)', fill: 'Not judged by SADE yet' },
  { key: 'T', label: 'Protocol (HTTP/HTTPS)', fill: 'Not judged by SADE yet' },
  { key: 'H', label: 'Code/spec auth conflict', fill: 'Connect an OpenAPI spec' },
  { key: 'D', label: 'Consistency (Shadow, spec, fields)', fill: 'Connect an OpenAPI spec' },
  { key: 'M', label: 'Public anonymous change', fill: 'Auth declarations in code or spec' },
  { key: 'anonymous_allowed', label: 'Auth declaration: anonymous allowed', fill: 'Auth declarations in code or spec' },
  { key: 'W', label: 'Change action (method, DB write)', fill: 'Method or DB write in code or spec' },
  { key: 'F', label: 'File upload', fill: 'Code or spec file upload declaration', reference: true },
];

type Tr = (s: string, v?: Record<string, string | number>) => string;
const NOT_JUDGED = 'Not judged by SADE yet';

export function valueOf(priority: ApiPriority, key: string): boolean | null {
  const s = priority.signals as Record<string, boolean | null>;
  const c = priority.context as Record<string, boolean | null>;
  return key in s ? s[key] : key in c ? c[key] : null;
}

const calls = (p: ApiPriority) => p.reference.calls ?? 0;
const has = (v: string | undefined) => v === 'complete' || v === 'partial' || v === 'comparable';
const sourcesOf = (p: ApiPriority) => p.quality.sources as Record<string, string>;

// How we learned a signal. "Has it" says where it was found; "Does not have it" says what was checked
// (and for logs, how many calls), so a "no" never reads as "we did not look".
function how(e: Evidence, value: boolean | null, n: number, t: Tr) {
  if (e.kind === 'inference') return t('Comparison');
  if (value === false) return e.source === 'log' ? t(n === 1 ? 'Checked 1 call in logs' : 'Checked {n} calls in logs', { n })
    : t(e.source === 'code' ? 'Checked code' : 'Checked spec');
  if (e.source === 'log') return t('Found in logs');
  return t(e.source === 'code' ? 'Declared in code' : 'Declared in spec');
}

// What a "yes" means per item, when there is no richer sentence for it.
const YES: Record<string, string> = {
  U: 'Credential found in request path or query',
  O: 'Sensitive data sent over external HTTP',
  T: 'Plain HTTP observed',
  H: 'Code and spec declare different auth',
  M: 'Public, anonymous and change method all apply',
  anonymous_allowed: 'Declared callable without auth',
  W: 'Declared as a change method',
  F: 'Accepts file uploads',
};

// What a "no" means per item: what was checked and what was not there.
function whyNot(priority: ApiPriority, key: string, sources: Set<string>, t: Tr) {
  const log = sources.has('log');
  switch (key) {
    case 'S': return t(log ? 'No sensitive data in requests or responses' : 'No sensitive fields declared in code');
    case 'U': return t('No credential in request path or query');
    case 'E': case 'public_access': return t(log ? 'Every call came from an internal IP' : 'No external route declared');
    case 'O': return priority.signals.S === false ? t('No sensitive data, so nothing sent in plain text')
      : priority.context.T === false ? t('External segment uses HTTPS') : t('No sensitive data over external HTTP');
    case 'T': return t('HTTPS observed');
    case 'H': return t('Code and spec declare the same auth');
    case 'D': return t('Code, spec and logs match');
    case 'M': return t('Not public, anonymous and change method at once');
    case 'anonymous_allowed': return t('Declared as requiring auth');
    case 'W': return t('Declared as a read method');
    case 'F': return t('No file upload declared');
    default: return t('Checked; does not apply');
  }
}

// One readable line per item: what was found, where, and how much.
function describe(priority: ApiPriority, key: string, t: Tr): { types: string[]; text: string; how: string } {
  const value = valueOf(priority, key);
  const ev = priority.evidence.filter(e => e.signal === key && e.value === value);
  const n = calls(priority);
  const hows = [...new Set(ev.map(e => how(e, value, n, t)))].join(', ');
  if (value === false) return { types: [], text: whyNot(priority, key, new Set(ev.map(e => e.source)), t), how: hows };
  if (key === 'S') {
    const typed = ev.filter(e => e.type_id);
    const types = [...new Set(typed.map(e => e.type_id!))];
    const logged = typed.filter(e => e.source === 'log');
    const parts: string[] = [];
    if (logged.length) {
      const req = logged.some(e => e.point?.direction === 'request');
      const res = logged.some(e => e.point?.direction === 'response');
      const dir = req && res ? t('request and response') : req ? t('request') : t('response');
      const loc = logged.some(e => e.location === 'body') ? t('body') : t('URL');
      parts.push(t(n === 1 ? 'seen in {where} (1 call)' : 'seen in {where} ({n} calls)', { where: `${dir} ${loc}`, n }));
    }
    if (typed.some(e => e.source !== 'log')) parts.push(t('declared as fields in code'));
    if (!parts.length && n) parts.push(t(n === 1 ? 'seen in logs (1 call)' : 'seen in logs ({n} calls)', { n }));
    return { types, text: parts.join(', '), how: hows };
  }
  if (key === 'E' || key === 'public_access') {
    const logged = ev.some(e => e.source === 'log');
    return { types: [], text: logged ? t(n === 1 ? 'called from external IPs (1 call)' : 'called from external IPs ({n} calls)', { n }) : t('declared external route'), how: hows };
  }
  if (key === 'D') {
    const src = sourcesOf(priority);
    const onlyLog = !has(src.code) && !has(src.spec) && has(src.log);
    return { types: [], text: onlyLog ? t(n === 1 ? 'not in code or spec, only called in logs (1 call)' : 'not in code or spec, only called in logs ({n} calls)', { n }) : t('code, spec and logs differ'), how: hows };
  }
  return { types: [], text: t(YES[key] ?? 'Has it'), how: hows };
}

// Summary order: what makes the grade first.
const SUMMARY = ['O', 'U', 'M', 'H', 'S', 'E', 'D'];
const SUMMARY_LABEL: Record<string, string> = { D: 'API to manage' };

function DataUsed({ priority }: { priority: ApiPriority }) {
  const t = useT();
  const src = sourcesOf(priority);
  const n = calls(priority);
  const items: { text: string; on: boolean }[] = [
    { text: n > 0 ? t(n === 1 ? 'Logs 1 call' : 'Logs {n} calls', { n }) : t('Logs none'), on: n > 0 },
    { text: has(src.code) ? t('Code available') : t('Code none'), on: has(src.code) },
    { text: has(src.spec) ? t('Spec available') : t('Spec none'), on: has(src.spec) },
  ];
  return <span className="flex flex-wrap items-center gap-2">
    {items.sort((a, b) => Number(b.on) - Number(a.on)).map(i => <Tag key={i.text} tone={i.on ? 'ok' : 'neutral'}>{i.text}</Tag>)}
  </span>;
}

// Labels and values centred on each row so one-line and two-line rows read the same.
const ROWS = '[&_dt]:flex [&_dt]:items-center [&_dt]:justify-center [&_dd]:flex [&_dd]:items-center [&_dd]:min-h-11';

function Types({ types }: { types: string[] }) {
  return <>{types.map(type => <Tag key={type} tone="danger">{type}</Tag>)}</>;
}

// Overview: grade, why, data used. Everything else is in the Management tab.
export function PrioritySummary({ priority, onDetails }: { priority?: ApiPriority | null; onDetails: () => void }) {
  const t = useT();
  if (priority?.rule_version === MATRIX_PRIORITY_VERSION || priority?.rule_version === LADDER_PRIORITY_VERSION) {
    const reasons = reasonOrder(priority).filter(rule => {
      if (priority.rule_version === LADDER_PRIORITY_VERSION) return true;
      if (!priority.grade) return false;
      if (rule === 'V4_MATRIX') return priority.assessment?.matrix_rank === priority.grade;
      return rule.startsWith(priority.grade + '_');
    });
    return <Section title={t('Management Priority')}
      aside={<Button variant="outline" size="xs" onClick={onDetails}>{t('View details')}</Button>}>
      <KeyValueList lined>
        <KeyValue label={t('Grade')}><PriorityBadge priority={priority} /></KeyValue>
        <KeyValue label={t('Why this grade')}>{reasons.map(rule => priorityReason(priority, rule, t)).join(', ') || t('Not enough data to judge')}</KeyValue>
      </KeyValueList>
    </Section>;
  }
  const legacy = !priority || priority.missing_inputs.includes('legacy_priority_missing');
  const why = priority ? SUMMARY.filter(k => valueOf(priority, k) === true).map(k => ({ key: k, ...describe(priority, k, t) })) : [];
  const lacking = priority ? [
    calls(priority) === 0 && t('no calls in logs'),
    !has(sourcesOf(priority).code) && t('not found in code'),
    has(sourcesOf(priority).code) && priority.signals.S !== true && t('no sensitive fields declared'),
  ].filter(Boolean).join(', ') : '';
  return <Section title={t('Management Priority')} className="min-w-0 [overflow-wrap:anywhere]"
    aside={!legacy ? <Button variant="outline" size="xs" onClick={onDetails}>{t('View details')}</Button> : undefined}>
    {legacy ? <SectionBody><p role="status" className="m-0">{t('This result has no priority assessment. Reanalysis is required.')}</p></SectionBody> :
      <div className={ROWS}><KeyValueList lined>
        <KeyValue label={t('Grade')}><PriorityBadge priority={priority} /></KeyValue>
        <KeyValue label={t('Why')}>
          {why.length ? <ul className="m-0 grid w-full list-none grid-cols-[max-content_1fr] items-center gap-x-4 gap-y-2 p-0">
            {why.map(w => <li key={w.key} className="contents">
              <span className="font-semibold">{t(SUMMARY_LABEL[w.key] ?? ITEMS.find(i => i.key === w.key)!.label)}</span>
              <span className="flex flex-wrap items-center gap-1.5"><Types types={w.types} /><span>{w.text}</span></span>
            </li>)}
          </ul>
            : priority!.grade === 'P4' ? t('Every item was checked; none found.')
            : lacking ? `${t('Not enough data to judge')}: ${lacking}` : t('Not enough data to judge')}
        </KeyValue>
        <KeyValue label={t('Data used')}><DataUsed priority={priority!} /></KeyValue>
      </KeyValueList></div>}
  </Section>;
}

// Three-valued logic for the ladder: a clause is met, not met, or not known (contract §2.6).
type V = boolean | null;
const and = (...v: V[]): V => v.includes(false) ? false : v.every(x => x === true) ? true : null;
const or = (...v: V[]): V => v.includes(true) ? true : v.every(x => x === false) ? false : null;
const not = (v: V): V => v === null ? null : !v;

// The grades top down, each with the clauses that give it. `keys` are the items a clause rests on.
type Clause = { label: string; keys: string[]; value: (p: ApiPriority) => V };
const LADDER: { grade: 'P1' | 'P2' | 'P3' | 'P4'; clauses: Clause[] }[] = [
  { grade: 'P1', clauses: [{ label: 'Delivery problem: sensitive data over external HTTP, or a long-lived credential in the URL', keys: ['O'], value: p => valueOf(p, 'O') }] },
  { grade: 'P2', clauses: [
    { label: 'Sensitive data + External access', keys: ['S', 'E'], value: p => and(valueOf(p, 'S'), valueOf(p, 'E')) },
    { label: 'Credential in URL', keys: ['U'], value: p => valueOf(p, 'U') },
    { label: 'Public + Anonymous + Change', keys: ['M'], value: p => valueOf(p, 'M') },
    { label: 'Auth conflict + (Sensitive data or External access)', keys: ['H', 'S', 'E'], value: p => and(valueOf(p, 'H'), or(valueOf(p, 'S'), valueOf(p, 'E'))) },
  ] },
  { grade: 'P3', clauses: [
    { label: 'Sensitive data', keys: ['S'], value: p => valueOf(p, 'S') },
    { label: 'External access', keys: ['E'], value: p => valueOf(p, 'E') },
    { label: 'Auth conflict', keys: ['H'], value: p => valueOf(p, 'H') },
    { label: 'Consistency (Shadow, not in spec, field mismatch)', keys: ['D'], value: p => valueOf(p, 'D') },
  ] },
  { grade: 'P4', clauses: [{ label: 'Every condition above checked and none found', keys: [],
    value: p => and(...['O', 'U', 'M', 'S', 'E', 'H', 'D'].map(k => not(valueOf(p, k)))) }] },
];
const RANK = { P1: 1, P2: 2, P3: 3, P4: 4, P5: 5 } as const;

function Met({ value }: { value: V }) {
  const t = useT();
  return <Tag tone={value === true ? 'ok' : 'neutral'}>{t(value === true ? 'Met' : value === false ? 'Not met' : 'Not known')}</Tag>;
}

// Items a met clause of the decided grade rests on: these rows are "used in the grade".
function usedKeys(p: ApiPriority): Set<string> {
  const step = LADDER.find(s => s.grade === p.grade);
  return new Set(step ? step.clauses.filter(c => c.value(p) === true).flatMap(c => c.keys.filter(k => valueOf(p, k) === true)) : []);
}
// Unknown items in a clause above the decided grade: knowing them could raise it. T sits behind O.
function raisingKeys(p: ApiPriority): Set<string> {
  const rank = p.grade ? RANK[p.grade] : 5;
  const keys = LADDER.filter(s => RANK[s.grade] < rank)
    .flatMap(s => s.clauses.filter(c => c.value(p) === null).flatMap(c => c.keys))
    .filter(k => valueOf(p, k) === null);
  if (keys.includes('O') && valueOf(p, 'T') === null) keys.push('T');
  return new Set(keys);
}

// Priority Evidence tab: the decision in one line, what was found, what could not be checked and where to add
// that data. The grade ladder and the items that do not apply are folded, for whoever wants the full reasoning.
export function PriorityManagement({ priority, narrow }: { priority?: ApiPriority | null; usage?: ApiDetail['usage'] | null; runId: string | null; narrow?: boolean }) {
  const t = useT();
  const ladder = priority?.assessment && 'checks' in priority.assessment ? priority.assessment : null;
  if (priority?.rule_version === LADDER_PRIORITY_VERSION && ladder) return <LadderPriority priority={priority} ladder={ladder} narrow={narrow} />;
  if (priority?.rule_version === MATRIX_PRIORITY_VERSION || priority?.rule_version === LADDER_PRIORITY_VERSION) return <StoredPriorityDetails priority={priority} />;
  if (!priority || priority.missing_inputs.includes('legacy_priority_missing'))
    return <Section title={t('Management Priority')}><SectionBody><p role="status" className="m-0">{t('This result has no priority assessment. Reanalysis is required.')}</p></SectionBody></Section>;
  const p = priority;
  const rank = p.grade ? RANK[p.grade] : 5;
  const used = usedKeys(p);
  const raising = raisingKeys(p);
  const found = ITEMS.filter(i => valueOf(p, i.key) === true).sort((a, b) => Number(used.has(b.key)) - Number(used.has(a.key)));
  const fixable = (i: (typeof ITEMS)[number]) => i.fill !== NOT_JUDGED;
  const unknown = ITEMS.filter(i => valueOf(p, i.key) === null)
    .sort((a, b) => Number(fixable(b)) - Number(fixable(a)) || Number(raising.has(b.key)) - Number(raising.has(a.key)));
  const absent = ITEMS.filter(i => valueOf(p, i.key) === false);
  const reasons = p.matched_rules.map(r => priorityReason(p, r, t)).join(', ');
  const row = 'flex flex-wrap items-baseline gap-x-3 gap-y-1 border-b border-line px-5 py-3 text-[14px] last:border-b-0';

  return <div className="grid grid-cols-1 gap-6">
    <Section title={t('Decision')}>
      <div className="flex flex-wrap items-center gap-3 px-5 py-4 text-[15px]" data-decision="">
        <PriorityBadge priority={p} />
        <span>{p.grade ? reasons || t('Every item was checked; none found.') : t('Not enough data to judge')}</span>
      </div>
    </Section>

    <Section title={t('Found')}>
      {found.length ? <ul className="m-0 list-none p-0" aria-label={t('Found')}>{found.map(i => {
        const d = describe(p, i.key, t);
        return <li key={i.key} className={row} data-item={i.key}>
          <strong className="font-semibold">{t(i.label)}</strong>
          <span className="flex flex-wrap items-center gap-1.5"><Types types={d.types} /><span>{d.text}</span></span>
          {used.has(i.key) && <Tag tone="ok">{t('Used in grade')}</Tag>}
          {i.reference && <span className="text-[13px] text-muted-foreground">{t('not in grade')}</span>}
        </li>;
      })}</ul> : <SectionBody className="text-muted-foreground">{t('Nothing found')}</SectionBody>}
    </Section>

    {unknown.length > 0 && <Section title={t('Could not check')} aside={<span className="text-[13.5px] text-muted-foreground tabular-nums">{unknown.length}</span>}>
      <ul className="m-0 list-none p-0" aria-label={t('Could not check')}>{unknown.map(i => {
        const where = fixable(i) ? ITEM_WHERE[i.key] : undefined;
        return <li key={i.key} className={row} data-item={i.key}>
          <strong className="font-semibold">{t(i.label)}</strong>
          {raising.has(i.key) && <Tag tone="amber">{t('Could raise the grade')}</Tag>}
          <span className="basis-full text-muted-foreground">{fixable(i) ? `${t('Needs')}: ` : ''}{t(i.fill)}
            {where && <Link to={WHERE_PAGE[where].to} className="ml-2 text-primary-text hover:underline">{t(WHERE_PAGE[where].label)}</Link>}</span>
        </li>;
      })}</ul>
    </Section>}

    <details className="border border-line bg-card">
      <summary className="cursor-pointer px-5 py-3 text-[14px] font-semibold">{t('Grade rules')}</summary>
      <ul className="m-0 list-none border-t border-line p-0">{LADDER.map(step => {
        const r = RANK[step.grade];
        return <li key={step.grade} className={cn('grid grid-cols-[48px_1fr] gap-3 border-b border-line px-5 py-3 text-[14px] last:border-b-0', r === rank && 'bg-primary-soft/60')} data-grade={step.grade}>
          <strong>{step.grade}</strong>
          <ul className="m-0 grid list-none gap-1 p-0">{step.clauses.map(c => <li key={c.label} className="flex items-center justify-between gap-3">
            <span className={cn(r === rank && c.value(p) === true && 'font-semibold')}>{t(c.label)}</span>
            {r <= rank && <Met value={c.value(p)} />}
          </li>)}</ul>
        </li>;
      })}</ul>
    </details>

    {absent.length > 0 && <details className="border border-line bg-card">
      <summary className="cursor-pointer px-5 py-3 text-[14px] font-semibold">{t('Does not apply {n}', { n: absent.length })}</summary>
      <ul className="m-0 list-none border-t border-line p-0">{absent.map(i => <li key={i.key} className={row} data-item={i.key}>
        <strong className="font-semibold">{t(i.label)}</strong><span className="text-muted-foreground">{describe(p, i.key, t).text}</span>
      </li>)}</ul>
    </details>}
  </div>;
}
