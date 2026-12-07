// The Priority Evidence tab for the ladder rules (api-priority-v5), 12-07. Four blocks, the same for every API:
// the grade with the rule that set it and its evidence, the five values the rules read, the five grades, and what
// could not be checked. The raw evidence list is folded. The screen never re-derives the grade: it shows what the
// stored assessment says, and a missing value is the dash, why on hover.
import type { ReactNode } from 'react';
import type { ApiPriority } from '../../api/types';
import { priorityReason } from '../../components/priority';
import { priorityWords } from '../../components/priority-words';
import { Hint, Time } from '../../components/values';
import { accessScopeLook, DASH, lookClass, okClass, SOURCE_CLASS, type Look } from '../inventory/display';
import { useInventoryT } from '../inventory/words';
import { cn } from '@/lib/utils';
import { Dash } from './summary';

type Ladder = Extract<NonNullable<ApiPriority['assessment']>, { checks: unknown }>;
type Evidence = ApiPriority['evidence'][number];

const mono = 'font-mono';
const GRADES = ['P1', 'P2', 'P3', 'P4', 'P5'] as const;
// What each grade needs, one condition per line in the words of the five values: "item + value", "+" is "and".
// A grade holds when any of its lines holds; the line the stored rule matched is bold. Written from the rules in
// the analysis (priority_v5.py); the screen only shows which stored rule matched, it never re-derives one.
const GRADE_LINES: Record<(typeof GRADES)[number], { rules: string[]; text: string }[]> = {
  P1: [
    { rules: ['P1_EXTERNAL_HTTP_SENSITIVE'], text: 'Logs: sensitive data sent over outside HTTP' },
    { rules: ['P1_URL_LONG_CREDENTIAL'], text: 'Logs: long-lived credential sent in a URL' },
  ],
  P2: [
    { rules: ['P2_EXTERNAL_HIGH_IMPACT'], text: 'Outside reach confirmed + data impact high' },
    { rules: ['P2_URL_CREDENTIAL'], text: 'Credential in a URL' },
    { rules: ['P2_EXTERNAL_ANONYMOUS_CHANGE_OR_RESPONSE'], text: 'Outside reach confirmed + anonymous call allowed + (DB write or sensitive response)' },
  ],
  P3: [
    { rules: ['P3_EXTERNAL_MEDIUM_IMPACT'], text: 'Outside reach confirmed + data impact medium' },
    { rules: ['P3_HIGH_IMPACT_UNKNOWN_REACH'], text: 'Outside reach unconfirmed + data impact high' },
    { rules: ['P3_AUTH_CONFLICT'], text: 'Code auth weaker than the spec' },
    { rules: ['P3_MAINTENANCE'], text: 'Differs from the spec (not registered, fields, auth)' },
    { rules: ['P3_EXTERNAL_HTTP'], text: 'Logs: plain HTTP on an outside segment' },
  ],
  P4: [
    { rules: ['P4_CHECK_DATA'], text: 'Outside reach confirmed + data impact unconfirmed' },
    { rules: ['P4_CHECK_AUTH'], text: 'Outside reach confirmed + anonymous call unconfirmed + (DB write or sensitive response)' },
    { rules: ['P4_CHECK_WRITE'], text: 'Outside reach confirmed + anonymous call allowed + DB write unconfirmed' },
    { rules: ['P4_CHECK_REACHABILITY'], text: 'Outside reach unconfirmed + (data impact medium, or anonymous call allowed with a DB write or sensitive response)' },
    { rules: ['P4_CHECK_AUTH_COMPARISON', 'P4_CHECK_FIELD_COMPARISON', 'P4_CHECK_METHOD_REACH'], text: 'Code and spec could not be compared (auth, fields, method)' },
  ],
  P5: [
    { rules: ['P5_CHECKS_COMPLETE'], text: 'Data impact low + (login required or no DB write)' },
  ],
};
const SOURCE_WORD = { code: 'Code', spec: 'Spec', log: 'Log', mapping: 'Mapper' } as const;

function Block({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  const t = useInventoryT();
  return (
    <section className="flex min-w-0 flex-col rounded-md border border-line bg-card" aria-label={t(title)}>
      <div className="flex min-h-11 items-center justify-between gap-3 border-b border-line px-4 py-2.5">
        <h2 className="m-0 text-[14px] font-semibold">{t(title)}</h2>
        {aside}
      </div>
      {children}
    </section>
  );
}

function Value({ look }: { look: Look }) {
  const t = useInventoryT();
  if (look.text === DASH) return <Dash why={look.hint} />;
  const badge = <span className={look.text === 'Login required' ? okClass : lookClass(look)}>{t(look.text)}</span>;
  return look.hint ? <Hint hint={t(look.hint)}>{badge}</Hint> : badge;
}

// Every value in the same words the grade lines use; one not known is "Unconfirmed", why on hover.
const unconfirmed = (hint: string): Look => ({ text: 'Unconfirmed', tone: 'quiet', hint });
const IMPACT: Record<Ladder['impact'], Look> = {
  high: { text: 'High impact', tone: 'danger' },
  medium: { text: 'Medium impact', tone: 'caution' },
  low: { text: 'Low impact', tone: 'quiet', normal: true },
  unknown: unconfirmed('The data this API carries was not classified enough to judge.'),
};
const IMPACT_SCALE = 'High: credentials or unique identifiers, or personal data written to a DB. Medium: personal or financial data. Low: inspected, no sensitive data.';

// The five values the rules read, in the same place for every API.
function Values({ ladder, narrow }: { ladder: Ladder; narrow?: boolean }) {
  const t = useInventoryT();
  const response = ladder.sensitive_response;
  const sources = response.map(s => t(s === 'observed' ? 'Observed in traffic' : 'Declared in code or specification')).join(', ');
  const cells: [string, Look, string?][] = [
    ['Data impact level', IMPACT[ladder.impact], IMPACT_SCALE],
    ['Outside reach', ladder.reachability === 'unknown' ? unconfirmed('Outside access was not verified.')
      : { ...accessScopeLook(ladder.reachability), text: 'Reach confirmed' }],
    ['Anonymous call', ladder.code_anonymous === null ? unconfirmed('The code shows no verdict on calls without a login.')
      : ladder.code_anonymous ? { text: 'Anonymous call allowed', tone: 'danger' } : { text: 'Login required', tone: 'quiet' }],
    ['DB write', ladder.sort.db_write === null ? unconfirmed('Whether this API writes to a DB is not confirmed.')
      : ladder.sort.db_write ? { text: 'DB write present', tone: 'caution' } : { text: 'DB write absent', tone: 'quiet', normal: true }],
    ['Sensitive response', response.length ? { text: response.includes('observed') ? 'Response observed' : 'Response declared', tone: 'danger', hint: sources }
      : { text: 'No sensitive response', tone: 'quiet', normal: true, hint: 'Neither the code, the spec nor traffic showed a sensitive response.' }],
  ];
  return (
    // Five columns of one width; in the narrow panel, one row each with the name in a fixed column.
    <div className={cn('grid [&>*]:border-line', narrow ? 'grid-cols-1 [&>*+*]:border-t' : 'grid-cols-5 [&>*+*]:border-l')}>
      {cells.map(([name, look, about]) => (
        <div key={name} className={cn('flex min-w-0 px-4', narrow ? 'items-center gap-3 py-2' : 'flex-col gap-1.5 py-3')} data-value={name}>
          {about
            ? <Hint hint={t(about)}><span className={cn('w-fit truncate text-[12.5px] text-muted-foreground underline decoration-dotted decoration-input underline-offset-4', narrow && 'w-24 shrink-0')}>{t(name)}</span></Hint>
            : <span className={cn('truncate text-[12.5px] text-muted-foreground', narrow && 'w-24 shrink-0')}>{t(name)}</span>}
          <span className="flex min-h-6 items-center"><Value look={look} /></span>
        </div>
      ))}
    </div>
  );
}

// The evidence behind the rules that set the grade: one line per kind, with every source that gave it and every
// type it names. Sensitive response declarations join the sensitive field line; the response itself shows in the
// values below. Name, sources and types sit in fixed columns, so the lines align whatever the words.
const SAME_LINE: Record<string, string> = { SENSITIVE_RESPONSE_DECLARATION: 'SENSITIVE_DECLARATION' };

function RuleEvidence({ priority, narrow }: { priority: ApiPriority; narrow?: boolean }) {
  const t = useInventoryT();
  const byId = new Map(priority.evidence.map(e => [e.id, e]));
  const lines = new Map<string, { code: string; value: Evidence['value']; sources: Set<Evidence['source']>; types: Set<string> }>();
  for (const reason of priority.reasons.filter(r => priority.matched_rules.includes(r.code as never))) {
    for (const id of reason.evidence_ids) {
      const e = byId.get(id);
      if (!e) continue;
      const code = SAME_LINE[e.code] ?? e.code;
      const key = `${code}|${e.value}`;
      const line = lines.get(key) ?? { code, value: e.value, sources: new Set(), types: new Set() };
      line.sources.add(e.source);
      if (e.type_id) line.types.add(e.type_id);
      lines.set(key, line);
    }
  }
  if (!lines.size) return null;
  // A small table: a header naming the columns, a line between rows, the same column widths on every row.
  const cols = narrow ? 'grid-cols-[132px_92px_minmax(0,1fr)]' : 'grid-cols-[200px_120px_minmax(0,1fr)]';
  return (
    <div className="overflow-hidden rounded-md border border-line text-[12.5px]" role="table" aria-label={t('Evidence')}>
      <div className={cn('grid gap-x-3 bg-sunk px-3 py-1.5 text-[12px] text-muted-foreground', cols)} role="row">
        <span role="columnheader">{t('Evidence')}</span><span role="columnheader">{t('Sources')}</span><span role="columnheader">{t('Sensitive Data')}</span>
      </div>
      {[...lines].map(([key, { code, value, sources, types }]) => {
        const name = t(priorityWords[code] ?? code) + (value === false ? ` (${t('No')})` : value === null ? ` (${t('Unconfirmed')})` : '');
        return (
          <div key={key} className={cn('grid items-start gap-x-3 border-t border-line px-3 py-2', cols)} role="row">
            <span className="truncate" title={name} role="cell">{name}</span>
            <span className="flex gap-1" role="cell">{(['log', 'code', 'spec', 'mapping'] as const).filter(s => sources.has(s)).map(s => (
              <span key={s} className={s === 'mapping' ? 'rounded-sm bg-sunk px-1.5 text-[12px] text-muted-foreground' : SOURCE_CLASS[s]}>{t(SOURCE_WORD[s])}</span>
            ))}</span>
            <span className="flex min-w-0 flex-wrap gap-1" role="cell">{types.size ? [...types].map(type => (
              <span key={type} className={cn('rounded-sm bg-danger-bg px-1.5 text-[12px] text-danger', mono)}>{type}</span>
            )) : <span className="text-faint">{DASH}</span>}</span>
          </div>
        );
      })}
    </div>
  );
}

export function LadderPriority({ priority, ladder, narrow }: { priority: ApiPriority; ladder: Ladder; narrow?: boolean }) {
  const t = useInventoryT();
  const window = priority.quality.log_window;
  const reasons = priority.matched_rules.map(rule => priorityReason(priority, rule, t));
  const evidenceIds = new Set(ladder.evidence);
  const raw = priority.evidence.filter(e => evidenceIds.has(e.id));
  return (
    <div className="flex flex-col gap-3">
      <Block title="Decision">
        <div className="flex items-center gap-3 px-4 py-3.5" data-decision="">
          {priority.grade ? <span className="rounded-sm bg-foreground px-2 py-0.5 font-semibold text-background">{priority.grade}</span> : <Dash why="Not enough data to judge" />}
          <div className="flex min-w-0 flex-col gap-1">
            <span className="text-[14.5px] font-medium">{priority.grade ? reasons.join(', ') : t('Not enough data to judge')}</span>
            {priority.grade === 'P1' && (
              <span className="mt-1 flex flex-wrap gap-x-4 text-[12.5px]">
                <span className="text-muted-foreground">{t('Distinct delivery events')}</span>
                <span>{ladder.sort.o_event_count ?? t('Unconfirmed')}</span>
                <span className="text-muted-foreground">{t('Latest delivery event')}</span>
                <span>{ladder.sort.o_last_seen_at ? <Time value={ladder.sort.o_last_seen_at} why="Unconfirmed" /> : t('Unconfirmed')}</span>
              </span>
            )}
          </div>
        </div>
        <div className="px-4 pb-3.5"><RuleEvidence priority={priority} narrow={narrow} /></div>
        <div className="border-t border-line"><Values ladder={ladder} narrow={narrow} /></div>
      </Block>

      <Block title="Grade rules">
        <ul className="m-0 list-none p-0">
          {GRADES.map(grade => {
            const current = grade === priority.grade;
            return (
              <li key={grade} data-grade={grade} data-current={current ? '' : undefined}
                className={cn('grid grid-cols-[44px_minmax(0,1fr)] items-start gap-3 border-b border-line px-4 py-2.5 text-[13px] last:border-b-0', current && 'bg-primary-soft/60')}>
                <span className={cn('mt-px w-fit rounded-sm px-1.5 font-semibold', current ? 'bg-foreground text-background' : 'bg-sunk text-muted-foreground')}>{grade}</span>
                <ul className="m-0 flex list-none flex-col gap-1 p-0">
                  {GRADE_LINES[grade].map(line => {
                    const matched = current && line.rules.some(rule => priority.matched_rules.includes(rule as never));
                    return <li key={line.text} data-matched={matched ? '' : undefined}
                      className={matched ? 'font-semibold text-foreground' : 'text-muted-foreground'}>{t(line.text)}</li>;
                  })}
                </ul>
              </li>
            );
          })}
        </ul>
      </Block>

      <Block title="What could not be checked" aside={<span className="text-[12.5px] text-muted-foreground tabular-nums">{ladder.unknowns.length}</span>}>
        <div className="flex flex-wrap gap-1.5 px-4 py-3">
          {ladder.unknowns.length ? ladder.unknowns.map(k => (
            <span key={k} className="rounded-sm bg-sunk px-2 py-0.5 text-[12.5px]">{t(priorityWords[k] ?? k)}</span>
          )) : <Dash why="Every item was checked." />}
        </div>
      </Block>

      {/* Where the assessment looked, then every stored evidence item with its raw reference, folded. */}
      <details className="rounded-md border border-line bg-card">
        <summary className="cursor-pointer px-4 py-3 text-[14px] font-semibold">{t('Raw evidence')}</summary>
        <div className="grid grid-cols-[96px_minmax(0,1fr)] gap-x-3 gap-y-2 border-t border-line px-4 py-3 text-[13px]">
          <span className="text-muted-foreground">{t('Rule version')}</span><span className={mono}>{priority.rule_version}</span>
          <span className="text-muted-foreground">{t('Environment')}</span><span>{ladder.environment ?? DASH}</span>
          <span className="text-muted-foreground">{t('Deployment version')}</span><span>{ladder.deployment_version ?? DASH}</span>
          <span className="text-muted-foreground">{t('Observation window')}</span>
          <span>{window.from || window.to ? <><Time value={window.from} why="Unconfirmed" /> ~ <Time value={window.to} why="Unconfirmed" /></> : DASH}</span>
        </div>
        <ul className="m-0 list-none divide-y divide-line border-t border-line p-0">
          {raw.map(e => (
            <li key={e.id} className="grid min-w-0 gap-0.5 px-4 py-2.5 text-[13px] [overflow-wrap:anywhere]">
              <span className="flex flex-wrap items-center gap-2">
                <span className={e.source === 'mapping' ? 'rounded-sm bg-sunk px-1.5 text-[12px] text-muted-foreground' : SOURCE_CLASS[e.source]}>{t(SOURCE_WORD[e.source])}</span>
                <span>{t(priorityWords[e.code] ?? e.code)}</span>
                <span className="text-muted-foreground">{t(e.value === null ? 'Unconfirmed' : e.value ? 'Yes' : 'No')}</span>
                {e.type_id && <code>{e.type_id}</code>}
              </span>
              <code className="text-[12px] text-muted-foreground">{[e.input_ref, e.pointer].filter(Boolean).join(', ')}</code>
            </li>
          ))}
        </ul>
      </details>
    </div>
  );
}
