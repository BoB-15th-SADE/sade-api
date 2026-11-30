// Red Agent on the Flows screen: on request it proposes (1) fields the Data Types rules missed, one line per field
// path grouped by data type, and (2) risks and fixes in the chosen data type's flow. Every proposal is model judgment;
// a missed field becomes a Data Types field rule only when a person adds it.
import { useState, type CSSProperties } from 'react';
import { useMutation } from '@tanstack/react-query';
import { Link } from 'react-router';
import { ApiError, request } from '../../api/client';
import { usePolicyGet, usePolicyWrite, type SensitiveRules, type SensitiveRulesPut } from '../../api/policy';
import type { DataFlowType, MissedField, MissedFields, RedAgentReview } from '../../api/types';
import { Icon } from '../../components/Icon';
import { Method } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { putBody, userRules } from '../policy/rules';
import { dataTypeName } from './data-flows';

export const RED = '#e5484d';

// The SADE snake in red: the logo used as a mask so it takes any colour.
export function RedSnake({ className = 'size-4' }: { className?: string }) {
  const mask: CSSProperties = { maskImage: 'url(/logo-white.svg)', WebkitMaskImage: 'url(/logo-white.svg)', maskSize: 'contain', WebkitMaskSize: 'contain',
    maskRepeat: 'no-repeat', WebkitMaskRepeat: 'no-repeat', maskPosition: 'center', WebkitMaskPosition: 'center', background: RED };
  return <span aria-hidden="true" className={`inline-block flex-none ${className}`} style={mask} />;
}

function Problem({ error }: { error: unknown }) {
  const text = error instanceof ApiError ? error.message : String(error);
  const noModel = error instanceof ApiError && error.problem.status === 409;
  return (
    <p role="alert" className="m-0 mt-2 rounded-md border border-line bg-sunk px-3 py-2 text-[13px]">
      {text}
      {noModel && <> <Link to="/ai-configuration" className="text-primary-text underline">AI Configuration</Link></>}
    </p>
  );
}

function MissedFieldRow({ m, done, disabled, onAdd }: { m: MissedField; done: boolean; disabled: boolean; onAdd: () => void }) {
  const t = useT();
  const [open, setOpen] = useState(false);
  return (
    <li className="px-3 py-2 text-[13.5px]">
      <div className="flex items-start justify-between gap-2">
        <button type="button" aria-expanded={open} onClick={() => setOpen(o => !o)} className="min-w-0 text-left">
          <span className="flex flex-wrap items-center gap-1.5">
            <Icon name="chevron" className={cn('size-3.5 flex-none transition-transform', open && 'rotate-90')} />
            <span className="font-mono [overflow-wrap:anywhere]">{m.field}</span>
            <span className="text-muted-foreground">→</span>
            <span className="font-medium">{t(dataTypeName(m.label))}</span>
          </span>
          <span className="block pl-5 text-[12.5px] text-muted-foreground">
            {m.resource} {m.part !== 'body' ? `(${m.part})` : ''}, {t('{n} APIs', { n: m.apis.length })}, {m.reason}
          </span>
        </button>
        <Button size="sm" variant="outline" disabled={done || disabled} onClick={onAdd}>{t(done ? 'Added' : 'Add')}</Button>
      </div>
      {open && (
        <ul className="m-0 mt-1 list-none space-y-0.5 pl-5 text-[12.5px]">
          {m.apis.map(a => (
            <li key={`${a.api_ref}|${a.direction}`}>
              <Method method={a.method} /> <span className="font-mono">{a.path}</span>
              <span className="text-muted-foreground"> {a.direction === 'request' ? 'Request' : 'Response'} </span>
              <span className="font-mono">{m.field}</span>
            </li>
          ))}
        </ul>
      )}
    </li>
  );
}

function MissedFieldList({ runId }: { runId: string }) {
  const t = useT();
  const check = useMutation({
    mutationFn: async () => (await request<MissedFields>('POST', '/red-agent/missed-fields', { query: { run_id: runId } })).data,
  });
  const rules = usePolicyGet<SensitiveRules>('/rules/sensitive');
  const save = usePolicyWrite<SensitiveRules, SensitiveRulesPut>('PUT', '/rules/sensitive');
  const [added, setAdded] = useState<Set<string>>(new Set());
  const keyOf = (m: MissedField) => `${m.label}|${m.name}`;
  const add = (m: MissedField) => {
    const s = rules.data;
    if (!s) return;
    const own = userRules(s).map(({ id: _, ...r }) => r);
    const at = own.findIndex(r => r.type_id === m.label && r.mode === 'field' && r.enabled);
    const custom_rules = at >= 0
      ? own.map((r, i) => (i === at && !r.names.includes(m.name) ? { ...r, names: [...r.names, m.name] } : r))
      : [...own, { type_id: m.label, mode: 'field' as const, names: [m.name], pattern: null, enabled: true }];
    const body = putBody(s, { custom_rules });
    if (!body.enabled_types.includes(m.label)) body.enabled_types = [...body.enabled_types, m.label];
    save.mutate(body, { onSuccess: () => setAdded(a => new Set(a).add(keyOf(m))) });
  };
  const items = check.data?.items ?? [];
  const byType = [...new Set(items.map(m => m.label))].map(label => ({ label, items: items.filter(m => m.label === label) }));
  return (
    <section aria-label={t('Missed fields')} className="mb-5">
      <div className="mb-2 flex items-center justify-between gap-2">
        <h3 className="m-0 text-[14px] font-semibold">{t('Missed fields')}</h3>
        <Button size="sm" variant="outline" disabled={check.isPending} onClick={() => check.mutate()}>
          <RedSnake />{t(check.isPending ? 'Checking fields…' : check.data ? 'Check again' : 'Check fields')}
        </Button>
      </div>
      {check.isError && <Problem error={check.error} />}
      {save.isError && <Problem error={save.error} />}
      {check.data && (
        <p className="m-0 mb-2 text-[13px] text-muted-foreground">
          {t('{found} of {checked} fields', { found: items.length, checked: check.data.checked })}
          {check.data.truncated && ` ${t('(first {n} only)', { n: check.data.checked })}`}
        </p>
      )}
      {byType.map(group => (
        <div key={group.label} className="mb-3">
          <p className="m-0 mb-1 text-[13px] font-medium">{t(dataTypeName(group.label))} <span className="font-normal text-muted-foreground">{group.items.length}</span></p>
          <ul className="m-0 list-none divide-y divide-line rounded-md border border-line p-0">
            {group.items.map(m => (
              <MissedFieldRow key={`${m.field}|${m.part}|${m.resource}`} m={m} done={added.has(keyOf(m))} disabled={!rules.data || save.isPending} onAdd={() => add(m)} />
            ))}
          </ul>
        </div>
      ))}
    </section>
  );
}

function FlowReview({ runId, type, onPlace }: { runId: string; type: DataFlowType | null; onPlace: (index: number) => void }) {
  const t = useT();
  const review = useMutation({
    mutationFn: async (label: string) => (await request<RedAgentReview>('POST', '/red-agent/review', { query: { run_id: runId }, body: { label } })).data,
  });
  const shown = review.data && type && review.data.label === type.label ? review.data : null;
  return (
    <section aria-label={t('Flow review')}>
      <div className="mb-2 flex items-center justify-between gap-2">
        <h3 className="m-0 text-[14px] font-semibold">{t('Flow review')}</h3>
        {type && (
          <Button size="sm" variant="outline" disabled={review.isPending} onClick={() => review.mutate(type.label)}>
            <RedSnake />{review.isPending ? t('Reviewing…') : t('Review {name} flow', { name: t(dataTypeName(type.label)) })}
          </Button>
        )}
      </div>
      {!type && <p className="m-0 text-[13px] text-muted-foreground">{t('Choose a data type first.')}</p>}
      {review.isError && <Problem error={review.error} />}
      {shown && shown.findings.length === 0 && <p className="m-0 text-[13px] text-muted-foreground">{t('No risk named.')}</p>}
      {shown && type && shown.findings.length > 0 && (
        <ol className="m-0 list-none space-y-2 p-0">
          {shown.findings.map((f, i) => (
            <li key={i} className="rounded-md border border-line px-3 py-2 text-[13.5px]">
              <p className="m-0 font-medium">{f.title}</p>
              <p className="m-0 mt-1 text-muted-foreground">{f.risk}</p>
              <p className="m-0 mt-1">{f.fix}</p>
              <div className="mt-1 flex flex-wrap gap-1.5">
                {f.places.map(p => {
                  const row = type.rows[p];
                  return row && (
                    <button key={p} type="button" className="rounded-sm border border-line px-1.5 font-mono text-[12.5px] hover:bg-sunk" onClick={() => onPlace(p)}>
                      {row.method ? `${row.method} ${row.path}` : row.target ?? row.service}
                    </button>
                  );
                })}
              </div>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

export function RedAgentPanel({ runId, type, onPlace, onClose }: { runId: string; type: DataFlowType | null; onPlace: (index: number) => void; onClose: () => void }) {
  const t = useT();
  return (
    <div className="px-5 py-4" data-red-agent="">
      <div className="mb-4 flex items-center justify-between gap-2">
        <h2 className="m-0 flex items-center gap-2 text-[16px] font-semibold"><RedSnake className="size-5" />Red Agent</h2>
        <button type="button" aria-label={t('Close')} className="text-muted-foreground hover:text-foreground" onClick={onClose}><Icon name="close" /></button>
      </div>
      <MissedFieldList runId={runId} />
      <FlowReview runId={runId} type={type} onPlace={onPlace} />
    </div>
  );
}
