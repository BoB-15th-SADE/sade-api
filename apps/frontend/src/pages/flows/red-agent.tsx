// Red Agent on the Flows screen: on request it reads the run and proposes (1) fields the Data Types rules missed and
// (2) risks and fixes in the chosen data type's flow. Every proposal is model judgment, shown apart from rule
// findings; a missed field becomes a Data Types field rule only when a person adds it.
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
  const t = useT();
  const text = error instanceof ApiError ? error.message : String(error);
  const noModel = error instanceof ApiError && error.problem.status === 409;
  return (
    <p role="alert" className="m-0 mt-2 rounded-md border border-line bg-sunk px-3 py-2 text-[13px]">
      {text}
      {noModel && <> <Link to="/ai-configuration" className="text-primary-text underline">{t('AI Configuration')}</Link></>}
    </p>
  );
}

function AiTag() {
  const t = useT();
  return <span className="rounded-sm border border-line px-1 text-[12px] text-muted-foreground">{t('AI judgment')}</span>;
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
  return (
    <section aria-label={t('Missed fields')} className="mb-5">
      <h3 className="m-0 mb-1 text-[14px] font-semibold">{t('Missed fields')}</h3>
      <p className="m-0 mb-2 text-[13px] text-muted-foreground">{t('Fields the Data Types rules did not mark that the model reads as sensitive, from their names only. Adding one puts the name in the field rule of that type, and the code scans are checked again.')}</p>
      <Button size="sm" variant="outline" disabled={check.isPending} onClick={() => check.mutate()}>
        <RedSnake />{t(check.isPending ? 'Checking fields…' : check.data ? 'Check again' : 'Check fields')}
      </Button>
      {check.isError && <Problem error={check.error} />}
      {save.isError && <Problem error={save.error} />}
      {check.data && (
        <p className="m-0 mt-2 text-[13px] text-muted-foreground">
          {t('{found} of {checked} unmarked fields look sensitive.', { found: items.length, checked: check.data.checked })}
          {check.data.truncated && ` ${t('Only the first {n} fields were checked.', { n: check.data.checked })}`}
        </p>
      )}
      {items.length > 0 && (
        <ul className="m-0 mt-2 list-none divide-y divide-line rounded-md border border-line p-0">
          {items.map(m => {
            const done = added.has(keyOf(m));
            return (
              <li key={`${m.api_ref}|${m.direction}|${m.field}|${m.label}`} className="px-3 py-2 text-[13.5px]">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <span className="font-medium">{t(dataTypeName(m.label))}</span> <AiTag />
                    <span className="block text-muted-foreground">{m.service}</span>
                    <span className="inline-flex items-baseline gap-1.5"><Method method={m.method} /><span className="font-mono [overflow-wrap:anywhere]">{m.path}</span></span>
                    <span className="block font-mono text-[13px]">{m.direction === 'request' ? 'Request' : 'Response'} {m.field}</span>
                    <span className="block text-[13px] text-muted-foreground">{m.reason}</span>
                  </div>
                  <Button size="sm" variant="outline" disabled={done || !rules.data || save.isPending} onClick={() => add(m)}>
                    {t(done ? 'Added' : 'Add to Data Types')}
                  </Button>
                </div>
              </li>
            );
          })}
        </ul>
      )}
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
      <h3 className="m-0 mb-1 text-[14px] font-semibold">{t('Flow review')}</h3>
      {!type ? (
        <p className="m-0 text-[13px] text-muted-foreground">{t('Choose a data type to review where it goes.')}</p>
      ) : (
        <>
          <p className="m-0 mb-2 text-[13px] text-muted-foreground">{t('Reads the places the rules found for this type and names risks with a fix for each.')}</p>
          <Button size="sm" variant="outline" disabled={review.isPending} onClick={() => review.mutate(type.label)}>
            <RedSnake />{review.isPending ? t('Reviewing…') : t('Review {name} flow', { name: t(dataTypeName(type.label)) })}
          </Button>
          {review.isError && <Problem error={review.error} />}
          {shown && shown.findings.length === 0 && <p className="m-0 mt-2 text-[13px] text-muted-foreground">{t('No risk named.')}</p>}
          {shown && shown.findings.length > 0 && (
            <ol className="m-0 mt-2 list-none space-y-2 p-0">
              {shown.findings.map((f, i) => (
                <li key={i} className="rounded-md border border-line px-3 py-2 text-[13.5px]">
                  <p className="m-0 font-medium">{f.title} <AiTag /></p>
                  <p className="m-0 mt-1">{f.risk}</p>
                  <p className="m-0 mt-1"><span className="text-muted-foreground">{t('Fix')}: </span>{f.fix}</p>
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
        </>
      )}
    </section>
  );
}

export function RedAgentPanel({ runId, type, onPlace, onClose }: { runId: string; type: DataFlowType | null; onPlace: (index: number) => void; onClose: () => void }) {
  const t = useT();
  return (
    <div className="px-5 py-4" data-red-agent="">
      <div className="mb-3 flex items-start justify-between gap-2">
        <h2 className="m-0 flex items-center gap-2 text-[16px] font-semibold"><RedSnake className="size-5" />Red Agent</h2>
        <button type="button" aria-label={t('Close')} className="text-muted-foreground hover:text-foreground" onClick={onClose}><Icon name="close" /></button>
      </div>
      <p className="m-0 mb-4 text-[13px] text-muted-foreground">{t('Sends field names, APIs and code locations to the AI model in AI Configuration. Values and source code are not sent.')}</p>
      <MissedFieldList runId={runId} />
      <FlowReview runId={runId} type={type} onPlace={onPlace} />
    </div>
  );
}
