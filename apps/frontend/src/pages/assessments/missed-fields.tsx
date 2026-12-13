// Red Agent in the SADE AI chat: finds the fields the Data Types rules missed, one line per field in one place of one
// kind of resource, grouped by data type. Every line is model judgment; it becomes a Data Types field rule only when
// a person adds it.
import { useState } from 'react';
import { Link } from 'react-router';
import { ApiError, request } from '../../api/client';
import { usePolicyGet, usePolicyWrite, type SensitiveRules, type SensitiveRulesPut } from '../../api/policy';
import type { MissedField, MissedFields as MissedFieldsResult } from '../../api/types';
import { Icon } from '../../components/Icon';
import { Method } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { putBody, userRules } from '../policy/rules';
import { dataTypeName } from '../flows/data-flows';
import { placeOf } from '../flows/api-flow';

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
            {t('{n} APIs', { n: m.apis.length })}, {m.reason}
          </span>
        </button>
        <Button size="sm" variant="outline" disabled={done || disabled} onClick={onAdd}>{t(done ? 'Added' : 'Add')}</Button>
      </div>
      {open && (
        <ul className="m-0 mt-1 list-none space-y-0.5 pl-5 text-[12.5px]">
          {m.apis.map(a => (
            <li key={`${a.api_ref}|${a.direction}`}>
              <Method method={a.method} /> <span className="font-mono">{a.path}</span>
              <span className="text-muted-foreground"> {placeOf(a.direction, m.part)}</span>
            </li>
          ))}
        </ul>
      )}
    </li>
  );
}

export type FieldCheck = { status: 'pending' } | { status: 'done'; data: MissedFieldsResult } | { status: 'error'; error: unknown };

export async function checkMissedFields(runId: string, signal: AbortSignal): Promise<FieldCheck> {
  try {
    const { data } = await request<MissedFieldsResult>('POST', '/red-agent/missed-fields', { query: { run_id: runId }, signal });
    return { status: 'done', data };
  } catch (error) {
    return { status: 'error', error };
  }
}

export function MissedFields({ check }: { check: FieldCheck }) {
  const t = useT();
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
  const items = check.status === 'done' ? check.data.items : [];
  const byType = [...new Set(items.map(m => m.label))].map(label => ({ label, items: items.filter(m => m.label === label) }));
  return (
    <section aria-label={t('Missed fields')} className="text-sm">
      {check.status === 'pending' && <p role="status" className="m-0 text-sm text-muted-foreground">{t('Checking fields…')}</p>}
      {check.status === 'error' && <Problem error={check.error} />}
      {save.isError && <Problem error={save.error} />}
      {check.status === 'done' && (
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
