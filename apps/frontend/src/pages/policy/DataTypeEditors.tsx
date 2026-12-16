// Rule editor brought back from 531502e / 74ed31b. Exclusions and history are not in contract v0, so they stay off.
import { useId, useState, type FormEvent } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { splitNames, usePolicyWrite, type BuiltinRuleOverride, type CustomRule, type RuleMode, type RuleTest, type RuleTestResult, type SensitiveRules } from '../../api/policy';
import { ApiError } from '../../api/client';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Editor, Field } from '../management/shared';
import { putBody, savedBuiltinOverrides, userRules } from './rules';
import { control, WriteError } from './ui';

export type EditTarget = { typeId?: string; ruleId?: string };

function SampleTest({ rule }: { rule: RuleTest | null }) {
  const t = useT(), [sample, setSample] = useState('');
  const test = usePolicyWrite<RuleTestResult, RuleTest>('POST', '/rules/sensitive/test', false);
  const run = () => rule && test.mutate({ ...rule, sample });
  return (
    <section className="rounded-md border p-4">
      <h3 className="mb-1 text-sm font-semibold">{t('Test sample')}</h3>
      <p className="mb-3 text-xs text-muted-foreground">{t('The sample is only used for this test and is not saved.')}</p>
      <Field label={rule?.mode === 'value' ? 'Sample text' : 'JSON sample'}>
        <textarea className={control + ' font-mono'} rows={4} value={sample} onChange={e => { setSample(e.target.value); test.reset(); }}
          placeholder={rule?.mode === 'value' ? 'EMP-204511' : '{"customer":{"cust_eml":"kim@example.com"}}'} />
      </Field>
      <div className="mt-3 flex items-center justify-between gap-3">
        <div className="min-w-0 text-[14px]" aria-live="polite">
          {test.data && (test.data.matched
            ? <span className="text-ok">{t('Matched')}: <span className="font-mono">{test.data.matches.join(', ')}</span></span>
            : <span className="text-muted-foreground">{t('No match')}</span>)}
          {test.error && <span className="text-danger">{test.error instanceof ApiError ? test.error.message : t('Test failed')}</span>}
        </div>
        <Button type="button" variant="outline" disabled={!rule || !sample.trim() || test.isPending} onClick={run}>{t(test.isPending ? 'Testing…' : 'Test')}</Button>
      </div>
    </section>
  );
}

export function RuleEditor({ snapshot: initialSnapshot, target, onClose }: { snapshot: SensitiveRules; target: EditTarget; onClose: () => void }) {
  const t = useT();
  const client = useQueryClient();
  const [snapshot] = useState(initialSnapshot);
  const rules = userRules(snapshot);
  const editing = snapshot.types.flatMap(type => (type.rules ?? []).map(r => ({ ...r, type_id: type.id })))
    .find(r => r.id === target.ruleId);
  const builtin = !!editing?.builtin;
  const originals = builtin ? snapshot.types.find(t => t.id === editing.type_id)!.rules!.filter(r => r.builtin) : [];
  const fieldRule = originals.find(r => r.mode === 'field'), valueRule = originals.find(r => r.mode === 'value');
  const [type, setType] = useState(editing?.type_id ?? target.typeId ?? snapshot.types[0]?.id ?? '');
  const [mode, setMode] = useState<RuleMode>(editing?.mode ?? 'field');
  const [names, setNames] = useState((builtin ? fieldRule : editing)?.names.join(', ') ?? '');
  const [pattern, setPattern] = useState((builtin ? valueRule : editing)?.pattern ?? '');
  // Field names only: off, compound names such as userEmail and emailAddress also match (code scan taint sources).
  const [exact, setExact] = useState(!!(builtin ? fieldRule : editing)?.exact);
  const exactHelp = useId();
  const [restoring, setRestoring] = useState(false);
  const save = usePolicyWrite<SensitiveRules, ReturnType<typeof putBody>>('PUT', '/rules/sensitive');
  const saved = (updated: SensitiveRules) => {
    client.setQueriesData({ queryKey: ['policy', '/rules/sensitive'] }, updated);
    onClose();
  };

  let patternError = '';
  if (!builtin && mode === 'value' && pattern) { try { new RegExp(pattern); } catch { patternError = t('Not a valid regular expression.'); } }
  const nameList = splitNames(names);
  const ready = builtin ? nameList.length > 0 && (!valueRule || !!pattern) : mode === 'field' ? nameList.length > 0 : !!pattern && !patternError;
  const draft: CustomRule = { type_id: type, mode, names: mode === 'field' ? nameList : [], pattern: mode === 'value' ? pattern : null, enabled: editing?.enabled ?? true,
    ...(mode === 'field' && exact ? { exact: true } : {}) };
  const selected = originals.find(r => r.mode === mode);
  const testRule: RuleTest | null = !ready ? null : { ...(mode === 'field' ? { mode, names: nameList, sample: '' } : { mode, pattern, sample: '' }),
    ...(selected ? { builtin_rule_id: selected.id } : {}) };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!ready) return;
    if (builtin) {
      const overrides = savedBuiltinOverrides(snapshot);
      for (const rule of originals) {
        const exactOn = rule.mode === 'field' && exact;
        const replacement: BuiltinRuleOverride = { names: rule.mode === 'field' ? nameList : [], pattern: rule.mode === 'value' ? pattern : null,
          enabled: restoring ? true : rule.enabled, ...(exactOn ? { exact: true } : {}) };
        if (JSON.stringify(replacement.names) === JSON.stringify(rule.default_names ?? rule.names)
          && replacement.pattern === (rule.default_pattern ?? null) && replacement.enabled && !exactOn) delete overrides[rule.id];
        else overrides[rule.id] = replacement;
      }
      save.mutate(putBody(snapshot, { builtin_overrides: overrides }), { onSuccess: saved });
      return;
    }
    const rest = rules.filter(r => r.id !== editing?.id).map(({ id: _, ...r }) => r);
    save.mutate(putBody(snapshot, { custom_rules: [...rest, draft] }), { onSuccess: saved });
  };

  return (
    <Editor title={builtin ? 'Edit built-in rules' : editing ? 'Edit rule' : 'Add rule'} onClose={onClose} closeDisabled={save.isPending}>
      <form onSubmit={submit} className="flex flex-col gap-4">
        <Field label="Data type">
          <select className={control} value={type} disabled={builtin} onChange={e => setType(e.target.value)}>
            {snapshot.types.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}
          </select>
        </Field>
        <Field label="Match by">
          <select className={control} value={mode} onChange={e => setMode(e.target.value as RuleMode)}>
            {(!builtin || fieldRule) && <option value="field">{t('Field name')}</option>}
            {(!builtin || valueRule) && <option value="value">{t('Value (regular expression)')}</option>}
          </select>
        </Field>
        {mode === 'field' ? (<>
          <Field label="Field names">
            <textarea className={control} rows={3} value={names} onChange={e => setNames(e.target.value)} placeholder="cust_eml, receiver_email" aria-label={t('Field names')} />
            <span className="text-xs text-muted-foreground">{t('Separate names with commas or new lines. Case, - and _ are ignored.')}</span>
          </Field>
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-0.5 size-4 shrink-0 accent-[var(--color-primary)]" checked={exact} onChange={e => setExact(e.target.checked)}
              aria-describedby={exactHelp} />
            <span className="flex flex-col gap-0.5">
              <span className="font-medium">{t('Exact match only')}</span>
              <span id={exactHelp} className="text-xs text-muted-foreground">{t('Only names written exactly like these match. Off: variants such as userEmail and emailAddress also match.')}</span>
            </span>
          </label>
        </>) : (
          <Field label="Pattern">
            <Input className="font-mono" value={pattern} onChange={e => setPattern(e.target.value)} placeholder="EMP-\d{6}" aria-invalid={!!patternError} aria-label={t('Pattern')} />
            {patternError ? <span className="text-xs text-danger">{patternError}</span>
              : <span className="text-xs text-muted-foreground">{t(builtin ? 'Built-in matching boundaries and validation are retained.' : 'The pattern must match the whole value.')}</span>}
            {builtin && selected?.validator && <span className="text-xs text-muted-foreground">{t(selected.validator === 'card_luhn' ? 'Luhn checksum validation' : 'Birth date validation')}
              {' '}{t(selected.validator === 'card_luhn' ? 'Keep the named capture group c.' : 'Keep the named capture groups y, m, d and g.')}</span>}
          </Field>
        )}
        <SampleTest key={`${mode}:${type}`} rule={testRule} />
        <WriteError error={save.error} />
        {save.error instanceof ApiError && save.error.status === 409 && <p className="text-sm text-muted-foreground">{t('Close and reopen this editor to edit the latest rules.')}</p>}
        <div className="flex justify-end gap-2 border-t pt-4">
          {builtin && <Button type="button" variant="outline" className="mr-auto" disabled={save.isPending} onClick={() => {
            setNames((fieldRule?.default_names ?? fieldRule?.names ?? []).join(', '));
            setPattern(valueRule?.default_pattern ?? '');
            setExact(false);
            setRestoring(true);
          }}>{t('Restore defaults')}</Button>}
          <Button type="button" variant="outline" disabled={save.isPending} onClick={onClose}>{t('Cancel')}</Button>
          <Button type="submit" disabled={!ready || save.isPending}>{t(save.isPending ? 'Saving…' : 'Save')}</Button>
        </div>
      </form>
    </Editor>
  );
}
