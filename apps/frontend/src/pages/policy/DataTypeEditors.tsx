// Rule editor brought back from 531502e / 74ed31b. Exclusions and history are not in contract v0, so they stay off.
import { useState, type FormEvent } from 'react';
import { splitNames, usePolicyWrite, type CustomRule, type RuleMode, type RuleTest, type RuleTestResult, type SensitiveRules } from '../../api/policy';
import { ApiError } from '../../api/client';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Editor, Field } from '../management/shared';
import { putBody, userRules } from './rules';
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

export function RuleEditor({ snapshot, target, onClose }: { snapshot: SensitiveRules; target: EditTarget; onClose: () => void }) {
  const t = useT();
  const rules = userRules(snapshot);
  const editing = rules.find(r => r.id === target.ruleId);
  const [type, setType] = useState(editing?.type_id ?? target.typeId ?? snapshot.types[0]?.id ?? '');
  const [mode, setMode] = useState<RuleMode>(editing?.mode ?? 'field');
  const [names, setNames] = useState(editing?.names.join(', ') ?? '');
  const [pattern, setPattern] = useState(editing?.pattern ?? '');
  const save = usePolicyWrite<SensitiveRules, ReturnType<typeof putBody>>('PUT', '/rules/sensitive');

  let patternError = '';
  if (mode === 'value' && pattern) { try { new RegExp(pattern); } catch { patternError = t('Not a valid regular expression.'); } }
  const nameList = splitNames(names);
  const ready = mode === 'field' ? nameList.length > 0 : !!pattern && !patternError;
  const draft: CustomRule = { type_id: type, mode, names: mode === 'field' ? nameList : [], pattern: mode === 'value' ? pattern : null, enabled: editing?.enabled ?? true };
  const testRule: RuleTest | null = !ready ? null : mode === 'field' ? { mode, names: nameList, sample: '' } : { mode, pattern, sample: '' };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!ready) return;
    const rest = rules.filter(r => r.id !== editing?.id).map(({ id: _, ...r }) => r);
    save.mutate(putBody(snapshot, { custom_rules: [...rest, draft] }), { onSuccess: onClose });
  };

  return (
    <Editor title={editing ? 'Edit rule' : 'Add rule'} onClose={onClose}>
      <form onSubmit={submit} className="flex flex-col gap-4">
        <Field label="Data type">
          <select className={control} value={type} onChange={e => setType(e.target.value)}>
            {snapshot.types.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}
          </select>
        </Field>
        <Field label="Match by">
          <select className={control} value={mode} onChange={e => setMode(e.target.value as RuleMode)}>
            <option value="field">{t('Field name')}</option>
            <option value="value">{t('Value (regular expression)')}</option>
          </select>
        </Field>
        {mode === 'field' ? (
          <Field label="Field names">
            <textarea className={control} rows={3} value={names} onChange={e => setNames(e.target.value)} placeholder="cust_eml, receiver_email" />
            <span className="text-xs text-muted-foreground">{t('Separate names with commas or new lines. Case, - and _ are ignored.')}</span>
          </Field>
        ) : (
          <Field label="Pattern">
            <Input className="font-mono" value={pattern} onChange={e => setPattern(e.target.value)} placeholder="EMP-\d{6}" aria-invalid={!!patternError} />
            {patternError ? <span className="text-xs text-danger">{patternError}</span>
              : <span className="text-xs text-muted-foreground">{t('The pattern must match the whole value.')}</span>}
          </Field>
        )}
        <SampleTest key={`${mode}:${type}`} rule={testRule} />
        <WriteError error={save.error} />
        <div className="flex justify-end gap-2 border-t pt-4">
          <Button type="button" variant="outline" onClick={onClose}>{t('Cancel')}</Button>
          <Button type="submit" disabled={!ready || save.isPending}>{t(save.isPending ? 'Saving…' : 'Save')}</Button>
        </div>
      </form>
    </Editor>
  );
}
