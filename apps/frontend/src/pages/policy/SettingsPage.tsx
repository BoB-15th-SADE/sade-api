import { publicDemo } from '@/lib/public-demo';
// Settings: rules that say two service names are the same service (service_aliases). People write the rules;
// nothing is merged because names look alike. Saving sends the whole list, and only that field.
import { useId, useState, type FormEvent } from 'react';
import { useServices } from '../../api/hooks';
import { useRun } from '../../api/run';
import { usePolicyGet, type Settings } from '../../api/policy';
import { Icon } from '../../components/Icon';
import { Section } from '../../components/section';
import { Empty, ErrorState, Loading } from '../../components/states';
import { useT } from '../../i18n/i18n';
import { PageHead } from '../../layout/Shell';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { control, WriteError } from './ui';
import { Editor } from '../management/shared';
import { SaveOutcome, useSaveSettings, type OutcomeWords, type Saved } from './settingsSave';

type Rule = { alias: string; service: string };
// A log-only service that has many APIs of a code or spec service under another name (mapping_rules.md 2장).
// Only shown: a rule is added to the list when someone asks, and nothing changes until it is saved.
export type Suggestion = { alias: string; service: string; display: string; shared: number; total: number; examples: string[] };

const WORDS: OutcomeWords = {
  done: 'Saved. Results now use the new service names.',
  running: 'Saved. Recalculating the results with the new service names ({status}).',
  stale: 'Results are being recalculated with the new service names.',
};

// Problems that stop a save. Names are compared as written (the mapper is case sensitive) after trimming.
// The mapper follows one alias step, so a rule may not merge into a name that is itself an alias.
function problems(rules: Rule[], t: ReturnType<typeof useT>): string[] {
  const out: string[] = [];
  const aliases = rules.map(r => r.alias);
  rules.forEach(({ alias, service }) => {
    if (!alias || !service) { out.push(t('Fill in both names on every row.')); return; }
    if (alias === service) out.push(t('{alias} points to itself.', { alias }));
    else if (aliases.includes(service)) out.push(t('{service} is itself merged into another service. Merge {alias} into that service instead.', { service, alias }));
  });
  for (const alias of new Set(aliases.filter((a, i) => a && aliases.indexOf(a) !== i))) out.push(t('{alias} is listed more than once.', { alias }));
  return [...new Set(out)];
}

function Suggestions({ suggestions, rules, onAdd }: { suggestions: Suggestion[]; rules: Rule[]; onAdd: (rule: Rule) => void }) {
  const t = useT();
  // A name already in the list (as written) has its rule: the suggestion is done or the person chose otherwise.
  const open = suggestions.filter(sg => !rules.some(r => r.alias.trim() === sg.alias));
  if (!open.length) return null;
  return (
    <Section title={t('Suggested merges')}>
      <ul className="m-0 flex list-none flex-col gap-3 p-0 text-[14.5px]">
        {open.map(sg => (
          <li key={`${sg.alias}→${sg.service}`} className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0">
              <p>{t('{alias} has {n} of its {total} APIs with the same method and path as {service}.', {
                alias: sg.alias, n: sg.shared, total: sg.total, service: sg.display })}</p>
              {sg.examples.length > 0 && <p className="font-mono text-[13px] text-muted-foreground">{sg.examples.join(', ')}</p>}
            </div>
            <Button operatorOnly type="button" variant="outline" size="sm" onClick={() => onAdd({ alias: sg.alias, service: sg.service })}
              aria-label={t('Add the rule {alias} → {service}', { alias: sg.alias, service: sg.service })}>
              {t('Add this rule')}
            </Button>
          </li>
        ))}
      </ul>
      <p className="mt-3 text-[13.5px] text-muted-foreground">{t('Nothing is merged until you save. Two services that only look alike stay apart.')}</p>
    </Section>
  );
}

function AliasEditor({ settings, names, suggestions, saved, onSaved }: {
  settings: Settings; names: { name: string; sources: string }[]; suggestions: Suggestion[]; saved: Saved | null;
  onSaved: (saved: Saved) => void;
}) {
  const t = useT(), listId = useId();
  const [rules, setRules] = useState<Rule[]>(settings.service_aliases);
  const save = useSaveSettings();
  const trimmed = rules.map(r => ({ alias: r.alias.trim(), service: r.service.trim() }));
  const errors = problems(trimmed, t);
  const changed = JSON.stringify(trimmed) !== JSON.stringify(settings.service_aliases);
  const known = new Set(names.map(n => n.name));
  const setRule = (i: number, change: Partial<Rule>) => setRules(rs => rs.map((r, j) => (j === i ? { ...r, ...change } : r)));

  // With a 202 the settings change only when the job finishes, so the list that was sent counts as saved meanwhile.
  const [submitted, setSubmitted] = useState<string | null>(null);
  const body = { base_version: settings.version, service_aliases: trimmed };
  const sent = JSON.stringify(body);
  const waiting = !!saved?.jobId && submitted === sent;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!errors.length) save.mutate(body, { onSuccess: result => { setSubmitted(sent); onSaved(result); } });
  };

  return (
    <form onSubmit={submit} className="flex flex-col gap-4">
      <Suggestions suggestions={suggestions} rules={rules} onAdd={rule => setRules(rs => [...rs, rule])} />
      <Section title={t('Merge rules')} aside={<Button operatorOnly type="button" variant="outline" size="sm" onClick={() => setRules(rs => [...rs, { alias: '', service: '' }])}><Icon name="plus" />{t('Add')}</Button>}>
        {/* Suggestions for the other name; it can also be typed, since a merged name leaves the results. */}
        <datalist id={listId}>{names.map(n => <option key={n.name} value={n.name} />)}</datalist>
        {!rules.length ? <Empty title="No rules yet" /> :
          <Table className="table-fixed">
            <TableHeader><TableRow>
              <TableHead>{t('Other name')}</TableHead><TableHead>{t('Merge into')}</TableHead><TableHead className="w-24" />
            </TableRow></TableHeader>
            <TableBody>{rules.map((r, i) => {
              const service = r.service.trim(), missing = !!service && !known.has(service);
              return (
                <TableRow key={i} className="align-top">
                  <TableCell>
                    <Input className="font-mono" list={listId} value={r.alias} placeholder="product-service" aria-label={t('Other name, row {n}', { n: i + 1 })}
                      onChange={e => setRule(i, { alias: e.target.value })} />
                  </TableCell>
                  <TableCell>
                    <select className={control + ' font-mono'} value={r.service} aria-label={t('Merge into, row {n}', { n: i + 1 })} onChange={e => setRule(i, { service: e.target.value })}>
                      <option value="">{t('Choose a service')}</option>
                      {names.map(n => <option key={n.name} value={n.name}>{n.sources ? `${n.name} (${n.sources})` : n.name}</option>)}
                      {/* A saved name the current results no longer have stays as it is. */}
                      {missing && <option value={r.service}>{r.service}</option>}
                    </select>
                    {missing && <p className="mt-1 text-xs text-amber">{t('Not in current results')}</p>}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button operatorOnly type="button" variant="ghost" size="sm" aria-label={t('Remove row {n}', { n: i + 1 })} onClick={() => setRules(rs => rs.filter((_, j) => j !== i))}>{t('Remove')}</Button>
                  </TableCell>
                </TableRow>
              );
            })}</TableBody>
          </Table>}
      </Section>

      {errors.length > 0 && <ul role="alert" className="m-0 list-none rounded-md border border-error-border bg-error-bg px-4 py-2.5 text-[14px] text-danger">
        {errors.map(e => <li key={e}>{e}</li>)}
      </ul>}
      {/* Stays at the bottom of the window, as on Access Scope. */}
      <div className="sticky bottom-0 z-10 flex flex-col gap-2 rounded-lg border bg-card px-4 py-3 shadow-card">
        <WriteError error={save.error} />
        <div className="flex flex-wrap items-center justify-end gap-3">
          {waiting ? <SaveOutcome saved={saved!} version={settings.version} words={WORDS} />
            : changed ? <span className="mr-auto text-[14px] text-amber">{t('Unsaved changes')}</span>
            : saved ? <SaveOutcome saved={saved} version={settings.version} words={WORDS} /> : null}
          <Button operatorOnly type="button" variant="outline" disabled={!changed || save.isPending} onClick={() => setRules(settings.service_aliases)}>{t('Revert')}</Button>
          <Button operatorOnly type="submit" disabled={!changed || waiting || !!errors.length || save.isPending}>{t(save.isPending ? 'Saving…' : 'Save')}</Button>
        </div>
      </div>
    </form>
  );
}

const SOURCE_NAMES = ['code', 'spec', 'log'] as const;

// The merge rules for the results being shown, with their names offered as choices.
function ServiceNames() {
  const settings = usePolicyGet<Settings>('/settings'), { run } = useRun();
  // Service names of the results being shown; with no run yet the list is empty.
  const services = useServices(run.kind === 'ready' ? run.runId ?? '' : '');
  const names = (services.data ?? []).map(s => ({ name: s.service, sources: SOURCE_NAMES.filter(k => s.sources[k]).join(', ') }))
    .sort((a, b) => a.name.localeCompare(b.name));
  const suggestions: Suggestion[] = (services.data ?? []).flatMap(s => (s.alias_suggestions ?? []).map(sg => ({
    alias: s.service, service: sg.service, display: sg.display, shared: sg.shared_apis, total: sg.spec_apis ?? sg.log_apis ?? 0, examples: sg.examples })));
  // The last save here, kept because the editor reloads with each new version.
  const [saved, setSaved] = useState<Saved | null>(null);
  return settings.isLoading ? <Loading /> : settings.error ? <ErrorState error={settings.error} what="settings" onRetry={() => void settings.refetch()} /> : settings.data
    ? <fieldset disabled={publicDemo} className="m-0 min-w-0 border-0 p-0"><AliasEditor key={settings.data.version} settings={settings.data} names={names} suggestions={suggestions}
        saved={saved && (saved.jobId || saved.version === settings.data.version) ? saved : null} onSaved={setSaved} /></fieldset>
    : null;
}

// Opened from Flows: the same editor in a window over the map.
export function ServiceNamesDialog({ onClose }: { onClose: () => void }) {
  return <Editor title="Service names" onClose={onClose}><ServiceNames /></Editor>;
}

// The old address still opens the editor as a page.
export function SettingsPage() {
  const t = useT();
  return <>
    <PageHead title={t('Service names')} />
    <ServiceNames />
  </>;
}
