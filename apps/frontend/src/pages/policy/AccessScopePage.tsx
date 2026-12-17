// Access Scope: internal and partner ranges; any other address is public.
import { useState, type FormEvent } from 'react';
import { ApiError } from '../../api/client';
import { usePolicyGet, usePolicyWrite, type PartnerIp, type Scope, type ScopeDefaults, type ScopeTest, type ScopeTestResult, type Settings } from '../../api/policy';
import { Icon } from '../../components/Icon';
import { Section, SectionBody } from '../../components/section';
import { ErrorState, Loading } from '../../components/states';
import { Tag, type Tone } from '../../components/values';
import { useLang, useT } from '../../i18n/i18n';
import { PageHead } from '../../layout/Shell';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Field } from '../management/shared';
import { WriteError } from './ui';
import { SampleBadge } from './sample';
import { Pager, usePaged } from './Pager';
import { SaveOutcome, useSaveSettings, type Saved } from './settingsSave';

type Partner = { name: string; cidrs: string[] };

const CIDR = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\/(?:3[0-2]|[12]?\d))?$|^[0-9a-fA-F:]+:[0-9a-fA-F:]*(?:\/(?:12[0-8]|1[01]\d|\d?\d))?$/;
const lines = (text: string) => text.split(/[,\n]/).map(s => s.trim()).filter(Boolean);

const SCOPE_VIEW: Record<Scope, { label: string; ko: string; tone: Tone }> = {
  internal: { label: 'Internal', ko: '내부', tone: 'ok' },
  partner: { label: 'Partner', ko: '협력사', tone: 'amber' },
  public: { label: 'Public', ko: '외부', tone: 'danger' },
};
function useScopeName() {
  const { lang } = useLang();
  return (scope: Scope) => (lang === 'ko' ? SCOPE_VIEW[scope].ko : SCOPE_VIEW[scope].label);
}

// Settings keep one row per partner range; the screen groups them by partner name.
function groupPartners(items: PartnerIp[]): Partner[] {
  const byName = new Map<string, string[]>();
  for (const p of items) byName.set(p.name, [...(byName.get(p.name) ?? []), p.cidr]);
  return [...byName].map(([name, cidrs]) => ({ name, cidrs }));
}

// Ranges as a list: an add box (one or many, comma or new line), then rows with a remove button.
// Long lists get a search box and pages.
function RangeList({ label, ranges, onChange, placeholder }: { label: string; ranges: string[]; onChange: (next: string[]) => void; placeholder: string }) {
  const t = useT(), [draft, setDraft] = useState(''), [query, setQuery] = useState(''), [error, setError] = useState('');
  const shown = ranges.filter(r => r.includes(query.trim()));
  const paged = usePaged(shown, query, 'sade.scope.pageSize');
  const add = () => {
    const items = lines(draft), bad = items.filter(c => !CIDR.test(c));
    if (bad.length) { setError(t('Not a valid range: {list}', { list: bad.join(', ') })); return; }
    onChange([...ranges, ...items.filter(c => !ranges.includes(c))]);
    setDraft(''); setError('');
  };
  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-center gap-2">
        <Input className="font-mono" aria-label={t(label)} value={draft} placeholder={t('Add a range, e.g. {ex}', { ex: placeholder })} aria-invalid={!!error}
          onChange={e => { setDraft(e.target.value); setError(''); }} onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); add(); } }} />
        <Button type="button" variant="outline" disabled={!draft.trim()} onClick={add}>{t('Add')}</Button>
      </div>
      {error && <p role="alert" className="text-xs text-danger">{error}</p>}
      {ranges.length > 10 && <Input type="search" className="max-w-xs" aria-label={t('Search ranges')} placeholder={t('Search ranges')} value={query} onChange={e => setQuery(e.target.value)} />}
      {ranges.length > 0 && <ul aria-label={t('{name} list', { name: label })} className="m-0 list-none rounded-md border border-line p-0">
        {paged.rows.map(r => <li key={r} className="flex h-9 items-center justify-between gap-3 border-b border-line px-3 last:border-b-0">
          <span className="font-mono text-[14px]">{r}</span>
          <Button type="button" variant="ghost" size="sm" aria-label={t('Remove {range}', { range: r })} onClick={() => onChange(ranges.filter(x => x !== r))}>{t('Remove')}</Button>
        </li>)}
        {!paged.rows.length && <li className="flex h-9 items-center px-3 text-[14px] text-muted-foreground">{t('No ranges match the search.')}</li>}
        {/* A paged list keeps the full page height so the pager stays put. */}
        {ranges.length > paged.size && Array.from({ length: paged.size - Math.max(paged.rows.length, 1) }, (_, i) =>
          <li key={`pad${i}`} aria-hidden="true" data-pad="" className="h-9 border-b border-transparent" />)}
      </ul>}
      <Pager page={paged.page} size={paged.size} total={paged.total} setPage={paged.setPage} setSize={paged.setSize} label={t('{name} pages', { name: label })} />
    </div>
  );
}

// While the saved list is empty the backend counts its default private ranges as internal; they show as chips.
// Removing one copies the others into the list; once saved, that list applies instead of the defaults.
function Defaults({ onKeep }: { onKeep: (ranges: string[]) => void }) {
  const t = useT(), defaults = usePolicyGet<ScopeDefaults>('/settings/scope/defaults');
  const d = defaults.data;
  if (!d?.applied) return null;
  const list = d.default_internal_networks;
  return (
    <div role="status" aria-label={t('Default ranges in use')} className="flex flex-wrap items-center gap-1.5">
      <span className="mr-1 text-[14px] text-muted-foreground">{t('Default')}</span>
      {list.map(r => (
        <span key={r} className="inline-flex items-center gap-1 rounded-sm border border-line py-0.5 pr-1 pl-2 font-mono text-[13.5px]">
          {r}
          <button type="button" className="grid size-4 place-items-center rounded-sm text-muted-foreground hover:bg-sunk hover:text-foreground"
            aria-label={t('Remove {range}', { range: r })} onClick={() => onKeep(list.filter(x => x !== r))}>
            <Icon name="close" className="size-3" />
          </button>
        </span>
      ))}
    </div>
  );
}

function ScopeEditor({ settings, saved, onSaved }: { settings: Settings; saved: Saved | null; onSaved: (saved: Saved) => void }) {
  const t = useT(), scopeName = useScopeName();
  const [internal, setInternal] = useState<string[]>(settings.internal_networks);
  const [partners, setPartners] = useState<Partner[]>(groupPartners(settings.partner_ips));
  const save = useSaveSettings();

  const unnamed = partners.some(p => !p.name.trim() && p.cidrs.length);
  const body = {
    base_version: settings.version,
    internal_networks: internal,
    partner_ips: partners.flatMap(p => p.cidrs.map(cidr => ({ name: p.name.trim(), cidr }))),
  };
  const changed = JSON.stringify(body.internal_networks) !== JSON.stringify(settings.internal_networks) ||
    JSON.stringify(body.partner_ips) !== JSON.stringify(settings.partner_ips);
  const setPartner = (i: number, change: Partial<Partner>) => setPartners(ps => ps.map((p, j) => j === i ? { ...p, ...change } : p));
  const reset = () => { setInternal(settings.internal_networks); setPartners(groupPartners(settings.partner_ips)); };

  // With a 202 the settings change only when the job finishes, so the draft that was sent counts as saved meanwhile.
  const [submitted, setSubmitted] = useState<string | null>(null);
  const sent = JSON.stringify(body);
  const waiting = !!saved?.jobId && submitted === sent;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!unnamed) save.mutate(body, { onSuccess: result => { setSubmitted(sent); onSaved(result); } });
  };

  return (
    <form onSubmit={submit} className="flex flex-col gap-4">
      <Section title={scopeName('internal')}>
        <SectionBody className="gap-3">
          {!internal.length && <Defaults onKeep={setInternal} />}
          <RangeList label="Internal networks (CIDR)" ranges={internal} onChange={setInternal} placeholder="10.0.0.0/8" />
        </SectionBody>
      </Section>

      <Section title={scopeName('partner')} aside={<Button type="button" variant="outline" size="sm" onClick={() => setPartners(ps => [...ps, { name: '', cidrs: [] }])}><Icon name="plus" />{t('Add partner')}</Button>}>
        {!partners.length ? <p className="px-5 py-4 text-[14px] text-muted-foreground">{t('No partners yet.')}</p> : partners.map((p, i) => (
          <div key={i} className="grid grid-cols-[minmax(160px,220px)_1fr_auto] items-start gap-3 border-b border-line px-5 py-3.5 last:border-b-0 max-[900px]:grid-cols-1">
            <Input aria-label={t('Partner name')} value={p.name} onChange={e => setPartner(i, { name: e.target.value })} placeholder={t('Partner name')} aria-invalid={!p.name.trim() && !!p.cidrs.length} />
            <RangeList label="Ranges (CIDR)" ranges={p.cidrs} onChange={cidrs => setPartner(i, { cidrs })} placeholder="203.0.113.0/24" />
            <Button type="button" variant="ghost" size="sm" aria-label={t('Remove partner {name}', { name: p.name || String(i + 1) })} onClick={() => setPartners(ps => ps.filter((_, j) => j !== i))}>{t('Remove')}</Button>
          </div>
        ))}
      </Section>

      <p className="m-0 text-[14px] text-muted-foreground">{t('Addresses in neither list count as {scope}.', { scope: scopeName('public') })}</p>

      {unnamed && <p role="alert" className="text-[14px] text-danger">{t('Give every partner a name.')}</p>}
      {/* Stays at the bottom of the window while the lists scroll, so Save is always in reach. */}
      <div className="sticky bottom-0 z-10 flex flex-col gap-2 border-t border-line bg-card py-3">
        <WriteError error={save.error} />
        <div className="flex flex-wrap items-center justify-end gap-3">
          {waiting ? <SaveOutcome saved={saved!} version={settings.version} />
            : changed ? <span className="mr-auto text-[14px] text-amber">{t('Unsaved changes')}</span>
            : saved ? <SaveOutcome saved={saved} version={settings.version} /> : null}
          <Button type="button" variant="outline" disabled={!changed || save.isPending} onClick={reset}>{t('Revert')}</Button>
          <Button type="submit" disabled={!changed || waiting || unnamed || save.isPending}>{t(save.isPending ? 'Saving…' : 'Save')}</Button>
        </div>
      </div>
    </form>
  );
}

// Zombie (12-17): how many days a service's logs must span before an API with no call counts as Zombie.
// 0 keeps no minimum. A deprecated API that is still called is Zombie whatever the span.
const ZOMBIE_WORDS = {
  done: 'Saved. Results now use the new minimum.',
  running: 'Saved. Recalculating the results with the new minimum ({status}).',
  stale: 'Results are being recalculated with the new minimum.',
};

function ZombieWindow({ settings }: { settings: Settings }) {
  const t = useT();
  const stored = settings.zombie_min_observation_days ?? 0;
  const [days, setDays] = useState(String(stored));
  const [saved, setSaved] = useState<Saved | null>(null);
  const save = useSaveSettings();
  const value = Number(days);
  const valid = /^\d+$/.test(days.trim()) && value <= 365;
  const changed = valid && value !== stored;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (changed) save.mutate({ base_version: settings.version, zombie_min_observation_days: value }, { onSuccess: setSaved });
  };
  return (
    <Section title={t('Zombie judgment')}>
      <form onSubmit={submit} className="flex flex-col gap-3 px-5 py-3.5" data-zombie-window="">
        <Field label="Minimum observation period (days)">
          <Input type="number" min={0} max={365} className="w-28 tabular-nums" value={days} aria-invalid={!valid}
            onChange={e => { setDays(e.target.value); setSaved(null); }} />
        </Field>
        <p className="m-0 text-[13px] text-muted-foreground">
          {t('An API with no call becomes Zombie only after its service has logs for this many days. 0: no minimum.')}
        </p>
        <WriteError error={save.error} />
        <div className="flex flex-wrap items-center justify-end gap-3">
          {saved && <SaveOutcome saved={saved} version={settings.version} words={ZOMBIE_WORDS} />}
          <Button type="submit" variant="outline" disabled={!changed || save.isPending}>{t(save.isPending ? 'Saving…' : 'Save minimum')}</Button>
        </div>
      </form>
    </Section>
  );
}

function ScopeTester() {
  const t = useT(), scopeName = useScopeName(), [ip, setIp] = useState(''), [xff, setXff] = useState('');
  const test = usePolicyWrite<ScopeTestResult, ScopeTest>('POST', '/settings/scope/test', false);
  const run = (e: FormEvent) => {
    e.preventDefault();
    const forwarded = lines(xff);
    test.mutate(forwarded.length ? { client_ip: ip.trim(), forwarded_for: forwarded } : { client_ip: ip.trim() });
  };
  const r = test.data;
  return (
    <Section title={t('Test an address')} aside={<SampleBadge path="/settings/scope/test" />}>
      <form onSubmit={run} className="flex flex-col gap-3 px-5 py-3.5">
        <Field label="Client IP"><Input className="font-mono" value={ip} onChange={e => { setIp(e.target.value); test.reset(); }} placeholder={t('e.g. {ex}', { ex: '203.0.113.7' })} /></Field>
        <Field label="X-Forwarded-For (optional)"><Input className="font-mono" value={xff} onChange={e => { setXff(e.target.value); test.reset(); }} placeholder={t('e.g. {ex}', { ex: '198.51.100.4, 10.0.0.2' })} /></Field>
        <div className="flex justify-end"><Button type="submit" variant="outline" disabled={!ip.trim() || test.isPending}>{t(test.isPending ? 'Testing…' : 'Test')}</Button></div>

        <div aria-live="polite">
          {r && <dl className="m-0 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 rounded-md bg-sunk px-4 py-3 text-[14px]">
            <dt className="text-muted-foreground">{t('Scope')}</dt><dd className="m-0"><Tag tone={SCOPE_VIEW[r.scope].tone}>{scopeName(r.scope)}</Tag></dd>
            <dt className="text-muted-foreground">{t('Matched range')}</dt><dd className="m-0 font-mono">{r.matched ?? '—'}</dd>
            <dt className="text-muted-foreground">{t('Address used')}</dt><dd className="m-0 font-mono">{r.effective_ip}</dd>
          </dl>}
          {test.error && <p role="alert" className="text-[14px] text-danger">{test.error instanceof ApiError ? test.error.message : t('Test failed')}</p>}
        </div>
      </form>
    </Section>
  );
}

export function AccessScopePage() {
  const t = useT(), settings = usePolicyGet<Settings>('/settings');
  // The last save on this screen, kept here because the editor reloads with each new version.
  const [saved, setSaved] = useState<Saved | null>(null);
  return <>
    <PageHead title={t('Access Scope')} />
    {settings.isLoading ? <Loading /> : settings.error ? <ErrorState error={settings.error} what="settings" onRetry={() => void settings.refetch()} /> : settings.data &&
      <div className="grid grid-cols-[minmax(0,1fr)_340px] items-start gap-4 max-[1100px]:grid-cols-1">
        {/* A new version (saved here or elsewhere) starts a fresh draft. */}
        <ScopeEditor key={settings.data.version} settings={settings.data} saved={saved && (saved.jobId || saved.version === settings.data.version) ? saved : null} onSaved={setSaved} />
        <div className="flex flex-col gap-4">
          <ScopeTester />
          <ZombieWindow settings={settings.data} />
        </div>
      </div>}
  </>;
}
