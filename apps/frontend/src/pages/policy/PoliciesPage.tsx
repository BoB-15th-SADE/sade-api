import { publicDemo } from '@/lib/public-demo';
import { Fragment, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router';
import {
  byCategory, lockedOff, needsData, POLICY_CATEGORIES, unsupported, usePolicyGet, usePolicyWrite, type Policies, type Policy, type PolicyPut, type PolicyRun, type Validation,
} from '../../api/policy';
import { Icon } from '../../components/Icon';
import { Section } from '../../components/section';
import { Empty, ErrorState, Loading } from '../../components/states';
import { Hint, Tag, Time } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { PageHead } from '../../layout/Shell';
import { Button } from '@/components/ui/button';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { cn } from '@/lib/utils';
import { control, SeverityTag, Switch, WriteError } from './ui';
import { SampleBadge } from './sample';
import { loadPref, PadRows, Pager, pageRows, savePref, usePaged } from './Pager';

const CLOSED_KEY = 'sade.policies.closed', SIZE_KEY = 'sade.policies.pageSize';

// One column layout for every category table, so Severity, OWASP and On line up from section to section.
const COLS = ['auto', '120px', '130px', '200px', '40px'];
export const POLICY_COLS = COLS;
function Cols() {
  return <colgroup>{COLS.map((w, i) => <col key={i} style={w === 'auto' ? undefined : { width: w }} />)}</colgroup>;
}

type Toggle = ReturnType<typeof usePolicyWrite<Policy, { id: string; enabled: boolean }>>;

// Ready policies that start off because their evidence is weak; locked ones already say why they are off.
const offByDefault = (p: Policy) => p.default_enabled === false && !lockedOff(p);

// Turning on an off-by-default policy asks once, with the reason it starts off.
function confirmTurnOn(p: Policy, t: ReturnType<typeof useT>) {
  if (!offByDefault(p) || p.enabled) return true;
  const why = p.off_reason || t('This policy starts off.');
  return window.confirm(t('{name} is off by default: {why} Turn it on anyway?', { name: p.name, why }));
}

function PolicyRow({ policy: p, open, onChoose, toggle, detailRef, onDirty }: {
  policy: Policy; open: boolean; onChoose: () => void; toggle: Toggle; detailRef: React.RefObject<HTMLTableRowElement | null>; onDirty: (d: boolean) => void;
}) {
  const t = useT();
  return <Fragment>
    <TableRow data-state={open ? 'selected' : undefined} className="h-14 cursor-pointer" onClick={onChoose}>
      <TableCell className="truncate align-middle">
        <button type="button" className="block max-w-full text-left" aria-expanded={open} aria-controls={`policy-detail-${p.id}`} onClick={e => { e.stopPropagation(); onChoose(); }}>
          <span className="block truncate font-medium">{p.name}</span>
          <span className="flex items-center gap-2 truncate font-mono text-xs leading-5 text-muted-foreground">{p.id}{p.modified && <Tag tone="amber">{t('Modified')}</Tag>}</span>
        </button>
      </TableCell>
      <TableCell className="align-middle"><SeverityTag severity={p.severity} /></TableCell>
      <TableCell className="align-middle font-mono text-xs">{p.owasp || '—'}</TableCell>
      <TableCell className="align-middle" onClick={e => e.stopPropagation()}>
        <div className="flex items-center gap-3">
          {lockedOff(p)
            ? <Hint hint={t(unsupported(p) ? 'SADE cannot run this policy yet' : 'Needs data that is not collected yet')}><span className="inline-flex"><Switch checked={false} disabled label={t('Use policy {name}', { name: p.name })} onChange={() => {}} /></span></Hint>
            : <Switch checked={p.enabled} disabled={publicDemo || toggle.isPending} label={t('Use policy {name}', { name: p.name })} onChange={on => { if (!on || confirmTurnOn(p, t)) toggle.mutate({ id: p.id, enabled: on }); }} />}
          {needsData(p) && <NeedsData policy={p} />}
          {offByDefault(p) && <Tag tone="neutral" hint={p.off_reason || t('This policy starts off.')}>{t('Off by default')}</Tag>}
          {unsupported(p) && <Tag tone="neutral" hint={p.unsupported_reason ? t('Not supported: {why}', { why: p.unsupported_reason }) : t('SADE cannot run this policy yet')}>Unsupported</Tag>}
        </div>
      </TableCell>
      <TableCell className="align-middle text-muted-foreground"><Icon name="chevron" className={cn('transition-transform', open && 'rotate-90')} /></TableCell>
    </TableRow>
    {open && <TableRow ref={detailRef} id={`policy-detail-${p.id}`} className="bg-sunk/40 hover:bg-sunk/40">
      <TableCell colSpan={COLS.length} className="whitespace-normal px-5 py-4"><YamlEditor policy={p} onDirty={onDirty} /></TableCell>
    </TableRow>}
  </Fragment>;
}

// A category section; more than a page of rules splits into pages of its own.
function PolicySection({ label, items, expanded, onFlip, resetKey, openId, onPageChange, renderRow }: {
  label: string; items: Policy[]; expanded: boolean; onFlip: () => void; resetKey: unknown; openId: string | null;
  onPageChange: () => void; renderRow: (p: Policy) => React.ReactNode;
}) {
  const t = useT();
  const paged = usePaged(items, resetKey, SIZE_KEY);
  // Keep the open policy's page in view when it is opened from elsewhere; closing happens on a page change.
  const go = (n: number) => { if (openId && items.some(p => p.id === openId)) onPageChange(); paged.setPage(n); };
  return (
    <Section title={
      <button type="button" aria-expanded={expanded} onClick={onFlip} className="flex items-center gap-2">
        <Icon name="chevron" className={cn('transition-transform', expanded && 'rotate-90')} />
        <span>{label}</span><span className="text-[14px] font-normal text-muted-foreground tabular-nums">{items.length}</span>
      </button>
    } aside={<span className="text-xs text-muted-foreground tabular-nums">{t('{on} of {all} on', { on: items.filter(p => p.enabled).length, all: items.length })}</span>}>
      {expanded && <div className="overflow-x-auto">
        <Table className="min-w-[720px] table-fixed" data-cols={COLS.join(' ')}><Cols />
          <TableHeader><TableRow>{['Policy', 'Severity', 'OWASP', 'On', ''].map((h, i) => <TableHead key={i} className="text-left">{h}</TableHead>)}</TableRow></TableHeader>
          <TableBody>{paged.rows.map(renderRow)}<PadRows count={pageRows(paged) - paged.rows.length} cols={COLS.length} className="h-14" /></TableBody>
        </Table>
      </div>}
      {expanded && <Pager page={paged.page} size={paged.size} total={paged.total} setPage={go} setSize={n => { onPageChange(); paged.setSize(n); }} label={t('{name} pages', { name: label })} />}
    </Section>
  );
}

// Opens inline under its policy row. Reports unsaved edits so switching rows can ask first.
function YamlEditor({ policy, onDirty }: { policy: Policy; onDirty: (dirty: boolean) => void }) {
  const t = useT(), [yaml, setYaml] = useState(policy.yaml);
  const validate = usePolicyWrite<Validation, { yaml: string }>('POST', '/policies/validate', false);
  const save = usePolicyWrite<Policy, PolicyPut>('PUT', `/policies/${encodeURIComponent(policy.id)}`);
  const changed = yaml !== policy.yaml;
  const result = validate.data;
  useEffect(() => { onDirty(changed); return () => onDirty(false); }, [changed, onDirty]);
  return (
    <div className="flex flex-col gap-3">
      {policy.builtin && <div className="flex flex-col gap-1.5 text-[14px]">
        <dl className="m-0 flex flex-wrap gap-x-5 gap-y-1 text-muted-foreground" aria-label={t('Fixed fields')}>
          {([['ID', policy.id], ['Name', policy.name], ['Category', CATEGORY_LABEL.get(policy.category) ?? policy.category], ['OWASP', policy.owasp || '—']] as const).map(([k, v]) =>
            <div key={k} className="flex gap-1.5"><dt>{t(k)}</dt><dd className="m-0 font-mono text-foreground">{v}</dd></div>)}
        </dl>
        <p className="text-muted-foreground">{policy.format === 'akto'
          ? t('Name, category, OWASP and ID are fixed for built-in policies. Only the severity, api_selection_filters and validate can change.')
          : t('Name, category, OWASP and ID are fixed for built-in policies. Only the severity and the conditions (scope, assert) can change.')}</p>
      </div>}
      {offByDefault(policy) && <p className="rounded-md bg-sunk px-3 py-2 text-[14px] text-muted-foreground">{t('Off by default: {why}', { why: policy.off_reason || t('This policy starts off.') })}</p>}
      {policy.akto_ref && <p className="text-[14px] text-muted-foreground">{t('Based on Akto: {name}', { name: policy.akto_ref })}</p>}
        <textarea readOnly={publicDemo} aria-label={t('Policy YAML')} className={cn(control, 'min-h-[260px] font-mono text-[14px] leading-5')} spellCheck={false} value={yaml}
          onChange={e => { setYaml(e.target.value); validate.reset(); save.reset(); }} />
        <div aria-live="polite">
          {result && (result.valid
            ? <p role="status" className="text-[14px] text-ok">{t('YAML is valid.')}</p>
            : <ul role="alert" className="m-0 list-none rounded-md border border-error-border bg-error-bg px-4 py-2.5 text-[14px] text-danger">
                {result.errors.map((e, i) => <li key={i}><span className="font-mono">{t('Line {n}', { n: e.line })}</span> {e.msg}</li>)}
              </ul>)}
          {save.isSuccess && !changed && <p role="status" className="text-[14px] text-ok">{t('Saved.')}</p>}
        </div>
        <WriteError error={save.error} />
        <div className="flex flex-wrap justify-end gap-2">
          {policy.modified && policy.default_yaml && <Button operatorOnly variant="outline" disabled={save.isPending}
            onClick={() => { if (window.confirm(t('Put this policy back to the built-in original?'))) { setYaml(policy.default_yaml!); save.mutate({ yaml: policy.default_yaml! }); } }}>{t('Restore original')}</Button>}
          <Button operatorOnly variant="outline" disabled={!changed || save.isPending} onClick={() => { setYaml(policy.yaml); validate.reset(); }}>{t('Revert')}</Button>
          <Button operatorOnly variant="outline" disabled={validate.isPending} onClick={() => validate.mutate({ yaml })}>{t(validate.isPending ? 'Checking…' : 'Validate')}</Button>
          <Button operatorOnly disabled={!changed || save.isPending || result?.valid === false} onClick={() => save.mutate({ yaml })}>{t(save.isPending ? 'Saving…' : 'Save')}</Button>
        </div>
    </div>
  );
}

function NeedsData({ policy }: { policy: Policy }) {
  const t = useT();
  const what = policy.data_needed?.length ? policy.data_needed.join(', ') : t('Data that is not collected yet');
  return <Tag tone="amber" hint={t('Needs: {what}', { what })}>{t('Needs data')}</Tag>;
}

type Availability = '' | 'ready' | 'needs_data' | 'unsupported';

export function PoliciesPage() {
  const t = useT(), policies = usePolicyGet<Policies>('/policies');
  const toggle = usePolicyWrite<Policy, { id: string; enabled: boolean }>('PUT', v => `/policies/${encodeURIComponent(v.id)}`, true, v => ({ enabled: v.enabled }));
  const run = usePolicyWrite<PolicyRun, undefined>('POST', '/policies/run');
  const [openId, setOpenId] = useState<string | null>(null);
  const [category, setCategory] = useState(''), [availability, setAvailability] = useState<Availability>('');
  const [closed, setClosed] = useState<Set<string>>(() => new Set(loadPref<string[]>(CLOSED_KEY, [])));
  const items = policies.data?.items ?? [];
  const shown = items.filter(p => (!category || p.category === category) &&
    (!availability || (p.availability ?? 'ready') === availability));
  const groups = byCategory(shown);
  const categories = byCategory(items);
  const flip = (id: string) => setClosed(s => {
    const next = new Set(s);
    if (next.has(id)) next.delete(id); else next.add(id);
    savePref(CLOSED_KEY, [...next]);
    return next;
  });
  // One editor at a time; leaving one with unsaved edits asks first.
  const dirty = useRef(false);
  const onDirty = useRef((d: boolean) => { dirty.current = d; }).current;
  const choose = (p: Policy) => {
    if (dirty.current && !window.confirm(t('The YAML has unsaved changes. Discard them?'))) return;
    dirty.current = false;
    setOpenId(p.id === openId ? null : p.id);
  };
  const detail = useRef<HTMLTableRowElement>(null);
  useEffect(() => { if (openId) detail.current?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); }, [openId]);

  return <>
    <PageHead title={t('Policies')} sub={t('Rules that turn API, flow and log results into findings.')}
      actions={<><SampleBadge path="/policies" /><Button operatorOnly disabled={run.isPending || !items.length} onClick={() => run.mutate(undefined)}>{t(run.isPending ? 'Running…' : 'Run now')}</Button></>} />
    {run.data && <p role="status" className="rounded-md bg-sunk px-4 py-3 text-[14px] text-muted-foreground">
      {t('Ran {policies} policies, {findings} findings.', { policies: run.data.policies, findings: run.data.findings })} <Time value={run.data.run_at} why="Run time not recorded" />{' '}
      <Link className="text-primary-text underline underline-offset-4" to="/score">{t('Open Score')}</Link>
    </p>}
    <WriteError error={run.error ?? toggle.error} />

    <Section>
      <div className="flex flex-wrap items-end gap-3 px-5 py-3">
        <label className="flex flex-col gap-1 text-[14px]"><span className="text-muted-foreground">{t('Category')}</span>
          <select className={control + ' w-72'} value={category} onChange={e => setCategory(e.target.value)}>
            <option value="">{t('All categories')}</option>
            {categories.map(g => <option key={g.id} value={g.id}>{g.label} ({g.items.length})</option>)}
          </select>
        </label>
        <div className="flex flex-col gap-1 text-[14px]"><span className="text-muted-foreground">{t('Availability')}</span>
          <div className="flex gap-1" role="group" aria-label={t('Availability')}>
            {([['', 'All'], ['ready', 'Ready'], ['needs_data', 'Needs data'], ['unsupported', 'Unsupported']] as const).map(([id, label]) => (
              <button key={id} type="button" aria-pressed={availability === id} onClick={() => setAvailability(id)}
                className={cn('h-8 rounded-md border px-3 text-[14px]', availability === id ? 'border-brand bg-sunk font-medium' : 'border-line hover:bg-sunk')}>{t(label)}</button>
            ))}
          </div>
        </div>
        <span className="ml-auto self-center text-xs text-muted-foreground tabular-nums">{t('{on} of {all} on', { on: items.filter(p => p.enabled).length, all: items.length })}</span>
      </div>
    </Section>

    {policies.isLoading ? <Loading /> : policies.error ? <ErrorState error={policies.error} what="policies" onRetry={() => void policies.refetch()} /> :
      !items.length ? <Section><Empty title="No policies yet" /></Section> :
      !groups.length ? <Section><Empty title="No matching policies" text="Try a different filter." /></Section> :
      groups.map(g => <PolicySection key={g.id} label={g.label} items={g.items} expanded={!closed.has(g.id)} onFlip={() => flip(g.id)}
        resetKey={[category, availability]} openId={openId} onPageChange={() => setOpenId(null)}
        renderRow={p => <PolicyRow key={p.id} policy={p} open={p.id === openId} onChoose={() => choose(p)} toggle={toggle} detailRef={detail} onDirty={onDirty} />} />)}
  </>;
}

// Category names for other screens (Findings groups its policy filter the same way).
export const CATEGORY_LABEL = new Map(POLICY_CATEGORIES);
