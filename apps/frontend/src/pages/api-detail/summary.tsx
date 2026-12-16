// The Summary tab of API details (12-06). Every API shows the same items in the same places; only the values
// change. One rule for every value, as in the Inventory list: the value when there is one, otherwise the dash,
// with why on hover. No sentence is built from cases.
import { useState, type ReactNode } from 'react';
import { Activity, CreditCard, FileCode2, Fingerprint, Globe, KeyRound, Pencil, Server, Shapes, ShieldAlert, UserRound, Waypoints, type LucideIcon } from 'lucide-react';
import type { AccessScope, AccessScopeEvidence, ApiDetail, AuthSummary, ExposureSource } from '../../api/types';
import { useSaveApiOwners, useStatus } from '../../api/hooks';
import { Hint, Time, USAGE_EMPTY } from '../../components/values';
import { accessScopeLook, DASH, EXPOSURE_TAG, lookClass, normalClass, okClass, sensitiveLook, SOURCE_CLASS, type Look } from '../inventory/display';
import { DeprecatedTag, groupLabels, STATE_LOOK, stateNote, useLabelCategories, type Category } from '../inventory/state';
import { useInventoryT } from '../inventory/words';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { codeFileUrl } from './code-link';
import { AUTH_MODE, evidenceLocation } from './evidence';

const viaLabels = {
  gateway_answered: 'Gateway response', route: 'Forwarded by gateway route',
  settings: 'Forwarded by routing settings', same_path_and_call: 'Matched by path and service call',
} as const;
const mono = 'font-mono';
const WORD = { code: 'Code', spec: 'Spec', log: 'Log' } as const;

// The dash, why on hover.
export function Dash({ why }: { why?: string }) {
  const t = useInventoryT();
  const dash = <span className="text-faint">{DASH}</span>;
  return why ? <Hint hint={t(why)}>{dash}</Hint> : dash;
}

// A value in its Inventory badge; Auth required in green, since it is the good answer.
function Badge({ look }: { look: Look }) {
  const t = useInventoryT();
  if (look.text === DASH) return <Dash why={look.hint} />;
  const badge = <span className={look.text === 'Auth required' ? okClass : lookClass(look)}>{t(look.text)}</span>;
  return look.hint ? <Hint hint={t(look.hint)}>{badge}</Hint> : badge;
}

// A card: icon and name with its one value, then the same rows for every API.
function Card({ id, icon: Glyph, label, value, children }: { id: string; icon: LucideIcon; label: string; value?: ReactNode; children?: ReactNode }) {
  const t = useInventoryT();
  return (
    <section className="flex min-w-0 flex-col gap-3 rounded-md border border-line bg-card px-4 py-3.5" data-fact={id} aria-label={t(label)}>
      <div className="flex min-h-6 items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 text-[13px] font-semibold text-muted-foreground">
          <Glyph aria-hidden="true" className="size-4" />{t(label)}
        </span>
        {value}
      </div>
      {/* One grid for all rows: the name column has one fixed width in every card, whatever the values. */}
      {children && <div className="grid grid-cols-[96px_minmax(0,1fr)] items-start gap-x-3 gap-y-2.5 border-t border-line pt-3 text-[13px]">{children}</div>}
    </section>
  );
}

// One row of a card: a fixed name on the left, the value on the right.
function Row({ name, children }: { name: ReactNode; children: ReactNode }) {
  return (
    <>
      <span className="flex min-h-5 items-center">{name}</span>
      <div className="flex min-h-5 min-w-0 flex-col justify-center gap-1 [overflow-wrap:anywhere]">{children}</div>
    </>
  );
}

// A source tag, faded when the API is not there.
function SourceTag({ source, on }: { source: keyof typeof WORD; on: boolean }) {
  const t = useInventoryT();
  return <span className={cn(SOURCE_CLASS[source], !on && 'opacity-35 grayscale')}>{t(WORD[source])}</span>;
}

// Authentication says what was found, nothing more: required, none, the two disagree, or no declaration.
// Each value says on hover, in one plain line, what was found.
const AUTH_LOOK: Record<AuthSummary, Look> = {
  required: { text: 'Auth required', tone: 'quiet', hint: 'The code or spec asks for a login.' },
  none: { text: 'No auth', tone: 'danger', hint: 'By the code or spec, it can be called without a login.' },
  mismatch: { text: 'Code and spec differ', tone: 'caution', hint: 'Only one of the code and the spec asks for a login.' },
  unknown: { text: 'No declaration', tone: 'quiet', normal: true, hint: 'No login setting was found in the code or spec.' },
};
const CODE_AUTH: Record<'declared' | 'not_declared' | 'unknown', Look> = {
  declared: { ...AUTH_LOOK.required, hint: 'The code asks for a login.' },
  not_declared: { ...AUTH_LOOK.none, hint: 'The code lets it be called without a login.' },
  unknown: { ...AUTH_LOOK.unknown, hint: 'No login setting was found in the code.' },
};
const SPEC_AUTH: Record<'declared' | 'not_declared' | 'unknown', Look> = {
  declared: { ...AUTH_LOOK.required, hint: 'The spec sets security for this API.' },
  // No security in the spec does not show that anyone may call it: the priority rules do not count it as anonymous.
  not_declared: { ...AUTH_LOOK.unknown, hint: 'The spec sets no security for this API.' },
  unknown: { ...AUTH_LOOK.unknown, hint: 'No login setting was found in the spec.' },
};

// Where the code declares or checks authentication: the declaration as written, then file:line.
function useCodePlaces(api: ApiDetail): { what: string; where: string | null }[] {
  const t = useInventoryT();
  const evidence = api.auth_evidence;
  if (evidence) {
    return [
      ...evidence.declarations.map(d => ({ what: `${d.name}${d.values.length ? ` ${d.values.join(', ')}` : ''}`, where: evidenceLocation(d.source) })),
      ...evidence.checks.map(c => ({ what: t(AUTH_MODE[c.kind] ?? c.kind), where: evidenceLocation(c) })),
    ];
  }
  return (api.code?.access ?? []).map(a => ({
    what: `@${a.name}${a.arguments === null ? '(—)' : a.arguments.length ? `(${a.arguments.join(', ')})` : ''}`,
    where: evidenceLocation(a.source),
  }));
}

// Lines under a value, drawn as a tree.
// Each leaf draws its own piece of the line, so the line stops at the last leaf instead of running past it.
export function Tree({ children }: { children: ReactNode }) {
  return <ul className="m-0 ml-1 flex list-none flex-col p-0">{children}</ul>;
}
export function Leaf({ children }: { children: ReactNode }) {
  return <li className="relative py-0.5 pl-4 text-[12px] leading-[18px] before:absolute before:left-0 before:top-0 before:h-full before:w-px before:bg-line last:before:h-[11px] after:absolute after:left-0 after:top-[11px] after:h-px after:w-2.5 after:bg-line">{children}</li>;
}
// A leaf with a name of fixed width, then its value.
// Both are cut with an ellipsis, whole on hover, so a long value never spills over the next card.
export function NamedLeaf({ name, children }: { name: string; children: string }) {
  const t = useInventoryT();
  return <Leaf><span className="flex min-w-0">
    <span className="w-10 shrink-0 truncate text-muted-foreground" title={t(name)}>{t(name)}</span>
    <span className={cn('min-w-0 truncate', mono)} title={children}>{children}</span>
  </span></Leaf>;
}

function AuthCard({ api }: { api: ApiDetail }) {
  const places = useCodePlaces(api);
  const { code, spec } = api.access.auth;
  // "No declaration" only when there was code or spec to look in and nothing was found there. Auth code that was
  // found without a verdict (credentials read, no rejection seen) is the dash, with why.
  const undecided = code === 'unknown' && places.length > 0;
  const summary = api.access.auth_summary;
  const look: Look = summary === 'unknown' && !api.sources.code && !api.sources.spec ? { text: DASH, tone: 'quiet', hint: 'No code or spec to check.' }
    : summary === 'unknown' && undecided ? { text: DASH, tone: 'quiet', hint: 'Auth code was found, but whether it requires a login could not be decided.' }
    // "No auth" only from the code; a spec without security alone is no declaration.
    : summary === 'none' && code !== 'not_declared' ? SPEC_AUTH.not_declared
    : AUTH_LOOK[summary] ?? AUTH_LOOK.unknown;
  return (
    <Card id="Authentication" icon={Fingerprint} label="Authentication" value={<Badge look={look} />}>
      <Row name={<SourceTag source="code" on={!!api.sources.code} />}>
        {!api.sources.code ? <Dash why="Not in the code" />
          : undecided ? <Dash why="Auth code was found, but whether it requires a login could not be decided." />
          : <span><Badge look={CODE_AUTH[code]} /></span>}
        {places.length > 0 && <Tree>{places.map((p, i) => <Leaf key={i}>
          <span className={mono}>{p.what}</span>{p.where && <span className={cn('ml-1.5 text-muted-foreground', mono)}>{p.where}</span>}
        </Leaf>)}</Tree>}
      </Row>
      <Row name={<SourceTag source="spec" on={!!api.sources.spec} />}>
        {api.sources.spec ? <span><Badge look={SPEC_AUTH[spec]} /></span> : <Dash why="Not in the spec" />}
      </Row>
    </Card>
  );
}

// The three categories the Inventory icons show, always in this order; Other only when a label falls there.
export const CATEGORY_ROW: Record<Category, { name: string; icon: LucideIcon }> = {
  personal: { name: 'Personal info', icon: UserRound },
  credential: { name: 'Auth info', icon: KeyRound },
  financial: { name: 'Financial info', icon: CreditCard },
  other: { name: 'Other info', icon: Shapes },
};

function SensitiveCard({ api }: { api: ApiDetail }) {
  const t = useInventoryT();
  const groups = groupLabels(api.sensitive_labels, useLabelCategories());
  // An empty row: the dash, with why the analysis found no label (the same reason with or without labels elsewhere).
  const look = sensitiveLook({ ...api, sensitive_labels: [] });
  const why = 'empty' in look ? look.empty.hint ?? look.empty.text : undefined;
  const keys: Category[] = ['personal', 'credential', 'financial', ...(groups.some(g => g.key === 'other') ? ['other' as const] : [])];
  return (
    <Card id="Sensitive Data" icon={ShieldAlert} label="Sensitive Data">
      {keys.map(key => {
        const labels = groups.find(g => g.key === key)?.labels;
        const { name, icon: Glyph } = CATEGORY_ROW[key];
        return <Row key={key} name={<span className="flex min-w-0 items-center gap-1.5 text-muted-foreground" data-category={key}>
          <span className={cn('grid size-5 shrink-0 place-items-center rounded-sm', labels ? 'bg-danger-bg text-danger' : 'bg-sunk text-faint')}>
            <Glyph aria-hidden="true" className="size-3" strokeWidth={2} />
          </span><span className="min-w-0 truncate" title={t(name)}>{t(name)}</span>
        </span>}>
          {labels ? <span className="flex flex-wrap gap-1">{labels.map(l =>
            <span key={l} className="rounded-sm bg-danger-bg px-1.5 py-px font-mono text-[12px] text-danger">{l}</span>)}</span>
            : <Dash why={why} />}
        </Row>;
      })}
    </Card>
  );
}

// Access Scope: the value, then what it was judged from, each with what the evidence recorded (environment,
// response status, host, file:line). Only the kinds of evidence this API has.
const FROM_SOURCE: Record<ExposureSource, keyof typeof WORD | null> = {
  log_ip: 'log', log_service: 'log', code_route: 'code', settings_gateway: null, spec_servers: 'spec', spec_x_internal: 'spec',
};

// What the source IPs in the logs showed, in the words of the scope they gave.
const CALLED_FROM: Record<Exclude<AccessScope, 'unknown'>, string> = {
  public: 'Called from outside IPs', partner: 'Called from partner IPs', internal: 'Called only from inside IPs',
};
const SERVICE_CALLED_FROM: Record<Exclude<AccessScope, 'unknown'>, string> = {
  public: 'Service called from outside IPs', partner: 'Service called from partner IPs', internal: 'Service called only from inside IPs',
};

function AccessCard({ api }: { api: ApiDetail }) {
  const t = useInventoryT();
  const evidence = api.access_scope_evidence ?? [];
  return (
    <Card id="Access Scope" icon={Globe} label="Access Scope" value={<Badge look={accessScopeLook(api.access_scope)} />}>
      {api.exposure_from.length > 0 && api.exposure_from.map(from => {
        const source = FROM_SOURCE[from];
        const found = source === 'log' || source === 'code' ? evidence.filter(e => e.source === source && e.state !== 'unresolved') : [];
        // What the evidence recorded, each under its name: environment, response, host, place in code.
        const pick = (value: (e: AccessScopeEvidence) => string | null | undefined) => [...new Set(found.map(value).filter((v): v is string => !!v))].join(', ');
        const leaves = ([
          ['Log environment', pick(e => e.environment)],
          ['Response code', pick(e => (e.status != null ? `HTTP ${e.status}` : null))],
          ['Gateway host', pick(e => e.host)],
          ['Code place', pick(e => evidenceLocation(e.location))],
        ] as const).filter(([, value]) => value);
        // The log rows tell what the source IPs showed: the exposure, not the scope the gateway evidence may widen.
        const scope = api.exposure ?? 'unknown';
        const what = from === 'log_ip' && scope !== 'unknown' ? CALLED_FROM[scope] : from === 'log_service' && scope !== 'unknown' ? SERVICE_CALLED_FROM[scope] : EXPOSURE_TAG[from];
        return <Row key={from} name={source ? <SourceTag source={source} on /> : <span className={normalClass}>{t('Gateway setting')}</span>}>
          <span>{t(what)}</span>
          {leaves.length > 0 && <Tree>{leaves.map(([name, value]) => <NamedLeaf key={name} name={name}>{value}</NamedLeaf>)}</Tree>}
        </Row>;
      })}
    </Card>
  );
}

function StateCard({ api }: { api: ApiDetail }) {
  const t = useInventoryT();
  const note = stateNote(api);
  const why = note ? `${note.what.map(([en, vars]) => t(en, vars)).join(', ')}. ${t(note.todo)}` : undefined;
  const look: Look = api.state.value ? { ...STATE_LOOK[api.state.value], hint: why } : { text: DASH, tone: 'quiet', hint: why };
  return (
    <Card id="State" icon={Waypoints} label="State" value={<Badge look={look} />}>
      <Row name={<span className="text-muted-foreground">{t('Sources found')}</span>}>
        <span className="flex flex-wrap gap-1">{(['code', 'spec', 'log'] as const).map(s => <SourceTag key={s} source={s} on={!!api.sources[s]} />)}</span>
      </Row>
      {api.deprecated.length > 0 && <Row name={<span className="text-muted-foreground">{t('Deprecated')}</span>}>
        <div className="space-y-1" data-deprecated="">
          <DeprecatedTag a={api} />
          {api.deprecated.map(mark => <div key={`${mark.source}:${mark.file}:${mark.line}`}>
            <SourceTag source={mark.source} on /> {mark.source === 'spec' ? 'deprecated: true'
              : <span className="font-mono text-[12.5px]">@{mark.annotation} {mark.file}:{mark.line}</span>}
          </div>)}
        </div>
      </Row>}
      {api.deployment_evidence?.map(scope => {
        const refs = [scope.deployment_ref, ...(scope.registration_refs ?? []), scope.code_input_ref,
          scope.official_spec_ref, scope.log_input_ref].filter(Boolean);
        return <Row key={scope.environment} name={scope.environment ?? DASH}>
          <div className="space-y-1">
            <span>{[scope.shadow && 'Shadow', scope.zombie && 'Zombie'].filter(Boolean).join(' / ') || DASH}</span>
            <span className="ml-2 text-muted-foreground">{t('Calls')} {scope.usage.calls ?? DASH}</span>
            <div>{t('Deployment registration')} {scope.deployed == null ? DASH : t(scope.deployed ? 'Yes' : 'No')}</div>
            <div>{t('Official spec')} {scope.official == null ? DASH : t(scope.official ? 'Yes' : 'No')}</div>
            {scope.usage.last_seen && <div>{t('Last Seen')} {scope.usage.last_seen}</div>}
            {scope.observation && <div>{scope.observation.start} ~ {scope.observation.end}</div>}
            {scope.reasons?.map(reason => <div key={reason} className="text-muted-foreground">{t(SCOPE_REASON[reason] ?? reason)}</div>)}
            {refs.length > 0 && <details><summary>{t('Evidence sources')}</summary>
              {refs.map(ref => <div className="break-all" key={ref}>{ref}</div>)}</details>}
          </div>
        </Row>;
      })}
    </Card>
  );
}

const SCOPE_REASON: Record<string, string> = {
  not_registered: 'Absent from the deployment register',
  deployment_unconfirmed: 'Deployment unconfirmed', official_scope_unknown: 'Official spec scope unknown',
  observation_missing: 'Collection window unknown', observation_incomplete: 'Partial collection',
  observation_invalid: 'Invalid collection window', observation_too_short: 'Collection window too short',
  calls_unknown: 'Call count unknown',
};

// Automatic owners come from CODEOWNERS or the last API editor; manual changes outlive scans.
// Only the latest analysis can be changed.
function Owners({ api, runId }: { api: ApiDetail; runId: string | null }) {
  const t = useInventoryT();
  const [editing, setEditing] = useState(false), [draft, setDraft] = useState('');
  const save = useSaveApiOwners(runId ?? '', api.api_ref);
  const latest = useStatus(null);
  const assignment = api.owner_assignment;
  const historical = !runId || (!!latest.data?.run && latest.data.run.run_id !== runId);
  const done = { onSuccess: () => setEditing(false) };
  if (editing) return (
    <form className="flex flex-col gap-2" onSubmit={event => {
      event.preventDefault();
      const owners = [...new Set(draft.split(/[,\n]/).map(value => value.trim()).filter(Boolean))];
      save.mutate({ mode: 'manual', owners, baseVersion: assignment.version }, done);
    }}>
      <label className="text-[13px] text-muted-foreground" htmlFor="api-owner-handles">{t('Owner handles (comma separated)')}</label>
      <Input id="api-owner-handles" value={draft} onChange={event => setDraft(event.target.value)} disabled={save.isPending} placeholder="@org/team, @person" />
      <div className="flex flex-wrap gap-2">
        <Button type="submit" size="sm" disabled={save.isPending}>{t('Save')}</Button>
        <Button type="button" variant="outline" size="sm" disabled={save.isPending} onClick={() => setEditing(false)}>{t('Cancel')}</Button>
        {assignment.source === 'manual' && <Button type="button" variant="outline" size="sm" disabled={save.isPending}
          onClick={() => save.mutate({ mode: 'automatic', owners: [], baseVersion: assignment.version }, done)}>{t('Restore automatic owner')}</Button>}
      </div>
      {save.isError && <p role="alert" className="text-[13px] text-danger">{save.error.message}</p>}
    </form>
  );
  const how = assignment.owners.length > 0 || assignment.source === 'manual' ? t(assignment.source === 'manual' ? 'Manually changed'
    : assignment.source === 'last_editor' ? 'Automatically assigned from last editor' : 'Automatically assigned from CODEOWNERS') : null;
  return (
    <div className="flex items-center justify-between gap-3">
      <span className="min-w-0 truncate" title={assignment.owners.join(', ') || undefined}>
        {assignment.owners.length ? <span className={mono}>{assignment.owners.join(', ')}</span> : <span className="text-muted-foreground">{t('No assigned owner')}</span>}
        {how && <span className="ml-2 text-[12.5px] text-muted-foreground">{how}</span>}
      </span>
      <Button variant="outline" size="xs" className="shrink-0 gap-1" disabled={historical || save.isPending}
        title={historical ? t('Open the latest analysis to change the owner.') : undefined}
        onClick={() => { setDraft(assignment.owners.join(', ')); setEditing(true); save.reset(); }}>
        <Pencil aria-hidden="true" className="size-3" />{t('Change Owner')}
      </Button>
    </div>
  );
}

// One item of the facts row: icon, then its value; the same four items for every API, split by lines.
function Fact({ icon: Glyph, label, children }: { icon: LucideIcon; label: string; children: ReactNode }) {
  const t = useInventoryT();
  return <div className="flex min-w-0 items-center gap-2.5 px-4 py-2.5" aria-label={t(label)}>
    {/* The icon names the item on hover. */}
    <Hint hint={t(label)}><span className="inline-flex shrink-0"><Glyph aria-hidden="true" className="size-4 text-muted-foreground" /></span></Hint>
    <div className="min-w-0 flex-1 truncate">{children}</div>
  </div>;
}

function Facts({ api, runId, narrow }: { api: ApiDetail; runId: string | null; narrow?: boolean }) {
  const t = useInventoryT();
  const code = api.code;
  const location = code?.file ? `${code.file}${code.line != null ? `:${code.line}` : ''}` : null;
  const fileUrl = code ? codeFileUrl(code) : null;
  const usage = api.usage;
  return (
    // Four columns of fixed shares, so the lines between them sit in the same place for every API; a long value
    // is cut with an ellipsis and shown whole on hover. Stacked in the narrow Inventory panel.
    <div className={cn('grid rounded-md border border-line bg-card text-[13.5px] [&>*]:border-line', narrow
      ? 'grid-cols-1 [&>*+*]:border-t' : 'grid-cols-[minmax(0,2fr)_minmax(0,2fr)_minmax(0,3fr)_minmax(0,3fr)] [&>*+*]:border-l')}>
      <Fact icon={Server} label="Service"><span className={mono} title={api.service}>{api.service}</span></Fact>
      <Fact icon={FileCode2} label="File location">{location ? fileUrl
        ? <a title={location} className={cn('underline decoration-input underline-offset-[3px] hover:decoration-foreground', mono)} href={fileUrl} target="_blank" rel="noreferrer noopener">{location}</a>
        : <span className={mono} title={location}>{location}</span> : <Dash why={code ? 'File not recorded' : 'Not in the code'} />}</Fact>
      <Fact icon={Activity} label="Calls">
        {usage.reason === 'ok' || usage.reason === 'route_not_found' || usage.reason === 'not_called'
          ? <span className="tabular-nums">{usage.reason !== 'not_called' ? t(usage.calls === 1 ? '1 call' : '{n} calls', { n: usage.calls.toLocaleString('en-US') }) : t(USAGE_EMPTY.not_called.label)}</span>
          : <Dash why={USAGE_EMPTY[usage.reason].hint} />}
        {usage.reason === 'route_not_found' && <div>{t('Spec only (404/405)')}</div>}
        {(usage.reason === 'gateway_scope_incomplete' || usage.reason === 'gateway_not_called') && <div>{t(USAGE_EMPTY[usage.reason].label)}</div>}
        {api.log_via?.map(v => <div key={v.service + v.matched_by}>{t(viaLabels[v.matched_by])}, {v.service}, {t('{n} calls', { n: v.calls.toLocaleString('en-US') })}</div>)}
        {usage.gateway_coverage?.map(c => <div key={[c.gateway, c.environment, c.path].join('/')}>
          {c.gateway}, {c.path}, {c.environment ?? DASH}, {t(c.complete ? 'Coverage verified' : 'Gateway coverage incomplete')}
          {c.start && c.end && <div>{c.start} ~ {c.end}</div>}
        </div>)}
        {usage.last_seen && <span className="ml-2 text-[12.5px] text-muted-foreground">{t('Last call')} <Time value={usage.last_seen} why="Not recorded" /></span>}
      </Fact>
      <Fact icon={UserRound} label="Owners"><Owners api={api} runId={runId} /></Fact>
    </div>
  );
}

export function Summary({ api, runId, narrow }: { api: ApiDetail; runId: string | null; narrow?: boolean }) {
  const t = useInventoryT();
  return (
    <div className="flex flex-col gap-3">
      <Facts api={api} runId={runId} narrow={narrow} />
      <div className={cn('grid items-stretch gap-3', narrow ? 'grid-cols-1' : 'grid-cols-2 min-[1200px]:grid-cols-4')} aria-label={t('Key Facts')}>
        <AccessCard api={api} />
        <AuthCard api={api} />
        <SensitiveCard api={api} />
        <StateCard api={api} />
      </div>
    </div>
  );
}
