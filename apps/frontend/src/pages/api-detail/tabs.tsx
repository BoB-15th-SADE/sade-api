// The API details tabs, shared by the API details page and the Inventory side panel so both show the same
// content (11-11). `narrow` fits the panel.
import { useState, type ReactNode } from 'react';
import type { ApiCode, ApiDetail, DbAccess } from '../../api/types';
import { useSaveApiOwners, useStatus } from '../../api/hooks';
import { KeyValue, KeyValueList, Section } from '../../components/section';
import { InfoHint, NoValue, Tag, Text, Time, USAGE_EMPTY } from '../../components/values';
import { useLang } from '../../i18n/i18n';
import { accessScopeLook, ANALYSIS_LOOK, STATUS } from '../inventory/display';
import { StateDetail } from '../inventory/state';
import { analysisState } from '../../api/analysis';
import { LookText, SourceBadges } from '../inventory/look';
import { PriorityBadge, priorityReason, reasonOrder } from '../../components/priority';
import { FieldsTab, SensitiveTab, sensitiveFields } from './fields';
import { useInventoryT } from '../inventory/words';
import { AccessRules, Findings, SensitiveValue, SpecMatch } from './parts';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { PriorityManagement } from './priority';
import { codeFileUrl } from './code-link';
import { AccessScopeEvidenceList, AuthEvidence } from './evidence';
import { flowSentence, groupFlows } from './privacy-flow';

export type DetailTab = 'overview' | 'fields' | 'manage';
// Each tab answers one question. Summary: what is this API and is it a concern now. Fields: what data it carries.
// Priority Evidence: why it has its grade.
export const DETAIL_TABS: { id: DetailTab; label: string }[] = [
  { id: 'overview', label: 'Summary' },
  { id: 'fields', label: 'Fields' },
  { id: 'manage', label: 'Priority Evidence' },
];

const mono = 'font-mono';

function Fact({ label, children, action }: { label: string; children: ReactNode; action?: ReactNode }) {
  const t = useInventoryT();
  return (
    <div className="flex min-w-0 flex-col gap-1.5 border-line px-4 py-3" data-fact={label}>
      <span className="flex items-center justify-between gap-2 text-[13px] text-muted-foreground">{t(label)}{action}</span>
      <div className="min-w-0 text-[14.5px] [overflow-wrap:anywhere]">{children}</div>
    </div>
  );
}

// The five answers a reviewer looks for first, each in its own box.
function KeyFacts({ api, onTab, narrow }: { api: ApiDetail; onTab: (tab: DetailTab) => void; narrow?: boolean }) {
  const t = useInventoryT();
  const reasons = reasonOrder(api.priority);
  const observedScopes = api.access_scope_evidence?.filter(entry => entry.source === 'log' && entry.state === 'confirmed').map(entry => entry.scope) ?? [];
  const internalObservation = observedScopes.length > 0 && observedScopes.every(scope => scope === 'internal');
  return (
    <div className={cn('grid border border-line bg-card [&>*]:border-line', narrow
      ? 'grid-cols-2 [&>*:nth-child(odd)]:border-r [&>*:nth-child(-n+2)]:border-b'
      : 'grid-cols-4 [&>*:not(:last-child)]:border-r max-[1100px]:grid-cols-2 max-[1100px]:[&>*:nth-child(2)]:border-r-0 max-[1100px]:[&>*:nth-child(-n+2)]:border-b')} aria-label={t('Key Facts')}>
      <Fact label="Management Priority" action={<button type="button" className="text-[13px] text-primary-text hover:underline" onClick={() => onTab('manage')}>{t('Why')}</button>}>
        <span className="flex flex-wrap items-center gap-1.5"><PriorityBadge priority={api.priority} />{reasons.slice(0, 1).map(r => <span key={r} className="text-[13.5px] text-muted-foreground">{priorityReason(api.priority!, r, t)}</span>)}</span>
      </Fact>
      <Fact label="Access Scope">
        <LookText look={accessScopeLook(api.access_scope)} />
        {api.external_access_unconfirmed && api.access_scope_evidence?.length ? <p className="mt-0.5 text-[13px] text-muted-foreground">
          {t(internalObservation ? 'Only internal access was observed. External access is unconfirmed.' : 'External access is unconfirmed.')}
        </p> : null}
        {!!api.access_scope_evidence?.length && <AccessScopeEvidenceList entries={api.access_scope_evidence} />}
      </Fact>
      <Fact label="Sensitive Data">{api.sensitive_labels.length || analysisState(api) === 'completed' ? <SensitiveValue api={api} />
        : <NoValue why={ANALYSIS_LOOK[analysisState(api)].hint ?? 'Not analysed yet'} />}</Fact>
      <Fact label="Calls">
        <span className="tabular-nums">{api.usage.reason === 'ok' ? t(api.usage.calls === 1 ? '1 call' : '{n} calls', { n: api.usage.calls.toLocaleString('en-US') }) : t(USAGE_EMPTY[api.usage.reason].label)}</span>
        {api.usage.last_seen && <div className="mt-0.5 text-[13px] text-muted-foreground">{t('Last call')}: <Time value={api.usage.last_seen} why="Not recorded" /></div>}
      </Fact>
      <Fact label="State"><StateDetail api={api} /></Fact>
    </div>
  );
}

const OPERATION_WORD: Record<string, string> = { read: 'Read', write: 'Write', read_write: 'Read and Write' };
const TABLE_REASON: Record<string, string> = {
  unresolved_query: 'The executed SQL could not be resolved, so additional tables cannot be confirmed.',
  unresolved_mapping: 'Some entity mappings could not be resolved, so additional tables cannot be confirmed.',
};

type DbStatement = NonNullable<DbAccess['statements']>[number];

function statementOperation(statement: DbStatement | null, fallback: DbAccess['operation']) {
  if (!statement) return fallback;
  const access = new Set(statement.tables?.map(table => table.access));
  if (access.has('read_write') || (access.has('read') && access.has('write'))) return 'read_write';
  if (access.has('read')) return 'read';
  if (access.has('write')) return 'write';
  if (statement.command === 'SELECT') return 'read';
  if (statement.command === 'MERGE') return 'read_write';
  return statement.command ? 'write' : fallback;
}

function DatabaseAccessTable({ code }: { code: ApiCode }) {
  const t = useInventoryT();
  return <Table aria-label={t('Database Access')} className="min-w-[800px]">
    <TableHeader><TableRow>
      <TableHead>{t('DB operation')}</TableHead>
      <TableHead>{t('SQL')}</TableHead>
      <TableHead>{t('Table')}</TableHead>
      <TableHead>{t('Location')}</TableHead>
      <TableHead>{t('DB')}</TableHead>
    </TableRow></TableHeader>
    <TableBody>{code.db_access.flatMap((d, accessIndex) => {
      const site = d.evidence[0];
      const place = site?.file ? `${site.file.split('/').at(-1)}${site.line != null ? `:${site.line}` : ''}` : t('Not recorded');
      const sourceUrl = site?.file && site.line != null ? codeFileUrl({ ...code, file: site.file, line: site.line }) : null;
      // Redis (FastAPI adapter): the command stands in the SQL column and no table applies; the key is never shown
      const redis = d.technology === 'redis';
      return (d.statements?.length ? d.statements : [null]).map((statement, index) => <TableRow key={`${accessIndex}-${index}`}>
          <TableCell className="whitespace-nowrap">{t(OPERATION_WORD[statementOperation(statement, d.operation) ?? ''] ?? 'Unverified')}</TableCell>
          <TableCell className={mono}>{redis && d.execution ? d.execution.method_name.toUpperCase() : statement?.command ?? t('SQL command unresolved')}</TableCell>
          <TableCell>
            {redis ? t('Not applicable (key-value)') : statement?.tables?.length ? <span className="flex flex-wrap gap-x-2">{statement.tables.map((table, tableIndex) => <span key={tableIndex}>
              <span className={mono}>{table.schema ? `${table.schema}.${table.name}` : table.name}</span>
              {!statement.tables_complete && tableIndex === statement.tables!.length - 1 && <>{' '}<InfoHint hint={t(TABLE_REASON[statement.tables_incomplete_reason ?? ''] ?? 'SQL or entity mappings could not be fully checked, so additional tables cannot be confirmed.')}>
                <span className="cursor-help font-semibold text-foreground" aria-label={t('Additional tables may be accessed')}>+</span>
              </InfoHint></>}{tableIndex < statement.tables!.length - 1 && ', '}
            </span>)}</span>
              : !statement && d.tables?.length ? <span className={mono}>{d.tables.map(table => table.schema ? `${table.schema}.${table.name}` : table.name).join(', ')}</span>
                : t('Table not identified')}
          </TableCell>
          <TableCell className="whitespace-nowrap font-mono text-xs" title={site?.file}>
            {sourceUrl ? <a href={sourceUrl} target="_blank" rel="noreferrer noopener" className="underline decoration-input underline-offset-[3px] hover:decoration-foreground">{place}</a> : place}
          </TableCell>
          <TableCell className="max-w-[260px] [overflow-wrap:anywhere] font-mono text-xs text-muted-foreground">
            {d.database ?? t('Database not identified')}
            {d.conditional_call && <div className="font-sans">{t('Conditional call candidate')}</div>}
            {d.after_response && <div className="font-sans">{t('Runs after the response')}</div>}
          </TableCell>
        </TableRow>);
    })}</TableBody>
  </Table>;
}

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
      <label className="text-[13.5px] text-muted-foreground" htmlFor="api-owner-handles">{t('Owner handles (comma separated)')}</label>
      <Input id="api-owner-handles" value={draft} onChange={event => setDraft(event.target.value)} disabled={save.isPending} placeholder="@org/team, @person" />
      <div className="flex flex-wrap gap-2">
        <Button type="submit" size="sm" disabled={save.isPending}>{t('Save')}</Button>
        <Button type="button" variant="outline" size="sm" disabled={save.isPending} onClick={() => setEditing(false)}>{t('Cancel')}</Button>
        {assignment.source === 'manual' && <Button type="button" variant="outline" size="sm" disabled={save.isPending}
          onClick={() => save.mutate({ mode: 'automatic', owners: [], baseVersion: assignment.version }, done)}>{t('Restore automatic owner')}</Button>}
      </div>
      {save.isError && <p role="alert" className="text-[13.5px] text-danger">{save.error.message}</p>}
    </form>
  );
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
      {assignment.owners.length ? <span className={mono}>{assignment.owners.join(', ')}</span> : <span className="text-muted-foreground">{t('No assigned owner')}</span>}
      {(assignment.owners.length > 0 || assignment.source === 'manual') && <span className="text-[13px] text-muted-foreground">
        {t(assignment.source === 'manual' ? 'Manually changed' : assignment.source === 'last_editor'
          ? 'Automatically assigned from last editor' : 'Automatically assigned from CODEOWNERS')}</span>}
      <Button variant="ghost" size="xs" className="ml-auto" disabled={historical || save.isPending}
        title={historical ? t('Open the latest analysis to change the owner.') : undefined}
        onClick={() => { setDraft(assignment.owners.join(', ')); setEditing(true); save.reset(); }}>{t('Change Owner')}</Button>
    </div>
  );
}

// Where the API lives and who looks after it; code facts sit here so no tab holds only "not in code".
function About({ api, runId }: { api: ApiDetail; runId: string | null }) {
  const t = useInventoryT();
  const { lang } = useLang();
  const code = api.code;
  const location = code?.file ? `${code.file}${code.line != null ? `:${code.line}` : ''}` : null;
  const fileUrl = code ? codeFileUrl(code) : null;
  const statuses = Object.entries(api.usage.status_counts).sort(([a], [b]) => a.localeCompare(b));
  const date = (at: string) => new Intl.DateTimeFormat(lang === 'ko' ? 'ko-KR' : 'en-US', { year: 'numeric', month: '2-digit', day: '2-digit', timeZone: 'UTC' }).format(new Date(at));
  return (
    <Section title={t('Basic Info')}>
      <KeyValueList lined>
        <KeyValue label={t('Service')} className={mono}>{api.service}</KeyValue>
        {api.hosts.length > 0 && <KeyValue label={t('Server')} className={mono}>{api.hosts.join(', ')}</KeyValue>}
        <KeyValue label={t('Source')}><SourceBadges sources={api.sources} /></KeyValue>
        {code?.next_route && <KeyValue label="Next.js">
          {code.next_route.router === 'pages' ? 'Pages Router' : 'App Router'}
        </KeyValue>}
        {code?.next_route?.method_resolved === false && <KeyValue label={t('Method')}>{t('Unknown')}</KeyValue>}
        <KeyValue label={t('Spec Status')}><LookText look={STATUS[api.status]} /></KeyValue>
        <KeyValue label={t('Owners')}><Owners api={api} runId={runId} /></KeyValue>
        {code && <KeyValue label={t('File')} className={mono}>{location && fileUrl
          ? <a className="underline decoration-input underline-offset-[3px] hover:decoration-foreground" href={fileUrl} target="_blank" rel="noreferrer noopener">{location}</a>
          : <Text value={location} why="File not recorded" />}{code.handler && <span className="ml-2 text-muted-foreground">{code.handler}</span>}</KeyValue>}
        {!!code?.deployment_registrations?.length && <KeyValue label={t('Deployment registration')}>
          {code.deployment_registrations.map(r => <div key={r.artifact}>
            {r.environment}, {r.deployment_version}, {r.build_id}
            {r.build_path && <code>, {r.build_path}</code>}
            {r.package && <span>, {r.package}@{r.version} ({r.mode} {r.entry}{r.symbol && `#${r.symbol}`})</span>}
            <div className="text-muted-foreground">{r.observed_at}, sha256:{r.sha256}</div>
          </div>)}
        </KeyValue>}
        {!!code?.registration_chains?.length && <KeyValue label={t('Route registration')}>
          {code.registration_chains.map(chain => <details key={JSON.stringify(chain)}>
            <summary className="cursor-pointer">{chain.repo}{chain.commit && `@${chain.commit.slice(0, 8)}`}
              {chain.sites.some(site => site.condition) && <span className="ml-2 text-muted-foreground">{t('Conditional registration')}</span>}
            </summary>
            <ol className="my-2 pl-5">{chain.sites.map((site, i) => <li key={i}>
              {t(({ application: 'Application', controller: 'Controller', mount: 'Mount',
                declaration: 'Declaration', handler: 'Handler' } as const)[site.kind])}
              <span className={`ml-2 ${mono}`}>{site.file}:{site.line}</span>
              {site.condition && <span className="ml-2 text-muted-foreground">{site.condition}</span>}
            </li>)}</ol>
          </details>)}
        </KeyValue>}
        {!!code?.request_versions?.length && <KeyValue label={t('Request versions')}>
          <ul className="m-0 grid list-none gap-1 p-0">
            {code.request_versions.map(v => <li key={JSON.stringify(v)}>
              <span className={mono}>{v.state === 'neutral' ? t('Version neutral')
                : v.state === 'unresolved' ? t('Version selector unresolved')
                : v.kind === 'header' ? `${v.header}: ${v.value}` : `Accept: ${v.key}${v.value}`}</span>
              <span className="ml-2 text-muted-foreground">{v.handler} ({v.file}:{v.line})</span>
            </li>)}
          </ul>
        </KeyValue>}
        {code?.library && <KeyValue label={t('Library mapping')}>
          <span className={mono}>{code.library.archive}</span>
          <div className="text-sm text-muted-foreground">{t('From the supplied build mapping snapshot')}</div>
          {code.library.build_sha256 && <div className="mt-1 text-xs text-muted-foreground">
            {t('Build SHA-256')} <span className={mono} title={code.library.build_sha256}>{code.library.build_sha256.slice(0, 12)}</span>
          </div>}
          {!!code.library.captures?.length && <ul className="mb-0 mt-2 grid list-none gap-2 p-0">
            {code.library.captures.map((capture, index) => (
              <li key={index} className="text-sm">
                {[capture.profile, capture.environment, capture.deployment_version].filter(Boolean).join(', ') || t('Unlabeled capture')}
                {capture.observation ? <div className="text-muted-foreground">
                  {t('Matching deployment logs')} {capture.observation.log_entries.toLocaleString()}, {date(capture.observation.first_seen)} ~ {date(capture.observation.last_seen)}
                </div> : capture.observation_unavailable ? <div className="text-muted-foreground">{t('Too many builds in the logs to check this one.')}</div>
                  : capture.deployment_version && capture.environment && <div className="text-muted-foreground">{t('No observation attached to this build.')}</div>}
              </li>
            ))}
          </ul>}
          {code.library.revision_match !== 'match' && (
            <div className="text-sm text-muted-foreground">{t('Build revision needs verification against this scan.')}</div>
          )}
        </KeyValue>}
        {code?.privacy_taint && <KeyValue label={t('Personal data flow')}>
          {code.privacy_taint.findings.length > 0 && (
            <ul className="m-0 flex list-none flex-col gap-2 p-0">
              {groupFlows(code.privacy_taint.findings).map(({ key, field, label, places: [first, ...rest] }) => (
                <li key={key}>
                  <span>{flowSentence(t, field, label)}</span>
                  {label.guessed && <span className="ml-2 text-muted-foreground">{t('Guessed')}</span>}
                  {rest.length > 0 ? (
                    <details className="font-mono text-xs text-muted-foreground">
                      <summary className="cursor-pointer">{t('{place} and {n} more', { place: first, n: rest.length })}</summary>
                      <ul className="m-0 list-none p-0 pl-3">{rest.map(place => <li key={place}>{place}</li>)}</ul>
                    </details>
                  ) : <div className="font-mono text-xs text-muted-foreground">{first}</div>}
                </li>
              ))}
            </ul>
          )}
          {code.privacy_taint.status === 'partial' && (
            <div className="text-sm text-muted-foreground">{t('Some value paths need further review.')}</div>
          )}
          {code.privacy_taint.status === 'complete' && !code.privacy_taint.findings.length && (
            <div className="text-sm text-muted-foreground">{t('No personal data flow found in the checked scope.')}</div>
          )}
          {code.privacy_taint.status === 'not_analyzed' && (
            <div className="text-sm text-muted-foreground">{t('Not traced: no supported personal data input, or this framework is not traced yet. This is not a negative result.')}</div>
          )}
        </KeyValue>}
        {api.auth_evidence ? <KeyValue label={t('Authentication evidence')}><AuthEvidence evidence={api.auth_evidence} /></KeyValue>
          : code && <KeyValue label={t('Access Rules')}><AccessRules access={code.access} /></KeyValue>}
        {code && code.db_access.length > 0 && <KeyValue label={t('Database Access')}>
          <DatabaseAccessTable code={code} />
        </KeyValue>}
        {code?.last_change && <KeyValue label={t('Last Editor')}>
          {code.last_change.author_login ? `@${code.last_change.author_login}` : <NoValue why="GitHub author account not identified" />}
          <span className="ml-2 text-[13px] text-muted-foreground">{date(code.last_change.at)}</span>
        </KeyValue>}
        {api.base_urls.length > 0 && <KeyValue label={t('Base URL')} className={mono}>{api.base_urls.map(u => u.url).join(', ')}</KeyValue>}
        {api.external_paths.length > 0 && <KeyValue label={t('External Paths')} className={mono}>{api.external_paths.map(x => x.path).join(', ')}</KeyValue>}
        {statuses.length > 0 && <KeyValue label={t('Status Codes')} className="flex flex-wrap gap-1">{statuses.map(([status, n]) => (
          <Tag key={status} tone={status.startsWith('2') ? 'ok' : status.startsWith('5') ? 'danger' : 'amber'}><span className={mono}>{status}</span> {n.toLocaleString('en-US')}</Tag>
        ))}</KeyValue>}
        {api.history.first_found_at && <KeyValue label={t('First found by SADE')}><Time value={api.history.first_found_at} why="Not recorded" /></KeyValue>}
      </KeyValueList>
    </Section>
  );
}

export function DetailOverview({ api, onTab, narrow, runId = null }: { api: ApiDetail; onTab: (tab: DetailTab) => void; narrow?: boolean; runId?: string | null }) {
  return (
    <div className="grid grid-cols-1 gap-4">
      <KeyFacts api={api} onTab={onTab} narrow={narrow} />
      <Findings api={api} />
      {api.mismatch && api.mismatch.length > 0 && <SpecMatch api={api} />}
      <About api={api} runId={runId} />
    </div>
  );
}

// Fields with how each sensitive one was found, on one tab.
export function DetailFields({ api }: { api: ApiDetail }) {
  return (
    <div className="grid grid-cols-1 gap-4">
      <FieldsTab api={api} />
      {sensitiveFields(api).length > 0 && <SensitiveTab api={api} />}
    </div>
  );
}

export function DetailManage({ api, runId = null }: { api: ApiDetail; runId?: string | null }) {
  return <PriorityManagement priority={api.priority} usage={api.usage} runId={runId} />;
}
