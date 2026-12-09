// The API details tabs, shared by the API details page and the Inventory side panel so both show the same
// content (11-11). `narrow` fits the panel.
import type { ApiCode, ApiDetail, DbAccess } from '../../api/types';
import { KeyValue, KeyValueList } from '../../components/section';
import { Hint, InfoHint, NoValue } from '../../components/values';
import { useLang } from '../../i18n/i18n';
import { cn } from '@/lib/utils';
import { FieldsTab } from './fields';
import { useInventoryT } from '../inventory/words';
import { SpecMatch } from './parts';
import { Dash, Leaf, Summary, Tree } from './summary';
import { flowSentence, groupFlows } from './privacy-flow';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { PriorityManagement } from './priority';
import { codeFileUrl } from './code-link';
import { RouteAliases } from './route-aliases';

export type DetailTab = 'overview' | 'fields' | 'manage';
// Each tab answers one question. Summary: what is this API and is it a concern now. Fields: what data it carries.
// Priority Evidence: why it has its grade.
export const DETAIL_TABS: { id: DetailTab; label: string }[] = [
  { id: 'overview', label: 'Summary' },
  { id: 'fields', label: 'Fields' },
  { id: 'manage', label: 'Priority Evidence' },
];

const mono = 'font-mono';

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

// Responses the logs recorded for this API, one line per status code: the code in its class colour, a bar of its
// share and the count. Columns of fixed width, so codes, bars and counts line up whatever the numbers.
const CODE_CLASS: Record<string, { name: string; badge: string; bar: string }> = {
  '2': { name: '2xx: the request succeeded', badge: 'bg-ok-bg text-ok', bar: 'bg-ok' },
  '3': { name: '3xx: sent to another address', badge: 'bg-sunk text-muted-foreground', bar: 'bg-faint' },
  '4': { name: '4xx: the request was refused or invalid', badge: 'bg-amber-bg text-amber', bar: 'bg-amber' },
  '5': { name: '5xx: the server failed', badge: 'bg-danger-bg text-danger', bar: 'bg-danger' },
};
const OTHER_CLASS = { name: 'Status code outside the standard classes', badge: 'bg-sunk text-muted-foreground', bar: 'bg-faint' };

function ResponseCodes({ counts }: { counts: Record<string, number> }) {
  const t = useInventoryT();
  const rows = Object.entries(counts).sort(([a], [b]) => a.localeCompare(b));
  const total = rows.reduce((sum, [, n]) => sum + n, 0);
  return (
    <ul className="m-0 flex w-full max-w-[440px] list-none flex-col gap-1.5 p-0" aria-label={t('Response codes')}>
      {rows.map(([code, n]) => {
        const look = CODE_CLASS[code[0] ?? ''] ?? OTHER_CLASS;
        const share = total ? n / total : 0;
        return (
          <li key={code} className="grid grid-cols-[52px_minmax(0,1fr)_128px] items-center gap-3 text-[13px]" data-status={code}>
            <Hint hint={t(look.name)}>
              <span className={cn('rounded-sm py-px text-center font-mono font-semibold', look.badge)}>{code}</span>
            </Hint>
            <span className="h-2 overflow-hidden rounded-full bg-sunk">
              <span className={cn('block h-full rounded-full', look.bar)} style={{ width: `${Math.max(share * 100, 2)}%` }} />
            </span>
            <span className="text-right tabular-nums">
              {t('{n} responses', { n: n.toLocaleString('en-US') })}
              {/* Never 0% or 100% for a share that is neither. */}
              <span className="ml-1.5 inline-block w-10 text-muted-foreground">
                {share > 0 && share < 0.01 ? '<1%' : share < 1 && share > 0.99 ? '>99%' : `${Math.round(share * 100)}%`}
              </span>
            </span>
          </li>
        );
      })}
    </ul>
  );
}

// What only some APIs have (12-06): kept off the summary, under one fold.
function MoreDetails({ api }: { api: ApiDetail }) {
  const t = useInventoryT();
  const { lang } = useLang();
  const code = api.code;
  const date = (at: string) => new Intl.DateTimeFormat(lang === 'ko' ? 'ko-KR' : 'en-US', { year: 'numeric', month: '2-digit', day: '2-digit', timeZone: 'UTC' }).format(new Date(at));
  const has = api.hosts.length > 0 || !!code?.registration_chains?.length || !!code?.privacy_taint || !!code?.next_route || !!code?.deployment_registrations?.length || !!code?.request_versions?.length
    || !!code?.library || !!code?.db_access.length || !!code?.last_change || api.base_urls.length > 0 || api.external_paths.length > 0
    || Object.keys(api.usage.status_counts).length > 0;
  if (!has) return null;
  return (
    <details className="rounded-md border border-line bg-card">
      <summary className="cursor-pointer px-4 py-3 text-[14px] font-semibold">{t('More details')}</summary>
      <div className="border-t border-line"><KeyValueList lined>
        {api.hosts.length > 0 && <KeyValue label={t('Server')} className={mono}>{api.hosts.join(', ')}</KeyValue>}
        {Object.keys(api.usage.status_counts).length > 0 && <KeyValue label={t('Response codes')}>
          <ResponseCodes counts={api.usage.status_counts} />
        </KeyValue>}
        {code?.next_route && <KeyValue label="Next.js">
          {code.next_route.router === 'pages' ? 'Pages Router' : 'App Router'}
        </KeyValue>}
        {code?.next_route?.method_resolved === false && <KeyValue label={t('Method')}>{t('Unknown')}</KeyValue>}
        {!!code?.next_route?.aliases?.length && <KeyValue label={t('Configured route aliases')}>
          <RouteAliases code={code} />
        </KeyValue>}
        {!!code?.deployment_registrations?.length && <KeyValue label={t('Deployment registration')}>
          {code.deployment_registrations.map(r => <div key={r.artifact}>
            {r.environment}, {r.deployment_version}, {r.build_id}
            {r.build_path && <code>, {r.build_path}</code>}
            {r.package && <span>, {r.package}@{r.version} ({r.mode} {r.entry}{r.symbol && `#${r.symbol}`})</span>}
            <div className="text-muted-foreground">{r.observed_at}, sha256:{r.sha256}</div>
          </div>)}
        </KeyValue>}
        {!!code?.registration_chains?.length && <KeyValue label={t('Route registration')}>
          {/* Each step from the app's start to the handler, as a tree; the repository only when there are several. */}
          {code.registration_chains.map(chain => <div key={JSON.stringify(chain)} className="text-[13px]">
            {code.registration_chains!.length > 1 && <div className={mono}>{chain.repo}</div>}
            <Tree>{chain.sites.map((site, i) => <Leaf key={i}>
              <span className="inline-block w-[84px] text-muted-foreground">{t(({ application: 'Application', controller: 'Controller', mount: 'Mount',
                declaration: 'Declaration', handler: 'Handler' } as const)[site.kind])}</span>
              <span className={mono}>{site.file}:{site.line}</span>
              {site.condition && <span className="ml-2 rounded-sm bg-sunk px-1.5 py-px text-[12px]" title={t('Conditional registration')}>{site.condition}</span>}
            </Leaf>)}</Tree>
          </div>)}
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
          {/* Found: each value and where it goes, as a tree. Traced and none: none. Not traced: the dash, why on hover. */}
          {code.privacy_taint.findings.length > 0 ? (
            <ul className="m-0 flex list-none flex-col gap-2 p-0">
              {groupFlows(code.privacy_taint.findings).map(({ key, field, label, places: [first, ...rest] }) => (
                <li key={key} className="text-[13px]">
                  <span>{flowSentence(t, field, label)}</span>
                  {label.guessed && <span className="ml-2 text-muted-foreground">{t('Guessed')}</span>}
                  <Tree><Leaf>{rest.length > 0 ? (
                    <details className="font-mono text-muted-foreground">
                      <summary className="cursor-pointer">{t('{place} and {n} more', { place: first, n: rest.length })}</summary>
                      <ul className="m-0 list-none p-0">{rest.map(place => <li key={place}>{place}</li>)}</ul>
                    </details>
                  ) : <span className="font-mono text-muted-foreground">{first}</span>}</Leaf></Tree>
                </li>
              ))}
            </ul>
          ) : code.privacy_taint.status === 'complete' ? <span>{t('None')}</span>
            : <Dash why={code.privacy_taint.status === 'partial' ? 'Some value paths need further review.'
              : 'Not traced: no supported personal data input, or this framework is not traced yet. This is not a negative result.'} />}
          {code.privacy_taint.findings.length > 0 && code.privacy_taint.status === 'partial' && (
            <div className="mt-1 text-[12.5px] text-muted-foreground">{t('Some value paths need further review.')}</div>
          )}
        </KeyValue>}
        {code && code.db_access.length > 0 && <KeyValue label={t('Database Access')}>
          <DatabaseAccessTable code={code} />
        </KeyValue>}
        {code?.last_change && <KeyValue label={t('Last Editor')}>
          {code.last_change.author_login ? `@${code.last_change.author_login}` : <NoValue why="GitHub author account not identified" />}
          <span className="ml-2 text-[13px] text-muted-foreground">{date(code.last_change.at)}</span>
        </KeyValue>}
        {api.base_urls.length > 0 && <KeyValue label={t('Base URL')} className={mono}>{api.base_urls.map(u => u.url).join(', ')}</KeyValue>}
        {api.external_paths.length > 0 && <KeyValue label={t('External Paths')} className={mono}>{api.external_paths.map(x => x.path).join(', ')}</KeyValue>}
      </KeyValueList></div>
    </details>
  );
}

export function DetailOverview({ api, narrow, runId = null }: { api: ApiDetail; onTab?: (tab: DetailTab) => void; narrow?: boolean; runId?: string | null }) {
  return (
    <div className="grid grid-cols-1 gap-4">
      <Summary api={api} runId={runId} narrow={narrow} />
      {api.mismatch && api.mismatch.length > 0 && <SpecMatch api={api} />}
      <MoreDetails api={api} />
    </div>
  );
}

// Request and response fields, sensitive data in each field's row.
export function DetailFields({ api, narrow }: { api: ApiDetail; narrow?: boolean }) {
  return <FieldsTab api={api} narrow={narrow} />;
}

export function DetailManage({ api, runId = null, narrow }: { api: ApiDetail; runId?: string | null; narrow?: boolean }) {
  return <PriorityManagement priority={api.priority} usage={api.usage} runId={runId} narrow={narrow} />;
}
