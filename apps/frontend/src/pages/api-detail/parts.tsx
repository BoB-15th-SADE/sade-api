// API details: collected characteristics for review, then the evidence for each
// call: exposure, declared auth, sensitive data, real use, spec match, and the API's basic facts.
// Shared by the API details page and the Inventory side panel.
import type { ApiCode, ApiDetail, ApiField, ApiMismatch } from '../../api/types';
import { Icon } from '../../components/Icon';
import { KeyValue, KeyValueList, Section, SectionBody } from '../../components/section';
import { AuthTag, Hint, NoValue, SensitiveEmpty, Tag, Text, Time, USAGE_EMPTY, authHint } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { useInventoryT } from '../inventory/words';
import { ACCESS_SCOPE, ANALYSIS_LOOK, AUTH, CENTERED_TABLE, GATEWAY, LEFT_CELL, BASE_URL_FROM, EXPOSURE_FROM, EXTERNAL_PATH_FROM, SENSITIVE_EMPTY, STATUS, sensitiveLook } from '../inventory/display';
import { analysisState } from '../../api/analysis';
import { AnalysisStatus, LabelTag, LookText, SourceBadges } from '../inventory/look';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { cn } from '@/lib/utils';
import { apiFindings, fieldName, type Finding, type FindingTone } from './findings';

const mono = 'font-mono';
const muted = 'text-muted-foreground';
// A state that stands in for a value (same look as the state texts in values.tsx).
const stateText = 'text-[14px] text-muted-foreground underline decoration-input decoration-dotted underline-offset-[3px]';

const MARK: Record<FindingTone, string> = {
  danger: 'bg-danger',
  caution: 'bg-[#D99A1E]',
  unknown: 'border-[1.5px] border-dashed border-faint bg-transparent',
};

function FindingRow({ f }: { f: Finding }) {
  const t = useInventoryT();
  return (
    <li className="flex gap-3 py-2.5 first:pt-0 last:pb-0" data-finding={f.key}>
      <span className={cn('mt-[5px] size-2.5 flex-none rounded-full', MARK[f.tone])} aria-hidden="true" />
      <span className="flex min-w-0 flex-col gap-0.5">
        <span className={cn('font-semibold', f.tone === 'unknown' && 'font-medium text-muted-foreground')}>{t(f.title, f.vars)}</span>
        {f.tone !== 'unknown' && <span className="text-[13.5px] text-muted-foreground">{t(f.detail, f.vars)}</span>}
      </span>
    </li>
  );
}

// Collected review signals, followed by what could not be checked; neither establishes safety.
export function Findings({ api, className }: { api: ApiDetail; className?: string }) {
  const t = useInventoryT();
  const all = apiFindings(api);
  const signals = all.filter(f => f.tone !== 'unknown');
  const unknown = all.filter(f => f.tone === 'unknown');
  return (
    <Section title={t('Points to Check')} className={className}>
      <SectionBody className="gap-3">
        {signals.length ? (
          <ul className="m-0 flex list-none flex-col divide-y divide-line p-0" aria-label={t('Points to Check')}>
            {signals.map(f => (
              <FindingRow key={f.key} f={f} />
            ))}
          </ul>
        ) : (
          <p className="m-0 flex items-start gap-2.5" data-finding="none">
            <Icon name="info" className="mt-0.5 size-4 flex-none text-muted-foreground" />
            <span className="font-semibold">{t('Nothing to check was found')}</span>
          </p>
        )}
        {unknown.length > 0 && (
          <details className="border-t border-line pt-3">
            <summary className="cursor-pointer text-[13.5px] text-muted-foreground">{t('Could not check {n}', { n: unknown.length })}</summary>
            <ul className="m-0 mt-2 flex list-none flex-col p-0" aria-label={t('Not Checked')}>
              {unknown.map(f => (
                <FindingRow key={f.key} f={f} />
              ))}
            </ul>
          </details>
        )}
      </SectionBody>
    </Section>
  );
}

// Exposure as a table: item, value, evidence (where the value was found). Several values make several rows (11-11).
export function Exposure({ api }: { api: ApiDetail }) {
  const t = useInventoryT();
  const scopeFrom = [
    ...api.exposure_from.map(e => t(EXPOSURE_FROM[e])),
    ...(api.exposure === 'partner' ? [t('Called only from partner addresses')] : []),
  ].join(', ');
  const gateway = api.gateway_bypass === null ? null : GATEWAY[api.gateway_bypass ? 'bypass' : 'via'];
  const item = (label: string, span = 1) => (
    <TableCell rowSpan={span} className="w-[120px] border-r border-line text-center text-[14px] text-muted-foreground">
      {t(label)}
    </TableCell>
  );
  const evidence = 'text-[13.5px] text-muted-foreground';
  return (
    <Section title={t('Exposure')}>
      <Table aria-label={t('Exposure')} className="[&_th]:text-center">
        <TableHeader>
          <TableRow>
            <TableHead>{t('Item')}</TableHead>
            <TableHead>{t('Value')}</TableHead>
            <TableHead>{t('Evidence')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow data-exposure="scope">
            {item('Access Scope')}
            <TableCell>
              <LookText look={ACCESS_SCOPE[api.external]} />
            </TableCell>
            <TableCell className={evidence}>{scopeFrom || <NoValue why="No evidence recorded" />}</TableCell>
          </TableRow>
          <TableRow data-exposure="gateway">
            {item('Gateway')}
            <TableCell>{gateway ? <LookText look={gateway} /> : <NoValue why="Not recorded" />}</TableCell>
            <TableCell className={evidence}>
              <NoValue why="No evidence recorded" />
            </TableCell>
          </TableRow>
          {api.external_paths.length ? (
            api.external_paths.map((x, i) => (
              <TableRow key={x.path} data-exposure="path">
                {i === 0 && item('External Paths', api.external_paths.length)}
                <TableCell className={cn(mono, i > 0 && 'first:pl-3')}>{x.path}</TableCell>
                <TableCell className={evidence}>{t(EXTERNAL_PATH_FROM[x.from])}</TableCell>
              </TableRow>
            ))
          ) : (
            <TableRow data-exposure="path">
              {item('External Paths')}
              <TableCell>
                <NoValue why="Callers use the service path as is." />
              </TableCell>
              <TableCell className={evidence}>
                <NoValue why="No evidence recorded" />
              </TableCell>
            </TableRow>
          )}
          {api.base_urls.length ? (
            api.base_urls.map((u, i) => (
              <TableRow key={u.url} data-exposure="base-url">
                {i === 0 && item('Base URL', api.base_urls.length)}
                <TableCell className={cn(mono, i > 0 && 'first:pl-3')}>{u.url}</TableCell>
                <TableCell className={evidence}>
                  {t(BASE_URL_FROM[u.from])}
                  {u.calls !== null && `, ${t(u.calls === 1 ? '1 call' : '{n} calls', { n: u.calls.toLocaleString('en-US') })}`}
                </TableCell>
              </TableRow>
            ))
          ) : (
            <TableRow data-exposure="base-url">
              {item('Base URL')}
              <TableCell>
                <NoValue why="No address for this API in settings, logs, gateway routes or specs." />
              </TableCell>
              <TableCell className={evidence}>
                <NoValue why="No evidence recorded" />
              </TableCell>
            </TableRow>
          )}
        </TableBody>
      </Table>
    </Section>
  );
}

export function DeclaredAuth({ api }: { api: ApiDetail }) {
  const t = useInventoryT();
  const { auth } = api.access;
  return (
    <Section title={<Hint hint={t('Auth shows what code and specs declare. Whether requests are really blocked is not checked.')}><span>{t('Declared Auth')}</span></Hint>}>
      <KeyValueList lined>
        <KeyValue label={t('Summary')} strongLabel>
          <LookText look={AUTH[api.access.auth_summary]} />
        </KeyValue>
        {(['spec', 'code', 'log'] as const).map(s => (
          <KeyValue key={s} strongLabel label={<AuthTag source={s} value={auth[s]} sources={api.sources} long />} className={muted}>
            {t(authHint(s, auth[s], api.sources))}
          </KeyValue>
        ))}
      </KeyValueList>
    </Section>
  );
}

const DIRECTION_LABEL: Record<ApiField['direction'], string> = { request: 'Request', response: 'Response' };

// Where a field sits: "Response body", "Request query". Mismatch rows carry the part as plain text.
// Where a field sits: "Request Body", "Response Headers"... (the part in words, not the raw value).
const PART_WORD: Record<string, string> = { path: 'Path', query: 'Query', header: 'Header', cookie: 'Cookie', body: 'Body' };
export function fieldPlace(f: { direction: ApiField['direction']; part: string }, t: ReturnType<typeof useT>) {
  return `${t(DIRECTION_LABEL[f.direction])} ${t(PART_WORD[f.part] ?? f.part)}`;
}

// Sensitive labels as the red badges Inventory uses; none says why.
export function SensitiveValue({ api }: { api: Pick<ApiDetail, 'sensitive_labels' | 'sensitive_state'> }) {
  return api.sensitive_labels.length ? (
    <span className="inline-flex flex-wrap gap-1">
      {api.sensitive_labels.map(l => (
        <LabelTag key={l}>{l}</LabelTag>
      ))}
    </span>
  ) : (
    <SensitiveEmpty state={api.sensitive_state} />
  );
}

export function SensitiveSummary({ api, onEvidence }: { api: ApiDetail; onEvidence?: () => void }) {
  const t = useInventoryT();
  const fields = api.fields.filter(f => f.sensitive.labels.length);
  // Labels with their classification status; none says whether classification finished.
  const sensitivity = sensitiveLook(api);
  return (
    <Section title={t('Sensitive Data')}>
      {/* A table like the other sections (11-12): the labels, then how far the classification got. Empty labels
          read "none found" only when it finished; otherwise the dash, the reason on hover. */}
      <KeyValueList lined>
        <KeyValue label={t('Sensitive Data')}>
          {'labels' in sensitivity ? (
            <SensitiveValue api={api} />
          ) : analysisState(api) === 'completed' ? (
            <SensitiveEmpty state="analyzed" />
          ) : (
            <NoValue why={ANALYSIS_LOOK[analysisState(api)].hint ?? SENSITIVE_EMPTY[api.sensitive_state].hint!} />
          )}
        </KeyValue>
        <KeyValue label={t('Sensitive Data Analysis')}>
          <AnalysisStatus api={api} />
        </KeyValue>
      </KeyValueList>
      {fields.length > 0 && (
        <Table aria-label={t('Sensitive Fields')} className="border-t border-line [&_th]:text-center">
          <TableHeader>
            <TableRow>
              <TableHead>{t('Location')}</TableHead>
              <TableHead>{t('Field')}</TableHead>
              <TableHead>{t('Sensitive Data')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {fields.map(f => (
              <TableRow key={`${f.direction}:${f.part}:${fieldName(f)}:${f.status_code}`}>
                <TableCell className="text-center text-[14px] whitespace-nowrap text-muted-foreground">{fieldPlace(f, t)}</TableCell>
                <TableCell className={mono}>{fieldName(f)}</TableCell>
                <TableCell>
                  <span className="inline-flex flex-wrap gap-1">
                    {f.sensitive.labels.map(l => (
                      <LabelTag key={l}>{l}</LabelTag>
                    ))}
                  </span>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {onEvidence && api.sensitive_labels.length > 0 && (
        <SectionBody className="border-t border-line">
          <button type="button" className="self-start text-[13.5px] text-primary-text hover:underline" onClick={onEvidence}>
            {t('See how each field was detected')}
          </button>
        </SectionBody>
      )}
    </Section>
  );
}

export function Usage({ api }: { api: ApiDetail }) {
  const t = useInventoryT();
  const { reason } = api.usage;
  return (
    <Section title={t('Calls')}>
      {/* One table whatever the reason (11-12): no call reads 0 as in the list, the reason on hover. */}
      <KeyValueList lined>
        <KeyValue label={t('Calls')} className="tabular-nums">
          {reason === 'ok' ? (
            api.usage.calls.toLocaleString('en-US')
          ) : (
            <Hint hint={t(USAGE_EMPTY[reason].hint)}>
              <span data-usage={reason}>{reason === 'gateway_scope_incomplete' ? '—' : api.usage.calls.toLocaleString('en-US')}</span>
            </Hint>
          )}
        </KeyValue>
        <KeyValue label={t('First Seen')}>
          <Time value={api.usage.first_seen} why="Not recorded" />
        </KeyValue>
        <KeyValue label={t('Last Seen')}>
          <Time value={api.usage.last_seen} why="Not recorded" />
        </KeyValue>
        <KeyValue label={t('Status Codes')} className="flex flex-wrap gap-1">
          {Object.keys(api.usage.status_counts).length ? (
            Object.entries(api.usage.status_counts)
              .sort(([a], [b]) => a.localeCompare(b))
              .map(([code, n]) => (
                <Tag key={code} tone={code.startsWith('2') ? 'ok' : code.startsWith('5') ? 'danger' : 'amber'}>
                  <span className={mono}>{code}</span> {n.toLocaleString('en-US')}
                </Tag>
              ))
          ) : (
            <NoValue why="No status codes recorded" />
          )}
        </KeyValue>
      </KeyValueList>
      <History api={api} />
    </Section>
  );
}

// Kept across mapping runs and after the logs pass the retention (#87), unlike the counts above, which cover the
// stored logs only. A time nobody knows is a dash with its reason, never 0 or an empty date.
const NO_CALL_WHY: Record<Exclude<ApiDetail['history']['last_call'], 'called'>, string> = {
  not_called: 'No call seen in logs',
  unknown: 'Unknown: no logs for this service',
};
// The logs exist, but several same-name repositories declare this API (usage.reason undetermined).
const UNDETERMINED_CALL_WHY = 'Unknown: several repositories declare this API under the logged service name';

function History({ api }: { api: ApiDetail }) {
  const t = useInventoryT();
  const h = api.history;
  return (
    <div className="border-t border-line" role="group" aria-label={t('API History')}>
      <KeyValueList lined>
      <KeyValue label={t('First found by SADE')}>
        <Time value={h.first_found_at} why="Found before the history was kept" />
      </KeyValue>
      <KeyValue label={t('Last Call')}>
        {h.last_call === 'called' ? (
          <Time value={h.last_called_at} why="Not recorded" />
        ) : (
          // The reason on hover, like every other dash (11-12).
          <span data-last-call={h.last_call}>
            <NoValue why={h.last_call === 'unknown' && api.usage.reason === 'undetermined' ? UNDETERMINED_CALL_WHY : NO_CALL_WHY[h.last_call]} />
          </span>
        )}
      </KeyValue>
      </KeyValueList>
    </div>
  );
}

export const MISMATCH_LABEL: Record<ApiMismatch['kind'], string> = {
  not_in_spec: 'Undocumented',
  not_in_code: 'Not in Code',
  not_in_log: 'Not in Log',
  type_differs: 'Type Differs',
};

// Two rows may share a name and differ only by status code or format (JSON and XML), so all of them make the key.
export const mismatchKey = (m: ApiMismatch) => [m.direction, m.part, m.field_path.join('.'), m.status_code ?? '', m.mime_type ?? '', m.kind].join('|');

export function SpecMatch({ api, className }: { api: ApiDetail; className?: string }) {
  const t = useInventoryT();
  return (
    <Section title={t('Spec Match')} className={className}>
      <KeyValueList lined>
        <KeyValue label={t('Spec Status')}>
          <LookText look={STATUS[api.status]} />
        </KeyValue>
      </KeyValueList>
      {api.mismatch?.length ? (
        <Table className={cn(CENTERED_TABLE, 'border-t border-line')}>
          <TableHeader>
            <TableRow>
              <TableHead>{t('Field')}</TableHead>
              <TableHead>{t('Location')}</TableHead>
              <TableHead>{t('Status Code')}</TableHead>
              <TableHead>{t('Format')}</TableHead>
              <TableHead>{t('Difference')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {api.mismatch.map(m => (
              <TableRow key={mismatchKey(m)}>
                <TableCell className={cn(mono, LEFT_CELL)}>{fieldName(m)}</TableCell>
                <TableCell className="whitespace-nowrap">{fieldPlace(m, t)}</TableCell>
                <TableCell className={mono}>
                  <Text value={m.status_code} why="Not tied to a status code" />
                </TableCell>
                <TableCell className={mono}>
                  <Text value={m.mime_type} why="Not tied to a format" />
                </TableCell>
                <TableCell>
                  <Tag tone="amber">{t(MISMATCH_LABEL[m.kind])}</Tag>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      ) : (
        <SectionBody className={cn('border-t border-line', muted)}>
          {t(api.mismatch ? 'Code and spec agree on every field.' : 'Fields were not compared for this API.')}
        </SectionBody>
      )}
    </Section>
  );
}

export function BasicInfo({ api, className }: { api: ApiDetail; className?: string }) {
  const t = useInventoryT();
  return (
    <Section title={t('Basic Info')} className={className}>
      <KeyValueList lined>
        <KeyValue label={t('Service')} className={mono}>
          {api.service}
        </KeyValue>
        <KeyValue label={t('Server')} className={mono}>
          {api.hosts.length ? api.hosts.join(', ') : <NoValue why="No server recorded in logs" />}
        </KeyValue>
        <KeyValue label={t('Source')}>
          <SourceBadges sources={api.sources} />
        </KeyValue>
        <KeyValue label={t('API Key')} className={mono}>
          {api.api_key}
        </KeyValue>
      </KeyValueList>
    </Section>
  );
}

// The access rules the code scan found on the handler, with where each sits.
export function AccessRules({ access }: { access: ApiCode['access'] }) {
  const t = useInventoryT();
  if (access === null) return <NoValue why="The code scan could not tell." />;
  if (!access.length) return <span className={stateText}>{t('No access declaration extracted; global requirements may be unknown.')}</span>;
  return (
    <ul className="m-0 flex list-none flex-col gap-1 p-0">
      {access.map((a, i) => (
        <li key={i} className={mono}>
          @{a.name}
          {a.arguments === null ? (
            <>
              (<NoValue why="The code scan could not read the arguments." />)
            </>
          ) : a.arguments.length ? (
            `(${a.arguments.join(', ')})`
          ) : (
            ''
          )}
          {a.source.file && <span className={muted}> {`${a.source.file}${a.source.line != null ? `:${a.source.line}` : ''}`}</span>}
        </li>
      ))}
    </ul>
  );
}
