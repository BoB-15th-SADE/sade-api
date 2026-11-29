// The Fields and Sensitive Data tabs of API details.
// Fields: request and response apart, each grouped by where the field sits (path, query, header,
// cookie, body), responses also by status code, so a reviewer sees what goes in and what comes out.
// Sensitive Data: each sensitive field with how it was detected (name or value match, which source).
import type { ApiDetail, ApiField } from '../../api/types';
import { Section, SectionBody } from '../../components/section';
import { Empty } from '../../components/states';
import { NoValue, SensitiveEmpty, Text } from '../../components/values';
import { cn } from '@/lib/utils';
import { SourceBadges } from '../inventory/look';
import { useInventoryT } from '../inventory/words';
import { CENTERED_TABLE, LEFT_CELL, SENSITIVE_EMPTY } from '../inventory/display';
import { LabelTag } from '../inventory/look';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { fieldName } from './findings';
import { analysisState } from '../../api/analysis';
import { evidenceLocation } from './evidence';

const mono = 'font-mono';
const PART_ORDER: ApiField['part'][] = ['path', 'query', 'header', 'cookie', 'body'];
const PART_LABEL: Record<ApiField['part'], string> = {
  path: 'Path Parameters',
  query: 'Query Parameters',
  header: 'Headers',
  cookie: 'Cookies',
  body: 'Body',
};

interface Group {
  key: string;
  part: ApiField['part'];
  status: string | null;
  mime: string | null;
  fields: ApiField[];
}

// Fields of one direction, grouped by status code (responses), then part, then content type.
export function fieldGroups(fields: readonly ApiField[]): Group[] {
  const groups = new Map<string, Group>();
  for (const f of fields) {
    const key = [f.status_code ?? '', f.part, f.mime_type ?? ''].join('|');
    const g = groups.get(key) ?? { key, part: f.part, status: f.status_code, mime: f.mime_type, fields: [] };
    g.fields.push(f);
    groups.set(key, g);
  }
  return [...groups.values()]
    .sort((a, b) => (a.status ?? '').localeCompare(b.status ?? '') || PART_ORDER.indexOf(a.part) - PART_ORDER.indexOf(b.part) || (a.mime ?? '').localeCompare(b.mime ?? ''))
    .map(g => ({ ...g, fields: [...g.fields].sort((a, b) => fieldName(a).localeCompare(fieldName(b))) }));
}

// One table per request, and per response status code (11-11): the part is a column, the status code goes in
// the title and the content type beside it, since neither is always there. A 형식 column only when one table
// mixes content types.
function FieldTable({ direction, status, fields, state }: { direction: 'request' | 'response'; status: string | null; fields: ApiField[]; state: ApiDetail['sensitive_state'] }) {
  const t = useInventoryT();
  const name = t(direction === 'request' ? 'Request' : 'Response');
  const mimes = [...new Set(fields.map(f => f.mime_type).filter((m): m is string => !!m))];
  const rows = fieldGroups(fields).flatMap(g => g.fields);
  return (
    <Section
      title={
        <span className="flex items-baseline gap-2">
          {name}
          {status && <span className="font-mono text-[15px]">{status}</span>}
        </span>
      }
      aside={mimes.length === 1 ? <span className="font-mono text-[13.5px] text-muted-foreground">{mimes[0]}</span> : undefined}
    >
      <Table aria-label={status ? `${name} ${status}` : name} className={CENTERED_TABLE}>
        <TableHeader>
          <TableRow>
            <TableHead>{t('Location')}</TableHead>
            <TableHead>{t('Field')}</TableHead>
            <TableHead>{t('Type')}</TableHead>
            {mimes.length > 1 && <TableHead>{t('Format')}</TableHead>}
            <TableHead>{t('Found In')}</TableHead>
            <TableHead>{t('Sensitive Data')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map(f => (
            <TableRow key={`${f.part}|${f.mime_type ?? ''}|${fieldName(f)}`} data-part={f.part}>
              <TableCell className="text-[14px] whitespace-nowrap text-muted-foreground">{t(PART_LABEL[f.part])}</TableCell>
              <TableCell className={cn(mono, LEFT_CELL)}>
                {fieldName(f)}
                {f.in.log && !f.in.code && !f.in.spec && (
                  <span className="ml-2 rounded bg-muted px-1.5 py-0.5 font-sans text-xs text-muted-foreground">{t('Only in logs')}</span>
                )}
              </TableCell>
              <TableCell className={mono}>{f.type === 'unknown' ? <NoValue why="Type could not be resolved" /> : f.type}</TableCell>
              {mimes.length > 1 && (
                <TableCell className="font-mono text-[13.5px]">
                  <Text value={f.mime_type} why="Not tied to a format" />
                </TableCell>
              )}
              <TableCell className={LEFT_CELL}>
                <SourceBadges sources={f.in} />
              </TableCell>
              <TableCell>
                {f.sensitive.labels.length ? (
                  <span className="inline-flex flex-wrap gap-1">
                    {f.sensitive.labels.map(l => (
                      <LabelTag key={l}>{l}</LabelTag>
                    ))}
                  </span>
                ) : (
                  <SensitiveEmpty state={state} />
                )}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </Section>
  );
}

function DirectionTables({ direction, fields, state }: { direction: 'request' | 'response'; fields: ApiField[]; state: ApiDetail['sensitive_state'] }) {
  const t = useInventoryT();
  if (!fields.length) {
    return (
      <Section title={t(direction === 'request' ? 'Request' : 'Response')}>
        <SectionBody className="text-muted-foreground">{t(direction === 'request' ? 'No request fields.' : 'No response fields.')}</SectionBody>
      </Section>
    );
  }
  const statuses = [...new Set(fields.map(f => f.status_code))].sort((a, b) => (a ?? '').localeCompare(b ?? ''));
  return statuses.map(status => (
    <FieldTable key={status ?? ''} direction={direction} status={status} fields={fields.filter(f => f.status_code === status)} state={state} />
  ));
}

function ResponseEvidence({ entries }: { entries: NonNullable<ApiDetail['response_evidence']> }) {
  const t = useInventoryT();
  const labels = { declared: 'Declared response', conditional: 'Conditional response', handler: 'Response found in handler' };
  return <Section title={t('Response evidence')}>
    <SectionBody>
      <ul className="m-0 grid list-none gap-2 p-0">
        {entries.map((entry, index) => {
          const statusCodes = [...new Set(entry.responses.flatMap(response => response.status_code == null ? [] : [response.status_code]))];
          const formats = new Map<string | null, Set<string>>();
          for (const response of entry.responses) {
            const content: unknown = response.body?.content;
            if (!Array.isArray(content)) continue;
            for (const item of content) {
              if (typeof item?.media_type !== 'string' || !item.media_type) continue;
              const types = formats.get(response.status_code) ?? new Set<string>();
              types.add(item.media_type);
              formats.set(response.status_code, types);
            }
          }
          const source = evidenceLocation(entry.source);
          return <li key={index} className="border-b border-line pb-2 last:border-0 last:pb-0">
            <span className="font-medium">{t(labels[entry.basis])}</span>
            {statusCodes.length > 0 && <code className="ml-2">{statusCodes.join(', ')}</code>}
            {source && <code className="ml-2 text-[13px] text-muted-foreground">{source}</code>}
            {[...formats].map(([status, types]) => (
              <div key={status ?? ''} className="text-[13px] text-muted-foreground">
                <span>{t('Format')}{status && statusCodes.length > 1 ? ` (${status})` : ''}</span>{' '}
                <code>{[...types].join(', ')}</code>
              </div>
            ))}
            {!!entry.conditions?.length && <div className="text-[13px] text-muted-foreground">{t('Conditions')}: <code>{entry.conditions.join(', ')}</code></div>}
          </li>;
        })}
      </ul>
    </SectionBody>
  </Section>;
}

export function FieldsTab({ api }: { api: ApiDetail }) {
  // An empty field is "none found" only when classification finished.
  const fieldState = analysisState(api) === 'completed' ? api.sensitive_state : 'not_analyzed';
  const evidence = api.response_evidence;
  if (!api.fields.length && !evidence?.length) {
    return api.sources.code || api.sources.spec ? (
      <Empty title="No Fields" text="Code and spec declare no parameters or body fields for this API." />
    ) : (
      <Empty title="No Field List Yet" text="No query parameter names were found in logs for this API." />
    );
  }
  return (
    <div className="flex flex-col gap-4">
      <DirectionTables direction="request" fields={api.fields.filter(f => f.direction === 'request')} state={fieldState} />
      <DirectionTables direction="response" fields={api.fields.filter(f => f.direction === 'response')} state={fieldState} />
      {!!evidence?.length && <ResponseEvidence entries={evidence} />}
    </div>
  );
}

// Where a field sits, for the evidence table: "Response 200 body", "Request header".
function Place({ f }: { f: ApiField }) {
  const t = useInventoryT();
  return (
    <span className="whitespace-nowrap">
      {[t(f.direction === 'request' ? 'Request' : 'Response'), f.status_code, t(PART_LABEL[f.part])].filter(Boolean).join(' ')}
    </span>
  );
}

export function sensitiveFields(api: Pick<ApiDetail, 'fields'>) {
  return api.fields.filter(f => f.sensitive.labels.length);
}

// Labels the API has that no field has: logs record labels per API, not per field.
export function logOnlyLabels(api: Pick<ApiDetail, 'fields' | 'sensitive_labels'>) {
  const onFields = new Set(api.fields.flatMap(f => f.sensitive.labels));
  return api.sensitive_labels.filter(l => !onFields.has(l));
}

export function SensitiveTab({ api }: { api: ApiDetail }) {
  const t = useInventoryT();
  const fields = sensitiveFields(api);
  const fromLogs = logOnlyLabels(api);
  if (!fields.length && !fromLogs.length) {
    const empty = SENSITIVE_EMPTY[api.sensitive_state];
    return api.sensitive_state === 'analyzed' ? (
      <Empty title="No Sensitive Fields" text={empty.hint} />
    ) : (
      <Empty title="Not Analyzed" text={empty.hint} />
    );
  }
  return (
    <div className="flex flex-col gap-4">
      {fields.length > 0 && (
        <Section title={t('Sensitive Fields')}>
          <Table aria-label={t('Sensitive Fields')} className={CENTERED_TABLE}>
            <TableHeader>
              <TableRow>
                <TableHead>{t('Location')}</TableHead>
                <TableHead>{t('Field')}</TableHead>
                <TableHead>{t('Source')}</TableHead>
                <TableHead>{t('Sensitive Data')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {fields.map(f => (
                <TableRow key={`${f.direction}|${f.status_code ?? ''}|${f.part}|${f.mime_type ?? ''}|${fieldName(f)}`} data-sensitive-field={fieldName(f)}>
                  <TableCell>
                    <Place f={f} />
                  </TableCell>
                  <TableCell className={cn(mono, LEFT_CELL)}>{fieldName(f)}</TableCell>
                  <TableCell className={LEFT_CELL}>
                    <SourceBadges sources={f.sensitive_from} />
                  </TableCell>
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
        </Section>
      )}
      {fromLogs.length > 0 && (
        <Section title={t('Found in Logs')}>
          <SectionBody className="gap-2">
            <span className="inline-flex flex-wrap gap-1">
              {fromLogs.map(l => (
                <LabelTag key={l}>{l}</LabelTag>
              ))}
            </span>
            <p className="m-0 text-[13.5px] text-muted-foreground">
              {t('Logs record these labels for the whole API, not for a field, so which field carried them is not known.')}
            </p>
          </SectionBody>
        </Section>
      )}
    </div>
  );
}
