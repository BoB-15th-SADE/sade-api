// The Fields tab of API details (12-07). Request first, then one table per response status code, every table
// with the same columns at the same widths, whatever the values. Sensitive data sits in its field's row, with
// the Inventory category icons; where it was found shows on hover. A missing value is the dash, why on hover.
import type { ApiDetail, ApiField } from '../../api/types';
import { Section, SectionBody } from '../../components/section';
import { Hint } from '../../components/values';
import { cn } from '@/lib/utils';
import { SourceBadges } from '../inventory/look';
import { useInventoryT } from '../inventory/words';
import { SENSITIVE_EMPTY, sensitiveLook } from '../inventory/display';
import { groupLabels, useLabelCategories } from '../inventory/state';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { fieldName } from './findings';
import { evidenceLocation } from './evidence';
import { CATEGORY_ROW, Dash, NamedLeaf, Tree } from './summary';

const mono = 'font-mono';
const PART_ORDER: ApiField['part'][] = ['path', 'query', 'header', 'cookie', 'body'];
const PART_WORD: Record<ApiField['part'], string> = { path: 'Path', query: 'Query', header: 'Header', cookie: 'Cookie', body: 'Body' };
const SOURCE_WORD = { code: 'Code', spec: 'Spec', log: 'Log' } as const;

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

// Labels the API has that no field has: logs record labels per API, not per field.
export function logOnlyLabels(api: Pick<ApiDetail, 'fields' | 'sensitive_labels'>) {
  const onFields = new Set(api.fields.flatMap(f => f.sensitive.labels));
  return api.sensitive_labels.filter(l => !onFields.has(l));
}

// The same widths in every table: place, type and sources fixed; field and sensitive data share the rest.
// The narrow Inventory panel keeps three columns and puts type and sources under the field name.
function Columns({ narrow }: { narrow?: boolean }) {
  return (
    <colgroup>
      <col className="w-[84px]" />
      <col />
      {!narrow && <col className="w-[104px]" />}
      {!narrow && <col className="w-[148px]" />}
      <col />
    </colgroup>
  );
}

function Head({ narrow }: { narrow?: boolean }) {
  const t = useInventoryT();
  return (
    <TableHeader>
      <TableRow>
        <TableHead>{t('Location')}</TableHead>
        <TableHead>{t('Field')}</TableHead>
        {!narrow && <TableHead>{t('Type')}</TableHead>}
        {!narrow && <TableHead>{t('Sources')}</TableHead>}
        <TableHead>{t('Sensitive Data')}</TableHead>
      </TableRow>
    </TableHeader>
  );
}

// Labels in their Inventory categories, each category behind its icon; where they were found on hover.
function LabelCell({ f, empty }: { f: ApiField; empty: string }) {
  const t = useInventoryT();
  const groups = groupLabels(f.sensitive.labels, useLabelCategories());
  if (!groups.length) return <Dash why={f.in.code || f.in.spec ? empty : SENSITIVE_EMPTY.value_unavailable.hint} />;
  const from = (['code', 'spec', 'log'] as const).filter(s => f.sensitive_from[s]).map(s => t(SOURCE_WORD[s]));
  const tags = (
    <span className="inline-flex flex-wrap items-center gap-1">
      {groups.map(g => {
        const Glyph = CATEGORY_ROW[g.key].icon;
        return (
          <span key={g.key} className="inline-flex flex-wrap items-center gap-1" data-category={g.key}>
            <span className="grid size-5 place-items-center rounded-sm bg-danger-bg text-danger" aria-label={t(CATEGORY_ROW[g.key].name)}>
              <Glyph aria-hidden="true" className="size-3" strokeWidth={2} />
            </span>
            {g.labels.map(l => <span key={l} className="rounded-sm bg-danger-bg px-1.5 py-px font-mono text-[12px] text-danger">{l}</span>)}
          </span>
        );
      })}
    </span>
  );
  return from.length ? <Hint hint={t('Found in {sources}', { sources: from.join(', ') })}>{tags}</Hint> : tags;
}

function FieldRow({ f, narrow, mixed, empty }: { f: ApiField; narrow?: boolean; mixed: boolean; empty: string }) {
  const t = useInventoryT();
  const sensitive = f.sensitive.labels.length > 0;
  const type = f.type === 'unknown' ? <Dash why="Type could not be resolved" /> : <span className={mono}>{f.type}</span>;
  return (
    <TableRow data-part={f.part} data-sensitive-field={sensitive ? fieldName(f) : undefined}>
      {/* A red mark on the left of every row that carries sensitive data. */}
      <TableCell className={cn('relative whitespace-nowrap text-[13.5px] text-muted-foreground', sensitive && 'before:absolute before:inset-y-0 before:left-0 before:w-[3px] before:bg-danger')}>
        {t(PART_WORD[f.part])}
      </TableCell>
      <TableCell className="min-w-0">
        <span className="flex min-w-0 items-center gap-2">
          <span className={cn('truncate', mono)} title={fieldName(f)}>{fieldName(f)}</span>
          {f.in.log && !f.in.code && !f.in.spec && (
            <span className="shrink-0 rounded bg-muted px-1.5 py-0.5 text-xs text-muted-foreground">{t('Only in logs')}</span>
          )}
        </span>
        {mixed && f.mime_type && <span className="block truncate font-mono text-[12px] text-muted-foreground">{f.mime_type}</span>}
        {narrow && <span className="mt-1 flex items-center gap-2 text-[12px] text-muted-foreground">{type}<SourceBadges sources={f.in} /></span>}
      </TableCell>
      {!narrow && <TableCell className="truncate">{type}</TableCell>}
      {!narrow && <TableCell><SourceBadges sources={f.in} /></TableCell>}
      <TableCell><LabelCell f={f} empty={empty} /></TableCell>
    </TableRow>
  );
}

// One table: the status code goes in the title, the content type beside it, or under each field when mixed.
function FieldTable({ direction, status, fields, narrow, empty, none }: {
  direction: 'request' | 'response'; status: string | null; fields: ApiField[]; narrow?: boolean; empty: string; none: string;
}) {
  const t = useInventoryT();
  const name = t(direction === 'request' ? 'Request' : 'Response');
  const mimes = [...new Set(fields.map(f => f.mime_type).filter((m): m is string => !!m))];
  const rows = fieldGroups(fields).flatMap(g => g.fields);
  return (
    <Section
      title={<span className="flex items-baseline gap-2">{name}{status && <span className="font-mono text-[15px]">{status}</span>}</span>}
      aside={mimes.length === 1 ? <span className="font-mono text-[13.5px] text-muted-foreground">{mimes[0]}</span> : undefined}
    >
      <Table aria-label={status ? `${name} ${status}` : name} className="table-fixed">
        <Columns narrow={narrow} />
        <Head narrow={narrow} />
        <TableBody>
          {rows.length ? rows.map(f => (
            <FieldRow key={`${f.part}|${f.mime_type ?? ''}|${fieldName(f)}`} f={f} narrow={narrow} mixed={mimes.length > 1} empty={empty} />
          )) : (
            // No field: the same columns, one row of dashes, why on hover.
            <TableRow data-empty="">
              <TableCell />
              <TableCell><Dash why={none} /></TableCell>
              {!narrow && <TableCell />}
              {!narrow && <TableCell />}
              <TableCell />
            </TableRow>
          )}
        </TableBody>
      </Table>
    </Section>
  );
}

const EVIDENCE_LABEL = { declared: 'Declared response', conditional: 'Conditional response', handler: 'Response found in handler' } as const;

// Responses found in code without fields: what kind, its status codes, then place, format and conditions as a tree.
function ResponseEvidence({ entries }: { entries: NonNullable<ApiDetail['response_evidence']> }) {
  const t = useInventoryT();
  return (
    <Section title={t('Response evidence')}>
      <SectionBody>
        <ul className="m-0 flex list-none flex-col gap-3 p-0 text-[13px]">
          {entries.map((entry, index) => {
            const statusCodes = [...new Set(entry.responses.flatMap(r => (r.status_code == null ? [] : [r.status_code])))];
            const formats = new Map<string | null, Set<string>>();
            for (const response of entry.responses) {
              const content: unknown = response.body?.content;
              if (!Array.isArray(content)) continue;
              for (const item of content) {
                if (typeof item?.media_type !== 'string' || !item.media_type) continue;
                formats.set(response.status_code, (formats.get(response.status_code) ?? new Set<string>()).add(item.media_type));
              }
            }
            const format = [...formats].map(([status, types]) => `${status && statusCodes.length > 1 ? `${status} ` : ''}${[...types].join(', ')}`).join(' / ');
            const source = evidenceLocation(entry.source);
            return (
              <li key={index} className="border-b border-line pb-3 last:border-0 last:pb-0">
                <span className="flex items-baseline gap-2">
                  <span className="font-medium">{t(EVIDENCE_LABEL[entry.basis])}</span>
                  {statusCodes.length > 0 && <span className={mono}>{statusCodes.join(', ')}</span>}
                </span>
                {(source || format || !!entry.conditions?.length) && (
                  <Tree>
                    {source && <NamedLeaf name="Code place">{source}</NamedLeaf>}
                    {format && <NamedLeaf name="Format">{format}</NamedLeaf>}
                    {!!entry.conditions?.length && <NamedLeaf name="Conditions">{entry.conditions.join(', ')}</NamedLeaf>}
                  </Tree>
                )}
              </li>
            );
          })}
        </ul>
      </SectionBody>
    </Section>
  );
}

// Labels logs saw for the whole API but for no field.
function LogOnly({ labels }: { labels: string[] }) {
  const t = useInventoryT();
  return (
    <Section title={t('Sensitive data only in logs')}>
      <SectionBody>
        <Hint hint={t('Logs record these labels for the whole API, not for a field, so which field carried them is not known.')}>
          <span className="inline-flex flex-wrap gap-1">
            {labels.map(l => <span key={l} className="rounded-sm bg-danger-bg px-1.5 py-px font-mono text-[12px] text-danger">{l}</span>)}
          </span>
        </Hint>
      </SectionBody>
    </Section>
  );
}

export function FieldsTab({ api, narrow }: { api: ApiDetail; narrow?: boolean }) {
  // Why a field has no label: the same reason the Summary gives when the API has none.
  const look = sensitiveLook({ ...api, sensitive_labels: [] });
  const empty = 'empty' in look ? look.empty.hint ?? look.empty.text : SENSITIVE_EMPTY.analyzed.hint!;
  const declared = api.sources.code || api.sources.spec;
  const request = api.fields.filter(f => f.direction === 'request');
  const response = api.fields.filter(f => f.direction === 'response');
  const statuses = [...new Set(response.map(f => f.status_code))].sort((a, b) => (a ?? '').localeCompare(b ?? ''));
  const fromLogs = logOnlyLabels(api);
  const evidence = api.response_evidence;
  return (
    <div className="flex flex-col gap-4">
      <FieldTable direction="request" status={null} fields={request} narrow={narrow} empty={empty}
        none={declared ? 'The code and spec declare no request fields.' : 'Logs recorded no query names for this API.'} />
      {(statuses.length ? statuses : [null]).map(status => (
        <FieldTable key={status ?? ''} direction="response" status={status} fields={response.filter(f => f.status_code === status)} narrow={narrow} empty={empty}
          none={declared ? 'The code and spec declare no response fields.' : 'Logs do not record response fields.'} />
      ))}
      {fromLogs.length > 0 && <LogOnly labels={fromLogs} />}
      {!!evidence?.length && <ResponseEvidence entries={evidence} />}
    </div>
  );
}
