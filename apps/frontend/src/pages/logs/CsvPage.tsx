import { FileSpreadsheet } from 'lucide-react';
import { matchesExtension, UploadZone } from '../../components/upload-zone';
// Upload log files: Choose files → Pick columns → Done (stored rows, then the analysis).
// Several files can be uploaded together (a company may export gateway, service and outbound-call logs apart).
// Files with the same columns share one mapping; each mapping is saved for its header shape.
// Log line files (JSON lines such as Caddy's access log, nginx or Apache access logs) take the same steps with keys
// instead of columns (LinesMap): one mapping for all of them, the service name typed on the screen.
import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { Icon } from '../../components/Icon';
import { Section } from '../../components/section';
import { ErrorState, Loading } from '../../components/states';
import { useT, type T } from '../../i18n/i18n';
import { PageHead } from '../../layout/Shell';
import { applyAnalysis, logsApi, sleep, type CsvSent, type LinesSent, type Preview } from '../../logs/api';
import {
  CSV_HEAD_BYTES,
  CSV_MAX_BYTES,
  CSV_MAX_FILES,
  LINE_EXTENSIONS,
  REQUEST_LINE,
  csvResolve,
  decodeHead,
  emptyLabel,
  groupFiles,
  LINES_GATEWAY,
  isLinesFile,
  isRule,
  linesMappingOf,
  missingFields,
  optionalNotFound,
  readCsvHead,
  readLinesHead,
  requestLineColumn,
  rulesOf,
  shareRule,
  shareTargets,
  suggestGroup,
  suggestStream,
  type CsvFile,
  type CsvGroup,
  type LinesFile,
  type LinesRule,
  type LogField,
  type Rule,
  type SavedProfile,
  type StreamMapping,
} from '../../logs/model';
import { LinesMap, isCaddy, linesResolve, linesSamples, type LinesChoice } from './LinesMap';
import {
  Actions,
  ApplyResult,
  Help,
  MapTables,
  Modal,
  Note,
  Progress,
  Stepper,
  inputClass,
  selectClass,
  type MissingField,
} from './parts';
import { CsvUploads } from './stored';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { DASH } from '../../lib/dash';

const STEPS = ['Choose files', 'Pick columns', 'Done'];
const LINE_STEPS = ['Choose files', 'Pick keys', 'Done'];
type Applied = Awaited<ReturnType<typeof applyAnalysis>>;
interface Sent extends Partial<CsvSent>, Partial<Pick<LinesSent, 'rows_unparsed' | 'rows_not_request'>> {
  name: string;
  error?: string;
}
type AccessChoice = { environment: string; role: '' | 'gateway' | 'app'; sourceIpColumn: string;
  targetService: string; upstreamStatusColumn: string; verifiedForwarded: boolean };
const emptyAccess = (): AccessChoice => ({ environment: '', role: '', sourceIpColumn: '', targetService: '', upstreamStatusColumn: '', verifiedForwarded: false });
const forwardedColumn = (name: string) => /forwarded|header|xff|xrealip/.test(name.toLowerCase().replace(/[^a-z0-9]/g, ''));

function ruleText(t: T, r: Rule | null | undefined): ReactNode {
  if (!r || (r.kind === 'column' && !r.column)) return <span className="text-muted-foreground">{t('Not mapped')}</span>;
  if (r.kind === 'fixed') return t('Fixed value');
  if (r.kind === 'path_prefix') return t('First part of url.path');
  if (r.kind === 'join') return <span className="font-mono">{`${r.column} + ${r.column2}`}</span>;
  if (r.kind === 'request_line')
    return (
      <>
        <span className="font-mono">{r.column}</span> <span className="text-muted-foreground">{t('request line')}</span>
      </>
    );
  return <span className="font-mono">{r.column}</span>;
}

const CSV_EXTENSIONS = '.csv,.tsv,.txt';
const EXTENSIONS = `${CSV_EXTENSIONS},${LINE_EXTENSIONS}`;
const NO_LINES: LinesChoice = { choice: {}, cleared: new Set(), highlight: [], service: null, gateway: false, upstream: '', environment: '' };

export function CsvPage() {
  const t = useT();
  // Polling for stored rows stops when the page goes away: no state updates after unmount.
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  const fieldsQ = useQuery({ queryKey: ['logs', 'fields'], queryFn: logsApi.fields, staleTime: Infinity });
  const mappingQ = useQuery({ queryKey: ['logs', 'mapping'], queryFn: logsApi.mapping });
  const linesQ = useQuery({ queryKey: ['logs', 'lines-mapping'], queryFn: logsApi.linesMapping });
  const [step, setStep] = useState(1);
  const [kind, setKind] = useState<'csv' | 'lines'>('csv');
  const [lineFiles, setLineFiles] = useState<LinesFile[]>([]);
  const [lines, setLines] = useState<LinesChoice>(NO_LINES);
  const [files, setFiles] = useState<CsvFile[]>([]);
  const [accessChoices, setAccessChoices] = useState<AccessChoice[]>([]);
  const [groups, setGroups] = useState<CsvGroup[]>([]);
  const [active, setActive] = useState(0);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [phase, setPhase] = useState(0);
  const [sends, setSends] = useState<Sent[]>([]);
  const [preview, setPreview] = useState<(Preview & { waiting: boolean }) | null>(null);
  const [modal, setModal] = useState<
    null | { kind: 'missing'; missing: MissingField[]; action: 'send' } | { kind: 'check' } | { kind: 'share'; field: string; from: number; targets: number[] }
  >(null);
  const [applied, setApplied] = useState<{ result: Applied; rows: number } | null>(null);

  const back = (
    <Button variant="ghost" size="icon-sm" asChild aria-label={t('Back to Log Sources')}>
      <Link to="/logs"><Icon name="back" /></Link>
    </Button>
  );
  const head = <PageHead title={t('Upload log files')} back={back} />;
  if (fieldsQ.isError || mappingQ.isError || linesQ.isError)
    return (
      <>
        {head}
        <ErrorState error={fieldsQ.error ?? mappingQ.error ?? linesQ.error} what="log fields" flush
          onRetry={() => void (fieldsQ.refetch(), mappingQ.refetch(), linesQ.refetch())} />
      </>
    );
  if (!fieldsQ.data || !mappingQ.data || !linesQ.data)
    return (
      <>
        {head}
        <Section><Loading /></Section>
      </>
    );
  const fields: LogField[] = fieldsQ.data;
  const profiles: SavedProfile[] = mappingQ.data.profiles ?? [];
  const lastMapping = mappingQ.data.mapping ?? {};
  const lineDefaults: StreamMapping = linesQ.data.default_mapping;
  const savedLines = linesQ.data.mapping;
  const g = groups[active];
  const lineValue = (name: string) => linesResolve(lines, linesSamples(lineFiles), name);

  async function pick(list: FileList | null) {
    setError('');
    const chosen = [...(list ?? [])];
    if (!chosen.length) return;
    if (chosen.length > CSV_MAX_FILES) return setError(t('Choose up to {n} files at once.', { n: CSV_MAX_FILES }));
    const read: CsvFile[] = [];
    const readLines: LinesFile[] = [];
    const problems: string[] = [];
    for (const file of chosen) {
      if (!matchesExtension(file.name, EXTENSIONS)) {
        problems.push(t('{name}: allowed extensions are {extensions}.', { name: file.name, extensions: EXTENSIONS.split(',').join(', ') }));
        continue;
      }
      if (file.size > CSV_MAX_BYTES) {
        problems.push(t('{name}: the file is larger than 200 MB.', { name: file.name }));
        continue;
      }
      const { text, encoding } = decodeHead(await file.slice(0, CSV_HEAD_BYTES).arrayBuffer());
      if (isLinesFile(file.name, text)) {
        readLines.push(readLinesHead(file, text));
        continue;
      }
      const head = readCsvHead(file, text, encoding);
      if (typeof head === 'string') problems.push(t('{name}: the first line must be a header with column names.', { name: file.name }));
      else read.push(head);
    }
    if (read.length && readLines.length) return setError(t('Upload CSV files and log line files separately.'));
    if (readLines.length) {
      const samples = linesSamples(readLines);
      if (!samples.length) return setError([...problems, t('No line of these files is JSON or an nginx or Apache access log.')].join(' '));
      const choice = suggestStream(fields, samples, lineDefaults, (savedLines ?? null) as StreamMapping | null, true);
      const rule = (name: string) => (isRule(savedLines?.[name]) ? (savedLines![name] as LinesRule) : undefined);
      const saved = rule('service.name');
      const savedType = rule('service.type');
      const savedUpstream = rule('destination.address');
      const savedGateway = savedLines?.[LINES_GATEWAY];
      const environment = savedGateway && !isRule(savedGateway) ? savedGateway.environment : 'prod';
      // A Caddy log is a gateway's: its name is the gateway, and the service behind it is typed (the saved one first).
      const gateway = savedType ? savedType.kind === 'fixed' && savedType.value === 'gateway' : isCaddy(samples);
      // A key for the service when the lines have one (an app's own JSON log); otherwise a name to type.
      const service = choice['service.name']?.length && !gateway ? null : saved?.kind === 'fixed' ? saved.value : gateway ? 'caddy' : '';
      const upstream = savedUpstream?.kind === 'fixed' ? savedUpstream.value : '';
      setKind('lines');
      setLineFiles(readLines);
      setLines({ choice, cleared: new Set(), highlight: [], service, gateway, upstream, environment });
      setFiles([]);
      setGroups([]);
      setSends([]);
      setPreview(null);
      setNotice(problems.join(' '));
      setStep(2);
      return;
    }
    if (!read.length) return setError(problems.join(' '));
    setKind('csv');
    // Each group is filled in turn, so a later file can reuse what an earlier one was given.
    const filled: CsvGroup[] = [];
    for (const group of groupFiles(read)) filled.push(suggestGroup(group, fields, [...filled.map(x => x.mapping), lastMapping], profiles, true));
    setFiles(read);
    setAccessChoices(read.map(emptyAccess));
    setGroups(filled);
    setActive(0);
    setSends([]);
    setPreview(null);
    setNotice(problems.join(' '));
    setStep(2);
  }

  // A choice made by hand stays in this file. When other files have the same column, the screen asks before copying
  // it there: the same name can mean something else in another log.
  const updateGroup = (fn: (g: CsvGroup) => CsvGroup, shareField?: string) => {
    const next = groups.map((x, i) => (i === active ? fn(x) : x));
    setGroups(next);
    const targets = shareField ? shareTargets(next, active, shareField) : [];
    if (shareField && targets.length) setModal({ kind: 'share', field: shareField, from: active, targets });
  };

  function setRule(field: string, value: string) {
    const rule: Rule | null = !value
      ? null
      : value.startsWith('col:')
        ? { kind: 'column', column: value.slice(4) }
        : value === 'fixed'
          ? { kind: 'fixed', value: '' }
          : value === 'join'
            ? { kind: 'join', column: '', column2: '' }
            : value === 'request_line'
              ? { kind: 'request_line', column: requestLineColumn(g!.columns, g!.sample) ?? '' }
              : { kind: 'path_prefix' };
    updateGroup(
      x => {
        const cleared = new Set(x.cleared);
        if (rule) cleared.delete(field);
        else cleared.add(field);
        return { ...x, mapping: { ...x.mapping, [field]: rule }, cleared, touched: new Set(x.touched).add(field), highlight: x.highlight.filter(h => h !== field) };
      },
      field,
    );
  }
  const patchRule = (field: string, patch: Record<string, string>) =>
    updateGroup(x => ({ ...x, mapping: { ...x.mapping, [field]: { ...x.mapping[field]!, ...patch } as Rule }, touched: new Set(x.touched).add(field) }), 'column' in patch ? field : undefined);

  // Fields with no column found, needed or optional: marked in blue from the start, cleared once a column is picked.
  const fillOf = (x: CsvGroup) => {
    const names = new Set([...x.highlight, ...missingFields(fields, name => csvResolve(x, name)).map(f => f.name)]);
    for (const f of optionalNotFound(fields, x)) names.add(f.name);
    return [...names];
  };

  const missingAll = (): MissingField[] =>
    groups.flatMap((x, i) =>
      missingFields(fields, name => csvResolve(x, name)).map(f => ({ ...f, file: groups.length > 1 ? x.files.join(', ') : '', fileGroup: i })),
    );

  async function save(): Promise<void> {
    if (kind === 'lines') {
      await logsApi.saveLinesMapping(linesMappingOf(lines.choice, lineDefaults, lines.service ?? '', { on: lines.gateway, upstream: lines.upstream, environment: lines.environment }, lines.cleared));
      void linesQ.refetch();
      return;
    }
    for (const x of groups) await logsApi.saveMapping(rulesOf(x.mapping), x.columns, x.files[0]!);
    void mappingQ.refetch();
  }

  // Wait until ClickHouse holds the rows sent since `since` (rows stop growing for 3 seconds or all arrived).
  async function watch(since: string, expected: number) {
    setPreview({ rows: 0, sample: [], waiting: true });
    let last = -1;
    let same = 0;
    let p: Preview = { rows: 0, sample: [] };
    for (let k = 0; k < 60 && same < 3; k++) {
      await sleep(1000);
      if (!mounted.current) return;
      p = await logsApi.preview(since, 'csv');
      same = p.rows === last ? same + 1 : 0;
      last = p.rows;
      setPreview({ ...p, waiting: p.rows < expected && same < 3 });
      if (p.rows >= expected) break;
    }
    setPreview({ ...p, waiting: false });
    setPhase(3);
  }

  async function run(_action: 'send') {
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      setStep(3);
      setPhase(0);
      setSends([]);
      setPreview(null);
      await save();
      setPhase(1);
      // backend sends the rows once vector runs the transform built from the saved mapping (issue #48)
      let since: string | null = null;
      const done: Sent[] = [];
      for (const [index, f] of (kind === 'lines' ? lineFiles : files).entries()) {
        let s: Sent;
        try {
          const choice = accessChoices[index];
          const access = kind === 'csv' && choice?.role ? {
            environment: choice.environment.trim(), role: choice.role, sourceIpColumn: choice.sourceIpColumn,
            ...(choice.role === 'gateway' ? { targetService: choice.targetService.trim(), upstreamStatusColumn: choice.upstreamStatusColumn,
              verifiedForwarded: choice.verifiedForwarded } : {}),
          } : undefined;
          s = { name: f.name, ...(await (kind === 'lines' ? logsApi.sendLines(f.file) : logsApi.sendCsv(f.file, access))) };
        } catch (e) {
          s = { name: f.name, error: e instanceof Error ? e.message : String(e) };
        }
        since ??= s.since ?? null;
        done.push(s);
        setSends([...done]);
      }
      setPhase(2);
      const expected = done.reduce((n, s) => n + (s.rows_stored ?? 0), 0);
      if (since) await watch(since, expected);
      else {
        setPhase(3);
        setPreview({ rows: 0, sample: [], waiting: false });
      }
    } catch (e) {
      if (mounted.current) setError(e instanceof Error ? e.message : String(e));
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  function ask(action: 'send') {
    if (kind === 'lines') {
      // the time falls back to the storage time; every other field an API needs is asked for
      const needed = missingFields(fields, lineValue, ['@timestamp']).filter(f => fields.find(x => x.name === f.name)?.group === 'required');
      // a gateway's lines need the service behind it, typed or from a key, or no API gets a service
      if (lines.gateway && !lineValue('destination.address').hit) needed.push(fields.find(f => f.name === 'destination.address')!);
      if (needed.length) {
        setLines(c => ({ ...c, highlight: needed.map(f => f.name) }));
        setError(t('Pick a key or type a value for the highlighted fields.'));
        return;
      }
      void run(action);
      return;
    }
    const needed = missingAll().filter(f => fields.find(x => x.name === f.name)?.group === 'required');
    if (needed.length) {
      setGroups(gs => gs.map((x, i) => ({ ...x, highlight: needed.filter(f => f.fileGroup === i).map(f => f.name) })));
      // Name the fields: a file without such a column (one app's log has no service name) needs a fixed value instead.
      setError(t('Pick a column for {fields}. If the file has no such column, choose "Fixed value" and type the value, such as the service name.',
        { fields: [...new Set(needed.map(f => f.name))].join(', ') }));
      return;
    }
    for (const [index, choice] of accessChoices.entries()) {
      if (!choice.role) continue;
      if (!/^[a-z0-9][a-z0-9_.-]{0,63}$/.test(choice.environment.trim()) || !choice.sourceIpColumn ||
          (forwardedColumn(choice.sourceIpColumn) && !choice.verifiedForwarded) ||
          (choice.role === 'gateway' && (!/^[a-z0-9][a-z0-9_.-]{0,63}$/.test(choice.targetService.trim()) || !choice.upstreamStatusColumn))) {
        setError(t('Complete the trusted access log fields for {name}.', { name: files[index]?.name ?? '' }));
        return;
      }
    }
    void run(action);
  }

  async function apply() {
    if (busy) return;
    setBusy(true);
    setError('');
    setApplied(null);
    try {
      const result = await applyAnalysis();
      const st = await logsApi.status();
      setApplied({ result, rows: st.clickhouse?.rows ?? 0 });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const sum = (k: 'rows_in_file' | 'rows_stored' | 'rows_already_sent' | 'rows_unconfirmed' | 'older_than_retention' | 'rows_empty' | 'rows_unparsed' | 'rows_not_request') =>
    sends.reduce((n, s) => n + (s[k] ?? 0), 0);
  let body: ReactNode = null;

  if (step === 1) {
    body = (
      <Section>
        <div className="flex flex-col gap-3 px-5 py-4">
          <UploadZone layout="panel" icon={FileSpreadsheet} id="csv-file" label={t('Choose CSV or log files')} accept={EXTENSIONS} multiple validateBatchInHandler
            onChange={e => void pick(e.target.files)} />
          <p className="m-0 text-center text-xs text-muted-foreground">{t('Up to {n} files, 200 MB each. The first line must be the column names.', { n: CSV_MAX_FILES })}</p>
          <p className="m-0 text-center text-xs text-muted-foreground">{t('Log files: one JSON object per line (Caddy, Traefik) or nginx and Apache access log lines.')}</p>
          {notice && <Help>{notice}</Help>}
          {error && <Note tone="danger">{error}</Note>}
        </div>
      </Section>
    );
  } else if (step === 2 && kind === 'lines') {
    body = (
      <Section>
        <div className="flex flex-col gap-3 px-5 py-4">
          <Help>{lineFiles.map(f => f.name).join(', ')}</Help>
          {notice && <Help>{notice}</Help>}
          <LinesMap fields={fields} files={lineFiles} value={lines} onChange={setLines} />
          {error && <Note tone="danger">{error}</Note>}
          <Actions>
            <Button variant="ghost" onClick={() => setStep(1)}>{t('Change files')}</Button>
            <Button disabled={busy} onClick={() => ask('send')}>{t('Save and continue')}</Button>
          </Actions>
        </div>
      </Section>
    );
  } else if (step === 2 && g) {
    const first = files.find(f => f.name === g.files[0]);
    body = (
      <Section>
        <div className="flex flex-col gap-3 px-5 py-4">
          {groups.length > 1 && (
            <div role="tablist" aria-label={t('Files')} className="flex flex-wrap gap-x-5 gap-y-1 border-b border-line">
              {groups.map((x, i) => {
                const miss = fillOf(x).length;
                return (
                  <button
                    key={x.key}
                    role="tab"
                    aria-selected={i === active}
                    onClick={() => setActive(i)}
                    className={cn('-mb-px flex items-center gap-2 border-b-2 border-transparent pt-1 pb-2 text-[14.5px] text-muted-foreground', i === active && 'border-brand font-semibold text-foreground')}
                  >
                    <span>{x.files.join(', ')}</span>
                    {miss > 0 && <span className="rounded-sm bg-primary-softer px-1.5 text-[13px] text-brand">{miss === 1 ? t('1 field to fill') : t('{n} fields to fill', { n: miss })}</span>}
                  </button>
                );
              })}
            </div>
          )}
          {g.files.length > 1 && <Help>{t('{names} have the same columns and use one mapping.', { names: g.files.join(', ') })}</Help>}
          {first && (first.encoding !== 'UTF-8' || first.delimiter !== ',') && (
            <Help>{t('Read as {encoding}, separated by {sep}.', { encoding: first.encoding, sep: first.delimiter === '\t' ? t('tabs') : `"${first.delimiter}"` })}</Help>
          )}
          {notice && <Help>{notice}</Help>}
          <MapTables
            fields={fields}
            sourceLabel="CSV column"
            fill={fillOf(g)}
            value={f => csvResolve(g, f.name)}
            source={(f, miss) => <td className="px-3 py-2 align-middle"><RuleSelect field={f.name} group={g} miss={miss} onRule={setRule} onPatch={patchRule} /></td>}
          />
          <div className="rounded-md border border-line p-4">
            <strong>{t('Access log evidence')}</strong>
            <p className="mt-1 text-sm text-muted-foreground">{t('Select a role only when you know the file origin. Without it, external access stays unconfirmed.')}</p>
            {files.map((file, index) => !g.files.includes(file.name) ? null : (() => {
              const choice = accessChoices[index] ?? emptyAccess();
              const patch = (update: Partial<AccessChoice>) => setAccessChoices(current => current.map((item, i) => i === index ? { ...item, ...update } : item));
              const ipColumns = g.columns.filter(column => choice.role === 'gateway' || !forwardedColumn(column));
              return <div key={`${file.name}-${index}`} className="mt-3 grid gap-3 border-t border-line pt-3 md:grid-cols-2">
                <label className="text-sm">{file.name}: {t('Log role')}
                  <select className={selectClass} aria-label={`${file.name} ${t('Log role')}`} value={choice.role} onChange={e => patch({ role: e.target.value as AccessChoice['role'] })}>
                    <option value="">{t('Unconfirmed (default)')}</option>
                    <option value="gateway">{t('Gateway access log')}</option>
                    <option value="app">{t('App access log')}</option>
                  </select>
                </label>
                {choice.role && <>
                  <label className="text-sm">{t('Environment')}
                    <input className={inputClass} aria-label={`${file.name} ${t('Environment')}`} value={choice.environment} onChange={e => patch({ environment: e.target.value })} placeholder="prod" />
                  </label>
                  <label className="text-sm">{t('Client IP column')}
                    <select className={selectClass} aria-label={`${file.name} ${t('Client IP column')}`} value={choice.sourceIpColumn} onChange={e => patch({ sourceIpColumn: e.target.value, verifiedForwarded: false })}>
                      <option value="">{t('Choose column')}</option>
                      {ipColumns.map(column => <option key={column} value={column}>{column}</option>)}
                    </select>
                  </label>
                  {choice.role === 'gateway' && forwardedColumn(choice.sourceIpColumn) &&
                    <label className="col-span-full flex items-center gap-2 text-sm">
                      <input type="checkbox" checked={choice.verifiedForwarded} onChange={e => patch({ verifiedForwarded: e.target.checked })} />
                      {t('I confirm this gateway validates and rewrites the forwarded IP header.')}
                    </label>}
                  {choice.role === 'gateway' && <>
                    <label className="text-sm">{t('Single target app service')}
                      <input className={inputClass} aria-label={`${file.name} ${t('Single target app service')}`} value={choice.targetService} onChange={e => patch({ targetService: e.target.value })} placeholder="shop-api" />
                    </label>
                    <label className="text-sm">{t('Upstream status column')}
                      <select className={selectClass} aria-label={`${file.name} ${t('Upstream status column')}`} value={choice.upstreamStatusColumn} onChange={e => patch({ upstreamStatusColumn: e.target.value })}>
                        <option value="">{t('Choose column')}</option>
                        {g.columns.map(column => <option key={column} value={column}>{column}</option>)}
                      </select>
                    </label>
                  </>}
                </>}
              </div>;
            })())}
            {files.some((file, index) => g.files.includes(file.name) && accessChoices[index]?.role === 'gateway') &&
              <p className="mt-3 text-xs text-muted-foreground">{t('Only rows whose destination matches the named app are used as access evidence. Map destination.address and response status above; configure internal network ranges for accurate exposure results.')}</p>}
          </div>
          {error && <Note tone="danger">{error}</Note>}
          <Actions>
            <Button variant="ghost" onClick={() => setStep(1)}>{t('Change files')}</Button>
            <Button disabled={busy} onClick={() => ask('send')}>{t('Save and continue')}</Button>
          </Actions>
        </div>
      </Section>
    );
  } else if (step === 3) {
    // Every row of the files is one of: stored now, already stored, older than the retention, empty, or unconfirmed.
    const sent = sends.length
      ? { in: sum('rows_in_file'), stored: sum('rows_stored'), dup: sum('rows_already_sent'), unconfirmed: sum('rows_unconfirmed'), old: sum('older_than_retention'), empty: sum('rows_empty'),
          unparsed: sum('rows_unparsed'), notRequest: sum('rows_not_request') }
      : null;
    const done = phase === 3;
    const stored = preview?.rows ?? 0;
    const pct = sent && preview ? Math.round(Math.min(1, stored / Math.max(1, sent.stored)) * 100) : null;
    const days = sends.find(s => s.retention_days)?.retention_days;
    const nothingNew = done && !!sent && !sent.stored && sent.dup > 0 && !sent.unconfirmed;
    // Fields an API needs that no stored row of this upload has (issue #48). With none of them, nothing can be applied.
    const unfilled = done && stored > 0 && preview?.filled ? Object.keys(preview.filled).filter(k => !preview.filled![k]) : [];
    const noApi = unfilled.length > 0 && unfilled.length === Object.keys(preview?.filled ?? {}).length;
    const count = (n: number | undefined) => (n == null ? DASH : n.toLocaleString('en-US'));
    const working = !done && !error;
    body = (
      <Section>
        <div className="flex flex-col gap-3 px-5 py-4">
          {working && <Progress phases={['Saving rows']} current={0} pct={phase === 2 ? pct : null} />}
          {done && sent && <p className="m-0 text-[16px]" data-stored="">
            <strong>{t('{n} rows stored', { n: count(sent.stored) })}</strong>
            {sent.dup > 0 && <span className="ml-2 text-muted-foreground">{t('{n} rows were already stored', { n: count(sent.dup) })}</span>}
          </p>}
          {nothingNew && <Note>{t('All rows of these files were stored before, so nothing new was stored.')}</Note>}
          {sent && sent.unconfirmed > 0 && <Note tone="danger">{t('{n} rows were not found in ClickHouse after sending, so whether they are stored is unknown. If the vector container log shows an error, fix it and send the files again; rows already stored are not stored twice.', { n: count(sent.unconfirmed) })}</Note>}
          {sent && sent.old > 0 && <Note>{t('{n} rows are older than the log retention ({days} days), so they are not stored.', { n: sent.old, days: days ?? 30 })}
            <span className="block">{t('To keep older logs, raise SADE_LOG_RETENTION_DAYS in the server .env and restart SADE, then send the files again.')}</span></Note>}
          {kind === 'csv' && sent && sent.empty > 0 && <Help>{t('{n} rows had no value in any mapped column, so they are not stored.', { n: sent.empty })}</Help>}
          {kind === 'lines' && sent && sent.unparsed > 0 && <Note>{t('{n} lines are neither JSON nor an nginx or Apache access log, so they are not stored.', { n: sent.unparsed })}</Note>}
          {kind === 'lines' && sent && sent.notRequest > 0 && <Help>{t('{n} lines hold no request (no method, path or call), so they are not stored.', { n: sent.notRequest })}</Help>}
          {sends.filter(x => x.error).map(x => <Note key={x.name} tone="danger">{x.name}: {x.error}</Note>)}
          {sends.some(x => x.time_mapped === false) && (
            <Note tone="danger">{t(kind === 'lines' ? 'No time key is picked, so sending these files again stores their lines again. Pick a time key.' : 'No time column is picked, so sending these files again stores their rows again. Pick a time column.')}</Note>
          )}
          {unfilled.length > 0 && (
            <Note tone={noApi ? 'danger' : undefined}>
              {t(noApi ? 'No stored row has {fields}, so no API can be found. Check the mapping and send again.' : 'No stored row has {fields}. APIs need them; check the mapping.', { fields: unfilled.join(', ') })}
            </Note>
          )}
          {done && !stored && !!sent?.stored && <Note tone="danger">{t('No rows reached ClickHouse. Check the vector container, then send again.')}</Note>}
          {applied ? <ApplyResult result={applied.result} rows={applied.rows} /> : busy && done && <Progress phases={['Building inventory and flows']} current={0} />}
          {error && <Note tone="danger">{error}</Note>}
          {!applied && <Actions>
            <Button variant="ghost" onClick={() => setStep(2)}>{t(kind === 'lines' ? 'Back to keys' : 'Back to columns')}</Button>
            <Button disabled={!(done && (stored || nothingNew)) || noApi || busy} onClick={() => void apply()}>{t('Start analysis')}</Button>
          </Actions>}
        </div>
      </Section>
    );
  }

  return (
    <>
      {head}
      <Stepper steps={kind === 'lines' ? LINE_STEPS : STEPS} current={step} />
      {body}
      {step === 1 && <CsvUploads />}
      {modal?.kind === 'share' && (
        <ShareModal
          field={modal.field}
          column={ruleText(t, groups[modal.from]?.mapping[modal.field])}
          files={modal.targets.map(i => groups[i]?.files.join(', ') ?? '')}
          onOnlyThis={() => setModal(null)}
          onApply={() => {
            setGroups(gs => shareRule(gs, modal.from, modal.field, modal.targets));
            setModal(null);
          }}
        />
      )}
    </>
  );
}

function RuleSelect({ field, group, miss, onRule, onPatch }: {
  field: string;
  group: CsvGroup;
  miss: boolean;
  onRule: (field: string, value: string) => void;
  onPatch: (field: string, patch: Record<string, string>) => void;
}) {
  const t = useT();
  const rule = group.mapping[field] ?? null;
  const value = !rule ? '' : rule.kind === 'column' ? `col:${rule.column}` : rule.kind;
  const columns = (key: 'column' | 'column2', label: string, current: string) => (
    <select className={selectClass} aria-label={t('{label} for {field}', { label: t(label), field })} value={current} onChange={e => onPatch(field, { [key]: e.target.value })}>
      <option value="">{t(label)}</option>
      {group.columns.map(c => (
        <option key={c} value={c}>{c}</option>
      ))}
    </select>
  );
  return (
    <div className="flex gap-1.5">
      <select className={selectClass} aria-invalid={miss || undefined} aria-label={t('CSV column for {field}', { field })} value={value} onChange={e => onRule(field, e.target.value)}>
        <option value="">{t(emptyLabel(!!rule, group.cleared.has(field)))}</option>
        <optgroup label={t('CSV columns')}>
          {group.columns.map(c => (
            <option key={c} value={`col:${c}`}>{c}</option>
          ))}
        </optgroup>
        <optgroup label={t('Other')}>
          <option value="fixed">{t('Fixed value')}</option>
          {field === 'service.name' && <option value="path_prefix">{t('First part of url.path')}</option>}
          {field === '@timestamp' && <option value="join">{t('Date + time columns')}</option>}
          {field in REQUEST_LINE && <option value="request_line">{t('From a request line (GET /path HTTP/1.1)')}</option>}
        </optgroup>
      </select>
      {rule?.kind === 'join' && columns('column', 'Date column', rule.column)}
      {rule?.kind === 'join' && columns('column2', 'Time column', rule.column2)}
      {rule?.kind === 'request_line' && columns('column', 'Request line column', rule.column)}
      {rule?.kind === 'fixed' && (
        <input
          className={cn(inputClass, 'flex-1')}
          value={rule.value}
          maxLength={256}
          placeholder={t('Value for every row')}
          aria-label={t('Fixed value for {field}', { field })}
          onChange={e => onPatch(field, { value: e.target.value })}
        />
      )}
    </div>
  );
}

// Copy a choice to other files only when asked: a column with the same name can mean something else there (the
// gateway's "peer" is the upstream, a service's "peer" the caller).
function ShareModal({ field, column, files, onApply, onOnlyThis }: { field: string; column: ReactNode; files: string[]; onApply: () => void; onOnlyThis: () => void }) {
  const t = useT();
  return (
    <Modal
      title="Use the same mapping in other files?"
      onClose={onOnlyThis}
      actions={
        <>
          <Button variant="outline" onClick={onOnlyThis}>{t('Only this file')}</Button>
          <Button onClick={onApply}>{t('Apply to these files too')}</Button>
        </>
      }
    >
      <p>
        <span className="font-mono">{field}</span> ← {column}
      </p>
      <p className="text-muted-foreground">{t('These files have a column with the same name. Apply the same choice to them?')}</p>
      <ul className="flex list-disc flex-col gap-1 pl-5 font-mono text-[14px]">
        {files.map(f => (
          <li key={f}>{f}</li>
        ))}
      </ul>
      <Help>{t('A column with the same name can mean something else in another log, for example the upstream in a gateway log and the caller in a service log.')}</Help>
    </Modal>
  );
}
