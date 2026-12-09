// Stored log rows on the Log Sources screens: is the log analysis out of date (and "Analyze again"), rows no service
// can be found for, deleting what one input stored, and cancelling one CSV upload (backend services/log_store.py).
// There is no "delete everything": it would also remove the rows of the inputs that were set up right.
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { formatDate } from '../../components/values';
import { useServices } from '../../api/hooks';
import { useRun } from '../../api/run';
import { usePolicyGet, type Settings } from '../../api/policy';
import { DASH } from '../../lib/dash';
import { useT } from '../../i18n/i18n';
import { logsApi, reanalyze, type CsvUpload, type LogFreshness, type ServiceNameRule, type StoredSource } from '../../logs/api';
import { Help, Modal, Note } from './parts';
import { Button } from '@/components/ui/button';
import { Section } from '../../components/section';
import { Input } from '@/components/ui/input';

const SOURCE_NAME: Record<StoredSource, string> = { csv: 'SIEM CSV', syslog: 'Syslog', kafka: 'Kafka' };
const num = (n: number) => n.toLocaleString('en-US');

// After a deletion or an analysis every screen that shows stored rows or results reads them again.
function useRefresh() {
  const qc = useQueryClient();
  return () => {
    void qc.invalidateQueries({ queryKey: ['logs'] });
    void qc.invalidateQueries({ queryKey: ['status'] });
  };
}

// "Analyze again": runs the log analysis (POST /api/logs/analyze) and waits for it. Nothing runs on its own.
export function AnalyzeAgain({ variant = 'default' }: { variant?: 'default' | 'outline' }) {
  const t = useT();
  const refresh = useRefresh();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const run = async () => {
    setBusy(true);
    setError('');
    try {
      await reanalyze();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
      refresh();
    }
  };
  return (
    <span className="inline-flex flex-col items-end gap-1">
      <Button variant={variant} disabled={busy} onClick={() => void run()}>
        {t(busy ? 'Analyzing…' : 'Analyze again')}
      </Button>
      {error && <span role="alert" className="max-w-[360px] text-[13.5px] text-danger">{error}</span>}
    </span>
  );
}

// What changed in the stored logs since the newest analysis.
export function freshnessText(f: LogFreshness, t: ReturnType<typeof useT>): string {
  const parts: string[] = [];
  if (f.rows_since_analysis) parts.push(t('{n} log rows stored after it', { n: num(f.rows_since_analysis) }));
  if (f.deletions_since_analysis)
    parts.push(t('{n} rows deleted after it', { n: num(f.rows_deleted_since_analysis) }));
  return parts.join(', ');
}

// Dashboard strip (layout/Shell NewResultsBanner): the results are older than the stored logs.
export function LogsChangedBanner({ logs }: { logs: LogFreshness }) {
  const t = useT();
  const when = logs.last_analysis_at ? formatDate(logs.last_analysis_at) : null;
  return (
    <div
      className="flex flex-wrap items-center gap-2.5 rounded-lg border border-amber-bg bg-amber-bg py-2 pr-2 pl-3.5 text-[14.5px] text-amber"
      role="status"
    >
      <span>
        {when
          ? t('Logs changed after the last log analysis ({when}): {what}. Run the analysis again to reflect this.', { when, what: freshnessText(logs, t) || t('rows stored or deleted') })
          : t('Logs are stored but not analyzed yet. Analyze them to build Inventory and Flows.')}
      </span>
      <span className="ml-auto"><AnalyzeAgain variant="outline" /></span>
    </div>
  );
}

// Log Sources: last analysis, what came after it, and the button. Shown always, so the person sees the results'
// age even when nothing changed.
export function AnalysisState({ freshness }: { freshness: LogFreshness | undefined }) {
  const t = useT();
  if (!freshness) return null;
  const f = freshness;
  const when = f.last_analysis_at ? formatDate(f.last_analysis_at) : null;
  const empty = f.stored_rows === 0;
  return (
    <Section title={t('Log analysis')}>
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 text-[14.5px]">
        <div className="flex flex-col gap-0.5">
          <span>
            {t('Last analysis')}: <strong className="font-medium">{when ?? t('Not run yet')}</strong>
          </span>
          <span className={f.out_of_date ? 'text-amber' : 'text-muted-foreground'}>
            {f.out_of_date
              ? t('Changed after it: {what}. Inventory and Flows do not show this yet.', { what: freshnessText(f, t) || t('rows stored or deleted') })
              : empty && f.deletions_since_analysis
                ? t('No log row is stored, so there is nothing to analyze. The results still show the last analysis.')
                : f.rows_since_analysis == null
                  ? t('ClickHouse did not answer, so new rows cannot be counted.')
                  : t('No log row was stored or deleted after it.')}
          </span>
        </div>
        {(!empty || f.out_of_date) && <AnalyzeAgain variant={f.out_of_date ? 'default' : 'outline'} />}
      </div>
    </Section>
  );
}

// Rows that no API can take: received requests with neither service.name nor host.name.
export function UnknownServiceNote({ rows }: { rows: number | null | undefined }) {
  const t = useT();
  if (!rows) return null;
  return (
    <Note tone="danger">
      <strong className="font-medium">{t('{n} rows with an unknown service', { n: num(rows) })}</strong>
      <span className="block text-[13.5px]">
        {t('These rows have neither service.name nor host.name, so they are in no API. Map service.name: a fixed value for a CSV file, or a service name per Kafka topic, then send them again.')}
      </span>
    </Note>
  );
}

// Loaded on demand: a large log store need not run the grouped ClickHouse query on every status refresh.
export function UnnamedServices({ storedRows }: { storedRows: number | null | undefined }) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const summary = useQuery({ queryKey: ['logs', 'unknown-services'], queryFn: logsApi.unnamedServices,
    enabled: open && !!storedRows });
  if (!storedRows) return null;
  return (
    <Section title={t('Logs without a service name')}>
      <div className="px-5 py-3">
        <Button variant="outline" onClick={() => setOpen(!open)}>
          {t(open ? 'Hide source summary' : 'Show source summary')}
        </Button>
        {open && (summary.isPending ? <p className="mt-3 text-sm">{t('Loading…')}</p>
          : summary.isError ? <p role="alert" className="mt-3 text-sm text-danger">{t('Could not load the source summary.')}</p>
            : <div className="mt-3">
              <p className="mb-2 text-sm text-muted-foreground">
                {t('{n} received log rows have no service.name. Rows with a host are currently analyzed under the host name.',
                  { n: num(summary.data.total) })}
              </p>
              {summary.data.groups.length ? <div className="overflow-x-auto"><table className="w-full text-left text-[14px]">
                <thead><tr className="border-b border-line text-muted-foreground">
                  {['Source', 'Host', 'Source IP range', 'Request address', 'Rows', 'Example paths'].map(label =>
                    <th key={label} className="px-3 py-2 font-normal">{t(label)}</th>)}
                </tr></thead>
                <tbody>{summary.data.groups.map((g, i) => <tr key={i} className="border-b border-line">
                  <td className="px-3 py-2">{g.source}</td><td className="px-3 py-2">{g.host || '—'}</td>
                  <td className="px-3 py-2">{g.source_network || '—'}</td>
                  <td className="px-3 py-2">{g.request_address}</td>
                  <td className="px-3 py-2">{num(g.rows)}</td>
                  <td className="px-3 py-2">{g.example_paths.join(', ') || '—'}</td>
                </tr>)}</tbody>
              </table></div> : <p className="text-sm">{t('No received request is missing service.name.')}</p>}
              {summary.data.truncated && <p className="mt-2 text-sm text-muted-foreground">
                {t('Showing only the largest source groups.')}</p>}
            </div>)}
      </div>
    </Section>
  );
}

export function ServiceNameRulesEditor() {
  const t = useT();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const query = useQuery({ queryKey: ['logs', 'service-name-rules'], queryFn: logsApi.serviceNameRules, enabled: open });
  const [draft, setDraft] = useState<ServiceNameRule[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [saved, setSaved] = useState(false);
  const rules = draft ?? query.data?.rules ?? [];
  const changed = draft != null && JSON.stringify(draft) !== JSON.stringify(query.data?.rules ?? []);
  const update = (i: number, patch: Partial<ServiceNameRule>) =>
    setDraft(rules.map((r, j) => j === i ? { ...r, ...patch } : r));
  const move = (i: number, step: number) => {
    const next = [...rules];
    [next[i], next[i + step]] = [next[i + step], next[i]];
    setDraft(next);
  };
  const save = async () => {
    setBusy(true);
    setError('');
    setSaved(false);
    try {
      await logsApi.saveServiceNameRules(rules);
      await qc.invalidateQueries({ queryKey: ['logs', 'service-name-rules'] });
      setDraft(null);
      setSaved(true);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  return <Section title={t('Service naming rules')}>
    <div className="space-y-3 px-5 py-3 text-[14px]">
      <Button variant="outline" onClick={() => setOpen(!open)}>{t(open ? 'Hide naming rules' : 'Manage naming rules')}</Button>
      {open && <>
      <p className="text-muted-foreground">{t('Rules apply only when service.name is empty. The first matching rule wins; analyze again after saving.')}</p>
      {query.isPending ? <p>{t('Loading…')}</p> : query.isError ? <p role="alert">{t('Could not load service naming rules.')}</p> : <>
        {rules.map((rule, i) => <div key={i} className="flex flex-wrap items-center gap-2">
          <select className="h-9 rounded-md border border-input bg-background px-2" aria-label={t('Rule type {n}', { n: i + 1 })}
            value={rule.kind} onChange={e => update(i, { kind: e.target.value as ServiceNameRule['kind'], pattern: '' })}>
            <option value="host">{t('Server name')}</option><option value="ip_range">{t('Source IP range')}</option>
            <option value="path_prefix">{t('Request path prefix')}</option>
          </select>
          <Input className="min-w-48 flex-1" aria-label={t('Match value {n}', { n: i + 1 })} value={rule.pattern}
            placeholder={rule.kind === 'host' ? 'web-01' : rule.kind === 'ip_range' ? '10.0.0.0/24' : '/orders'}
            onChange={e => update(i, { pattern: e.target.value })} />
          <span>→</span>
          <Input className="min-w-36 flex-1" aria-label={t('Service name {n}', { n: i + 1 })} value={rule.service}
            placeholder="order-service" onChange={e => update(i, { service: e.target.value })} />
          <Button variant="outline" disabled={i === 0} onClick={() => move(i, -1)} aria-label={t('Move rule up')}>↑</Button>
          <Button variant="outline" disabled={i === rules.length - 1} onClick={() => move(i, 1)} aria-label={t('Move rule down')}>↓</Button>
          <Button variant="outline" onClick={() => setDraft(rules.filter((_, j) => j !== i))}>{t('Remove')}</Button>
        </div>)}
        <div className="flex gap-2">
          <Button variant="outline" onClick={() => setDraft([...rules, { kind: 'host', pattern: '', service: '' }])}>{t('Add rule')}</Button>
          <Button disabled={!changed || busy} onClick={() => void save()}>{t(busy ? 'Saving…' : 'Save rules')}</Button>
        </div>
        {error && <p role="alert" className="text-danger">{error}</p>}
        {saved && <p role="status">{t('Saved. Analyze again to apply these names to stored logs.')}</p>}
      </>}
      </>}
    </div>
  </Section>;
}

// Confirmation for something that cannot be undone. The action runs only from here.
export function ConfirmDelete({ title, lines, confirm, onConfirm, onClose }: {
  title: string; lines: string[]; confirm: string; onConfirm: () => Promise<void>; onClose: () => void;
}) {
  const t = useT();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const go = async () => {
    setBusy(true);
    setError('');
    try {
      await onConfirm();
      onClose();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setBusy(false);
    }
  };
  return (
    <Modal
      title={title}
      onClose={() => !busy && onClose()}
      actions={
        <>
          <Button variant="outline" disabled={busy} onClick={onClose}>{t('Cancel')}</Button>
          <Button variant="destructive" disabled={busy} onClick={() => void go()}>{t(busy ? 'Deleting…' : confirm)}</Button>
        </>
      }
    >
      {lines.map(line => <p key={line} className="text-[14.5px]">{line}</p>)}
      <p className="text-[14.5px] font-medium text-danger">{t('This cannot be undone.')}</p>
      {error && <Note tone="danger">{error}</Note>}
    </Modal>
  );
}

// Log Sources row action: delete every row one input stored. The connection itself stays.
export function DeleteStored({ source, rows, live }: { source: StoredSource; rows: number; live: boolean }) {
  const t = useT();
  const refresh = useRefresh();
  const { latest, watchNextRun } = useRun();
  const [open, setOpen] = useState(false);
  const [done, setDone] = useState<number | null>(null);
  if (!rows && done == null) return null;
  const name = t(SOURCE_NAME[source]);
  const lines = [
    t('All {n} rows {source} stored are deleted from ClickHouse. Rows of the other inputs stay.', { n: num(rows), source: name }),
    ...(source === 'kafka' && live
      ? [t('The connection stays: new messages keep being stored. Messages Kafka already handed over are not read again.')]
      : source === 'syslog' && live
        ? [t('The connection stays: messages the servers send from now on keep being stored.')]
        : []),
    t('Inventory and Flows update automatically after deletion.'),
  ];
  return (
    <>
      <Button variant="outline" size="xs" onClick={() => setOpen(true)}>{t('Delete stored rows')}</Button>
      {done != null && <span role="status" className="block text-[13px] text-muted-foreground">{t('{n} rows deleted', { n: num(done) })}</span>}
      {open && (
        <ConfirmDelete
          title={t('Delete the rows {source} stored?', { source: name })}
          lines={lines}
          confirm="Delete stored rows"
          onClose={() => setOpen(false)}
          onConfirm={async () => {
            const before = latest?.run?.run_id;
            const out = await logsApi.deleteStored(source);
            setDone(out.rows_deleted);
            refresh();
            if (out.rows_deleted && before) watchNextRun(before);
          }}
        />
      )}
    </>
  );
}

// The service names one upload stored. Files of one kind often share a name (access.log), so this is what tells
// them apart, and a wrong name shows here. A name a service name rule merges into another shows both.
const SERVICES_SHOWN = 3;
function UploadServices({ services, aliases }: { services: CsvUpload['services']; aliases: Map<string, string> }) {
  const t = useT();
  if (!services) return <>{DASH}</>;
  if (!services.length) return <span className="text-muted-foreground">{t('None stored')}</span>;
  return (
    <ul className="m-0 grid list-none gap-0.5 p-0">
      {services.slice(0, SERVICES_SHOWN).map(s => {
        const merged = aliases.get(s.name);
        return (
          <li key={s.name} className="font-mono text-[14px] [overflow-wrap:anywhere]">
            {s.name || <span className="font-sans text-muted-foreground">{t('No service name')}</span>}
            {merged && (
              <span className="font-sans text-[13px] text-muted-foreground" title={t('A service name rule analyzes these rows as {service}. The stored rows keep the name they were sent with.', { service: merged })}>
                {' → '}{merged}
              </span>
            )}
          </li>
        );
      })}
      {services.length > SERVICES_SHOWN && <li className="text-[13px] text-muted-foreground">{t('and more')}</li>}
    </ul>
  );
}

// CSV screen: recent uploads, each can be cancelled (its rows deleted).
export function CsvUploads() {
  const t = useT();
  const refresh = useRefresh();
  const { latest, watchNextRun } = useRun();
  const uploads = useQuery({ queryKey: ['logs', 'uploads'], queryFn: logsApi.uploads });
  const [cancel, setCancel] = useState<CsvUpload | null>(null);
  const settings = usePolicyGet<Settings>('/settings');
  const aliases = new Map((settings.data?.service_aliases ?? []).map(rule => [rule.alias, rule.service]));
  const list = uploads.data?.uploads ?? [];
  const summary = uploads.data?.summary;
  if (!list.length) return null;
  return (
    <Section title={t('Recent uploads')}>
      <div className="flex flex-col gap-2 px-5 py-3">
        {summary && (
          <p role="status" className="text-[14.5px]">
            {t('{files} files in use, {rows} log rows stored', { files: num(summary.files), rows: num(summary.rows_stored) })}
          </p>
        )}
        <table className="w-full text-[14.5px]">
          <thead>
            <tr className="border-b border-line text-left text-[13.5px] text-muted-foreground">
              <th className="py-2 font-normal">{t('File')}</th>
              <th className="px-3 py-2 font-normal">{t('Service name')}</th>
              <th className="px-3 py-2 font-normal">{t('Uploaded')}</th>
              <th className="px-3 py-2 text-right font-normal">{t('Rows in file')}</th>
              <th className="px-3 py-2 text-right font-normal">{t('Stored')}</th>
              <th className="px-3 py-2 text-right font-normal" title={t('Rows equal to a log line already stored: sent before, or repeated in the file')}>
                {t('Already stored')}
              </th>
              <th className="py-2" />
            </tr>
          </thead>
          <tbody>
            {list.map(u => (
              <tr key={u.id}>
                <td className="py-2 font-mono text-[14px]">{u.file_name || DASH_NAME}</td>
                <td className="px-3 py-2"><UploadServices services={u.services} aliases={aliases} /></td>
                <td className="px-3 py-2">{formatDate(u.created_at)}</td>
                <td className="px-3 py-2 text-right tabular-nums">{num(u.rows_in_file)}</td>
                <td className="px-3 py-2 text-right tabular-nums">{num(u.rows_stored)}</td>
                <td className="px-3 py-2 text-right tabular-nums">
                  {u.rows_already_sent == null ? DASH : num(u.rows_already_sent)}
                  {!!(u.rows_empty || u.older_than_retention) && (
                    <span className="block text-[13px] text-muted-foreground">
                      {[u.rows_empty ? t('{n} empty', { n: num(u.rows_empty) }) : '',
                        u.older_than_retention ? t('{n} too old', { n: num(u.older_than_retention) }) : ''].filter(Boolean).join(', ')}
                    </span>
                  )}
                  {!!u.rows_unconfirmed && (
                    <span className="block text-[13px] text-danger">{t('{n} unconfirmed', { n: num(u.rows_unconfirmed) })}</span>
                  )}
                </td>
                <td className="py-2 text-right">
                  {u.deleted_at ? (
                    <span className="rounded-sm bg-sunk px-1.5 text-[13px]">{t('Cancelled')}</span>
                  ) : (
                    <Button variant="outline" size="xs" onClick={() => setCancel(u)}>{t('Cancel this upload')}</Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <Help>{t('Uploaded with a wrong mapping? Cancel that upload, fix the mapping and send the file again.')}</Help>
      </div>
      {cancel && (
        <ConfirmDelete
          title={t('Cancel this upload?')}
          lines={[
            t('The rows {file} stored on {when} are deleted from ClickHouse ({n} rows when it was sent). Other uploads and Kafka or syslog rows stay.', {
              file: cancel.file_name || DASH_NAME, when: formatDate(cancel.created_at), n: num(cancel.rows_stored),
            }),
            t('A line that another upload sent too can go with it. Send that file again to get it back.'),
            t('Inventory and Flows update automatically after deletion.'),
          ]}
          confirm="Cancel this upload"
          onClose={() => setCancel(null)}
          onConfirm={async () => {
            const before = latest?.run?.run_id;
            const out = await logsApi.cancelUpload(cancel.id);
            refresh();
            if (out.rows_deleted && before) watchNextRun(before);
          }}
        />
      )}
    </Section>
  );
}

const DASH_NAME = 'CSV';

// Requests a gateway answered itself (mapping_rules.md 4장): access-log traffic, not APIs, counted per gateway.
const KINDS = [['page', 'Pages'], ['static', 'Static files'], ['redirect', 'Redirects'], ['probe', 'Probes'], ['api', 'API requests']] as const;

export function GatewayTraffic() {
  const t = useT(), { run } = useRun();
  const services = useServices(run.kind === 'ready' ? run.runId ?? '' : '');
  const rows = (services.data ?? []).flatMap(s => (s.gateway_traffic ? [{ service: s.service, ...s.gateway_traffic }] : []))
    .sort((a, b) => b.calls - a.calls || a.service.localeCompare(b.service));
  if (!rows.length) return null;
  const cell = 'px-3 py-2 text-right tabular-nums';
  return (
    <Section title={t('Requests the gateways answered themselves')}>
      <div className="flex flex-col gap-2 px-5 py-3">
        <p className="text-[14px] text-muted-foreground">
          {t('Web pages, static files, redirects, error answers (such as 503 or 429) and probes the gateway did not pass on. They are not APIs. Requests on a path that code or a spec declares are counted on that API; API requests that nothing declares are kept as probes, left out of the Inventory list.')}
        </p>
        <div className="overflow-x-auto">
          <table className="w-full text-[14.5px]">
            <thead>
              <tr className="border-b border-line text-left text-[13.5px] text-muted-foreground">
                <th className="py-2 font-normal">{t('Gateway')}</th>
                <th className="px-3 py-2 text-right font-normal">{t('Requests')}</th>
                {KINDS.map(([, label]) => <th key={label} className="px-3 py-2 text-right font-normal">{t(label)}</th>)}
                <th className="px-3 py-2 text-right font-normal">{t('On declared APIs')}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map(r => (
                <tr key={r.service} data-gateway={r.service}>
                  <td className="py-2 font-mono text-[14px]">{r.service}</td>
                  <td className={cell}>{num(r.calls)}</td>
                  {KINDS.map(([kind]) => <td key={kind} className={cell}>{num(r.kinds[kind] ?? 0)}</td>)}
                  <td className={cell}>{num(r.declared_calls)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </Section>
  );
}
