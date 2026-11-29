// DAST testing: Akto's bundled checks on one inventory GET API, sent to a QA address the installer allows
// (backend services/akto_dast). Pick the API, the address and path values, and the checks; the verdicts, live
// field/sensitive observations, remediation hints and SADE AI link stay on this screen.
import { useMemo, useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Sparkles } from 'lucide-react';
import { Link, useSearchParams } from 'react-router';
import { askAI } from '../../api/ai';
import { apiGet, request } from '../../api/client';
import { useApiDetail, useApis } from '../../api/hooks';
import type { ApiDetail, DastObservation, DastOrigins, DastRun, DastRunInput, DastTemplate, DastVerdict } from '../../api/types';
import { RunGate } from '../../components/RunGate';
import { Section, SectionBody } from '../../components/section';
import { Empty, ErrorState, Loading } from '../../components/states';
import { Method, Tag, type Tone } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { PageHead } from '../../layout/Shell';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';

const VERDICTS: { id: DastVerdict; label: string; tone: string }[] = [
  { id: 'fail', label: 'Found', tone: 'text-red-700 dark:text-red-300' },
  { id: 'inconclusive', label: 'Could not judge', tone: 'text-amber-700 dark:text-amber-300' },
  { id: 'pass', label: 'No issue', tone: 'text-foreground' },
  { id: 'not_applicable', label: 'Not applicable', tone: 'text-muted-foreground' },
];
const verdictOf = (id: DastVerdict) => VERDICTS.find(v => v.id === id)!;
const PARAM = /\{([^{}/]+)\}/g;

function severityTone(severity: string | null | undefined): Tone {
  if (severity === 'CRITICAL' || severity === 'HIGH') return 'danger';
  if (severity === 'MEDIUM') return 'amber';
  return 'neutral';
}

function priorityTone(grade: string | null | undefined): Tone {
  if (grade === 'P1') return 'danger';
  if (grade === 'P2') return 'amber';
  return 'neutral';
}

function useTemplates() {
  return useQuery({ queryKey: ['dast', 'templates'], queryFn: ({ signal }) => apiGet<DastTemplate[]>('/dast/templates', undefined, signal), staleTime: Infinity });
}
function useOrigins() {
  return useQuery({ queryKey: ['dast', 'origins'], queryFn: ({ signal }) => apiGet<DastOrigins>('/dast/origins', undefined, signal) });
}
function useRuns(apiRef: string) {
  return useQuery({
    queryKey: ['dast', 'runs', apiRef],
    queryFn: ({ signal }) => apiGet<{ items: DastRun[] }>('/dast/runs', { api_ref: apiRef, limit: 20 }, signal),
  });
}

function ApiPicker({ runId, onPick }: { runId: string; onPick: (ref: string) => void }) {
  const t = useT();
  const [q, setQ] = useState('');
  const apis = useApis(runId, { method: ['GET'], q: q.trim() || undefined, limit: 20, sort: 'priority' });
  const rows = apis.data?.pages.flatMap(p => p.items) ?? [];
  return <SectionBody className="gap-3">
    <Input type="search" value={q} onChange={e => setQ(e.target.value)} placeholder={t('Search GET APIs by path or service')}
      aria-label={t('Search GET APIs by path or service')} className="max-w-md" />
    {apis.isError ? <ErrorState error={apis.error} what="APIs" onRetry={() => void apis.refetch()} flush />
      : apis.isPending ? <Loading rows={3} />
      : rows.length === 0 ? <p className="m-0 text-sm text-muted-foreground">{t('No GET API matches.')}</p>
      : <ul className="m-0 flex list-none flex-col p-0">
        {rows.map(api => <li key={api.api_ref}>
          <button type="button" onClick={() => onPick(api.api_ref)}
            className="flex w-full flex-wrap items-center gap-2 rounded-sm px-2 py-1.5 text-left hover:bg-muted focus-visible:bg-muted">
            <Method method={api.method} />
            <span className="font-mono text-sm [overflow-wrap:anywhere]">{api.path_template}</span>
            {api.priority?.grade && <Tag tone={priorityTone(api.priority.grade)}>{api.priority.grade}</Tag>}
            {api.status === 'shadow' && <Tag tone="danger">{t('Shadow')}</Tag>}
            {(api.access_scope === 'public' || api.external === 'public') && <Tag tone="amber">{t('Public')}</Tag>}
            <span className="ms-auto shrink-0 text-xs text-muted-foreground">{api.service}</span>
          </button>
        </li>)}
      </ul>}
  </SectionBody>;
}

function ObservationNotice({ obs }: { obs: DastObservation }) {
  const t = useT();
  const fields = obs.undocumented_fields ?? [];
  const undeclared = obs.undeclared_sensitive_types ?? [];
  const observedSensitive = obs.sensitive_types_observed ?? [];
  const hasDrift = fields.length > 0 || undeclared.length > 0;
  const hasSensitive = observedSensitive.length > 0;
  const hasBodyNote = Boolean(obs.body_truncated || obs.encoding_unsupported);
  if (!hasDrift && !hasSensitive && !hasBodyNote) return null;

  return <div className="border-t border-line bg-muted/30 px-5 py-3 text-sm">
    <div className="flex flex-wrap items-baseline justify-between gap-2">
      <strong className="font-medium">{t('Live response check (types & fields only)')}</strong>
      <span className="text-xs text-muted-foreground">{t('Values are discarded immediately; only schema paths and sensitive type IDs are shown.')}</span>
    </div>
    <ul className="mt-1.5 mb-0 list-disc space-y-1 pl-5 text-xs">
      {fields.length > 0 && <li>
        <span className="font-medium text-amber-700 dark:text-amber-300">{t('Undocumented response fields')}:</span>{' '}
        <span className="font-mono">{fields.join(', ')}</span>
      </li>}
      {undeclared.length > 0 && <li>
        <span className="font-medium text-red-700 dark:text-red-300">{t('Undeclared sensitive types observed')}:</span>{' '}
        <span className="font-mono">{undeclared.join(', ')}</span>
      </li>}
      {undeclared.length === 0 && observedSensitive.length > 0 && <li>
        <span className="text-muted-foreground">{t('Sensitive types observed in live response')}:</span>{' '}
        <span className="font-mono">{observedSensitive.join(', ')}</span>
      </li>}
      {obs.body_truncated && <li className="text-amber-700 dark:text-amber-300">
        {t('Response exceeded 32 KiB: headers and status were still checked, while body checks were marked inconclusive.')}
      </li>}
      {obs.encoding_unsupported && <li className="text-amber-700 dark:text-amber-300">
        {t('Unsupported Content-Encoding: headers and status were still checked, while body checks were marked inconclusive.')}
      </li>}
    </ul>
  </div>;
}

function Result({ run }: { run: DastRun }) {
  const t = useT();
  const order = (v: DastVerdict) => VERDICTS.findIndex(x => x.id === v);
  const results = [...(run.results ?? [])].sort((a, b) => order(a.verdict) - order(b.verdict));
  if (run.state !== 'done') {
    return <SectionBody><p className="m-0 text-sm">{t(run.state === 'running' ? 'This run is still sending requests.' : 'This run stopped before it finished.')}</p></SectionBody>;
  }
  const failing = results.filter(r => r.verdict === 'fail');
  const obs = run.observation ?? null;
  const obsFields = obs?.undocumented_fields ?? [];
  const obsUndeclared = obs?.undeclared_sensitive_types ?? [];
  const hasObservationAlert = obsFields.length > 0 || obsUndeclared.length > 0;
  const askSummary = () => {
    const labels = [
      ...failing.map(f => f.name),
      ...obsUndeclared,
      ...obsFields.slice(0, 5),
    ];
    askAI({
      question: t('Explain the DAST findings ({findings}) for {method} {path} and how to fix them.', {
        findings: labels.join(', '),
        method: run.method,
        path: run.path_template,
      }),
    });
  };
  return <>
    <SectionBody className="flex-row flex-wrap items-center gap-x-6 gap-y-2 text-sm">
      {VERDICTS.map(v => <span key={v.id} className={v.tone}>{t(v.label)} <b className="tabular-nums">{run.summary?.[v.id] ?? 0}</b></span>)}
      <span className="text-muted-foreground">{t('{n} requests to {origin}', { n: run.requests ?? 0, origin: run.origin })}</span>
      <span className="text-muted-foreground">{t('API answered HTTP {status}', { status: run.base_status ?? '—' })}</span>
      {(failing.length > 0 || hasObservationAlert) && (
        <Button type="button" variant="outline" size="sm"
          className="ms-auto border-primary/40 text-primary-text hover:bg-primary-soft" onClick={askSummary}>
          <Sparkles className="size-3.5" />{t('Ask AI')}
        </Button>
      )}
    </SectionBody>
    {obs && <ObservationNotice obs={obs} />}
    <table className="w-full border-t border-line text-start text-sm">
      <thead className="text-xs text-muted-foreground"><tr>
        <th className="px-5 py-2 text-start font-medium">{t('Check')}</th>
        <th className="px-3 py-2 text-start font-medium">{t('Verdict')}</th>
        <th className="px-5 py-2 text-start font-medium">{t('Requests sent (path, HTTP status)')}</th>
      </tr></thead>
      <tbody>{results.map(r => <tr key={r.template_id} className="border-t border-line align-top">
        <td className="px-5 py-2">
          <div className="flex flex-wrap items-center gap-2">
            <span>{r.name}</span>
            {r.severity && <Tag tone={severityTone(r.severity)}>{r.severity}</Tag>}
          </div>
          <div className="text-xs text-muted-foreground">{r.category}</div>
          {r.verdict === 'fail' && r.remediation && (
            <p className="mt-1 mb-0 text-xs text-muted-foreground">{r.remediation}</p>
          )}
        </td>
        <td className="whitespace-nowrap px-3 py-2">
          <div className={'font-medium ' + verdictOf(r.verdict).tone}>{t(verdictOf(r.verdict).label)}</div>
          {r.verdict === 'fail' && (
            <Button type="button" variant="ghost" size="sm" className="mt-1 h-7 px-2 text-xs text-primary-text"
              onClick={() => askAI({ question: t('Explain the DAST finding {name} for {method} {path} and how to fix it.', { name: r.name, method: run.method, path: run.path_template }) })}>
              <Sparkles className="size-3" />{t('Ask AI')}
            </Button>
          )}
        </td>
        <td className="px-5 py-2 font-mono text-xs">
          {r.requests.length === 0 ? <span className="font-sans text-muted-foreground">{r.note ?? t(r.verdict === 'not_applicable'
            ? 'The API response does not meet this check’s conditions.' : 'The API response could not be read.')}</span>
            : <>
              {r.requests.map(q => <div key={q.path} className={q.outcome === 'fail' ? verdictOf('fail').tone : undefined}>
                {q.path} <span className="text-muted-foreground">{q.status_code ?? t('no answer')}</span></div>)}
              {r.verdict === 'inconclusive' && r.note && <div className="mt-1 font-sans text-muted-foreground">{r.note}</div>}
            </>}
        </td>
      </tr>)}</tbody>
    </table>
  </>;
}

function RunForm({ runId, api, origins, templates, onDone }: {
  runId: string; api: ApiDetail; origins: DastOrigins; templates: DastTemplate[]; onDone: (run: DastRun) => void;
}) {
  const t = useT();
  const queries = useQueryClient();
  const names = useMemo(() => [...api.path_template.matchAll(PARAM)].map(m => m[1]!), [api.path_template]);
  const runnable = templates.filter(x => x.executable);
  const [origin, setOrigin] = useState(origins.origins[0] ?? '');
  const [values, setValues] = useState<Record<string, string>>({});
  const [picked, setPicked] = useState<Set<string>>(() => new Set(runnable.map(x => x.id)));
  const start = useMutation({
    mutationFn: async (body: DastRunInput) => (await request<DastRun>('POST', '/dast/runs', { body })).data,
    onSuccess: run => { void queries.invalidateQueries({ queryKey: ['dast', 'runs', api.api_ref] }); onDone(run); },
  });
  const categories = [...new Set(runnable.map(x => x.category))];
  const requests = 1 + runnable.filter(x => picked.has(x.id)).reduce((n, x) => n + x.requests, 0);
  const missing = names.filter(n => !values[n]?.trim());
  const toggle = (ids: string[], on: boolean) => setPicked(previous => {
    const next = new Set(previous);
    for (const id of ids) if (on) next.add(id); else next.delete(id);
    return next;
  });
  const selectOnly = (ids: string[]) => setPicked(new Set(ids));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    start.mutate({ run_id: runId, api_ref: api.api_ref, origin, template_ids: runnable.filter(x => picked.has(x.id)).map(x => x.id),
      path_params: Object.fromEntries(names.map(n => [n, values[n]!.trim()])), request_id: crypto.randomUUID() });
  };
  const hasScopes = runnable.some(x => Boolean(x.scope));
  return <form onSubmit={submit}>
    <Section title={t('Address and path')}>
      <SectionBody className="gap-3">
        <label className="flex flex-col gap-1 text-sm">{t('QA address')}
          <select value={origin} onChange={e => setOrigin(e.target.value)} className="h-9 max-w-md rounded-md border border-input bg-background px-2 font-mono text-sm">
            {origins.origins.map(o => <option key={o} value={o}>{o}</option>)}
          </select>
        </label>
        {names.map(n => <label key={n} className="flex flex-col gap-1 text-sm">{t('Value for {name}', { name: '{' + n + '}' })}
          <Input value={values[n] ?? ''} onChange={e => setValues({ ...values, [n]: e.target.value })} className="max-w-xs font-mono"
            placeholder={t('A test record the QA account may read')} />
        </label>)}
        <p className="m-0 font-mono text-sm [overflow-wrap:anywhere]">GET {origin}{names.reduce((p, n) => p.replaceAll('{' + n + '}', values[n]?.trim() || '{' + n + '}'), api.path_template)}</p>
        <p className="m-0 text-xs text-muted-foreground">{t(origins.authorization
          ? 'Requests carry the QA credential set in SADE_DAST_AUTHORIZATION. It is never stored or shown.'
          : 'Requests carry no credential. Set SADE_DAST_AUTHORIZATION to test as a QA account.')}</p>
      </SectionBody>
    </Section>
    <Section className="mt-6" title={t('Checks')} aside={<span className="text-sm text-muted-foreground">
      {t('{n} selected, up to {requests} requests', { n: picked.size, requests })}</span>}>
      <SectionBody className="gap-4">
        <div className="flex flex-wrap gap-2">
          <Button type="button" variant="outline" size="sm" onClick={() => toggle(runnable.map(x => x.id), true)}>{t('Select all')}</Button>
          <Button type="button" variant="outline" size="sm" onClick={() => toggle(runnable.map(x => x.id), false)}>{t('Clear')}</Button>
          {hasScopes && <>
            <Button type="button" variant="outline" size="sm" onClick={() => selectOnly(runnable.filter(x => x.scope === 'passive').map(x => x.id))}>{t('Passive only')}</Button>
            <Button type="button" variant="outline" size="sm" onClick={() => selectOnly(runnable.filter(x => x.scope === 'passive' || x.scope === 'api_probe').map(x => x.id))}>{t('API checks')}</Button>
            <Button type="button" variant="outline" size="sm" onClick={() => selectOnly(runnable.filter(x => x.scope === 'host').map(x => x.id))}>{t('Host checks')}</Button>
          </>}
        </div>
        {categories.map(c => {
          const items = runnable.filter(x => x.category === c);
          return <fieldset key={c} className="m-0 border-0 p-0">
            <legend className="mb-1 text-sm font-semibold">{c} <span className="font-normal text-muted-foreground">{items.length}</span></legend>
            <div className="grid gap-x-6 gap-y-1 sm:grid-cols-2">
              {items.map(x => <div key={x.id} className="flex items-baseline gap-2 text-sm">
                <label className="flex items-baseline gap-2">
                  <input type="checkbox" checked={picked.has(x.id)} onChange={e => toggle([x.id], e.target.checked)} />
                  <span>{x.name}</span>
                </label>
                {x.severity && <span className="text-[11px] font-medium text-muted-foreground">{x.severity}</span>}
              </div>)}
            </div>
          </fieldset>;
        })}
        <details className="text-sm text-muted-foreground">
          <summary>{t('{n} bundled checks cannot run here', { n: templates.length - runnable.length })}</summary>
          <ul className="mt-1 mb-0">{templates.filter(x => !x.executable).map(x => <li key={x.id}>{x.name}: <span className="font-mono text-xs">{x.reason}</span></li>)}</ul>
        </details>
      </SectionBody>
    </Section>
    <div className="mt-4 flex flex-wrap items-center gap-3">
      <Button type="submit" disabled={start.isPending || !origin || picked.size === 0 || missing.length > 0}>
        {t(start.isPending ? 'Running…' : 'Run DAST')}</Button>
      {missing.length > 0 && <span className="text-sm text-muted-foreground">{t('Fill in the path values first.')}</span>}
      {start.isError && <ErrorState error={start.error} what="DAST run" flush />}
    </div>
  </form>;
}

function ForApi({ runId, apiRef, origins, templates }: { runId: string; apiRef: string; origins: DastOrigins; templates: DastTemplate[] }) {
  const t = useT();
  const [params, setParams] = useSearchParams();
  const detail = useApiDetail(runId, apiRef);
  const runs = useRuns(apiRef);
  const shownId = params.get('dast_run');
  const show = (id: string | null) => setParams(previous => {
    const next = new URLSearchParams(previous);
    if (id) next.set('dast_run', id); else next.delete('dast_run');
    return next;
  });
  if (detail.isPending) return <Loading />;
  if (detail.isError) return <ErrorState error={detail.error} what="API details" onRetry={() => void detail.refetch()} />;
  const api = detail.data;
  const shown = runs.data?.items.find(r => r.id === shownId) ?? null;
  return <>
    <Section title={t('API')} aside={<Button variant="outline" size="sm" onClick={() => setParams({ run_id: runId })}>{t('Choose another API')}</Button>}>
      <SectionBody className="flex-row flex-wrap items-baseline gap-2.5">
        <Method method={api.method} />
        <Link to={`/apis/${encodeURIComponent(api.api_ref)}?run_id=${encodeURIComponent(runId)}`} className="font-mono text-sm underline-offset-2 hover:underline [overflow-wrap:anywhere]">{api.path_template}</Link>
        {api.priority?.grade && <Tag tone={priorityTone(api.priority.grade)}>{api.priority.grade}</Tag>}
        <span className="text-sm text-muted-foreground">{api.service}</span>
      </SectionBody>
    </Section>
    {api.method !== 'GET' ? <p className="mt-4 text-sm">{t('DAST sends GET requests only. Choose a GET API.')}</p>
      : <div className="mt-6"><RunForm key={api.api_ref} runId={runId} api={api} origins={origins} templates={templates} onDone={run => show(run.id)} /></div>}
    {shown && <Section className="mt-6" title={t('Result')} aside={<span className="text-sm text-muted-foreground">
      {new Date(shown.checked_at ?? shown.created_at).toLocaleString()}</span>}><Result run={shown} /></Section>}
    <Section className="mt-6" title={t('Past runs of this API')}>
      {runs.isError ? <ErrorState error={runs.error} what="DAST runs" onRetry={() => void runs.refetch()} flush />
        : !runs.data ? <Loading rows={2} />
        : runs.data.items.length === 0 ? <SectionBody><p className="m-0 text-sm text-muted-foreground">{t('No runs yet.')}</p></SectionBody>
        : <ul className="m-0 list-none p-0">{runs.data.items.map(r => <li key={r.id} className="border-t border-line first:border-t-0">
          <button type="button" onClick={() => show(r.id)} aria-current={r.id === shownId || undefined}
            className="flex w-full flex-wrap items-baseline gap-x-4 px-5 py-2 text-left text-sm hover:bg-muted aria-[current]:bg-muted">
            <time className="tabular-nums">{new Date(r.created_at).toLocaleString()}</time>
            <span className="font-mono text-xs">{r.origin}{r.path}</span>
            <span className="ms-auto">{r.state === 'done' ? VERDICTS.map(v => <span key={v.id} className={'ms-3 ' + v.tone}>{t(v.label)} {r.summary?.[v.id] ?? 0}</span>)
              : t(r.state === 'running' ? 'Running…' : 'Stopped')}</span>
          </button>
        </li>)}</ul>}
    </Section>
  </>;
}

export function DastPage() {
  const t = useT();
  const [params, setParams] = useSearchParams();
  const origins = useOrigins();
  const templates = useTemplates();
  const apiRef = params.get('api');
  const head = <PageHead title={t('DAST testing')} sub={t('Run Akto’s bundled checks on one GET API, at a QA address your installer allows.')} />;
  if (origins.isError || templates.isError) {
    const error = origins.error ?? templates.error;
    return <>{head}<ErrorState error={error} what="DAST settings" onRetry={() => { void origins.refetch(); void templates.refetch(); }} /></>;
  }
  if (!origins.data || !templates.data) return <>{head}<Loading /></>;
  if (origins.data.origins.length === 0) {
    return <>{head}<div className="mt-6"><Empty title="DAST Is Off"
      text="No QA address is allowed yet. List test server addresses in SADE_DAST_ALLOWED_ORIGINS in .env and restart the backend. Never list production." /></div></>;
  }
  return <>
    {head}
    <div className="mt-6">
      <RunGate what="DAST testing">{runId => apiRef
        ? <ForApi runId={runId} apiRef={apiRef} origins={origins.data} templates={templates.data} />
        : <Section title={t('Choose a GET API')}><ApiPicker runId={runId} onPick={ref => setParams({ run_id: runId, api: ref })} /></Section>}
      </RunGate>
    </div>
  </>;
}
