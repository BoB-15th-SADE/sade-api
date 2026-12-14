import { UploadZone, uploadSize } from '../../components/upload-zone';
import { useState, type FormEvent } from 'react';
import { useSearchParams } from 'react-router';
import { AnimatePresence, MotionConfig, motion } from 'motion/react';
import { FileJson, Pencil, RefreshCw, Trash2 } from 'lucide-react';
import { useManagement, useManagementWrite, type Json, type Specification, type Specifications } from '../../api/management';
import { useJob, useServices } from '../../api/hooks';
import { useRun } from '../../api/run';
import { usePolicyGet, type Settings } from '../../api/policy';
import { useSaveSettings } from '../policy/settingsSave';
import { Icon } from '../../components/Icon';
import { PageTabsList, PageTabsTrigger, TabCount } from '../../components/page-tabs';
import { Tabs, TabsContent } from '@/components/ui/tabs';
import { PageHead } from '../../layout/Shell';
import { Section } from '../../components/section';
import { Empty, ErrorState, Loading } from '../../components/states';
import { Time } from '../../components/values';
import { useLang, useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { cn } from '@/lib/utils';
import { Editor, Field, Note, JsonView, Download } from './shared';
import { SpecComparison, specPairs } from './SpecDiffView';

// Motion marks state changes only (rows arriving, the conversion bar, the job panel); reduced motion skips it.
const spring = { type: 'spring', stiffness: 260, damping: 32 } as const;
const rowClass = 'border-b border-line transition-colors hover:bg-hover';
const STATUS_DOT: Record<string, string> = { converted: 'bg-ok', pending: 'bg-amber', failed: 'bg-danger', running: 'bg-primary', queued: 'bg-primary', done: 'bg-ok' };
const koUploadHeaders: Record<string, string> = {
  Service: '서비스', Version: '버전', Source: '출처', Operations: 'API 수', Status: '상태', Updated: '업데이트',
};

function Status({ item }: { item: Specification }) {
  const t = useT(), status = item.conversion_status ?? (item.source === 'generated' ? 'From code' : 'Active');
  // Settled states stay quiet; only a failed or unfinished conversion draws the eye.
  return <span className={cn('inline-flex items-center gap-1.5 whitespace-nowrap text-[14px]', status === 'failed' ? 'font-medium text-danger' : ['converted', 'Active', 'From code'].includes(status) && 'text-muted-foreground')}><span aria-hidden className={cn('size-1.5 rounded-full', STATUS_DOT[status] ?? (item.source === 'generated' ? 'bg-primary' : 'bg-ok'))} />{t(status)}</span>;
}

function Origin({ item }: { item: Specification }) {
  const t = useT(), repoUrl = typeof item.repo?.url === 'string' ? item.repo.url : null, commit = item.repo?.commit;
  if (item.source !== 'generated') {
    const source = t(item.import_method === 'url' ? 'Fetched from URL' : 'File upload');
    const label = item.original_filename ? `${source}: ${item.original_filename}` : source;
    return <span className="block max-w-full truncate text-[14px]" title={label}>{label}</span>;
  }
  return <div className="grid"><span className="text-[14px]">{item.repo?.name ?? t('GitHub code scan')}</span>{commit && (repoUrl ? <a className="w-fit font-mono text-[12px] text-muted-foreground hover:underline" href={`${repoUrl}/commit/${commit}`} target="_blank" rel="noreferrer">{commit.slice(0, 7)}</a> : <span className="font-mono text-[12px] text-muted-foreground">{commit.slice(0, 7)}</span>)}</div>;
}

function Commit({ item }: { item: Specification }) {
  const repoUrl = typeof item.repo?.url === 'string' ? item.repo.url : null, commit = item.repo?.commit;
  if (!commit) return <span className="text-faint">—</span>;
  return repoUrl ? <a className="font-mono text-xs text-muted-foreground hover:underline" href={`${repoUrl}/commit/${commit}`} target="_blank" rel="noreferrer" onClick={e => e.stopPropagation()}>{commit.slice(0, 7)}</a> : <span className="font-mono text-xs text-muted-foreground">{commit.slice(0, 7)}</span>;
}

// An uploaded spec whose APIs a code service also declares: offer to merge it into that service. Nothing is merged
// until a person chooses; a rule people already wrote for this name is shown instead.
function SameServiceSuggestion({ service }: { service: string }) {
  const t = useT(), { run } = useRun();
  const services = useServices(run.kind === 'ready' ? run.runId ?? '' : '');
  const settings = usePolicyGet<Settings>('/settings'), save = useSaveSettings();
  const [done, setDone] = useState<string | null>(null);
  const rules = settings.data?.service_aliases ?? [];
  const rule = rules.find(r => r.alias === service);
  if (rule || done) return <Note>{t('Merged into {service}. API results follow the merge rule.', { service: rule?.service ?? done ?? '' })}</Note>;
  const suggestions = (services.data ?? []).find(s => s.service === service)?.alias_suggestions?.filter(sg => sg.spec_apis != null) ?? [];
  if (!suggestions.length || !settings.data) return null;
  const base = settings.data.version;
  return <Section title={t('Suggested merges')}>
    <ul className="m-0 flex list-none flex-col gap-3 p-0 text-[14px]">
      {suggestions.map(sg => <li key={sg.service} className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <p>{t('{alias} has {n} of its {total} APIs with the same method and path as {service}.', {
            alias: service, n: sg.shared_apis, total: sg.spec_apis ?? 0, service: sg.display })}</p>
          {sg.examples.length > 0 && <p className="font-mono text-[13px] text-muted-foreground">{sg.examples.join(', ')}</p>}
        </div>
        <Button type="button" variant="outline" size="sm" disabled={save.isPending}
          onClick={() => save.mutate({ base_version: base, service_aliases: [...rules, { alias: service, service: sg.service }] },
            { onSuccess: () => setDone(sg.display) })}>
          {t('Merge into {service}', { service: sg.display })}
        </Button>
      </li>)}
    </ul>
    {save.error && <ErrorState error={save.error} what="settings" flush />}
    <p className="mt-3 text-[13px] text-muted-foreground">{t('Nothing is merged until you choose. You can also rename the spec above.')}</p>
  </Section>;
}

// An operationId more than one API carries. Uploads accept it because SADE tells APIs apart by method and path (#254).
const OPERATION_METHODS = ['get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace'];
function repeatedOperationIds(document: Json | undefined): [string, string[]][] {
  const apis = new Map<string, string[]>();
  const paths = (document as { paths?: Record<string, Record<string, { operationId?: unknown } | undefined>> } | undefined)?.paths ?? {};
  for (const [path, item] of Object.entries(paths))
    for (const method of OPERATION_METHODS) {
      const id = item?.[method]?.operationId;
      if (typeof id === 'string') apis.set(id, [...apis.get(id) ?? [], `${method.toUpperCase()} ${path}`]);
    }
  return [...apis].filter(([, list]) => list.length > 1);
}

function RepeatedOperationIds({ document }: { document: Json | undefined }) {
  const t = useT(), repeated = repeatedOperationIds(document);
  if (!repeated.length) return null;
  return <Note>
    <p>{t('Some APIs share an operationId. SADE tells APIs apart by method and path, so the results are not affected.')}</p>
    <ul className="m-0 mt-2 list-none p-0 font-mono text-[13px]">
      {repeated.map(([id, list]) => <li key={id} className="[overflow-wrap:anywhere]">{id}: {list.join(', ')}</li>)}
    </ul>
  </Note>;
}

function SpecificationBody({ item, onClose, onRenamed }: { item: Specification; onClose: () => void; onRenamed: (service: string) => void }) {
  const t = useT(), converted = item.conversion_status === 'converted';
  // Service, Source and Status stay English elsewhere (menu words); here they label a spec's own facts, as the table's headers.
  const { lang } = useLang(), label = (name: string) => lang === 'ko' ? koUploadHeaders[name] ?? t(name) : t(name);
  const doc = useManagement<Json>(`/specs/${item.spec_id}${converted ? '/converted' : ''}`);
  const rename = useManagementWrite<{ service: string }>('PATCH', `/specs/${item.spec_id}/service`);
  const [editing, setEditing] = useState(false), [service, setService] = useState(item.service);
  const [renamed, setRenamed] = useState(false);
  async function saveService(e: FormEvent) {
    e.preventDefault();
    try {
      const saved = await rename.mutateAsync({ service: service.trim() });
      setEditing(false);
      setRenamed(true);
      onRenamed(saved.service);
    } catch { /* shown below */ }
  }
  return <Editor title="Specification details" onClose={onClose}>
    <div className="mb-4 grid gap-4">
      <dl className="grid grid-cols-[max-content_1fr] gap-x-5 gap-y-2 text-sm">
        <dt className="text-muted-foreground">{label('Service')}</dt><dd className="font-medium">{editing ?
          <form className="flex flex-wrap items-center gap-2" onSubmit={saveService}>
            <Input className="w-auto min-w-40 flex-1" aria-label={t('Service name')} value={service} maxLength={128} onChange={e => setService(e.target.value)} required />
            <div className="flex gap-2"><Button type="submit" size="sm" disabled={!service.trim() || service.trim() === item.service || rename.isPending}>{t('Save service name')}</Button>
              <Button type="button" size="sm" variant="outline" onClick={() => { setService(item.service); setEditing(false); }}>{t('Cancel')}</Button></div>
            {rename.error && <div className="w-full"><ErrorState error={rename.error} what="Service name" flush /></div>}
          </form> : <div className="flex flex-wrap items-center gap-2"><span>{item.service}</span>{item.source === 'upload' &&
            <Button type="button" size="icon-sm" variant="ghost" aria-label={t('Edit service name')} title={t('Edit service name')} onClick={() => setEditing(true)}><Pencil className="size-4" /></Button>}</div>}</dd>
        <dt className="text-muted-foreground">{t('Version')}</dt><dd>{item.info.version} <span className="text-xs text-muted-foreground">OpenAPI {item.openapi}</span></dd>
        <dt className="text-muted-foreground">{label('Source')}</dt><dd><Origin item={item} /></dd>
        <dt className="text-muted-foreground">{label('Status')}</dt><dd><Status item={item} /></dd>
        {item.original_sha256 && <><dt className="text-muted-foreground">SHA-256</dt><dd className="font-mono text-xs [overflow-wrap:anywhere]">{item.original_sha256}</dd></>}
      </dl>
      <div className="flex flex-wrap gap-x-4 gap-y-2"><Download href={`/api/v1/specs/${item.spec_id}`} name={`${item.service}-${item.original_sha256 ? 'original' : 'openapi'}.json`} />{converted && <Download href={`/api/v1/specs/${item.spec_id}/converted`} name={`${item.service}-sade.json`} />}</div>
      <RepeatedOperationIds document={doc.data} />
      {renamed && <Note>{t('Service name saved. API results are being updated.')}</Note>}
      {item.source === 'upload' && <SameServiceSuggestion service={item.service} />}
    </div>
    {doc.isLoading && <Loading />}{doc.error && <ErrorState error={doc.error} what="specification" flush />}{doc.data && <JsonView value={doc.data} />}
  </Editor>;
}

type DirectoryItem = { filename: string; service: string; selected: boolean };
type DirectoryResult = { filename: string; service: string; status: 'queued' | 'skipped' | 'failed'; job_id?: string; error?: string };
type FileItem = { file: File; service: string };

function ImportResultRow({ item }: { item: DirectoryResult }) {
  const t = useT(), job = useJob(item.job_id ?? null);
  const status = item.status === 'queued' ? job.data?.status ?? 'queued' : item.status;
  return <div className="grid gap-1 border-b border-line py-2 text-sm last:border-0">
    <div className="flex justify-between gap-3"><span>{item.filename} → <strong>{item.service}</strong></span><span>{t(status)}</span></div>
    {item.error && <span className="text-danger">{t(item.error)}</span>}
    {job.data?.error && <span className="text-danger">{t(job.data.error)}</span>}
    {job.error && <ErrorState error={job.error} what="conversion job" flush />}
  </div>;
}

function Upload({ serviceName = '', logicalSpecId, existingSpecs, generatedServices, onClose, onUploaded }: { serviceName?: string; logicalSpecId?: string; existingSpecs: Specification[]; generatedServices: string[]; onClose: () => void; onUploaded: (job: string) => void }) {
  const t = useT(), upload = useManagementWrite<{ job_id: string }>('POST', '/specs/files');
  const preview = useManagementWrite<{ items: { filename: string; service: string }[] }>('POST', '/specs/directories/preview');
  const importDirectory = useManagementWrite<{ items: DirectoryResult[] }>('POST', '/specs/directories');
  const [service, setService] = useState(serviceName), [file, setFile] = useState<File | null>(null), [fileError, setFileError] = useState('');
  const [fileItems, setFileItems] = useState<FileItem[]>([]), [fileResults, setFileResults] = useState<DirectoryResult[] | null>(null);
  const [uploadingFiles, setUploadingFiles] = useState(false), [readingFiles, setReadingFiles] = useState(false);
  const [method, setMethod] = useState<'file' | 'directory'>('file'), [url, setUrl] = useState('');
  const methods: { id: 'file' | 'directory'; label: string }[] = [
    { id: 'file', label: 'File upload' },
    ...(!serviceName ? [{ id: 'directory' as const, label: 'From URL' }] : []),
  ];
  const [directoryItems, setDirectoryItems] = useState<DirectoryItem[]>([]);
  const [directoryResults, setDirectoryResults] = useState<DirectoryResult[] | null>(null);
  const selected = directoryItems.filter(item => item.selected);
  const invalidNames = selected.some(item => !item.service.trim()) ||
    new Set(selected.map(item => item.service.trim())).size !== selected.length;
  const existingServices = existingSpecs.map(item => item.service);
  const fileServices = fileItems.map(item => item.service.trim());
  const invalidFileNames = fileServices.some(name => !name || name.length > 128) ||
    new Set(fileServices).size !== fileServices.length;
  function updateDirectoryItem(index: number, change: Partial<DirectoryItem>) {
    setDirectoryItems(items => items.map((item, i) => i === index ? { ...item, ...change } : item));
  }
  async function findDirectory() {
    try {
      const found = await preview.mutateAsync({ url: url.trim() });
      setDirectoryItems(found.items.map(item => ({ ...item, selected: true })));
    } catch { /* shown below */ }
  }
  async function choose(files: FileList | null) {
    setFile(null); setFileItems([]); setFileError('');
    const chosen = Array.from(files ?? []);
    if (chosen.some(item => !/\.json$/i.test(item.name))) {
      setFileError(t(chosen.some(item => /\.ya?ml$/i.test(item.name))
        ? 'YAML is not supported. Upload OpenAPI JSON (.json).'
        : 'Choose an OpenAPI .json file'));
      return;
    }
    if (chosen.some(item => item.size > 2 * 1024 * 1024)) {
      setFileError(t('OpenAPI file must be 2 MiB or smaller.'));
      return;
    }
    if (serviceName) { setFile(chosen[0] ?? null); return; }
    setReadingFiles(true);
    try {
      const generated = new Set(generatedServices);
      setFileItems(await Promise.all(chosen.map(async file => {
        const fallback = file.name.replace(/\.json$/i, '').trim();
        try {
          const document = JSON.parse(await file.text()) as { info?: { title?: unknown } };
          const title = typeof document.info?.title === 'string' ? document.info.title.trim() : '';
          return { file, service: generated.has(title) ? title : fallback };
        } catch { return { file, service: fallback }; }
      })));
    } finally { setReadingFiles(false); }
  }
  async function submit(e: FormEvent) {
    e.preventDefault();
    try {
      if (method === 'directory') {
        const saved = await importDirectory.mutateAsync({ url: url.trim(), items: selected.map(item => ({
          filename: item.filename, service: item.service.trim(),
        })) });
        setDirectoryResults(saved.items);
        return;
      }
      if (serviceName) {
        if (!file) return;
        const form = new FormData();
        form.set('service', service.trim());
        form.set('file', file);
        if (logicalSpecId) form.set('logical_spec_id', logicalSpecId);
        const saved = await upload.mutateAsync(form);
        onUploaded(saved.job_id); onClose();
        return;
      }
      if (!fileItems.length || invalidFileNames) return;
      setUploadingFiles(true);
      const results: DirectoryResult[] = [];
      for (const item of fileItems) {
        const name = item.service.trim();
        const form = new FormData();
        form.set('service', name);
        form.set('file', item.file);
        const previous = existingSpecs.find(spec => spec.service === name);
        if (previous?.logical_spec_id) form.set('logical_spec_id', previous.logical_spec_id);
        try {
          const saved = await upload.mutateAsync(form);
          results.push({ filename: item.file.name, service: name, status: 'queued', job_id: saved.job_id });
        } catch (error) {
          results.push({ filename: item.file.name, service: name, status: 'failed',
            error: error instanceof Error ? error.message : String(error) });
        }
      }
      setFileResults(results);
    } catch { /* shown below */ }
    finally { if (!serviceName && method === 'file') setUploadingFiles(false); }
  }
  if (directoryResults) return <Editor title="Directory import results" onClose={onClose}>
    <div role="status" className="grid gap-3"><div>{directoryResults.map(item => <ImportResultRow key={item.filename} item={item} />)}</div>
      <Button onClick={onClose}>{t('Close')}</Button></div>
  </Editor>;
  if (fileResults) return <Editor title="File upload results" onClose={onClose}>
    <div role="status" className="grid gap-3"><div>{fileResults.map((item, index) => <ImportResultRow key={`${item.filename}-${index}`} item={item} />)}</div>
      <Button onClick={onClose}>{t('Close')}</Button></div>
  </Editor>;
  return <Editor title={serviceName ? 'Update Spec' : 'Add specification'} onClose={onClose} closeDisabled={uploadingFiles}><form className="flex flex-col gap-4" onSubmit={submit}>
    {serviceName && <Field label="Service name"><Input value={service} maxLength={128} onChange={e => setService(e.target.value)} readOnly={Boolean(logicalSpecId)} required /></Field>}
    {logicalSpecId && <Note>{t('Change the service name in specification details.')}</Note>}
    {methods.length > 1 && <div role="group" aria-label={t('Import method')} className="inline-flex max-w-full flex-wrap gap-0.5 self-start rounded-lg border border-input bg-sunk p-0.5">
      {methods.map(({ id, label }) => <button key={id} type="button" aria-pressed={method === id} disabled={uploadingFiles || readingFiles}
        onClick={() => { if (method === id) return; setMethod(id); setFile(null); setFileItems([]); setFileError(''); setUrl(''); setDirectoryItems([]); }}
        className={cn('flex h-8 items-center justify-center gap-1 rounded-md border px-2.5 text-[13.5px] font-medium whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50', method === id ? 'border-[#263a4c] bg-[#263a4c] text-white dark:border-[#355770] dark:bg-[#355770]' : 'border-transparent text-muted-foreground hover:bg-hover hover:text-foreground')}>
        {method === id && <Icon name="check" className="size-3.5" />}{t(label)}
      </button>)}
    </div>}
    {method === 'file' ? <UploadZone key="file" label={t(serviceName ? 'OpenAPI JSON file' : 'OpenAPI JSON files')}
      accept=".json" validateBatchInHandler multiple={!serviceName} disabled={uploadingFiles || readingFiles} icon={FileJson}
      selectedName={file?.name ?? (fileItems.length ? t('{n} files selected', { n: fileItems.length }) : undefined)}
      detail={file ? uploadSize(file.size) : undefined}
      onChange={e => choose(e.target.files)} required /> :
      <Field key={method} label="Specification directory URL"><Input type="url" value={url} maxLength={2048} onChange={e => { setUrl(e.target.value); setDirectoryItems([]); }} required /></Field>}
    {method === 'directory' && <>
      <Button type="button" variant="outline" disabled={!url.trim() || preview.isPending} onClick={findDirectory}>{t('Find specifications')}</Button>
      {preview.error && <ErrorState error={preview.error} what="Specification directory" flush />}
      {directoryItems.length > 0 && <div className="grid gap-2 rounded-lg border border-line p-3">
        {directoryItems.map((item, i) => <div key={item.filename} className="grid grid-cols-[auto_minmax(0,1fr)] items-center gap-x-3 gap-y-2 sm:grid-cols-[auto_minmax(0,1fr)_minmax(0,1fr)]">
          <input type="checkbox" className="size-4 accent-primary" aria-label={t('Import {filename}', { filename: item.filename })} checked={item.selected} onChange={e => updateDirectoryItem(i, { selected: e.target.checked })} />
          <span className="truncate text-sm" title={item.filename}>{item.filename}</span>
          <Input aria-label={t('Service name for {filename}', { filename: item.filename })} value={item.service} maxLength={128} onChange={e => updateDirectoryItem(i, { service: e.target.value })} />
          {existingServices.includes(item.service.trim()) && <span className="col-start-2 text-xs text-muted-foreground sm:col-start-3">{t('Updates registered specification')}</span>}
        </div>)}
      </div>}
      {selected.length > 0 && invalidNames && <Note error>{t('Choose unique, non-empty service names.')}</Note>}
      {importDirectory.error && <ErrorState error={importDirectory.error} what="Specification directory" flush />}
    </>}
    {method === 'file' && !serviceName && fileItems.length > 0 && <div className="@container grid max-h-[40vh] overflow-y-auto rounded-md border border-line">
      {fileItems.map((item, index) => <div key={`${item.file.name}-${index}`} className="grid min-w-0 items-center gap-x-3 gap-y-1.5 border-b border-line px-3 py-2.5 last:border-0 @min-[24rem]:grid-cols-2">
        <span className="truncate text-sm" title={item.file.name}>{item.file.name}</span>
        <label className="grid min-w-0 gap-1"><span className="text-xs text-muted-foreground">{t('Service name')}</span>
          <Input aria-label={t('Service name for {filename}', { filename: item.file.name })} value={item.service} maxLength={128} disabled={uploadingFiles}
          onChange={e => setFileItems(items => items.map((row, i) => i === index ? { ...row, service: e.target.value } : row))} /></label>
        {existingServices.includes(item.service.trim()) && <span className="text-xs text-muted-foreground @min-[24rem]:col-start-2">{t('Adds a new version of the registered specification.')}</span>}
      </div>)}
      {invalidFileNames && <Note error>{t('Choose unique, non-empty service names.')}</Note>}
    </div>}
    {method === 'file' && <p className="-mt-2 text-xs text-muted-foreground">{t('Supported formats')}: OpenAPI JSON 3.0 / 3.1, 2 MiB</p>}
    {method === 'file' && fileError && <Note error>{fileError}</Note>}{method === 'file' && serviceName && upload.error && <ErrorState error={upload.error} what="specification" flush />}
    <Button type="submit" disabled={method === 'directory' ? !selected.length || invalidNames || importDirectory.isPending : serviceName ? !file || !service.trim() || upload.isPending : !fileItems.length || invalidFileNames || uploadingFiles || readingFiles}>{t(method === 'directory' ? 'Import selected specifications' : uploadingFiles || upload.isPending ? 'Uploading…' : serviceName ? 'Update Spec' : 'Upload')}</Button>
  </form></Editor>;
}

// The upload's conversion job, shown until it finishes or is dismissed.
function ConversionJob({ jobId, onDismiss }: { jobId: string; onDismiss: () => void }) {
  const t = useT(), job = useJob(jobId), status = job.data?.status, progress = status === 'done' ? 100 : job.data?.progress ?? 0;
  return <motion.div className="overflow-hidden" initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={{ duration: 0.18 }}>
    <div role="status" className="grid gap-2 rounded-lg border bg-card px-4 py-3 shadow-card">
      <div className="flex items-center justify-between gap-3 text-sm"><span className="flex items-center gap-2 font-medium"><span aria-hidden className={cn('size-1.5 rounded-full', STATUS_DOT[status ?? ''] ?? 'bg-faint')} />{t('Conversion job')}: {status ? t(status) : t('Loading…')}</span><span className="flex items-center gap-3"><span className="tabular-nums text-muted-foreground">{progress}%</span><Button variant="ghost" size="icon" aria-label={t('Close')} onClick={onDismiss}><Icon name="close" /></Button></span></div>
      <span aria-hidden className="block h-1.5 overflow-hidden rounded-full bg-sunk"><motion.span className={cn('block h-full rounded-full', status === 'failed' ? 'bg-danger' : status === 'done' ? 'bg-ok' : 'bg-primary')} initial={false} animate={{ width: `${progress}%` }} transition={spring} /></span>
      {job.data?.error && <p className="text-[14px] text-danger">{job.data.error}</p>}
      {job.error && <ErrorState error={job.error} what="conversion job" flush />}
    </div>
  </motion.div>;
}

export function SpecificationsPage() {
  const t = useT(), specs = useManagement<Specifications>('/specs', undefined, true, true);
  const { lang } = useLang();
  const [uploadTarget, setUploadTarget] = useState<{ service: string; logicalSpecId?: string } | null>(null), [selected, setSelected] = useState<Specification | null>(null), [jobId, setJobId] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Specification | null>(null);
  const removeSpec = useManagementWrite<{ deleted: number }>('DELETE', `/specs/${deleteTarget?.spec_id ?? ''}`);
  const [params, setParams] = useSearchParams(), [query, setQuery] = useState('');
  const tab = params.get('tab'), source = tab === 'generated' || tab === 'compare' ? tab : 'upload';
  const setSource = (value: string) => setParams(value === 'upload' ? {} : { tab: value }, { replace: true });
  const all = specs.data?.items ?? [];
  const matches = (text: string) => text.toLowerCase().includes(query.trim().toLowerCase());
  const rows = all.filter(item => item.source === source && matches([item.service, item.info.title, item.base_url ?? '', item.repo?.name ?? ''].join(' ')));
  const pairs = specPairs(all), shownPairs = pairs.filter(p => matches(p.service));
  return <MotionConfig reducedMotion="user"><PageHead title={t('Specifications')} actions={<Button onClick={() => setUploadTarget({ service: '' })}><Icon name="plus" />{t('Add specification')}</Button>} />
    <AnimatePresence initial={false}>{jobId && <ConversionJob key={jobId} jobId={jobId} onDismiss={() => setJobId(null)} />}</AnimatePresence>
    <Section>
      <Tabs value={source} onValueChange={setSource} className="gap-0">
        <PageTabsList aria-label={t('Specification sources')} className="overflow-x-auto overflow-y-hidden">
          <PageTabsTrigger value="upload">{t('Registered Spec')}<TabCount>{specs.data ? all.filter(item => item.source === 'upload').length : '—'}</TabCount></PageTabsTrigger>
          <PageTabsTrigger value="generated">{t('Generated from Code')}<TabCount>{specs.data ? all.filter(item => item.source === 'generated').length : '—'}</TabCount></PageTabsTrigger>
          <PageTabsTrigger value="compare">{t('Spec vs code')}<TabCount>{specs.data ? pairs.length : '—'}</TabCount></PageTabsTrigger>
        </PageTabsList>
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3">
          <div className="relative w-full max-w-sm"><Icon name="search" className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-faint" /><Input type="search" className="pl-8" aria-label={t('Search specifications')} placeholder={t('Search specifications')} value={query} onChange={e => setQuery(e.target.value)} /></div>
        </div>
        <TabsContent value={source} className="mt-0">
      {specs.isLoading ? <Loading /> : specs.error ? <ErrorState error={specs.error} what="specifications" onRetry={() => void specs.refetch()} /> : source === 'compare' ? <SpecComparison pairs={shownPairs} uploads={all.filter(item => item.source === 'upload' && matches(item.service))} onOpenUpload={setSelected} /> : !rows.length ? <Empty title={query ? 'No matching specifications' : source === 'upload' ? 'No registered specifications' : 'No generated specifications'} text={query ? 'Try a different search or filter.' : source === 'upload' ? 'Upload an OpenAPI document or import from an approved directory.' : 'Run a code scan to generate OpenAPI documents.'} /> :
        <Table className="min-w-[900px] table-fixed"><TableHeader><TableRow>{(source === 'upload' ? [['Service'], ['Version', 'w-36 text-center'], ['Source', 'w-48 text-center'], ['Operations', 'w-24 text-center'], ['Status', 'w-32 text-center'], ['Updated', 'w-44 text-center'], ['Actions', 'w-24 text-right']] : [['Service'], ['Repository', 'w-56'], ['Commit', 'w-28'], ['Operations', 'w-28 text-center'], ['Scan time', 'w-44 text-center']]).map(([name, className]) => <TableHead key={name} className={className}>{name === 'Actions' ? <span className="sr-only">{t(name)}</span> : lang === 'ko' && source === 'upload' ? koUploadHeaders[name!] ?? t(name!) : t(name!)}</TableHead>)}</TableRow></TableHeader>
          <TableBody key={source}>{rows.map((s, i) => <motion.tr key={s.spec_id} className={cn(rowClass, 'cursor-pointer')} onClick={() => setSelected(s)} initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ duration: 0.18, delay: Math.min(i, 12) * 0.02 }}>
            <TableCell><button type="button" className="block max-w-full truncate text-left font-medium hover:underline" title={s.service}>{s.service}</button></TableCell>
            {source === 'upload' ? <>
              <TableCell className="text-center"><span className="block truncate text-[14px]" title={s.info.version}>{s.info.version}</span></TableCell>
              <TableCell className="text-center"><Origin item={s} /></TableCell>
              <TableCell className="text-center tabular-nums">{s.operation_count}</TableCell>
              <TableCell className="text-center"><Status item={s} /></TableCell>
              <TableCell className="text-center"><Time value={s.created_at} why="Not available" /></TableCell>
              <TableCell className="text-right"><div className="flex items-center justify-end gap-1"><Button variant="ghost" size="icon-sm" aria-label={t('Update Spec for {service}', { service: s.service })} title={t('Update Spec')} onClick={e => { e.stopPropagation(); setUploadTarget({ service: s.service, logicalSpecId: s.logical_spec_id ?? undefined }); }}><RefreshCw className="size-4" /></Button><Button variant="ghost" size="icon-sm" aria-label={t('Delete specification {service}', { service: s.service })} title={t('Delete specification')} onClick={e => { e.stopPropagation(); removeSpec.reset(); setDeleteTarget(s); }}><Trash2 className="size-4" /></Button></div></TableCell>
            </> : <>
              <TableCell><span className="block truncate text-[14px]" title={s.repo?.name}>{s.repo?.name ?? '—'}</span></TableCell>
              <TableCell><Commit item={s} /></TableCell>
              <TableCell className="text-center tabular-nums">{s.operation_count}</TableCell>
              <TableCell className="text-center"><Time value={s.created_at} why="Not available" /></TableCell>
            </>}
          </motion.tr>)}</TableBody></Table>}
        </TabsContent>
      </Tabs>
    </Section>
    {uploadTarget && <Upload serviceName={uploadTarget.service} logicalSpecId={uploadTarget.logicalSpecId} existingSpecs={all.filter(item => item.source === 'upload')} generatedServices={all.filter(item => item.source === 'generated').map(item => item.service)} onClose={() => setUploadTarget(null)} onUploaded={setJobId} />}{selected && <SpecificationBody item={selected} onClose={() => setSelected(null)} onRenamed={service => setSelected({ ...selected, service })} />}
    {deleteTarget && <Editor title="Delete specification?" onClose={() => setDeleteTarget(null)}><div className="grid gap-4"><Note>{t('Delete the registered specification for {service} and all its uploaded versions? Related analysis results will also be removed.', { service: deleteTarget.service })}</Note>{removeSpec.error && <ErrorState error={removeSpec.error} what="specification" flush />}<div className="flex justify-end gap-2"><Button variant="outline" onClick={() => setDeleteTarget(null)}>{t('Cancel')}</Button><Button variant="destructive" disabled={removeSpec.isPending} onClick={() => removeSpec.mutate(undefined, { onSuccess: () => setDeleteTarget(null) })}>{t('Delete specification')}</Button></div></div></Editor>}
  </MotionConfig>;
}
