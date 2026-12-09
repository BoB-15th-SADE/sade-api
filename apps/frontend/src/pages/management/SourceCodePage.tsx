import { UploadZone, uploadSize } from '../../components/upload-zone';
import { useId, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router';
import { AnimatePresence, MotionConfig, motion } from 'motion/react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useJob } from '../../api/hooks';
import { useRun } from '../../api/run';
import { apiGet, ApiError, request } from '../../api/client';
import { useManagement, useManagementWrite, type Source, type Scan, type ScanDetail, type Connections, type Repositories, type Scans, type Inventories, type CiWorkflow, type CodeScanAuth, type DeploymentRepository } from '../../api/management';
import { PageTabsList, PageTabsTrigger, TabCount } from '../../components/page-tabs';
import { Tabs, TabsContent } from '@/components/ui/tabs';
import { PageHead } from '../../layout/Shell';
import { Section } from '../../components/section';
import { Empty, ErrorState, Loading } from '../../components/states';
import { Hint, Tag, Time, type Tone } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { cn } from '@/lib/utils';
import { FileArchive, FolderClosed, Pencil, Building2Icon, CheckIcon, ChevronRightIcon, GitBranchIcon, GlobeIcon, ServerIcon, Trash2Icon } from 'lucide-react';
import { Editor, Field, Note, Download } from './shared';
import { ScanOptionsEditor } from './ScanOptionsEditor';
import { AppliedScanOptions } from './AppliedScanOptions';
import { scanBody, type ScanOptions } from './scan-options';
import { RouteMaps, groupRouteMaps } from './RouteMapView';
import { ColumnFilter, DateRangeFilter, inRange, type ColumnOption, type DateRange } from './column-filter';

// Motion is used only where state changes: progress, rows arriving, panels opening. Reduced motion skips it.
const spring = { type: 'spring', stiffness: 260, damping: 32 } as const;
const reveal = { initial: { height: 0, opacity: 0 }, animate: { height: 'auto', opacity: 1 }, exit: { height: 0, opacity: 0 }, transition: { duration: 0.18 } } as const;
const rowIn = (index: number) => ({ initial: { opacity: 0, y: 4 }, animate: { opacity: 1, y: 0 }, transition: { duration: 0.18, delay: Math.min(index, 10) * 0.02 } });
// Fixed widths: filtering or selecting never re-measures the columns. Names take the rest and truncate.
const INVENTORY_WIDTH = ['w-36', undefined, 'w-20', 'w-24', 'w-32', 'w-32', 'w-40', 'w-28'];
const rowClass = 'border-b border-line transition-colors hover:bg-hover data-[state=selected]:bg-muted';

const ACTIVE = ['queued', 'running'];
const STAGES = [['source', 'Reading repository'], ['parse', 'Analyzing code'], ['save', 'Saving results']] as const;
const STATUS_TONE: Record<string, Tone> = { done: 'ok', completed: 'ok', partial: 'amber', failed: 'danger', superseded: 'neutral', queued: 'neutral', running: 'neutral' };

function splitRepo(name: string) {
  const separator = name.indexOf('/');
  return separator < 0 ? { owner: null, repo: name } : { owner: name.slice(0, separator), repo: name.slice(separator + 1) };
}

function Bar({ value, className, tone = 'primary' }: { value: number; className?: string; tone?: 'primary' | 'ok' | 'danger' }) {
  return <div aria-hidden className={cn('h-1.5 overflow-hidden rounded-full bg-sunk', className)}>
    <motion.div className={cn('h-full rounded-full', tone === 'ok' ? 'bg-ok' : tone === 'danger' ? 'bg-danger' : 'bg-primary')} initial={false} animate={{ width: `${Math.max(0, Math.min(100, value))}%` }} transition={spring} />
  </div>;
}

const ENVIRONMENTS = [
  { value: 'github', label: 'GitHub.com', host: 'github.com', icon: GlobeIcon },
  { value: 'ghe', label: 'Enterprise Cloud (GHE.com)', host: 'SUBDOMAIN.ghe.com', icon: Building2Icon },
  { value: 'server', label: 'Enterprise Server', host: 'Self-hosted server', icon: ServerIcon },
] as const;

// Three cards instead of a dropdown: the choice changes which address and token the form asks for.
function EnvironmentPicker({ value, onChange }: { value: string; onChange: (value: string) => void }) {
  const t = useT();
  return <fieldset className="grid gap-1.5"><legend className="mb-1.5 text-sm font-medium">{t('GitHub environment')}</legend>
    <div role="radiogroup" aria-label={t('GitHub environment')} className="grid gap-2 sm:grid-cols-3">{ENVIRONMENTS.map(({ value: option, label, host, icon: Glyph }) => {
      const checked = value === option;
      return <label key={option} className={cn('relative flex cursor-pointer items-center gap-3 rounded-lg border px-3.5 py-3 transition-colors has-[:focus-visible]:ring-[3px] has-[:focus-visible]:ring-ring/50', checked ? 'border-primary bg-primary-softer' : 'border-input hover:bg-hover')}>
        <input type="radio" name="github-environment" value={option} checked={checked} onChange={() => onChange(option)} className="sr-only" />
        <span className={cn('flex size-8 shrink-0 items-center justify-center rounded-md', checked ? 'bg-primary text-primary-foreground' : 'bg-sunk text-muted-foreground')}><Glyph className="size-4" /></span>
        <span className="grid min-w-0"><span className="text-sm font-medium">{label}</span><span className="truncate font-mono text-xs text-muted-foreground">{option === 'server' ? t(host) : host}</span></span>
        {checked && <motion.span layoutId="environment-check" className="absolute top-2 right-2 text-primary" transition={spring}><CheckIcon className="size-3.5" /></motion.span>}
      </label>;
    })}</div>
  </fieldset>;
}

type Repository = Repositories['items'][number];
// Branch choice inside the repository table: default branch first and marked, monospace names, truncation said out loud.
function BranchSelect({ repo, value, disabled, onChange }: { repo: Repository; value: string; disabled: boolean; onChange: (branch: string) => void }) {
  const t = useT();
  const branches = repo.default_branch ? [repo.default_branch, ...repo.branches.filter(b => b !== repo.default_branch)] : repo.branches;
  return <Select value={value} disabled={disabled} onValueChange={onChange}>
    <SelectTrigger size="sm" className="mx-auto w-full min-w-0 font-mono text-xs" aria-label={t('Branch') + ' ' + repo.name}><GitBranchIcon className="size-3.5" /><SelectValue placeholder={t('Branch')}>{value}</SelectValue></SelectTrigger>
    <SelectContent position="popper" align="center" className="max-h-72">{branches.map(branch => <SelectItem key={branch} value={branch} className="font-mono text-xs">{branch}{branch === repo.default_branch && <span className="ml-auto rounded bg-sunk px-1.5 py-0.5 font-sans text-[12px] text-muted-foreground">{t('default')}</span>}</SelectItem>)}
      {repo.branches_truncated && <p className="border-t px-2 py-1.5 text-[12px] text-muted-foreground">{t('Only the first branches are listed.')}</p>}
    </SelectContent>
  </Select>;
}

function Connect({ hasConnections }: { hasConnections: boolean }) {
  const t = useT(), save = useManagementWrite('POST','/sources/code');
  const [open,setOpen] = useState(!hasConnections);
  const [environment,setEnvironment] = useState('github'), [base,setBase] = useState(''), [token,setToken] = useState('');
  async function submit(e: FormEvent) { e.preventDefault(); try { await save.mutateAsync({ provider: 'github', base_url: base.trim(), token: token.trim() }); setToken(''); setBase(''); } catch { /* shown below */ } }
  return <Section className="rounded-none border-0 shadow-none" title={t('Add GitHub connection')} aside={hasConnections && <Button variant="outline" size="sm" aria-expanded={open} onClick={() => setOpen(v => !v)}>{t(open ? 'Hide form' : 'Add another')}</Button>}>
    <AnimatePresence initial={false}>{open && <motion.div key="form" className="overflow-hidden" {...reveal}><form className="grid gap-4 p-5" autoComplete="off" onSubmit={submit}>
      <EnvironmentPicker value={environment} onChange={value => { setEnvironment(value); setBase(''); }} />
      <div className="grid gap-4 md:grid-cols-2">
        <Field label={environment === 'github' ? 'GitHub organization URL or user URL' : environment === 'ghe' ? 'GHE.com address' : 'Enterprise Server address'}><Input type="url" value={base} onChange={e => setBase(e.target.value)} required placeholder={environment === 'github' ? 'https://github.com/OWNER' : environment === 'ghe' ? 'https://company.ghe.com' : 'https://github.company.com'} /></Field>
        <Field label={environment === 'github' ? 'Access token (optional)' : 'Access token'}><Input type="password" autoComplete="off" value={token} onChange={e => setToken(e.target.value)} required={environment !== 'github'} maxLength={1000} placeholder="github_pat_…" /></Field></div>
      {environment === 'github' && !token.trim() && <Note>{t('Without a token, only public repositories can be scanned.')}</Note>}
      {save.error && <ErrorState error={save.error} what="connection" title="Could not connect" flush message={environment === 'github' && !token.trim() && save.error instanceof ApiError && save.error.problem.detail === 'GitHub API returned HTTP 403' ? 'GitHub의 비인증 REST API는 요청 IP당 시간당 60회로 제한됩니다.' : undefined} />}<Button className="justify-self-end" type="submit" disabled={save.isPending || !base.trim() || (environment !== 'github' && !token.trim())}>{t(save.isPending ? 'Connecting…' : 'Check and connect')}</Button>
    </form></motion.div>}</AnimatePresence>
  </Section>;
}

// One running or queued scan: repository, the three worker stages and an animated bar.
function ActiveScan({ scan }: { scan: Scan }) {
  const t = useT(), current = STAGES.findIndex(([key]) => key === scan.stage);
  return <motion.li layout className="grid gap-2 px-5 py-3" {...reveal}>
    <div className="flex flex-wrap items-center justify-between gap-2 text-sm"><span className="font-medium">{scan.repo ?? '—'}{scan.branch && <span className="ml-2 font-mono text-xs text-muted-foreground">{scan.branch}</span>}</span><span className="tabular-nums text-muted-foreground">{t(scan.status)}, {scan.progress}%</span></div>
    <Bar value={scan.progress} />
    <ScanCounts scan={scan} />
    <ol className="flex flex-wrap gap-x-4 gap-y-1 text-xs" aria-label={t('Scan stages')}>{STAGES.map(([key,label],i) => <li key={key} className={cn('flex items-center gap-1.5', i < current ? 'text-muted-foreground' : i === current ? 'font-medium text-foreground' : 'text-faint')}><span aria-hidden className={cn('size-1.5 rounded-full', i < current ? 'bg-ok' : i === current ? 'bg-primary' : 'bg-line')} />{t(label)}</li>)}</ol>
  </motion.li>;
}

const UPLOAD_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
// Folders the scan never reads: not sent, so a folder upload stays small.
const NOT_SENT = /(^|\/)(node_modules|\.git)(\/|$)/;
const nameFrom = (text: string) => text.replace(/\.zip$/i, '').replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^[^A-Za-z0-9]+/, '').slice(0, 100);

// Code from a computer: one zip, or a folder whose files the browser sends with their paths. It is scanned like a
// repository with no commit history, so owners and change times stay unknown.
function LocalUpload({ uploads, onDetails }: { uploads: Scan[]; onDetails: (scan: Scan) => void }) {
  const t = useT(), upload = useManagementWrite<{ job_id: string; scan_id: string }>('POST', '/sources/code/uploads');
  const [editingName, setEditingName] = useState(false);
  const picker = useRef<HTMLInputElement>(null);
  const [name, setName] = useState(''), [files, setFiles] = useState<File[]>([]), [kind, setKind] = useState<'zip' | 'folder' | null>(null);
  const size = files.reduce((sum, file) => sum + file.size, 0);
  // Newest first, as the scan list comes: the first scan under a name is its latest.
  const byName = new Map<string, Scan[]>();
  for (const scan of uploads) {
    const label = (scan.repo ?? '').replace(/^upload\//, '');
    byName.set(label, [...(byName.get(label) ?? []), scan]);
  }
  const pick = (list: FileList | null) => {
    const as = list?.[0]?.webkitRelativePath ? 'folder' : 'zip';
    const all = [...(list ?? [])].filter(file => as === 'zip' || !NOT_SENT.test(file.webkitRelativePath));
    setEditingName(false);
    setFiles(all); setKind(all.length ? as : null); upload.reset();
    if (all[0]) setName(nameFrom(as === 'zip' ? all[0].name : all[0].webkitRelativePath.split('/')[0] ?? ''));
  };
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!kind || !UPLOAD_NAME.test(name)) return;
    const form = new FormData();
    form.set('name', name);
    for (const file of files) form.append('files', file, kind === 'folder' ? file.webkitRelativePath : file.name);
    await upload.mutateAsync(form);
    setFiles([]); setKind(null); setName('');
    if (picker.current) picker.current.value = '';
  };
  return <section className="grid min-w-0 grid-cols-1 gap-3 border-t border-line px-5 py-4" aria-label={t('Upload code')}>
    <div><h3 className="m-0 text-sm font-medium">{t('Upload code')}</h3>
      <p className="m-0 mt-1 text-xs text-muted-foreground">{t('Scan code that is not on GitHub: one zip file or a folder. With no commit history, owners and change times are unknown.')}</p></div>
    <form className="grid min-w-0 grid-cols-1 gap-3" onSubmit={e => void submit(e)}>
      <div className="@container">
        <div className={cn('grid min-w-0 items-center gap-2', kind && '@min-[32rem]:grid-cols-[minmax(0,1fr)_auto]')}>
          <UploadZone inputRef={picker} label={t('Drop a ZIP file or folder here')} accept=".zip"
            icon={kind === 'zip' ? FileArchive : FolderClosed} selectedName={kind ? name || files[0]?.name : undefined}
            detail={kind ? [kind === 'zip' ? 'ZIP' : t('{n} files', { n: files.length }), uploadSize(size)].join(', ') : undefined}
            onChange={e => pick(e.target.files)} folderPicker={{ skipDirectory: dir => NOT_SENT.test(dir) }} />
          {kind && <div className="flex min-w-0 flex-wrap items-center gap-2">
            {editingName || !UPLOAD_NAME.test(name)
              ? <Input aria-label={t('Name')} autoFocus value={name} onChange={e => setName(e.target.value)}
                  className="w-40 max-w-full" aria-invalid={!UPLOAD_NAME.test(name)} />
              : <Button type="button" size="icon-sm" variant="ghost" aria-label={t('Edit project name')} title={t('Edit project name')}
                  onClick={() => setEditingName(true)}><Pencil /></Button>}
            <Button type="submit" size="sm" className="flex-1" disabled={upload.isPending || !UPLOAD_NAME.test(name)}>{t(upload.isPending ? 'Uploading…' : 'Upload and scan')}</Button>
          </div>}
        </div>
      </div>
      {kind && !UPLOAD_NAME.test(name) && <p className="m-0 text-xs text-danger">{t("Name may use letters, digits, '.', '_' and '-'")}</p>}
      {upload.error && <ErrorState error={upload.error} what="upload" title="Could not upload the code" flush />}
    </form>
    {byName.size > 0 && <ul className="m-0 grid list-none gap-2 p-0" aria-label={t('Uploaded code scans')}>
      {[...byName].map(([label, scans]) => <UploadRow key={label} label={label} scans={scans} onDetails={onDetails} />)}
    </ul>}
  </section>;
}

// Removing code maps again without it: show the new results once they are ready, like a log deletion does.
// Called on the click, not on success: the removed row unmounts before a per-call callback would run.
function useFollowNextRun() {
  const { latest, watchNextRun } = useRun();
  return () => { const before = latest?.run?.run_id; if (before) watchNextRun(before); };
}

// One uploaded name: its latest scan, and Disconnect, which removes every upload under the name and its results.
function UploadRow({ label, scans, onDetails }: { label: string; scans: Scan[]; onDetails: (scan: Scan) => void }) {
  const t = useT(), [confirm, setConfirm] = useState(false), followNextRun = useFollowNextRun();
  const remove = useManagementWrite<{ removed_scans: number; removed_inventories: number }>('DELETE', `/sources/code/uploads/${encodeURIComponent(label)}`);
  const latest = scans[0], scanning = scans.some(scan => ACTIVE.includes(scan.status));
  return <li className="flex flex-wrap items-center justify-between gap-2 rounded border border-line px-3 py-2 text-sm">
    <span className="grid gap-0.5"><span className="font-medium">{label}
      {scans.length > 1 && <span className="ml-2 text-xs font-normal text-muted-foreground">{t('{n} uploads', { n: scans.length })}</span>}</span>
      <ScanCounts scan={latest} reason={false} /></span>
    <span className="flex flex-wrap items-center gap-2"><Tag tone={noApi(latest) ? 'amber' : STATUS_TONE[latest.status] ?? 'neutral'}>{t(latest.status)}</Tag>
      <Button variant="ghost" size="sm" disabled={!latest.scan_id} onClick={() => onDetails(latest)}>{t('Scan details')}</Button>
      <Button variant="ghost" size="sm" disabled={scanning} title={scanning ? t('Disconnect after the scan ends') : undefined} onClick={() => setConfirm(true)}>{t('Disconnect')}</Button></span>
    {confirm && <Editor title="Disconnect uploaded code" onClose={() => setConfirm(false)}><div className="grid gap-4">
      <Note>{t('Disconnect removes the uploaded files of {name}, their scans and code inventories, and maps again without them.', { name: label })}</Note>
      {remove.error && <ErrorState error={remove.error} what="upload" title="Could not remove the uploaded code" flush />}
      <div className="flex justify-end gap-2"><Button variant="outline" onClick={() => setConfirm(false)}>{t('Cancel')}</Button>
        <Button variant="destructive" disabled={remove.isPending} onClick={() => { followNextRun(); remove.mutate(undefined, { onSuccess: () => setConfirm(false) }); }}>{t('Disconnect')}</Button></div>
    </div></Editor>}
    <NoApiReason scan={latest} />
  </li>;
}

// A finished scan that found no API, and why, from what it read. "Files found" counts only files the scanner reads (the
// sources of a supported framework, build and deployment files), so none found means the code is in a language or
// layout it does not read; files found but no API means no route of a supported framework was recognized in them.
const noApi = (scan: Scan) => scan.status === 'done' && scan.api_count === 0;
const SUPPORTED = 'Supported: Spring Boot (Java, Kotlin), Express, NestJS, Fastify, Next.js, Laravel, Symfony, Slim and PHP.';
// `unresolved`: whether the scan's issues name routes it found but could not resolve, known only from the scan details
// (undefined in lists). Only what the counts prove is said: older scans without counts get no reason.
function noApiReason(scan: Scan, unresolved?: boolean): string | null {
  const files = scan.fetch ?? scan.files;
  if (!noApi(scan) || !files) return null;
  if (files.identified === 0) return 'No source file of a supported framework was found, so no API could be read.';
  if (files.read === 0) return 'The files found could not be read, so no API could be read.';
  if (unresolved === undefined) return 'No API was recognized in the files read. Scan details show why.';
  return unresolved ? null : 'Files were read, but no route of a supported framework was found in them.';
}
function NoApiReason({ scan, unresolved }: { scan: Scan; unresolved?: boolean }) {
  const t = useT(), reason = noApiReason(scan, unresolved);
  return reason && <span className="basis-full text-xs text-amber" data-no-api-reason="">{t(reason)} {t(SUPPORTED)}</span>;
}

// How far reading the source has gone, in files, and the APIs a finished scan found (and, with none, why, unless the
// caller shows the reason on a line of its own).
function ScanCounts({ scan, reason = true, unresolved }: { scan: Scan; reason?: boolean; unresolved?: boolean }) {
  const t = useT(), files = scan.fetch ?? scan.files;
  if (!files && scan.api_count == null) return null;
  return <p className="m-0 flex flex-wrap gap-x-4 text-xs tabular-nums text-muted-foreground" data-scan-counts="">
    {files && <span>{t('{identified} files found, {read} read', { identified: files.identified, read: files.read })}</span>}
    {!!scan.fetch?.unread && <span className="text-amber">{t('{n} files could not be read', { n: scan.fetch.unread })}</span>}
    {scan.api_count != null && <span>{t('{n} APIs', { n: scan.api_count })}</span>}
    {reason && <NoApiReason scan={scan} unresolved={unresolved} />}
  </p>;
}

// The commit read and how the source came in: files read, and the chosen files that could not be read.
function ScanSource({ scan, unresolved }: { scan: Scan; unresolved?: boolean }) {
  const t = useT(), commit = scan.commit, fetch = scan.fetch;
  if (!commit && !fetch) return null;
  return <section className="grid gap-2 text-sm" aria-label={t('Source read')}>
    {commit && <p className="m-0 break-words"><span className="font-mono">{commit.sha.slice(0, 12)}</span>
      {commit.committed_at && <span className="ml-2 text-muted-foreground"><Time value={commit.committed_at} why="Not available" /></span>}
      {commit.author && <span className="ml-2 text-muted-foreground">{commit.author}</span>}
      {commit.message && <span className="ml-2 text-muted-foreground">{commit.message}</span>}</p>}
    <ScanCounts scan={scan} unresolved={unresolved} />
    {!!fetch?.unread && <details className="rounded border border-border px-3 py-2">
      <summary className="cursor-pointer">{t('Files that could not be read')}</summary>
      <p className="mb-1 mt-2 text-xs text-muted-foreground">{t('Over a read limit, stored in Git LFS, or not UTF-8. APIs in these files are missing from the results.')}</p>
      <ul className="m-0 grid list-none gap-0.5 p-0 font-mono text-xs [overflow-wrap:anywhere]">{fetch.unread_examples.map(path => <li key={path}>{path}</li>)}
        {fetch.unread > fetch.unread_examples.length && <li className="text-muted-foreground">{t('and {n} more', { n: fetch.unread - fetch.unread_examples.length })}</li>}</ul>
    </details>}
  </section>;
}

function ScanCell({ scan, onDetails }: { scan: Scan; onDetails: (scan: Scan) => void }) {
  const t = useT(), percent = scan.status === 'done' ? 100 : scan.progress, terminal = ['failed','superseded'].includes(scan.status);
  const reason = noApiReason(scan);
  return <Button variant="ghost" className="h-auto flex-col gap-1 py-1.5" disabled={!scan.scan_id} onClick={() => onDetails(scan)} title={reason ? `${t(reason)} ${t(SUPPORTED)}` : undefined}>
    <span className="flex items-center gap-1.5"><span aria-hidden className={cn('size-1.5 rounded-full', reason ? 'bg-amber' : scan.status === 'done' ? 'bg-ok' : scan.status === 'failed' ? 'bg-danger' : ACTIVE.includes(scan.status) ? 'bg-primary' : 'bg-faint')} />{t(scan.status)}{!terminal && ` (${percent}%)`}</span>
    {reason && <span className="text-xs text-amber">{t('{n} APIs', { n: 0 })}</span>}
    {!terminal && scan.status !== 'done' && <Bar value={percent} className="h-1 w-16" />}
  </Button>;
}

function DeploymentEvidenceSettings({ sourceId, repo, onClose }: { sourceId: string; repo: string; onClose: () => void }) {
  const t = useT(), client = useQueryClient();
  const path = `/sources/code/${sourceId}/deployment-repository`, query = { repo };
  const setting = useManagement<DeploymentRepository | null>(path, query);
  const save = useMutation({
    mutationFn: async (enabled: boolean) => {
      if (enabled) {
        return (await request<DeploymentRepository>('PUT', path, {
          body: { repo, deployment_source_id: sourceId, deployment_repo: repo },
        })).data;
      }
      await request('DELETE', path, { query });
      return null;
    },
    onSuccess: value => { client.setQueryData(['management', path, query], value); },
  });
  const link = setting.data;
  return <Editor title="Deployment evidence settings" onClose={onClose}>
    <div className="grid gap-4">
      <p className="[overflow-wrap:anywhere] font-mono text-sm">{repo}</p>
      {setting.isPending ? <Loading rows={1} /> : setting.error ? <ErrorState error={setting.error} what="deployment evidence" onRetry={() => void setting.refetch()} flush />
        : link && link.deployment_repo !== repo.toLowerCase() ? <Note>{t('Deployment evidence comes from {repo}.', { repo: link.deployment_repo })}</Note>
        : <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={!!link} disabled={save.isPending || setting.isFetching}
            onChange={event => save.mutate(event.target.checked)} />
          {t('Use deployment evidence from this repository')}
        </label>}
      {save.error && <ErrorState error={save.error} what="deployment evidence" flush />}
    </div>
  </Editor>;
}

function GitHub({ source, scans, history, onDetails }: { source: Source; scans: Scan[]; history: Scan[]; onDetails: (scan: Scan) => void }) {
  const t = useT(), [cursor,setCursor] = useState<string | null>(null), [selected,setSelected] = useState<Record<string,string>>({}), [confirm,setConfirm] = useState(false);
  const [publicInput,setPublicInput] = useState(''), [publicRepo,setPublicRepo] = useState(''), [inputError,setInputError] = useState(''), [repoSearch,setRepoSearch] = useState('');
  const [optionRepo, setOptionRepo] = useState<string | null>(null);
  const [deploymentEvidenceRepo, setDeploymentEvidenceRepo] = useState<string | null>(null);
  const [optionsByRepo, setOptionsByRepo] = useState<Record<string, ScanOptions>>({});
  function changeSelection(next: Record<string, string>) {
    setSelected(next);
    setOptionsByRepo(options => Object.fromEntries(Object.entries(options).filter(([name, saved]) =>
      saved.branch === (next[name] ?? seen.current.get(name)?.default_branch))));
  }
  const ownerUrl = /^https:\/\/github\.com\/[^/]+\/?$/i.test(source.base_url);
  const repos = useManagement<Repositories>(`/sources/code/${source.source_id}/repos`, { cursor, repo: source.authenticated || ownerUrl ? undefined : publicRepo }, source.authenticated || ownerUrl || !!publicRepo);
  const start = useManagementWrite('POST',`/sources/code/${source.source_id}/scans`), remove = useManagementWrite('DELETE',`/sources/code/${source.source_id}`);
  const [workflowTarget, setWorkflowTarget] = useState<{ repo: string; branch: string } | null>(null);
  const workflow = useMutation({
    mutationFn: async (body: { repo: string; branch: string }) =>
      (await request<CiWorkflow>('POST', `/sources/code/${source.source_id}/ci-workflow`, { body })).data,
  });
  const [submitting,setSubmitting] = useState(false), [queued,setQueued] = useState(0), [batchError,setBatchError] = useState('');
  // An optional external configuration repository (Spring Cloud Config git backend), read with every selected repository.
  // Picked from the connected repositories that are not selected for scanning; at most one, since a scan takes one.
  // Opening or closing the section starts it empty, so a closed section never sends a configuration repository.
  const [configOpen,setConfigOpen] = useState(false), [configRepo,setConfigRepo] = useState(''), [configRef,setConfigRef] = useState('');
  const configId = useId();
  const toggleConfig = () => { setConfigOpen(open => !open); setConfigRepo(''); setConfigRef(''); };
  const [visibility,setVisibility] = useState<string[]>([]), [branches,setBranches] = useState<string[]>([]), [progress,setProgress] = useState<string[]>([]), [scanRange,setScanRange] = useState<DateRange>({ from: '', to: '' });
  // Repositories seen on any page, so the selected view can list picks from other pages too.
  const seen = useRef(new Map<string, Repository>()), [onlySelected,setOnlySelected] = useState(false);
  for (const r of repos.data?.items ?? []) seen.current.set(r.name, r);
  if (configRepo in selected) { setConfigRepo(''); setConfigRef(''); }
  const configChoices = [...seen.current.values()].filter(r => !(r.name in selected));
  const pickConfig = (r: Repository, on: boolean) => { setConfigRepo(on ? r.name : ''); setConfigRef(on ? r.default_branch ?? '' : ''); };
  const selectedCount = Object.keys(selected).length, showSelected = onlySelected && selectedCount > 0;
  const [workflowRepo, workflowBranch] = Object.entries(selected)[0] ?? [];
  const rows = showSelected ? Object.keys(selected).flatMap(name => seen.current.get(name) ?? []) : repos.data?.items ?? [];
  // Older GitHub.com scans may belong to a deleted connection; keep their history by repository name.
  const scanOf = (name: string) => { const latest = (ownerUrl ? history : scans).find(s => s.repo === name); return latest?.status === 'done' && !latest.inventory_available ? null : latest ?? null; };
  const facts = rows.map(r => { const scan = scanOf(r.name); return { r, scan, visibility: r.private == null ? '' : r.private ? 'private' : 'public', branch: selected[r.name] ?? r.default_branch ?? '', progress: scan?.status ?? 'none' }; });
  const options = (key: 'visibility' | 'branch' | 'progress', label: (value: string) => ColumnOption['label'], mono = false): ColumnOption[] => [...facts.reduce((m, f) => m.set(f[key], (m.get(f[key]) ?? 0) + 1), new Map<string, number>())].filter(([value]) => value).map(([value, count]) => ({ value, count, mono, label: label(value) }));
  const filtersOn = visibility.length + branches.length + progress.length > 0 || !!(scanRange.from || scanRange.to);
  const shown = facts.filter(f => f.r.name.split('/').pop()?.toLowerCase().includes(repoSearch.trim().toLowerCase()) && (!visibility.length || visibility.includes(f.visibility)) && (!branches.length || branches.includes(f.branch)) && (!progress.length || progress.includes(f.progress)) && inRange(f.scan?.created_at, scanRange));
  const shownRows = shown.map(f => f.r);
  const clearFilters = () => { setVisibility([]); setBranches([]); setProgress([]); setScanRange({ from: '', to: '' }); setRepoSearch(''); };
  const active = scans.filter(s => ACTIVE.includes(s.status)), busy = submitting || active.length > 0;
  async function scanSelected() {
    const config = configOpen && configRepo ? { repo: configRepo, ref: configRef.trim() || 'main' } : null;
    setSubmitting(true); setQueued(0); setBatchError('');
    try {
      for (const [repo,branch] of Object.entries(selected)) {
        await start.mutateAsync({ ...scanBody(repo, branch, optionsByRepo[repo]), ...(config && { config }) }); setQueued(n => n + 1);
        setSelected(current => Object.fromEntries(Object.entries(current).filter(([name]) => name !== repo)));
        setOptionsByRepo(current => Object.fromEntries(Object.entries(current).filter(([name]) => name !== repo)));
      }
    } catch (e) { setBatchError(e instanceof Error ? e.message : String(e)); } finally { setSubmitting(false); }
  }
  function loadPublicRepo(e: FormEvent) {
    e.preventDefault();
    const value = publicInput.trim().replace(/^https:\/\/github\.com\//i, '').replace(/\/$/, '').replace(/\.git$/, '');
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(value)) { setInputError(t('Enter a GitHub.com repository URL or OWNER/REPO.')); return; }
    setInputError(''); setPublicRepo(value); setSelected({}); setOptionsByRepo({}); setOptionRepo(null);
  }
  return <Section className="rounded-none border-x-0 border-b-0 border-t border-line shadow-none" title={t('Connected GitHub')}>
    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line bg-sunk/40 px-5 py-3">
      <div className="flex min-w-0 items-center gap-3"><Tag tone="ok">{t(source.authenticated ? 'Token connected' : 'Public repositories only')}</Tag><span className="truncate font-mono text-[14px]">{source.base_url}</span></div>
      <div className="flex items-center gap-2 whitespace-nowrap"><Button variant="outline" size="sm" disabled={repos.isFetching || busy} onClick={() => void repos.refetch()}>{t('Refresh list')}</Button><Button variant="outline" size="sm" disabled={busy} onClick={() => setConfirm(true)}>{t('Disconnect')}</Button></div>
    </div>
    <AnimatePresence initial={false}>{active.length > 0 && <motion.section key="active" aria-label={t('Scans in progress')} className="overflow-hidden border-b border-line" {...reveal}>
      <p className="px-5 pt-3 text-xs font-medium text-muted-foreground">{t('Scans in progress')} ({active.length})</p>
      <ul className="divide-y divide-line"><AnimatePresence initial={false}>{active.map(s => <ActiveScan key={s.job_id} scan={s} />)}</AnimatePresence></ul>
    </motion.section>}</AnimatePresence>
    <div className="grid gap-3 px-5 py-4">
      {!source.authenticated && <>{!ownerUrl && <><form className="flex flex-wrap gap-2" onSubmit={loadPublicRepo}><Input className="min-w-56 flex-1" aria-label={t('Public repository URL')} placeholder="https://github.com/OWNER/REPO" value={publicInput} onChange={e => setPublicInput(e.target.value)} /><Button type="submit">{t('Load repository')}</Button></form>{inputError && <Note error>{inputError}</Note>}</>}<Note>{t('Public repositories only. GitHub allows 60 unauthenticated API requests per hour per IP; large scans may hit this limit.')}</Note></>}
      <div className="flex flex-wrap items-end gap-3"><div className="min-w-64 flex-1"><Field label="Search repositories"><Input type="search" aria-label={t('Search repositories')} value={repoSearch} onChange={e => setRepoSearch(e.target.value)} placeholder={t('Repository name')} /></Field></div><div className="flex flex-wrap items-center gap-3 whitespace-nowrap"><Button variant={showSelected ? 'secondary' : 'ghost'} size="sm" aria-pressed={showSelected} disabled={!selectedCount} title={t('Show selected only')} className={cn('tabular-nums', !selectedCount && 'text-muted-foreground')} onClick={() => setOnlySelected(on => !on)}>{t('{n} selected', { n: selectedCount })}</Button>
        {source.authenticated && ownerUrl && <Button variant="outline" disabled={selectedCount !== 1} onClick={() => setDeploymentEvidenceRepo(workflowRepo)}>{t('Deployment evidence settings')}</Button>}
        {!source.authenticated || ownerUrl ? <Button variant="outline" disabled={selectedCount !== 1 || !workflowBranch || workflow.isPending} onClick={() => {
          const target = { repo: workflowRepo, branch: workflowBranch };
          setWorkflowTarget(target);
          workflow.mutate(target);
        }}>{t('Generate CI workflow')}</Button> : null}
        <Button disabled={busy || !selectedCount || Object.values(selected).some(b => !b.trim())} onClick={() => void scanSelected()}>{t(submitting ? 'Requesting…' : 'Scan selected')}</Button></div></div>
      {/* The two build buttons are named by what they make, not what it is for: say both, before anyone clicks. */}
      {(!source.authenticated || ownerUrl) && <p className="m-0 grid gap-0.5 text-xs text-muted-foreground" data-ci-help="">
        <span>{t('Generate CI workflow: a GitHub Actions file to add to the selected repository. Each build and deploy then records which APIs the built app really registers. Spring Boot (Maven) and npm repositories only.')}</span>
        {source.authenticated && <span>{t('Deployment evidence settings: read that deploy record when the repository is scanned, so APIs in code that are not deployed are told apart. Off by default.')}</span>}
      </p>}
      <AnimatePresence initial={false}>{!!queued && <motion.div key="queued" className="overflow-hidden" {...reveal}><Note>{t('Scan requests queued')}: {queued}</Note></motion.div>}{batchError && <motion.div key="error" className="overflow-hidden" {...reveal}><Note error>{batchError}</Note></motion.div>}</AnimatePresence>
    </div>
    {repos.isLoading ? <Loading /> : repos.error ? <ErrorState error={repos.error} what="repositories" onRetry={() => void repos.refetch()} message={!source.authenticated && repos.error instanceof ApiError && repos.error.problem.detail === 'GitHub API returned HTTP 403' ? 'GitHub의 비인증 REST API는 요청 IP당 시간당 60회로 제한됩니다.' : undefined} /> : !rows.length ? <Empty title="No repositories" text={ownerUrl ? 'No repositories are available for this organization or user.' : source.authenticated ? 'This token cannot read any repository. Grant it access in GitHub and refresh.' : 'Enter a public repository URL to choose a branch.'} /> :
      <Table className="min-w-[960px] table-fixed"><TableHeader><TableRow><TableHead className="w-12"><input type="checkbox" aria-label={t('Select all shown')} disabled={busy} checked={shownRows.length > 0 && shownRows.every(r => r.name in selected)} onChange={e => { const next = { ...selected }; for (const r of shownRows) { if (e.target.checked) next[r.name] ??= r.default_branch ?? ''; else delete next[r.name]; } changeSelection(next); }} /></TableHead><TableHead>{t('Repository')}</TableHead>
        <TableHead className="w-28 text-center"><ColumnFilter label={t('Visibility')} selected={visibility} onChange={setVisibility} options={options('visibility', v => t(v === 'private' ? 'Private repository' : 'Public repository'))} /></TableHead>
        <TableHead className="w-52 text-center"><ColumnFilter label={t('Branch')} selected={branches} onChange={setBranches} options={options('branch', v => v, true)} /></TableHead>
        <TableHead className="w-36 text-center">{t('Scan options')}</TableHead>
        <TableHead className="w-44 text-center"><DateRangeFilter label={t('Last scan')} range={scanRange} onChange={setScanRange} /></TableHead>
        <TableHead className="w-40 text-center"><ColumnFilter label={t('Progress')} selected={progress} onChange={setProgress} options={options('progress', v => t(v === 'none' ? 'Not scanned' : v))} /></TableHead></TableRow></TableHeader><TableBody key={`${cursor ?? ''}:${publicRepo}`}>{!shown.length && <TableRow><TableCell colSpan={7} className="py-10 text-center text-sm text-muted-foreground">{t('No matching repositories')}{filtersOn && <Button variant="link" size="sm" onClick={clearFilters}>{t('Clear filters')}</Button>}</TableCell></TableRow>}{shown.map(({ r, scan: visibleScan },index) => {
        const isSelected = r.name in selected;
        return <motion.tr key={r.name} className={rowClass} data-state={isSelected ? 'selected' : undefined} {...rowIn(index)}><TableCell><input type="checkbox" aria-label={t('Select') + ' ' + r.name} disabled={busy} checked={isSelected} onChange={e => { const next = { ...selected }; if (e.target.checked) next[r.name] = r.default_branch ?? ''; else delete next[r.name]; changeSelection(next); }} /></TableCell><TableCell className="font-medium"><span className="block truncate" title={r.name}>{splitRepo(r.name).repo}</span></TableCell><TableCell className="text-center">{r.private == null ? '—' : <Tag tone={r.private ? 'amber' : 'neutral'}>{t(r.private ? 'Private repository' : 'Public repository')}</Tag>}</TableCell>
          <TableCell className="text-center">{isSelected ? <BranchSelect repo={r} value={selected[r.name]} disabled={busy} onChange={branch => changeSelection({ ...selected, [r.name]: branch })} /> : <span className="inline-flex h-8 max-w-full items-center px-3 font-mono text-xs"><span className="truncate" title={r.default_branch ?? undefined}>{r.default_branch ?? '—'}</span></span>}</TableCell>
          <TableCell className="text-center"><Button size="sm" variant="outline" disabled={busy || !(selected[r.name] ?? r.default_branch)}
            onClick={() => setOptionRepo(r.name)}>{t(optionsByRepo[r.name]?.branch === (selected[r.name] ?? r.default_branch) ? 'Edit scan options' : 'Scan options')}</Button></TableCell>
          <TableCell className="text-center">{visibleScan ? <Time value={visibleScan.created_at} why="Not available" /> : '—'}</TableCell>
          <TableCell className="text-center">{visibleScan ? <ScanCell scan={visibleScan} onDetails={onDetails} /> : '—'}</TableCell></motion.tr>;
      })}</TableBody></Table>}
    {/* The pager shows only when it can move: past the first page, or with a next page to load. */}
    {(source.authenticated || ownerUrl) && !showSelected && !!(cursor || repos.data?.next_cursor) && <div className="flex justify-between border-t p-3"><Button variant="ghost" disabled={!cursor} onClick={() => setCursor(null)}>{t('First page')}</Button><Button variant="ghost" disabled={!repos.data?.next_cursor} onClick={() => setCursor(repos.data!.next_cursor)}>{t('Next page')}</Button></div>}
    {/* Toggle and table follow the tab's own patterns: the outline sm button that swaps its label (Connect), the route maps'
        rotating chevron, and the repository table above. pb-16 keeps the last row clear of the
        floating chat button at the page's bottom right. */}
    {seen.current.size > 0 && <div className="border-t border-line">
      <div className="px-5 py-3"><Button variant="outline" size="sm" aria-expanded={configOpen} aria-controls={configId} onClick={toggleConfig}><ChevronRightIcon aria-hidden className={cn('size-4 shrink-0 text-muted-foreground transition-transform', configOpen && 'rotate-90')} />{t(configOpen ? 'Close configuration repository' : 'Add configuration repository')}</Button></div>
      <AnimatePresence initial={false}>{configOpen && <motion.section key="config" id={configId} aria-label={t('Configuration repository (optional)')} aria-describedby={`${configId}-help`} className="overflow-hidden pb-16" {...reveal}>
        <p id={`${configId}-help`} className="px-5 pb-3 text-sm text-muted-foreground">{t("Pick the repository that holds the app's configuration files (application.yml and so on). It is read together with the checked repositories. Leave it empty to use only each app's own settings.")}</p>
        <div className="max-h-72 overflow-y-auto border-y border-line"><Table className="min-w-[800px] table-fixed"><TableHeader><TableRow><TableHead className="w-12"><span className="sr-only">{t('Select')}</span></TableHead><TableHead>{t('Repository')}</TableHead><TableHead className="w-28 text-center">{t('Visibility')}</TableHead><TableHead className="w-52 text-center">{t('Branch')}</TableHead></TableRow></TableHeader>
          <TableBody>{!configChoices.length && <TableRow><TableCell colSpan={4} className="py-10 text-center text-sm text-muted-foreground">{t('No repositories')}</TableCell></TableRow>}{configChoices.map((r,index) => {
            const isConfig = configRepo === r.name;
            return <motion.tr key={r.name} className={rowClass} data-state={isConfig ? 'selected' : undefined} {...rowIn(index)}><TableCell><input type="checkbox" aria-label={t('Configuration repository') + ' ' + r.name} disabled={busy} checked={isConfig} onChange={e => pickConfig(r, e.target.checked)} /></TableCell><TableCell className="font-medium"><span className="block truncate" title={r.name}>{splitRepo(r.name).repo}</span></TableCell><TableCell className="text-center">{r.private == null ? '—' : <Tag tone={r.private ? 'amber' : 'neutral'}>{t(r.private ? 'Private repository' : 'Public repository')}</Tag>}</TableCell>
              <TableCell className="text-center">{isConfig ? <BranchSelect repo={r} value={configRef} disabled={busy} onChange={setConfigRef} /> : <span className="inline-flex h-8 max-w-full items-center px-3 font-mono text-xs"><span className="truncate" title={r.default_branch ?? undefined}>{r.default_branch ?? '—'}</span></span>}</TableCell></motion.tr>;
          })}</TableBody></Table></div>
      </motion.section>}</AnimatePresence>
    </div>}
    {optionRepo && <ScanOptionsEditor key={source.source_id + ':' + optionRepo + ':' + (selected[optionRepo] ?? seen.current.get(optionRepo)?.default_branch)}
      sourceId={source.source_id} repo={optionRepo} branch={selected[optionRepo] ?? seen.current.get(optionRepo)?.default_branch ?? ''}
      saved={optionsByRepo[optionRepo]?.branch === (selected[optionRepo] ?? seen.current.get(optionRepo)?.default_branch) ? optionsByRepo[optionRepo] : undefined} onClose={() => setOptionRepo(null)}
      onApply={options => {
        const next = { ...optionsByRepo };
        if (options.gateways.length || Object.keys(options.profiles).length) next[optionRepo] = options;
        else delete next[optionRepo];
        setOptionsByRepo(next);
        setOptionRepo(null);
      }} />}
    {deploymentEvidenceRepo && <DeploymentEvidenceSettings key={deploymentEvidenceRepo} sourceId={source.source_id}
      repo={deploymentEvidenceRepo} onClose={() => setDeploymentEvidenceRepo(null)} />}
    {workflowTarget && <Editor title="Generate CI workflow" onClose={() => { setWorkflowTarget(null); workflow.reset(); }}>
      <div className="grid gap-4">
        <p className="[overflow-wrap:anywhere] font-mono text-sm">{workflowTarget.repo} ({workflowTarget.branch})</p>
        {workflow.isPending && <Loading rows={2} />}
        {workflow.error && <ErrorState error={workflow.error} what="CI workflow" onRetry={() => workflow.mutate(workflowTarget)} flush />}
        {workflow.data && <CiWorkflowPreview workflow={workflow.data} />}
      </div>
    </Editor>}

    {confirm && <Editor title="Disconnect GitHub" onClose={() => setConfirm(false)}><div className="grid gap-4"><Note>{t('Disconnect removes the saved connection and token. Existing scan results remain available.')}</Note>{remove.error && <ErrorState error={remove.error} what="connection" title="Could not disconnect" flush />}<Button variant="destructive" disabled={remove.isPending} onClick={() => remove.mutate(undefined,{ onSuccess: () => setConfirm(false) })}>{t('Disconnect')}</Button></div></Editor>}
  </Section>;
}

function CiWorkflowPreview({ workflow }: { workflow: CiWorkflow }) {
  const t = useT();
  return <>
    <div className="flex flex-wrap gap-2">
      {workflow.modules.map(module => <Tag key={module.path} tone="neutral">{module.path} (JDK {module.java})</Tag>)}
    </div>
    <Field label="CI workflow YAML">
      <textarea className="min-h-60 rounded-md border bg-sunk p-3 font-mono text-xs" readOnly value={workflow.yaml} />
    </Field>
    <p className="text-sm text-muted-foreground">{t('Save this file in the selected repository at')} <code className="[overflow-wrap:anywhere]">{workflow.path}</code>.</p>
    <Note>{t('Package downloads need GitHub Packages access. To read the uploaded evidence, give the SADE GitHub connection Actions read access.')}</Note>
    <div><Button asChild><a href={`data:text/yaml;charset=utf-8,${encodeURIComponent(workflow.yaml)}`}
      download={workflow.path.split('/').at(-1)}>{t('Download YAML')}</a></Button></div>
    <Field label="Existing CI Action step">
      <textarea className="min-h-40 rounded-md border bg-sunk p-3 font-mono text-xs" readOnly value={workflow.action_yaml} />
    </Field>
    <Note>{t('Add this step after the existing build and substitute the artifact path and service name.')}</Note>
  </>;
}

type ScanRef = Pick<Scan, 'job_id' | 'repo'> & { scan_id: string };
// repo.config_source of a scan read with a configuration repository (code_inventory repo, passed through as is).
type ConfigSource = { repo: string; ref: string; commit: string | null; readable: boolean; profiles?: Record<string, string[]> };

function ConfigLine({ config }: { config: ConfigSource }) {
  const t = useT(), profiles = [...new Set(Object.values(config.profiles ?? {}).flat())];
  const source = `${config.repo} @${config.commit ? config.commit.slice(0, 7) : config.ref}`;
  return <>{profiles.length ? t('{source}, profile {profiles}', { source, profiles: profiles.join(', ') }) : source}</>;
}
function ScanResults({ scan, info, hasRoutes, onClose }: { scan: ScanRef; info?: Scan; hasRoutes: boolean; onClose: () => void }) {
  const t = useT(), detail = useManagement<ScanDetail>(`/sources/code/scans/${scan.scan_id}`,undefined,true,true);
  const job = useJob(scan.job_id), status = job.data?.status;
  const artifactWarnings = new Map<string, ScanDetail['issues'][number]>();
  const routeDetails = new Set<string>();
  const otherIssues: ScanDetail['issues'] = [];
  for (const issue of detail.data?.issues ?? []) {
    if (issue.code === 'BUILD_ARTIFACT_UNAVAILABLE' || issue.code === 'DEPLOY_ARTIFACT_UNAVAILABLE') {
      artifactWarnings.set(`${issue.code}:${issue.detail}`, issue);
    } else if (issue.artifact === 'code_inventory' &&
        ['API_MAPPING_UNRESOLVED', 'PATH_PREFIX_UNRESOLVED', 'FRAMEWORK_UNSUPPORTED'].includes(issue.code)) {
      routeDetails.add(issue.detail);
    } else {
      otherIssues.push(issue);
    }
  }
  const config = detail.data?.repo.config_source as ConfigSource | undefined;

  return <Editor title="Scan details" onClose={onClose}>{detail.isLoading && <Loading />}{detail.error && <ErrorState error={detail.error} what="scan details" flush />}
    {job.error && <ErrorState error={job.error} what="code scan" flush />}
    {job.data && <div className="mb-4 grid gap-2"><div className="flex items-center justify-between text-sm"><span>{t('Job status')}: <Tag tone={STATUS_TONE[job.data.status] ?? 'neutral'}>{t(job.data.status)}</Tag></span><span className="tabular-nums text-muted-foreground">{job.data.progress ?? 0}%</span></div><Bar value={status === 'done' ? 100 : job.data.progress ?? 0} tone={status === 'failed' ? 'danger' : status === 'done' ? 'ok' : 'primary'} /></div>}
    {job.data?.error && <Note error>{job.data.error}</Note>}
    {info && <div className="mb-4"><ScanSource scan={info} unresolved={detail.data ? routeDetails.size > 0 : undefined} /></div>}
    {detail.data && <div className="grid gap-4">
      <dl className="grid grid-cols-[max-content_1fr] gap-x-5 gap-y-2 text-sm"><dt className="text-muted-foreground">{t('Repository')}</dt><dd className="font-mono [overflow-wrap:anywhere]">{scan.repo}</dd><dt className="text-muted-foreground">{t('Commit')}</dt><dd className="font-mono [overflow-wrap:anywhere]">{detail.data.repo.commit ?? t('Not resolved')}</dd>{config && <><dt className="text-muted-foreground">{t('Configuration source')}</dt><dd className="font-mono [overflow-wrap:anywhere]"><ConfigLine config={config} /></dd></>}<dt className="text-muted-foreground">{t('Scan status')}</dt><dd>{t(detail.data.scan_status ?? (job.data?.status === 'failed' ? 'failed' : 'Pending'))}</dd></dl>
      {routeDetails.size > 0 ? <Note>
        <strong className="block">{t('Some API routes need review')}</strong>
        <ul className="mt-1 list-disc space-y-1 pl-5">{[...routeDetails].map(reason =>
          <li key={reason} className="[overflow-wrap:anywhere]">{reason}</li>)}</ul>
      </Note> : info?.api_count === 0 && info.status === 'done' && detail.data.artifacts.some(a => a.name === 'code_inventory' && a.scan_status !== 'failed') &&
        <Note>{t('No APIs found')}</Note>}
      {[...artifactWarnings].map(([key, issue]) => <Note key={key} error>
        <strong className="block">{t(issue.code === 'BUILD_ARTIFACT_UNAVAILABLE' ? 'CI build evidence unavailable' : 'Deployment evidence unavailable')}</strong>
        <span>{issue.detail.split(/(?<=\.)\s+/).map(sentence => {
          const service = /^Deployment evidence did not match the indexed CI build for ([A-Za-z0-9_.-]+)\.$/.exec(sentence)?.[1];
          return service ? t('Deployment evidence did not match the indexed CI build for {service}.', { service }) : t(sentence);
        }).join(' ')}</span>
      </Note>)}
      {config && !config.readable && <Note>{t('The configuration repository could not be read, so only the app settings were analyzed.')}</Note>}
      <AppliedScanOptions detail={detail.data} hasRoutes={hasRoutes} onClose={onClose} />

      {detail.data.artifacts.length > 0 && <div className="grid gap-2"><p className="text-xs font-medium text-muted-foreground">{t('Artifacts')}</p><div className="flex flex-wrap gap-x-4 gap-y-2">{detail.data.artifacts.map(a => <Download key={a.name} name={a.name} href={`/api/v1/sources/code/scans/${encodeURIComponent(scan.scan_id)}/artifacts/${a.name.split('/').map(encodeURIComponent).join('/')}`} />)}</div></div>}
      {!!detail.data.build_evidence?.length && <section className="grid gap-2" aria-label={t('Build evidence')}>
        <h3 className="text-sm font-medium">{t('Build evidence')}</h3>
        {detail.data.build_evidence.map(build => <details key={build.file} className="rounded border border-border px-3 py-2 text-sm">
          <summary className="cursor-pointer break-words">{[build.service, build.profile, build.environment, build.deployment_version].filter(Boolean).join(', ')}
            <span className="ml-2 text-muted-foreground" title={build.build_sha256}>{build.build_sha256.slice(0, 12)}</span>
          </summary>
          <p className="mb-2 mt-2 text-muted-foreground">{t('Registered library routes')} {build.registered_count ?? t('Not collected')}, {t('Library route candidates')} {build.candidate_count ?? t('Not collected')}</p>
          {build.ci_build_match && <dl className="mb-2 grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1 [overflow-wrap:anywhere]">
            <dt>{t('CI build')}</dt><dd>{t(build.ci_build_match === 'match' ? 'Artifact matches' : build.ci_build_match === 'different' ? 'Artifact differs' : 'Artifact unverified')}</dd>
            {build.image_digest && <><dt>{t('Image digest')}</dt><dd className="font-mono">{build.image_digest}</dd></>}
            {build.config_revision && <><dt>{t('Configuration revision')}</dt><dd>{build.config_revision}</dd></>}
            {build.observed_at && <><dt>{t('Observed at')}</dt><dd><Time value={build.observed_at} why="Not available" /></dd></>}
            {build.registered_api_count != null && <><dt>{t('Registered app APIs')}</dt><dd>{build.registered_api_count}</dd></>}
            {build.gateway_route_count != null && <><dt>{t('Observed gateway routes')}</dt><dd>{build.gateway_route_count}</dd></>}
          </dl>}
          {build.revision_match !== 'match' && <p className="mb-2 text-muted-foreground">
            {t(build.build_inputs_match === 'match' ? 'Reused CI evidence for unchanged build inputs.' : 'Build revision needs verification against this scan.')}
            {build.build_inputs_match === 'match' && build.build_revision && <code className="ml-2" title={build.build_revision}>{build.build_revision.slice(0, 12)}</code>}
          </p>}
          {build.bytecode_complete === false && <p className="mb-2 text-muted-foreground">{t('Some library classes could not be inspected.')}</p>}
          <ul className="m-0 grid list-none gap-2 p-0">
            {build.candidates.map((route, index) => <li key={index} className="[overflow-wrap:anywhere]">
              <span className="font-mono">{route.method} {route.path}</span>
              <div className="text-xs text-muted-foreground">{route.archive}</div>
            </li>)}
          </ul>
          {(build.candidate_count ?? 0) > build.candidates.length && <p className="mt-2 text-muted-foreground">{t('Download the inventory artifact for all library candidates.')}</p>}
        </details>)}
      </section>}
      {otherIssues.length > 0 && <div className="grid gap-2"><p className="text-xs font-medium text-muted-foreground">{t('Issues')} ({otherIssues.length})</p>{otherIssues.map((i,n) => <Note key={n}><strong>{i.code}</strong><span className="block font-mono text-xs">{i.artifact} {i.at}</span><span>{i.detail}</span></Note>)}</div>}
      {!detail.data.artifacts.length && <Note>{t(job.data && ['failed','superseded'].includes(job.data.status) ? 'No artifacts were published.' : 'Artifacts appear when the scan finishes.')}</Note>}
      <Link to="/inventory?sensitive=true" className="text-primary-text underline" onClick={onClose}>{t('View sensitive APIs')}</Link></div>}
  </Editor>;
}

const CODE_SCAN_AUTH = '/sources/code/auth';

export function SourceCodePage() {
  const t = useT(), client = useQueryClient();
  const [pending, setPending] = useState(false), [error, setError] = useState<unknown>(null);
  const [token, setToken] = useState('');
  const auth = useQuery({ queryKey: [CODE_SCAN_AUTH], queryFn: ({ signal }) => apiGet<CodeScanAuth>(CODE_SCAN_AUTH, undefined, signal),
    refetchInterval: 30_000 });

  async function changeSession(method: 'POST' | 'DELETE') {
    const bearerToken = token.trim();
    setToken('');
    setPending(true);
    setError(null);
    try {
      await request(method, CODE_SCAN_AUTH, method === 'POST' ? { bearerToken } : {});
      await client.cancelQueries({ queryKey: [CODE_SCAN_AUTH] });
      const status = method === 'POST' ? await apiGet<CodeScanAuth>(CODE_SCAN_AUTH) : { required: true, authenticated: false };
      client.setQueryData([CODE_SCAN_AUTH], status);
      client.removeQueries({ queryKey: ['management'] });
      if (method === 'POST' && !status.authenticated) throw new Error(t('Open SADE over HTTPS so your browser can start a secure session.'));
    } catch (err) { setError(err); }
    finally { setPending(false); }
  }

  if (auth.data?.authenticated && !auth.error) {
    return <SourceCodeContent actions={auth.data.required && <Button variant="outline" disabled={pending}
      onClick={() => void changeSession('DELETE')}>{t('Sign out of CodeScan')}</Button>}
      sessionError={error} />;
  }

  return <><PageHead title={t('Source Code')} /><Section>
    {auth.isLoading ? <Loading rows={2} /> : auth.error ? <ErrorState error={auth.error} what="CodeScan authentication" onRetry={() => void auth.refetch()} /> :
      <form className="grid max-w-lg gap-4 p-5" onSubmit={event => { event.preventDefault(); void changeSession('POST'); }}>
        <Field label="CodeScan API token"><Input type="password" autoComplete="off" required maxLength={128}
          value={token} onChange={event => setToken(event.target.value)} /></Field>
        <div><Button type="submit" disabled={pending || !token.trim()}>{t('Unlock CodeScan')}</Button></div>
        {error != null && <ErrorState error={error} what="CodeScan authentication" flush />}
      </form>}
  </Section></>;
}

function SourceCodeContent({ actions, sessionError }: { actions?: ReactNode; sessionError: unknown }) {
  const t = useT(), sources = useManagement<Connections>('/sources/code'), scans = useManagement<Scans>('/sources/code/scans',undefined,true,true);
  const inputs = useManagement<Inventories>('/sources/code/inventories',undefined,true,true), [scan,setScan] = useState<ScanRef | null>(null);
  const followNextRun = useFollowNextRun();
  const removeInventories = useManagementWrite<{ deleted: number }>('DELETE', '/sources/code/inventories/batch');
  const [selectedInventoryIds,setSelectedInventoryIds] = useState<string[]>([]), [confirmInventoryDelete,setConfirmInventoryDelete] = useState(false);
  const items = inputs.data?.items ?? [], routes = inputs.data?.routes ?? [];
  const selectedInventories = items.filter(item => selectedInventoryIds.includes(item.id));
  const connections = new Map<string, { source: Source; sourceIds: Set<string> }>();
  for (const source of sources.data?.items ?? []) {
    const key = `${source.provider}:${source.base_url}`;
    const group = connections.get(key);
    if (group) group.sourceIds.add(source.source_id);
    else connections.set(key, { source, sourceIds: new Set([source.source_id]) });
  }
  // Route maps carry only a scan ID; the repository comes from the inventory or scan of the same scan.
  const repoOfScan = new Map<string, string>();
  for (const s of scans.data?.items ?? []) if (s.scan_id && s.repo) repoOfScan.set(s.scan_id, s.repo);
  for (const i of items) repoOfScan.set(i.scan_id, i.repo.name);
  const [params, setParams] = useSearchParams();
  const view = ['inventories', 'routes'].includes(params.get('tab') ?? '') ? params.get('tab')! : 'repositories';
  const routeScan = view === 'routes' ? params.get('scan_id') : null;
  const setView = (value: string) => setParams(value === 'repositories' ? {} : { tab: value }, { replace: true });
  return <MotionConfig reducedMotion="user"><PageHead title={t('Source Code')} actions={actions} />
    {sessionError != null && <ErrorState error={sessionError} what="CodeScan authentication" />}
    <Section><Tabs value={view} onValueChange={setView} className="gap-0">
      <PageTabsList aria-label={t('Source code views')} className="overflow-x-auto overflow-y-hidden">
        <PageTabsTrigger value="repositories">{t('Repositories')}</PageTabsTrigger>
        <PageTabsTrigger value="inventories">{t('Code inventories')}<TabCount>{inputs.data ? items.length : '—'}</TabCount></PageTabsTrigger>
        <PageTabsTrigger value="routes">{t('Route maps')}<TabCount>{inputs.data ? groupRouteMaps(routes, repoOfScan).length : '—'}</TabCount></PageTabsTrigger>
      </PageTabsList>
      <TabsContent value="repositories" className="mt-0">
    {sources.isLoading ? <Loading /> : sources.error ? <ErrorState error={sources.error} what="connections" onRetry={() => void sources.refetch()} /> : <><Connect hasConnections={connections.size > 0} />{[...connections.values()].map(({ source, sourceIds }) => <GitHub key={source.source_id} source={source} scans={scans.data?.items.filter(scan => scan.source_id && sourceIds.has(scan.source_id)) ?? []} history={scans.data?.items ?? []} onDetails={s => { if (s.scan_id) setScan({ ...s,scan_id:s.scan_id }); }} />)}</>}
    {!sources.isLoading && <LocalUpload uploads={(scans.data?.items ?? []).filter(item => item.source_id === 'upload')}
      onDetails={item => item.scan_id && setScan({ job_id: item.job_id, repo: item.repo, scan_id: item.scan_id })} />}
    {scans.error && <ErrorState error={scans.error} what="scans" flush />}
    </TabsContent><TabsContent value="inventories" className="mt-0">{inputs.isLoading ? <Loading /> : inputs.error ? <ErrorState error={inputs.error} what="code inventories" onRetry={() => void inputs.refetch()} /> : !items.length ? <Empty title="No code inventory yet" text="Connect GitHub in the Repositories tab and scan repositories." /> : <>
      <AnimatePresence initial={false}>{selectedInventories.length > 0 && <motion.div key="selection" {...reveal} className="overflow-hidden border-b border-line bg-muted/60"><div className="flex items-center gap-3 px-5 py-2.5"><span className="text-sm font-medium tabular-nums">{t('{n} selected', { n: selectedInventories.length })}</span><Button variant="ghost" size="sm" onClick={() => setSelectedInventoryIds([])}>{t('Clear selection')}</Button><Button variant="destructive" size="sm" className="ml-auto" disabled={removeInventories.isPending} onClick={() => setConfirmInventoryDelete(true)}><Trash2Icon />{t('Delete selected')}</Button></div></motion.div>}</AnimatePresence>
      <Table className="min-w-[1080px] table-fixed"><TableHeader><TableRow><TableHead className="w-12"><input type="checkbox" aria-label={t('Select all shown inventories')} checked={items.length > 0 && selectedInventories.length === items.length} onChange={event => setSelectedInventoryIds(event.target.checked ? items.map(item => item.id) : [])} /></TableHead>{['Organization','Repository name','Services','Endpoints','Changed APIs','Scan result','Code scan time','Details'].map((s,index) => <TableHead key={s} className={cn(INVENTORY_WIDTH[index], index >= 2 && 'text-center')}>{t(s)}</TableHead>)}</TableRow></TableHeader><TableBody>{items.map((i,index) => {
        const { owner, repo } = splitRepo(i.repo.name), isSelected = selectedInventoryIds.includes(i.id);
        const addedHref = i.added_apis && i.mapped_run_id && i.previous_scan_id && i.previous_mapped_run_id
          ? `/inventory?run_id=${encodeURIComponent(i.mapped_run_id)}&scan_id=${encodeURIComponent(i.scan_id)}&added_since_run_id=${encodeURIComponent(i.previous_mapped_run_id)}&added_since_scan_id=${encodeURIComponent(i.previous_scan_id)}`
          : null;
        return <motion.tr key={i.id} className={rowClass} data-state={isSelected ? 'selected' : undefined} {...rowIn(index)}>
          <TableCell><input type="checkbox" aria-label={`${t('Select code inventory')} ${i.repo.name} ${i.scan_id}`} checked={isSelected} onChange={event => setSelectedInventoryIds(current => event.target.checked ? [...current, i.id] : current.filter(id => id !== i.id))} /></TableCell>
          <TableCell className="text-muted-foreground"><span className="block truncate" title={owner ?? undefined}>{owner ?? '—'}</span></TableCell>
          <TableCell className="font-medium">{typeof i.repo.url === 'string' ? <a href={i.repo.url} target="_blank" rel="noreferrer" className="block truncate hover:underline" title={i.repo.name}>{repo}</a> : <span className="block truncate" title={i.repo.name}>{repo}</span>}</TableCell>
          <TableCell className="text-center"><Hint hint={i.services.length ? i.services.join(', ') : t('No services')}><span className="inline-block tabular-nums underline decoration-input decoration-dotted underline-offset-[3px]">{i.services.length}</span></Hint></TableCell>
          <TableCell className="text-center tabular-nums">{i.operation_count}</TableCell>
          <TableCell className="text-center tabular-nums">{i.added_apis === null || i.removed_apis === null
            ? <Hint hint={t('No prior matching scan or the scan failed.')}><span className="text-faint">—</span></Hint>
            : <Hint hint={t('APIs found only in this scan (+) or the previous matching scan (−). Partial scans may miss APIs.')}>
                <span className="inline-flex items-center gap-1 font-medium">{addedHref
                  ? <Link to={addedHref} aria-label={t('Show {count} added APIs', { count: i.added_apis })} className="text-ok underline underline-offset-2 hover:opacity-75">+{i.added_apis}</Link>
                  : <span className={i.added_apis ? 'text-ok' : 'text-faint'}>+{i.added_apis}</span>}
                  <span className="text-faint"> / </span><span className={i.removed_apis ? 'text-danger' : 'text-faint'}>−{i.removed_apis}</span></span>
              </Hint>}
          </TableCell>
          <TableCell className="text-center"><Tag tone={STATUS_TONE[i.status] ?? 'neutral'}>{t(i.status)}</Tag></TableCell>
          <TableCell className="text-center"><Time value={i.created_at} why="Not available" /></TableCell>
          <TableCell className="text-center">{i.mapped_run_id ? <Button variant="ghost" size="sm" asChild><Link to={`/inventory?run_id=${encodeURIComponent(i.mapped_run_id)}&scan_id=${encodeURIComponent(i.scan_id)}`}>{t('View details')}</Link></Button> : <span className="text-xs text-muted-foreground">{t('No mapped result')}</span>}</TableCell>
        </motion.tr>;
      })}</TableBody></Table></>}
    </TabsContent><TabsContent value="routes" className="mt-0">{inputs.isLoading ? <Loading /> : inputs.error ? <ErrorState error={inputs.error} what="code inventories" onRetry={() => void inputs.refetch()} /> : <>
      {routeScan && <div className="border-b px-5 py-2 text-sm"><Link className="text-primary-text underline" to="/code?tab=routes">{t('Show all route maps')}</Link></div>}
      <RouteMaps key={routeScan ?? 'all'} routes={routes} repoOfScan={repoOfScan} initialScanId={routeScan} /></>}</TabsContent>
    </Tabs></Section>
    {scan && <ScanResults scan={scan} hasRoutes={routes.some(route => route.scan_id === scan.scan_id)} info={scans.data?.items.find(item => item.job_id === scan.job_id)} onClose={() => setScan(null)} />}
    {confirmInventoryDelete && <Editor title="Delete code inventories?" onClose={() => setConfirmInventoryDelete(false)}><div className="grid gap-4"><Note>{t('Delete {n} selected code inventories and their flow, generated OpenAPI, and sensitive results? Scan jobs and mapping history remain.', { n: selectedInventories.length })}</Note>{removeInventories.error && <ErrorState error={removeInventories.error} what="code inventories" flush />}<div className="flex justify-end gap-2"><Button variant="outline" onClick={() => setConfirmInventoryDelete(false)}>{t('Cancel')}</Button><Button variant="destructive" disabled={removeInventories.isPending || !selectedInventories.length} onClick={() => { followNextRun(); removeInventories.mutate({ ids: selectedInventories.map(item => item.id) }, { onSuccess: () => { setSelectedInventoryIds([]); setConfirmInventoryDelete(false); } }); }}>{t('Delete selected')}</Button></div></div></Editor>}
  </MotionConfig>;
}
