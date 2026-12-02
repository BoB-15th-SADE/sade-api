import { publicDemo } from '@/lib/public-demo';
import { FileText } from 'lucide-react';
import { UploadZone, uploadSize } from '../../components/upload-zone';
import { createContext, useContext, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ApiError, apiGet, buildUrl, request } from '../../api/client';
import type { components } from '../../api/schema.gen';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { ErrorState } from '../../components/states';
import { ActionCopy } from './ActionCopy';
import { shortNumber } from './check-copy';

type Schema = components['schemas'];
type Document = Schema['DocumentView'];
type Page = Schema['PageExcerpt'];
type Suggestion = Schema['Suggestion'];
type Link = Schema['LinkView'];
type Review = Schema['ReviewView'];
type EvidenceState = Schema['EvidenceState'];

const ROOT = '/assessment-evidence';
const CHECKS = {
  '3.1.4-1': { kind: 'procedure', number: '3.1.4 ①', label: 'API changes are covered by the change procedure' },
  '3.1.4-2': { kind: 'records', number: '3.1.4 ②', label: 'API change requests, reviews, approvals and deployments are recorded' },
} as const;
type CheckId = keyof typeof CHECKS;
const supported = (id: string): id is CheckId => Object.hasOwn(CHECKS, id);
const STATUS: Record<Review['status'], string> = {
  satisfied: 'Satisfied', unsatisfied: 'Unsatisfied', insufficient: 'Insufficient evidence', not_applicable: 'Not applicable',
};
const KIND: Record<Document['kind'], string> = { procedure: 'Change procedure', records: 'Change records', mixed: 'Procedure and records' };
const inputClass = 'min-h-8 rounded-md border border-input bg-background px-2 py-1 text-sm';
const muted = 'text-sm text-muted-foreground';
type Session = { token: string; data: EvidenceState };
type Workspace = {
  enabled: boolean; visible: boolean; selected: CheckId; session: Session | null; busy: boolean;
  show: (check?: CheckId) => void; hide: () => void; choose: (check: CheckId) => void;
  setSession: (session: Session | null) => void;
  setBusy: (busy: boolean) => void;
};
const Context = createContext<Workspace | null>(null);
function useWorkspace() {
  const value = useContext(Context);
  if (!value) throw new Error('Missing evidence workspace');
  return value;
}

async function evidenceRequest<T>(token: string, method: string, path = '', body?: unknown) {
  return (await request<T>(method, ROOT + path, { body, bearerToken: token })).data;
}

export function AssessmentEvidenceProvider({ children }: { children: ReactNode }) {
  const availability = useQuery({ queryKey: ['assessment-evidence-availability'],
    enabled: !publicDemo, queryFn: ({ signal }) => apiGet<Schema['Availability']>(ROOT + '/availability', {}, signal), retry: false });
  const [visible, setVisible] = useState(false);
  const [selected, choose] = useState<CheckId>('3.1.4-1');
  const [session, setSession] = useState<Session | null>(null);
  const [busy, setBusy] = useState(false);
  const show = (check?: CheckId) => { if (check) choose(check); setVisible(true); };
  return <Context.Provider value={{ enabled: availability.data?.enabled === true, visible, selected, session, busy,
    show, hide: () => setVisible(false), choose, setSession, setBusy }}>{children}</Context.Provider>;
}

export function AssessmentEvidenceToolbar() {
  const t = useT();
  const { enabled, session } = useWorkspace();
  if (!enabled) return null;
  const decided = session?.data.reviews.filter(review => review.status !== 'insufficient').length;
  return <div className="flex flex-wrap items-center gap-3">
    <AssessmentEvidenceButton />
    {decided !== undefined && <span className={muted}>{t('Evidence pilot: {done} of {total} decided', { done: decided, total: Object.keys(CHECKS).length })}</span>}
  </div>;
}

export function AssessmentEvidenceButton({ checkId }: { checkId?: string }) {
  const t = useT();
  const { enabled, show, session, busy } = useWorkspace();
  if (!enabled || (checkId && !supported(checkId))) return null;
  const review = session?.data.reviews.find(item => item.check_id === checkId);
  return <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => show(checkId as CheckId | undefined)}>
    {checkId ? t('Evidence and review') : t('Add evidence')}
    {review && <span className={muted}>,  {t(STATUS[review.status])}</span>}
  </Button>;
}

function Field({ name, children }: { name: string; children: ReactNode }) {
  return <label className="flex min-w-0 flex-col gap-1 text-sm"><span>{name}</span>{children}</label>;
}

export function AssessmentEvidencePanel() {
  const t = useT();
  const { enabled, visible, hide, session, busy, setSession } = useWorkspace();
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (visible) heading.current?.focus();
  }, [visible]);
  if (!enabled || !visible) return null;

  return <section aria-labelledby="assessment-evidence-title" className="space-y-4 rounded-lg border border-line bg-card p-5">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 ref={heading} tabIndex={-1} id="assessment-evidence-title" className="text-base font-semibold">{t('Evidence workspace')}</h3>
      <div className="flex gap-2">
        {session && <Button variant="ghost" type="button" disabled={busy} onClick={() => setSession(null)}>{t('Lock evidence workspace')}</Button>}
        <Button variant="ghost" type="button" disabled={busy} onClick={hide}>{t('Close')}</Button>
      </div>
    </div>
    {session ? <WorkspaceBody session={session} /> : <Unlock />}
  </section>;
}

function Unlock() {
  const t = useT();
  const { setSession, busy, setBusy } = useWorkspace();
  const [token, setToken] = useState('');
  const [error, setError] = useState<unknown>(null);
  async function open(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const credential = token.trim();
      setSession({ token: credential, data: await evidenceRequest<EvidenceState>(credential, 'GET') });
    } catch (err) { setError(err); } finally { setBusy(false); }
  }
  return <form onSubmit={open} className="flex flex-wrap items-end gap-3">
    <Field name={t('Reviewer token')}><input type="password" autoComplete="off" required className={inputClass}
      value={token} maxLength={128} onChange={event => setToken(event.target.value)} /></Field>
    <Button disabled={busy} type="submit">{t('Open evidence workspace')}</Button>
    {error != null && <ErrorState error={error} what="Evidence workspace" flush />}
  </form>;
}

function WorkspaceBody({ session }: { session: Session }) {
  const t = useT();
  const { selected, choose, setSession, busy, setBusy } = useWorkspace();
  const { token, data } = session;
  const [error, setError] = useState<unknown>(null);
  const [documentId, setDocumentId] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [pages, setPages] = useState<Page[]>([]);
  const [selectedPages, setSelectedPages] = useState<number[]>([]);
  const [suggestions, setSuggestions] = useState<Suggestion[] | null>(null);
  const activeDoc = data.documents.find(item => item.id === documentId);
  const currentReview = data.reviews.find(review => review.check_id === selected);
  const selectedLinks = data.links.filter(link => link.check_id === selected);

  async function perform(task: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try { await task(); }
    catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        try { setSession({ token, data: await evidenceRequest<EvidenceState>(token, 'GET') }); } catch { /* report the original error */ }
      }
      setError(err);
    } finally { setBusy(false); }
  }

  async function openDocument(id: string) {
    setDocumentId(id);
    setPages([]);
    setSelectedPages([]);
    setSuggestions(null);
    if (id) setPages((await evidenceRequest<Schema['DocumentPages']>(token, 'GET', '/' + id + '/pages')).pages);
  }

  function upload(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!file) return;
    const form = event.currentTarget;
    const body = new FormData(form);
    body.set('file', file);
    void perform(async () => {
      const document = await evidenceRequest<Document>(token, 'POST', '', body);
      const documents = [document, ...data.documents.filter(x => x.id !== document.id)];
      setSession({ token, data: { ...data, documents } });
      form.reset();
      setFile(null);
      if (document.kind !== 'mixed') choose(document.kind === 'records' ? '3.1.4-2' : '3.1.4-1');
      await openDocument(document.id);
    });
  }

  function attach(check: CheckId, page: number, quote = '') {
    void perform(async () => {
      const link = await evidenceRequest<Link>(token, 'POST', '/links', { document_id: documentId, check_id: check, page, quote });
      setSession({ token, data: { ...data, links: [...data.links.filter(row => row.id !== link.id), link] } });
      choose(check);
    });
  }

  function analyze() {
    void perform(async () => {
      setSuggestions(null);
      const response = await evidenceRequest<Schema['Suggestions']>(token, 'POST', '/' + documentId + '/suggestions', { pages: selectedPages });
      setSuggestions(response.suggestions);
    });
  }

  function download() {
    if (!activeDoc) return;
    void perform(async () => {
      const response = await fetch(buildUrl(ROOT + '/' + activeDoc.id + '/file'), {
        headers: { Authorization: 'Bearer ' + token }, cache: 'no-store', redirect: 'error',
      });
      if (!response.ok || response.headers.get('content-type')?.split(';')[0] !== 'application/pdf') {
        throw new Error(t('Could not download evidence PDF'));
      }
      const url = URL.createObjectURL(await response.blob());
      const anchor = window.document.createElement('a');
      anchor.href = url;
      anchor.download = activeDoc.filename;
      anchor.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
  }

  function save(body: Schema['EvidenceReviewInput']) {
    void perform(async () => {
      const result = await evidenceRequest<Review>(token, 'POST', '/reviews/' + selected, body);
      setSession({ token, data: { ...data, reviews: [...data.reviews.filter(row => row.check_id !== selected), result] } });
    });
  }

  const documentCheck = activeDoc?.kind === 'mixed' ? selected : activeDoc?.kind === 'records' ? '3.1.4-2' : '3.1.4-1';
  const isLinked = (check: string, page: number) =>
    data.links.some(link => link.document_id === documentId && link.check_id === check && link.page === page);

  return <div className="space-y-5">
    {error != null && <ErrorState error={error} what="Evidence workspace" flush />}
    <form onSubmit={upload} className="@container grid min-w-0 gap-3">
      <div className="w-full"><UploadZone icon={FileText} label={t('Evidence PDF')} name="file" accept=".pdf" required selectedName={file?.name}
        detail={file ? uploadSize(file.size) : t('Use a text PDF with up to 20 pages and a 2 MiB file size.')}
        onChange={event => setFile(event.target.files?.[0] ?? null)} /></div>
      <div className="grid min-w-0 gap-3 @min-[24rem]:grid-cols-2 @min-[52rem]:grid-cols-4">
        <Field name={t('Evidence type')}><select name="kind" defaultValue={CHECKS[selected].kind} className={inputClass}>
          <option value="procedure">{t(KIND.procedure)}</option><option value="records">{t(KIND.records)}</option>
          <option value="mixed">{t(KIND.mixed)}</option>
        </select></Field>
        <Field name={t('Evidence scope')}><input name="scope" required maxLength={120} className={inputClass} /></Field>
        <Field name={t('Document version')}><input name="version" maxLength={120} className={inputClass} /></Field>
        <Field name={t('Evidence period')}><input name="period" maxLength={120} className={inputClass} /></Field>
      </div>
      <Button className="w-full @min-[24rem]:w-auto @min-[24rem]:justify-self-end" type="submit" disabled={busy || !file}>{t('Upload evidence')}</Button>
    </form>
    <div className="space-y-3 border-y border-line py-4">
      <div className="flex flex-wrap items-end gap-2">
        <Field name={t('Uploaded evidence')}><select value={documentId} disabled={busy} className={inputClass}
          onChange={event => { const id = event.target.value; void perform(() => openDocument(id)); }}>
          <option value="">{t('Select an evidence file')}</option>
          {data.documents.map(doc => <option key={doc.id} value={doc.id}>{doc.filename}, {doc.scope}{doc.version && ', ' + doc.version}</option>)}
        </select></Field>
        {activeDoc && <Button type="button" variant="outline" disabled={busy} onClick={download}>{t('Download evidence PDF')}</Button>}
      </div>
      {activeDoc && pages.length > 0 && <>
        <p className={muted}>{t('Select up to five excerpts to send to Google Gemini. Review the text before sending.')}</p>
        <div className="max-h-72 space-y-2 overflow-y-auto rounded-md border border-line p-2">
          {pages.map(page => <div key={page.page} className="space-y-1">
            <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={selectedPages.includes(page.page)}
              disabled={busy || !page.text || (selectedPages.length >= 5 && !selectedPages.includes(page.page))}
              onChange={event => setSelectedPages(list => event.target.checked ? [...list, page.page] : list.filter(n => n !== page.page))} />
              {t('Page {page}', { page: page.page })}</label>
            <details className="pl-5 text-sm">
              <summary className="cursor-pointer">{t('Preview excerpt')}</summary>
              <p className="whitespace-pre-wrap break-words">{page.text || t('No selectable text on this page')}</p>
              <Button type="button" variant="outline" size="sm" disabled={busy || isLinked(documentCheck, page.page)}
                onClick={() => attach(documentCheck, page.page)}>{t('Link page to {number}', { number: shortNumber(CHECKS[documentCheck].number) })}</Button>
            </details>
          </div>)}
        </div>
        <Button type="button" onClick={analyze} disabled={busy || !selectedPages.length}>{t('Suggest evidence links')}</Button>
        {suggestions?.length === 0 && <p className={muted}>{t('No verifiable evidence was found in the selected excerpts.')}</p>}
        {suggestions?.map(suggestion => supported(suggestion.check_id) && <div key={suggestion.check_id + ':' + suggestion.page}
          className="space-y-1 rounded-md border border-line p-3">
          <p className="font-medium">{t(CHECKS[suggestion.check_id].label)}, {t('Page {page}', { page: suggestion.page })}</p>
          <blockquote className="whitespace-pre-wrap break-words text-sm">{suggestion.quote}</blockquote>
          <p className={muted}>{suggestion.note}</p>
          <Button type="button" variant="outline" disabled={busy || isLinked(suggestion.check_id, suggestion.page)}
            onClick={() => { if (supported(suggestion.check_id)) attach(suggestion.check_id, suggestion.page, suggestion.quote); }}>
            {t(isLinked(suggestion.check_id, suggestion.page) ? 'Evidence linked' : 'Link suggested evidence')}</Button>
        </div>)}
      </>}
    </div>
    <Field name={t('Check to review')}><select value={selected} disabled={busy} className={inputClass}
      onChange={event => { if (supported(event.target.value)) choose(event.target.value); }}>
      {(Object.entries(CHECKS) as [CheckId, typeof CHECKS[CheckId]][]).map(([id, item]) =>
        <option key={id} value={id}>{shortNumber(item.number)}, {t(item.label)}</option>)}
    </select></Field>
    <ReviewForm key={selected + ':' + (currentReview?.version ?? 0)} check={selected} review={currentReview}
      links={selectedLinks} documents={data.documents} busy={busy} save={save} />
    {currentReview && <ReviewDraft check={selected} status={currentReview.status} />}
  </div>;
}

function ReviewDraft({ check, status }: { check: CheckId; status: Review['status'] }) {
  const t = useT();
  if (status !== 'insufficient' && status !== 'unsatisfied') return null;
  const requestMore = status === 'insufficient';
  const text = requestMore
    ? (check === '3.1.4-1'
      ? t('Ask the change owner for the current approved procedure covering API changes.')
      : t('Ask the change owner for an actual API change request, review, approval and deployment record.'))
    : (check === '3.1.4-1'
      ? t('Ask the change owner to update the procedure scope and send the approved revision for review.')
      : t('Ask the change owner to ensure the missing stages are recorded and submit the completed change record for review.'));
  return <div className="space-y-2 rounded-md border border-line p-3">
    <p className="text-sm font-medium">{t(requestMore ? 'Draft evidence request' : 'Draft corrective action')}</p>
    <p className={muted}>{shortNumber(CHECKS[check].number)}, {text}</p>
    <ActionCopy message={shortNumber(CHECKS[check].number) + ', ' + text} label={t('Copy request draft')} />
  </div>;
}

function ReviewForm({ check, review, links, documents, busy, save }: {
  check: CheckId; review?: Review; links: Link[]; documents: Document[]; busy: boolean;
  save: (body: Schema['EvidenceReviewInput']) => void;
}) {
  const t = useT();
  const [status, setStatus] = useState<Review['status']>(review?.status ?? 'insufficient');
  const [reason, setReason] = useState(review?.reason ?? '');
  const [selected, setSelected] = useState<string[]>(review?.link_ids ?? []);
  return <form aria-label={t('Evidence review')} className="space-y-3"
    onSubmit={event => { event.preventDefault(); save({ status, reason: reason.trim(), link_ids: selected, base_version: review?.version ?? 0 }); }}>
    <p className="text-sm font-medium">{t(CHECKS[check].label)}</p>
    <p className={muted}>{check === '3.1.4-1' ? t('Required: current approved change procedure covering API changes.')
      : t('Required: an actual API change with request, review, approval and deployment records.')}</p>
    <p role="status" className={muted}>{review
      ? <>{t(STATUS[review.status])}, {review.reviewer}, {new Date(review.reviewed_at).toLocaleString()}, <span>{review.reason}</span></>
      : t('Not yet reviewed')}</p>
    {links.map(link => {
      const doc = documents.find(x => x.id === link.document_id);
      return <label key={link.id} className="flex flex-wrap items-start gap-2 text-sm">
        <input type="checkbox" checked={selected.includes(link.id)} disabled={busy}
          onChange={event => setSelected(previous => event.target.checked ? [...previous, link.id] : previous.filter(id => id !== link.id))} />
        <span>{doc?.filename}, {doc?.scope} {doc?.version} {doc?.period}, {t('Page {page}', { page: link.page })}</span>
        {link.quote && <span className="basis-full whitespace-pre-wrap break-words pl-5">{link.quote}</span>}
      </label>;
    })}
    <Field name={t('Review outcome')}><select value={status} className={inputClass}
      onChange={event => setStatus(event.target.value as Review['status'])}>
      {Object.entries(STATUS).map(([value, label]) => <option key={value} value={value}>{t(label)}</option>)}
    </select></Field>
    <Field name={t('Review reason')}><textarea value={reason} required maxLength={1500} className={inputClass}
      onChange={event => setReason(event.target.value)} /></Field>
    <Button type="submit" disabled={busy || !reason.trim() || (status === 'satisfied' && !selected.length)}>{t('Save review')}</Button>
  </form>;
}
