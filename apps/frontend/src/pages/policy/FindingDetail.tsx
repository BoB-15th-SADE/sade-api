import { publicDemo } from '@/lib/public-demo';
// The panel beside the Score table: what happened, why it matters, what to do, and the review status.
import { useEffect, useId, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { Link } from 'react-router';
import { FINDING_STATUSES, useFindingStatus, type Finding, type FindingStatus, type Policy } from '../../api/policy';
import { Icon } from '../../components/Icon';
import { PanelResizer, usePanelWidth, type WidthLimits } from '../../components/panel-resize';
import { Tag, Time } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { CheckSummary } from './CheckSummary';
import { categoryText, endpointOf, owaspText, ResponseCodes, STATUS_LABEL, statusOf, targetHref, targetLine } from './FindingParts';
import { control, SeverityTag, WriteError } from './ui';

function Block({ title, children }: { title: string; children: ReactNode }) {
  const t = useT();
  return (
    <div className="flex flex-col gap-1">
      <h3 className="text-[15px] font-semibold">{t(title)}</h3>
      <div className="text-[14px] [overflow-wrap:anywhere]">{children}</div>
    </div>
  );
}

function Attribute({ label, children }: { label: string; children: ReactNode }) {
  const t = useT();
  return <div className="flex flex-col gap-1"><span className="text-xs text-muted-foreground">{t(label)}</span>{children}</div>;
}

// Copies the Triggered On value; the button reads Copied for a moment after.
function CopyButton({ text }: { text: string }) {
  const t = useT(), [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), 2000);
    return () => clearTimeout(timer);
  }, [copied]);
  const copy = () => { void navigator.clipboard?.writeText(text).then(() => setCopied(true), () => {}); };
  return <Button variant="outline" size="xs" onClick={copy}>{t(copied ? 'Copied' : 'Copy')}</Button>;
}

const CLOSED_BY: Record<string, string | null> = {
  target_removed: 'Closed automatically: target no longer exists',
  no_longer_detected: 'Closed automatically: no longer detected',
  manual: null,
};

// Panel widths: dragged with the handle on its left edge, kept per browser.
const PANEL_LIMITS: WidthLimits = { min: 340, max: 760, initial: 400, step: 24 };

// The head (title, close, tabs) stays put; only the body scrolls. The panel is as tall as the table beside it.
// Opened for one finding; the page gives it a key per finding, so a new finding starts on Details at the top.
export function FindingDetail({ finding, policy, onClose, onChange }: {
  finding: Finding; policy: Policy | undefined; onClose: () => void; onChange: (f: Finding) => void;
}) {
  const t = useT(), setStatus = useFindingStatus(), evidenceId = useId();
  const close = useRef<HTMLButtonElement>(null);
  const [showEvidence, setShowEvidence] = useState(false), [tab, setTab] = useState('details');
  const [width, setWidth] = usePanelWidth('sade.findings.panelWidth', PANEL_LIMITS);
  const status = statusOf(finding), endpoint = endpointOf(finding.target), line = targetLine(finding.target);
  const api = finding.target.kind === 'api', category = categoryText(t, finding.category);
  // Auto-closed findings say why; a manual close needs no line.
  const closedBy = status === 'resolved' ? CLOSED_BY[finding.resolution ?? 'manual'] : null;
  const reopened = (finding.reopen_count ?? 0) >= 1;
  // The finding carries its policy text; older answers leave it out, so /policies fills in. null hides the blocks.
  const text = finding.policy === undefined ? policy : finding.policy;

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);
  // Focus moves into the panel so keyboard users land on it.
  useEffect(() => { close.current?.focus(); }, []);

  const details = <>
    <div className="flex flex-col gap-3 border-b border-line px-5 py-3">
      <p className="text-xs text-muted-foreground">{t('Detection Time')}: <Time value={finding.first_seen} why="Not recorded" /></p>
      <div className="flex flex-wrap items-end gap-2">
        <Button variant="outline" aria-expanded={showEvidence} aria-controls={evidenceId} onClick={() => setShowEvidence(v => !v)}>{t('Evidence')}</Button>
        <label className="flex flex-col gap-0.5 text-[14px]"><span className="text-xs text-muted-foreground">{t('Status')}</span>
          <select className={control + ' w-44'} value={status} disabled={publicDemo || setStatus.isPending}
            onChange={e => setStatus.mutate({ id: finding.id, status: e.target.value as FindingStatus }, { onSuccess: onChange })}>
            {FINDING_STATUSES.map(s => <option key={s} value={s}>{t(STATUS_LABEL[s])}</option>)}
          </select>
        </label>
      </div>
      {(closedBy || reopened) && <div className="flex flex-col gap-0.5 text-xs text-muted-foreground">
        {closedBy && <p>{t(closedBy)}</p>}
        {reopened && <p>{t('Reopened {n} times', { n: finding.reopen_count! })}</p>}
      </div>}
      <WriteError error={setStatus.error} />
      {showEvidence && <dl id={evidenceId} className="m-0 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 rounded-md bg-sunk px-3 py-2.5 text-[14px]">
        <dt className="text-muted-foreground">{t('Evidence')}</dt><dd className="m-0 font-mono text-xs [overflow-wrap:anywhere]">{finding.evidence}</dd>
        <dt className="text-muted-foreground">{t('Response Codes')}</dt><dd className="m-0"><ResponseCodes codes={finding.response_codes} /></dd>
        <dt className="text-muted-foreground">{t('Last Seen')}</dt><dd className="m-0"><Time value={finding.last_seen} why="Not recorded" relative /></dd>
        <dt className="text-muted-foreground">{t('Status Changed')}</dt><dd className="m-0"><Time value={finding.status_changed_at ?? null} why="Never changed" relative /></dd>
      </dl>}
    </div>
    <div className="flex flex-col gap-4 border-b border-line px-5 py-4">
      <Block title="What Happened">{finding.evidence}</Block>
      {text?.impact?.trim() && <Block title="Why That's a Problem">{text.impact}</Block>}
      {text?.remediation?.trim() && <Block title="What You Should Do">{text.remediation}</Block>}
    </div>
    <div className="flex flex-wrap gap-6 border-b border-line px-5 py-3">
      <Attribute label="Severity"><SeverityTag severity={finding.severity} /></Attribute>
      <Attribute label="Module">{category ? <Tag>{category}</Tag> : <span className="text-faint">—</span>}</Attribute>
      <Attribute label="OWASP tag"><span className="font-mono text-[14px]">{owaspText(finding)}</span></Attribute>
    </div>
    <div className="flex flex-col gap-2 px-5 py-4">
      <h3 className="text-[15px] font-semibold">{t('Additional Information')}</h3>
      <div className="flex items-start justify-between gap-3 rounded-md bg-sunk px-3 py-2.5">
        <div className="flex min-w-0 flex-col gap-0.5">
          <span className="text-xs text-muted-foreground">{t('Triggered On')}</span>
          <Link to={targetHref(finding.target)} className="font-mono text-[14px] text-primary-text [overflow-wrap:anywhere] hover:underline">{line}</Link>
        </div>
        <CopyButton text={line} />
      </div>
    </div>
  </>;

  return (
    <aside aria-label={t('Finding details')} style={{ '--panel-w': `${width}px` } as CSSProperties}
      className="relative flex min-h-0 min-w-0 flex-1 flex-col rounded-lg border bg-card shadow-card md:w-(--panel-w) md:max-w-[60%] md:flex-none">
      <PanelResizer width={width} onWidth={setWidth} limits={PANEL_LIMITS} />
      <Tabs value={tab} onValueChange={setTab} className="flex min-h-0 flex-1 flex-col gap-0">
        <div className="shrink-0 border-b border-line px-5 pt-3">
          <div className="flex items-start justify-between gap-3">
            <h2 className="min-w-0 text-[16px] font-semibold">{finding.policy_name}</h2>
            <Button ref={close} variant="ghost" size="icon-sm" aria-label={t('Close')} onClick={onClose}><Icon name="close" /></Button>
          </div>
          {api
            ? <TabsList variant="line" className="mt-1 h-9">
                <TabsTrigger value="details" className="px-2 text-[14px]">{t('Details')}</TabsTrigger>
                <TabsTrigger value="checks" className="px-2 text-[14px]">{t('Security Check Summary')}</TabsTrigger>
              </TabsList>
            : <div className="h-3" />}
        </div>
        <div data-panel-body className="min-h-0 flex-1 overflow-y-auto max-md:max-h-[70vh]">
          <TabsContent value="details">{details}</TabsContent>
          {api && <TabsContent value="checks">
            <CheckSummary apiRef={finding.target.ref} endpoint={endpoint ? `${endpoint.method} ${endpoint.path}` : line} active={tab === 'checks'} />
          </TabsContent>}
        </div>
      </Tabs>
    </aside>
  );
}
