// How result values show on screen. Every screen goes through these, so "none", "not analyzed yet"
// and "could not tell" look the same everywhere and raw null / undefined / blank never reach the page.
import { useState, type ReactElement, type ReactNode } from 'react';
import type { ApiStatus, Auth, SensitiveState, SourceName, Sources, ApiUsage } from '../api/types';
import { SOURCES } from '../api/types';
import { useLang, useT, type T } from '../i18n/i18n';
import { Badge } from '@/components/ui/badge';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { DASH } from '@/lib/dash';
import { cn } from '@/lib/utils';

// A value with its explanation, shown on hover and on keyboard focus. The child element itself is the trigger.
export function Hint({ hint, children }: { hint: string; children: ReactElement }) {
  return (
    <Tooltip>
      <TooltipTrigger asChild tabIndex={0} className="cursor-help">
        {children}
      </TooltipTrigger>
      <TooltipContent>{hint}</TooltipContent>
    </Tooltip>
  );
}

// An ⓘ explanation: no wrapping (one line per item, all ending alike), and a click shows it too
// (a plain hint closes on click) (11-11).
export function InfoHint({ hint, children }: { hint: string; children: ReactElement }) {
  const [open, setOpen] = useState(false);
  return (
    <Tooltip open={open} onOpenChange={setOpen}>
      <TooltipTrigger
        asChild
        tabIndex={0}
        className="cursor-help"
        onPointerDown={e => e.preventDefault()}
        onClick={e => {
          e.preventDefault();
          setOpen(true);
        }}
      >
        {children}
      </TooltipTrigger>
      <TooltipContent className="max-w-none whitespace-pre">{hint}</TooltipContent>
    </Tooltip>
  );
}

// Grey, italic or underlined text for a state that stands in for a value (Not Called, Not Analyzed...).
const stateText = 'text-[14px] whitespace-nowrap text-muted-foreground underline decoration-input decoration-dotted underline-offset-[3px]';
const pendingText = 'italic text-faint';

// A missing value. `why` says which kind of missing it is.
export function NoValue({ why }: { why: string }) {
  const t = useT();
  return (
    <Hint hint={t(why)}>
      <span className="text-faint">{DASH}</span>
    </Hint>
  );
}

// Text, or NoValue when the value is null, undefined or blank.
export function Text({ value, why, className }: { value: string | number | null | undefined; why: string; className?: string }) {
  if (value === null || value === undefined || String(value).trim() === '') return <NoValue why={why} />;
  return <span className={className}>{value}</span>;
}

export type Tone = 'neutral' | 'ok' | 'amber' | 'danger' | 'tag';

export function Tag({ children, tone = 'neutral', hint }: { children: ReactNode; tone?: Tone; hint?: string }) {
  const badge = <Badge variant={tone}>{children}</Badge>;
  return hint ? <Hint hint={hint}>{badge}</Hint> : badge;
}

const METHOD_COLOR: Record<string, string> = {
  GET: 'text-get',
  POST: 'text-post',
  PUT: 'text-put',
  PATCH: 'text-patch',
  DELETE: 'text-delete',
};

export function Method({ method, className }: { method: string; className?: string }) {
  return (
    <span className={cn('font-mono text-xs font-semibold tracking-[.02em] text-muted-foreground', METHOD_COLOR[method], className)}>
      {method}
    </span>
  );
}

// ---------- status (mapping_rules.md 8장) ----------
export const STATUS_VIEW: Record<ApiStatus, { label: string; tone: Tone; hint: string }> = {
  documented: { label: 'Documented', tone: 'ok', hint: 'In the uploaded spec.' },
  not_in_spec: { label: 'Undocumented', tone: 'amber', hint: 'The service has a spec, but this API is only in code or logs.' },
  shadow: { label: 'Shadow', tone: 'danger', hint: 'Seen only in logs, although the service has code or a spec.' },
  unknown: { label: 'Unknown', tone: 'neutral', hint: 'Not compared: the service has no code or spec, or the API appears only in logs and no request got a 2xx response, so whether the service has it is unknown.' },
};

export function StatusBadge({ status }: { status: ApiStatus }) {
  const t = useT();
  const v = STATUS_VIEW[status];
  return (
    <Tag tone={v.tone} hint={t(v.hint)}>
      {t(v.label)}
    </Tag>
  );
}

// ---------- sources ----------
export const SOURCE_LABEL: Record<SourceName, string> = { code: 'Code', spec: 'Spec', log: 'Log' };
export const SOURCE_DOT: Record<SourceName, string> = { code: '#9cc8f0', spec: '#bfb2f0', log: '#f5a58c' };

const outlineTag = 'h-[22px] rounded-sm border px-1.5 text-xs font-normal';

export function SourceTags({ sources }: { sources: Sources }) {
  const t = useT();
  return (
    <span className="inline-flex gap-1">
      {SOURCES.map(s => (
        <Hint key={s} hint={t(sources[s] ? 'Found in this source' : 'Not found in this source')}>
          <Badge
            variant="outline"
            className={cn(
              outlineTag,
              !sources[s] && 'border-dashed text-off',
              sources[s] && s === 'log' && 'border-primary-softer bg-primary-soft text-primary-text',
            )}
          >
            {t(SOURCE_LABEL[s])}
            <span className="sr-only">{sources[s] ? ' ✓' : ' ✗'}</span>
          </Badge>
        </Hint>
      ))}
    </span>
  );
}

// ---------- auth (mapping_rules.md 7장) ----------
type AuthSource = 'spec' | 'code' | 'log';
const AUTH_SOURCES: AuthSource[] = ['spec', 'code', 'log'];
const AUTH_SOURCE_LABEL: Record<AuthSource, string> = { spec: 'Spec', code: 'Code', log: 'Logs' };
// Not knowing reads as the dash, as in Inventory; the reason is in the hint.
export const AUTH_LABEL: Record<Auth, string> = { declared: 'Declared', not_declared: 'Not Declared', unknown: DASH };
const AUTH_STYLE: Record<Auth, string> = {
  declared: 'border-transparent bg-ok-bg text-ok',
  not_declared: 'border-transparent bg-amber-bg text-amber',
  unknown: 'border-dashed text-faint',
};

// Why a source shows `unknown`. Logs never record auth headers, so logs are always unknown.
export function authHint(source: AuthSource, value: Auth, sources: Sources): string {
  if (source === 'log') return 'Logs do not record auth headers, so logs cannot tell whether auth is required.';
  if (value === 'declared') return source === 'spec' ? 'The spec declares security for this API.' : 'The code declares an access rule for this API.';
  if (value === 'not_declared') return source === 'spec' ? 'The spec declares no security for this API.' : 'No access declaration was extracted. Global authentication requirements may be unknown.';
  if (source === 'spec') return sources.spec ? 'The spec does not say.' : 'Not in an uploaded spec.';
  return sources.code ? 'The code scan could not tell.' : 'Not found in code.';
}

// One source's auth. Short form shows the source name styled by value; long form spells the value out.
export function AuthTag({ source, value, sources, long = false }: { source: AuthSource; value: Auth; sources: Sources; long?: boolean }) {
  const t = useT();
  const text = `${t(AUTH_SOURCE_LABEL[source])}: ${t(AUTH_LABEL[value])}`;
  return (
    <Hint hint={`${text}. ${t(authHint(source, value, sources))}`}>
      <Badge variant="outline" className={cn(outlineTag, AUTH_STYLE[value])}>
        {long ? text : t(AUTH_SOURCE_LABEL[source])}
        {!long && <span className="sr-only"> {t(AUTH_LABEL[value])}</span>}
      </Badge>
    </Hint>
  );
}

export function AuthTags({ auth, sources }: { auth: Record<AuthSource, Auth>; sources: Sources }) {
  return (
    <span className="inline-flex gap-1">
      {AUTH_SOURCES.map(s => (
        <AuthTag key={s} source={s} value={auth[s]} sources={sources} />
      ))}
    </span>
  );
}

// ---------- sensitive (sensitive_state, mapping_rules.md 6장) ----------
export const SENSITIVE_EMPTY: Record<SensitiveState, { label: string; hint: string }> = {
  analyzed: { label: 'None Found', hint: 'Analyzed. No sensitive data found.' },
  not_analyzed: { label: 'Not Analyzed', hint: 'Code or spec exists, but sensitive data analysis has not run yet.' },
  value_unavailable: { label: 'Values Unavailable', hint: 'Seen only in logs, and log values are not analyzed for sensitive data.' },
};

export function SensitiveLabels({ labels }: { labels: string[] }) {
  return (
    <span className="flex flex-wrap gap-1">
      {labels.map(l => (
        <Tag key={l} tone="tag">
          {l}
        </Tag>
      ))}
    </span>
  );
}

// No labels: says whether that means "none found", "not analyzed yet" or "values could not be checked".
export function SensitiveEmpty({ state }: { state: SensitiveState }) {
  const t = useT();
  const v = SENSITIVE_EMPTY[state];
  return (
    <Hint hint={t(v.hint)}>
      <span className={cn(stateText, state !== 'analyzed' && pendingText)}>{t(v.label)}</span>
    </Hint>
  );
}

export function Sensitive({ labels, state }: { labels: string[]; state: SensitiveState }) {
  return labels.length ? <SensitiveLabels labels={labels} /> : <SensitiveEmpty state={state} />;
}

// ---------- calls (usage.reason, mapping_rules.md 8장) ----------
export const USAGE_EMPTY: Record<Exclude<ApiUsage['reason'], 'ok'>, { label: string; hint: string }> = {
  route_not_found: { label: 'Spec only (404/405)', hint: 'Listed in the specification. Only 404 or 405 responses were observed.' },
  gateway_not_called: { label: 'No calls at gateway', hint: 'No calls in the verified gateway observation window.' },
  gateway_scope_incomplete: { label: 'Gateway coverage incomplete', hint: 'Gateway traffic was observed. Coverage for this route is incomplete.' },
  not_called: { label: 'Not Called', hint: 'This service has logs, but no call to this API.' },
  no_logs_for_service: { label: 'No Service Logs', hint: 'No logs for this service, so calls cannot be counted.' },
  undetermined: { label: 'Cannot Tell', hint: 'Several repositories declare this API under the service name the logs carry, so which one was called is unknown.' },
};

export function UsageState({ reason }: { reason: Exclude<ApiUsage['reason'], 'ok'> }) {
  const t = useT();
  const v = USAGE_EMPTY[reason];
  return (
    <Hint hint={t(v.hint)}>
      <span className={cn(stateText, (reason === 'no_logs_for_service' || reason === 'undetermined') && pendingText)}>{t(v.label)}</span>
    </Hint>
  );
}

export function Usage({ usage }: { usage: ApiUsage }) {
  if (usage.reason !== 'ok' && usage.reason !== 'route_not_found') return <UsageState reason={usage.reason} />;
  return (
    <span className="inline-flex flex-col items-end">
      <span className="text-sm tabular-nums">{usage.calls.toLocaleString('en-US')}</span>
      <span className="text-xs text-muted-foreground">
        <Time value={usage.last_seen} why="Last call time not recorded" relative />
      </span>
    </span>
  );
}

// ---------- time ----------
const pad = (n: number) => String(n).padStart(2, '0');
export function formatDate(v: string): string {
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return v;
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
export function formatAgo(v: string, t: T, now = Date.now()): string {
  const s = (now - new Date(v).getTime()) / 1000;
  const n = (k: number, unit: string) => t(`{n} ${unit}${k === 1 ? '' : 's'} ago`, { n: k });
  if (s < 60) return t('just now');
  if (s < 3600) return n(Math.floor(s / 60), 'minute');
  if (s < 86400) return n(Math.floor(s / 3600), 'hour');
  return n(Math.floor(s / 86400), 'day');
}

// Relative times show the exact time on hover; absolute times need no hint.
export function Time({ value, why, relative = false }: { value: string | null; why: string; relative?: boolean }) {
  const { t } = useLang();
  if (!value) return <NoValue why={why} />;
  if (!relative) return <time dateTime={value}>{formatDate(value)}</time>;
  return (
    <Hint hint={formatDate(value)}>
      <time dateTime={value}>{formatAgo(value, t)}</time>
    </Hint>
  );
}
