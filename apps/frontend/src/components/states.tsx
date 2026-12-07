import type { ReactNode } from 'react';
import { ApiError } from '../api/client';
import { useT } from '../i18n/i18n';
import { Icon } from './Icon';
import { Button } from '@/components/ui/button';
import { Skeleton } from '@/components/ui/skeleton';
import { cn } from '@/lib/utils';

export function Loading({ label = 'Loading…', rows = 4 }: { label?: string; rows?: number }) {
  const t = useT();
  return (
    <div role="status" className="flex flex-col gap-3 px-5 py-6">
      <span className="sr-only">{t(label)}</span>
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-5" style={{ width: `${90 - i * 12}%` }} />
      ))}
    </div>
  );
}

export function Empty({ title, text, children }: { title: string; text?: string; children?: ReactNode }) {
  const t = useT();
  return (
    <div className="flex flex-col items-center gap-2 px-5 py-12 text-center text-muted-foreground">
      <strong className="text-[16px] font-semibold text-foreground">{t(title)}</strong>
      {text && <p className="max-w-[520px]">{t(text)}</p>}
      {children}
    </div>
  );
}

// Why it failed and what to do, in one plain line per kind of failure, so the person knows where to look.
const HELP = {
  network: 'The request did not reach SADE: the screen server or SADE is stopped, or the address or network changed. Check that SADE is running, then try again.',
  gateway: 'The screen server answered, but the SADE backend did not. Check that the backend container is running, then try again.',
  auth: 'The current sign-in is not allowed to see this. Sign in again or ask for access.',
  notFound: 'What was asked for is not there: the analysis may have been removed or the address changed. Open it again from the latest analysis.',
  server: 'SADE failed while handling the request. If it happens again, check the backend logs.',
  invalid: 'SADE answered in a form this screen does not read. The screen and the backend may be different versions.',
} as const;

function describe(error: unknown): { title: string; detail: string | null; status: number | null; help: string | null } {
  if (error instanceof ApiError) {
    const detail = error.problem.detail ?? null;
    if (error.kind === 'network') return { title: 'Cannot Reach the SADE API', detail, status: null, help: HELP.network };
    if (error.kind === 'invalid_response') return { title: error.problem.title, detail, status: error.status || null, help: HELP.invalid };
    if (error.status === 502 || error.status === 503 || error.status === 504) {
      return { title: 'The SADE API Is Not Responding', detail, status: error.status, help: HELP.gateway };
    }
    const help = error.status === 401 || error.status === 403 ? HELP.auth : error.status === 404 ? HELP.notFound
      : error.status >= 500 ? HELP.server : null;
    return { title: error.problem.title, detail, status: error.status || null, help };
  }
  return { title: 'Something Went Wrong', detail: error instanceof Error ? error.message : null, status: null, help: null };
}

// Request failures render inside the screen that asked; the rest of the app keeps working.
// `flush` drops the inset margin when the error sits directly on the page instead of inside a card.
// `title`: what failed when it was an action (an upload, a connection), not loading `what`.
export function ErrorState({ error, what, onRetry, flush = false, message, title }: { error: unknown; what: string; onRetry?: () => void; flush?: boolean; message?: string; title?: string }) {
  const t = useT();
  const d = describe(error);
  // The server refused the request and said why (4xx with a detail): the reason is what the person can act on, so it
  // is the message, without the HTTP status name ("Unprocessable Entity (HTTP 422)").
  // A detail that only repeats the status name ("Not Found") is no reason; the status then stays.
  const reason = d.status != null && d.status >= 400 && d.status < 500 && d.detail && d.detail !== d.title ? d.detail : null;
  return (
    <div
      role="alert"
      className={cn('flex items-start gap-3 rounded-lg border border-error-border bg-error-bg px-4 py-3.5 text-danger', !flush && 'm-5')}
    >
      <Icon name="alert" className="mt-0.5 size-4" />
      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
        <strong className="font-semibold">{title ? t(title) : t('Could not load {what}', { what: t(what) })}</strong>
        <p>{message ?? (reason ? t(reason) : <>{t(d.title)}{d.status ? <span className="font-mono"> (HTTP {d.status})</span> : null}</>)}</p>
        {!message && d.help && <p className="text-[13.5px] text-foreground/80">{t(d.help)}</p>}
        {!message && !reason && d.detail && d.detail !== d.title && (
          <p className="font-mono text-[13.5px] [overflow-wrap:anywhere] text-error-detail">{t(d.detail)}</p>
        )}
      </div>
      {onRetry && (
        <Button variant="outline" onClick={onRetry}>
          <Icon name="refresh" />
          {t('Try Again')}
        </Button>
      )}
    </div>
  );
}
