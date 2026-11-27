// Small pieces the Policy screens share. Kept here so the shared components stay as they are.
import type { ReactNode } from 'react';
import { ApiError } from '../../api/client';
import { isConflict, type Severity } from '../../api/policy';
import { Tag, type Tone } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { cn } from '@/lib/utils';

// Native select and textarea in the Input look.
export const control = 'w-full min-w-0 rounded-md border border-input bg-transparent px-3 py-1.5 text-sm outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:cursor-not-allowed disabled:opacity-50';

export function Switch({ checked, onChange, label, disabled, title }: { checked: boolean; onChange: (on: boolean) => void; label: string; disabled?: boolean; title?: string }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      title={title}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={cn(
        'relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors disabled:cursor-not-allowed disabled:opacity-50',
        checked ? 'bg-brand' : 'bg-line',
      )}
    >
      <span className={cn('inline-block size-4 rounded-full bg-white shadow transition-transform', checked ? 'translate-x-[18px]' : 'translate-x-0.5')} />
    </button>
  );
}

const SEVERITY_TONE: Record<Severity, Tone> = { critical: 'danger', high: 'danger', medium: 'amber', low: 'neutral', info: 'neutral' };
export const SEVERITY_LABEL: Record<Severity, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };

export function SeverityTag({ severity }: { severity: Severity }) {
  const t = useT();
  return <Tag tone={SEVERITY_TONE[severity]}>{t(SEVERITY_LABEL[severity])}</Tag>;
}

// What went wrong with a write, in one line. 409 has its own text because the screen reloads.
export function WriteError({ error }: { error: unknown }) {
  const t = useT();
  if (!error) return null;
  const text = isConflict(error)
    ? t('Someone else saved first. The latest version is loaded; make your change again.')
    : error instanceof ApiError ? error.message : t('Could not save.');
  return <p role="alert" className="rounded-md border border-error-border bg-error-bg px-4 py-2.5 text-[14px] text-danger">{text}</p>;
}

export function Check({ on, label }: { on: boolean; label: string }) {
  return on ? <span aria-label={label} className="text-ok">✓</span> : <span aria-label={label} className="text-faint">—</span>;
}

export function Soon({ children }: { children: ReactNode }) {
  const t = useT();
  return <span className="inline-flex items-center gap-2">{children}<span className="text-xs text-muted-foreground">{t('Coming Soon')}</span></span>;
}
