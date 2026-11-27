import type { ApiPriority, PriorityStatus } from '../api/types';
import { useT } from '../i18n/i18n';
import { Badge } from './ui/badge';

export const PRIORITY_REASON: Record<ApiPriority['matched_rules'][number], string> = {
  P1_EXTERNAL_HTTP_SENSITIVE: 'External HTTP, Sensitive',
  P1_URL_LONG_CREDENTIAL: 'URL, Long-lived credential',
  P2_SENSITIVE_EXTERNAL: 'External access, Sensitive',
  P2_URL_CREDENTIAL: 'URL, Credential',
  P2_PUBLIC_ANON_WRITE: 'Public, Anonymous change',
  P2_AUTH_CONFLICT: 'Auth conflict, Sensitive or external',
  P3_SENSITIVE: 'Sensitive classification',
  P3_EXTERNAL: 'External access',
  P3_AUTH_CONFLICT: 'Auth declaration conflict',
  P3_MAINTENANCE: 'Asset maintenance',
  P4_EVALUATED_NEGATIVE: 'Higher conditions ruled out',
};

export const PRIORITY_STATUS_LABEL: Record<PriorityStatus, string> = {
  evaluated: 'Evaluated', provisional: 'Provisional', unassessed: 'Unassessed',
};

// Demo 11-15: the grade only. No provisional marker; a missing grade reads "Unassessed".
export function PriorityBadge({ priority }: { priority?: ApiPriority | null }) {
  const t = useT();
  return <span className="inline-flex flex-wrap items-center gap-1.5" data-priority={priority?.grade ?? 'unassessed'}>
    {priority?.grade ? <Badge variant="neutral">{priority.grade}</Badge>
      : <span className="text-[13px] text-muted-foreground">{t('Unassessed')}</span>}
  </span>;
}
