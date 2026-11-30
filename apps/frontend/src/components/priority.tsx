import { priorityWords } from './priority-words';
import { MATRIX_PRIORITY_VERSION, type ApiPriority, type PriorityStatus } from '../api/types';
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
  P2_EXTERNAL_HIGH_IMPACT: "External reach with high impact",
  P3_EXTERNAL_MEDIUM_IMPACT: "External reach with medium impact",
  P3_HIGH_IMPACT_UNKNOWN_REACH: "High impact with unconfirmed external reach",
  P3_EXTERNAL_HTTP: "Plaintext on an observed external segment",
  P4_CHECK_AUTH: "Check code authentication on this external API",
  P4_CHECK_WRITE: "Check for an API-linked write",
  P4_CHECK_DATA: "Check field sensitivity",
  P4_CHECK_REACHABILITY: "Check external reachability",
  P4_CHECK_METHOD_REACH: "Confirm app reach for the method outside the specification",
  P4_CHECK_AUTH_COMPARISON: "Compare code and official authentication",
  P4_CHECK_FIELD_COMPARISON: "Check official field comparison",
  P5_CHECKS_COMPLETE: "Applicable checks completed without a higher-grade reason",
  V4_MATRIX: 'Impact and reachability matrix',
  P2_EXTERNAL_ANONYMOUS_CHANGE_OR_RESPONSE: 'External anonymous access with a DB write or sensitive response',
};

export const PRIORITY_STATUS_LABEL: Record<PriorityStatus, string> = {
  evaluated: 'Evaluated', provisional: 'Provisional', unassessed: 'Unassessed',
};


const reachNames = { public: 'Public', partner: 'Partner', unknown: 'Unconfirmed' } as const;

export function matrixLabel(priority: ApiPriority, t: ReturnType<typeof useT>) {
  const cell = priority.assessment;
  return cell ? `${t(priorityWords[cell.impact]!)} × ${t(reachNames[cell.reachability])} → ${cell.matrix_rank ?? '—'}` : '—';
}

export function priorityReason(priority: ApiPriority, code: ApiPriority['matched_rules'][number], t: ReturnType<typeof useT>) {
  if (code === 'V4_MATRIX') return matrixLabel(priority, t);
  const text = PRIORITY_REASON[code];
  if (typeof text !== 'string') return code;
  const reason = t(text);
  if (priority.rule_version === MATRIX_PRIORITY_VERSION && (code.startsWith('P2_') || code.startsWith('P3_'))) {
    return t('{grade} floor ({reason})', { grade: code.slice(0, 2), reason });
  }
  return reason;
}

// Put a decisive floor ahead of a lower matrix cell in compact summaries.
export function reasonOrder(priority?: ApiPriority | null) {
  const rules = priority?.matched_rules ?? [];
  if (priority?.rule_version !== MATRIX_PRIORITY_VERSION || !priority.assessment || !priority.grade || priority.assessment.matrix_rank === priority.grade) return rules;
  return [...rules.filter(r => r.startsWith(priority.grade + '_')), ...rules.filter(r => !r.startsWith(priority.grade + '_'))];
}

export function PriorityBadge({ priority }: { priority?: ApiPriority | null }) {
  const t = useT();
  return <span className="inline-flex flex-wrap items-center gap-1.5" data-priority={priority?.grade ?? 'unassessed'}>
    {priority?.grade ? <Badge variant="neutral">{priority.grade}</Badge>
      : <span aria-label={t('Unassessed')} title={t('Unassessed')} className="text-[13px] text-muted-foreground">—</span>}
  </span>;
}
