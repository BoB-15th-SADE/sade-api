// Pieces of the Findings screen shared by the table, the group rows and the detail panel.
import { useState } from 'react';
import { FINDING_STATUSES, type Finding, type FindingStatus, type FindingTarget } from '../../api/policy';
import { NoValue } from '../../components/values';
import { useT, type T } from '../../i18n/i18n';
import { Badge } from '@/components/ui/badge';
import { DASH } from '@/lib/dash';
import { CATEGORY_LABEL } from './PoliciesPage';

// Status names in English; Score reads them in Korean (score-words.ts).
export const STATUS_LABEL: Record<FindingStatus, string> = { open: 'Open', acknowledged: 'Acknowledged', resolved: 'Resolved' };
const STATUS_LOOK: Record<FindingStatus, 'amber' | 'neutral' | 'ok'> = { open: 'amber', acknowledged: 'neutral', resolved: 'ok' };

// An unknown status reads as open, so nothing slips out of the default view.
export const statusOf = (f: Finding): FindingStatus => (FINDING_STATUSES.includes(f.status) ? f.status : 'open');
export const categoryName = (id: string | null | undefined) => (id ? CATEGORY_LABEL.get(id) ?? id : null);
// The category name in the screen language; a category the catalog does not name keeps its id.
export const categoryText = (t: T, id: string | null | undefined) => (id ? (CATEGORY_LABEL.has(id) ? t(CATEGORY_LABEL.get(id)!) : id) : null);
export const owaspText = (f: Finding) => f.owasp?.trim() || DASH;

// API labels read "GET /path" (older answers "service GET /path"); method and path come from there when missing.
export function endpointOf(t: FindingTarget): { method: string; path: string } | null {
  if (t.kind !== 'api') return null;
  if (t.method && t.path) return { method: t.method, path: t.path };
  const m = t.label.match(/(?:^|\s)([A-Z]+)\s+(\/\S*)$/);
  return m ? { method: m[1]!, path: m[2]! } : null;
}
// One line for the Triggered On column: "GET /path" for an API, "source → destination" for a flow.
export function targetLine(t: FindingTarget) {
  const e = endpointOf(t);
  return e ? `${e.method} ${e.path}` : t.label;
}
export const targetHref = (t: FindingTarget) => (t.kind === 'api' ? `/apis/${encodeURIComponent(t.ref)}` : '/flows');

export function StatusTag({ status }: { status: FindingStatus }) {
  const t = useT();
  return <Badge variant={STATUS_LOOK[status]}>{t(STATUS_LABEL[status])}</Badge>;
}

const codeTone = (c: number) => (c >= 500 ? 'danger' : c >= 400 ? 'amber' : 'neutral');
export function ResponseCodes({ codes }: { codes: number[] | undefined }) {
  if (!codes?.length) return <NoValue why="No response codes for this finding" />;
  return (
    <span className="inline-flex items-center gap-1 overflow-hidden">
      {codes.map(c => <Badge key={c} variant={codeTone(c)} className="h-5 px-1.5 font-mono text-[12.5px]">{c}</Badge>)}
    </span>
  );
}

// Server paging for /findings by offset. A new resetKey (filters, search, sort, view, page size) starts again at page 1.
export function useServerPages(resetKey: string, size: number) {
  const [state, setState] = useState({ key: resetKey, page: 1 });
  const page = state.key === resetKey ? state.page : 1;
  const setPage = (n: number) => setState({ key: resetKey, page: Math.max(1, n) });
  return { page, param: { limit: size, offset: (page - 1) * size }, setPage };
}
