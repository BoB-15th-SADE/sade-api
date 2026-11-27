// Inventory export (issue #119): an Excel workbook with the rows of the list on screen, so it asks GET /apis/export
// (format=xlsx) with the list's own filters and sort, without paging, in the screen's language and time zone.
import { ApiError, buildUrl, type Query } from '../../api/client';
import type { ApiListQuery } from '../../api/types';
import type { Lang } from '../../i18n/i18n';

// The list query without its paging: what the export sends.
export function exportQuery(runId: string, query: ApiListQuery, lang: Lang, utcOffset: number): Query {
  const { limit: _limit, ...filters } = query;
  return { ...filters, run_id: runId, lang, utc_offset: utcOffset, format: 'xlsx' };
}

export const exportFileName = (runId: string) => `sade-inventory-${runId}.xlsx`;

// Minutes east of UTC here, for Last Seen in the file (KST: 540).
export const viewerUtcOffset = () => -new Date().getTimezoneOffset();

// Fetches the workbook and hands it to the browser as a file to save.
export async function downloadInventoryFile(runId: string, query: ApiListQuery, lang: Lang): Promise<void> {
  const url = buildUrl('/apis/export', exportQuery(runId, query, lang, viewerUtcOffset()));
  const res = await fetch(url);
  if (!res.ok) {
    throw new ApiError('problem', { type: 'about:blank', title: res.statusText || `HTTP ${res.status}`, status: res.status });
  }
  const href = URL.createObjectURL(await res.blob());
  const link = document.createElement('a');
  link.href = href;
  link.download = exportFileName(runId);
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(href);
}
