// Shared paging: item range, five-page groups, and a page size.
import { useEffect, useState } from 'react';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { control } from './ui';

export const PAGE_SIZES = [10, 20, 50] as const;

// Read and write a small preference; storage may be missing or blocked (private mode, tests).
export function loadPref<T>(key: string, fallback: T): T {
  try { const v = localStorage.getItem(key); return v === null ? fallback : (JSON.parse(v) as T); } catch { return fallback; }
}
export function savePref(key: string, value: unknown) {
  try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* keep working without storage */ }
}

const PAGE_GROUP_SIZE = 5;

export function pageList(page: number, pages: number): number[] {
  const start = Math.floor((page - 1) / PAGE_GROUP_SIZE) * PAGE_GROUP_SIZE + 1;
  return Array.from({ length: Math.min(PAGE_GROUP_SIZE, pages - start + 1) }, (_, i) => start + i);
}

// Client-side paging state. `reset` changes (a filter, a search) send the list back to page 1.
export function usePaged<T>(items: T[], reset: unknown, sizeKey?: string) {
  const [size, setSizeState] = useState<number>(() => (sizeKey ? loadPref(sizeKey, 10) : 10));
  const [page, setPage] = useState(1);
  const resetKey = JSON.stringify(reset);
  useEffect(() => setPage(1), [resetKey]);
  const pages = Math.max(1, Math.ceil(items.length / size));
  const current = Math.min(page, pages);
  const setSize = (n: number) => { setSizeState(n); setPage(1); if (sizeKey) savePref(sizeKey, n); };
  return { rows: items.slice((current - 1) * size, current * size), page: current, pages, size, total: items.length, setPage, setSize };
}

export function Pager({ page, size, total, setPage, setSize, label, canNext, always = false }: {
  page: number; size: number; total: number; setPage: (n: number) => void; setSize?: (n: number) => void; label: string;
  // Show page 1 even when everything fits on it, so the pager is always in the same place.
  always?: boolean;
  // Cursor paging knows only whether there is a next page, not how many.
  canNext?: boolean;
}) {
  const t = useT();
  const pages = Math.max(1, Math.ceil(total / size));
  if (!always && total <= size && page === 1 && !canNext) return null;
  const from = total ? (page - 1) * size + 1 : 0, to = Math.min(total, page * size);
  const groupStart = Math.floor((page - 1) / PAGE_GROUP_SIZE) * PAGE_GROUP_SIZE + 1;
  const previousPage = canNext === undefined ? groupStart - PAGE_GROUP_SIZE : page - 1;
  const nextPage = canNext === undefined ? groupStart + PAGE_GROUP_SIZE : page + 1;
  const next = canNext ?? nextPage <= pages;
  return (
    <nav aria-label={label} className="flex flex-wrap items-center justify-end gap-x-4 gap-y-2 border-t border-line px-5 py-2.5 text-[14px]">
      {setSize && <label className="flex items-center gap-2 text-muted-foreground">{t('Rows per page')}
        <select className={cn(control, 'h-8 w-auto py-0')} value={size} onChange={e => setSize(Number(e.target.value))}>
          {PAGE_SIZES.map(n => <option key={n} value={n}>{n}</option>)}
        </select>
      </label>}
      {/* Room for the widest range of this total (e.g. 188-188 / 188), so the buttons beside it never move. */}
      <span className="inline-block shrink-0 text-right whitespace-nowrap text-muted-foreground tabular-nums" style={{ width: `${String(total).length * 3 + 6}ch` }}>{t('{from}-{to} of {total}', { from, to, total })}</span>
      <div className="flex shrink-0 items-center gap-1">
        <Button variant="outline" size="icon-sm" disabled={previousPage < 1} onClick={() => setPage(previousPage)} aria-label={t(canNext === undefined ? 'Previous 5 pages' : 'Previous page')}>‹</Button>
        {canNext === undefined && <div className="grid shrink-0 gap-1" style={{ gridTemplateColumns: `repeat(${Math.min(PAGE_GROUP_SIZE, pages)}, max(2rem, ${String(pages).length + 2}ch))` }}>
          {pageList(page, pages).map(n => <Button key={n} variant={n === page ? 'default' : 'ghost'} size="sm" className="w-full min-w-0 px-0 tabular-nums" aria-current={n === page ? 'page' : undefined}
                aria-label={t('Page {n}', { n })} onClick={() => setPage(n)}>{n}</Button>)}
        </div>}
        <Button variant="outline" size="icon-sm" disabled={!next} onClick={() => setPage(nextPage)} aria-label={t(canNext === undefined ? 'Next 5 pages' : 'Next page')}>›</Button>
      </div>
    </nav>
  );
}

// Blank rows that fill a short page, so every page of a table is the same height and the pager never moves.
export function PadRows({ count, cols, className }: { count: number; cols: number; className: string }) {
  return <>{Array.from({ length: Math.max(0, count) }, (_, i) =>
    <tr key={`pad${i}`} aria-hidden="true" data-pad="" className={cn('border-b border-transparent', className)}><td colSpan={cols} /></tr>)}</>;
}

// Rows on a page: the page size, or fewer when everything fits on one page without a pager.
export const pageRows = (p: { size: number; total: number }) => (p.total > p.size ? p.size : Math.max(p.total, 1));
