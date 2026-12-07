// The node panel's IP, peer, table and host lists share the same bounded browsing behavior.
import { useEffect, useState, type ReactNode } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { useT } from '../../i18n/i18n';
import { StablePage } from '../../components/stable-page';

export const PANEL_LIST_PAGE = 20;

export function PanelList<T>({ title, items, keyOf, searchText, children, empty = 'No items in this view.' }: {
  title: string;
  items: readonly T[];
  keyOf: (item: T) => string;
  searchText: (item: T) => string;
  children: (item: T) => ReactNode;
  empty?: string;
}) {
  const t = useT();
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(0);
  const signature = JSON.stringify(items.map(item => [keyOf(item), searchText(item)]));
  useEffect(() => { setQuery(''); setPage(0); }, [signature]);
  const filtered = items.filter(item => searchText(item).toLowerCase().includes(query.trim().toLowerCase()));
  const pages = Math.max(1, Math.ceil(filtered.length / PANEL_LIST_PAGE));
  const current = Math.min(page, pages - 1);
  const shown = filtered.slice(current * PANEL_LIST_PAGE, (current + 1) * PANEL_LIST_PAGE);
  return (
    <section className="border-t border-line px-5 py-3.5">
      <h4 className="mb-2 flex flex-wrap justify-between gap-2 text-[13px] font-semibold text-muted-foreground">
        <span>{t(title)} (<span className="tabular-nums">{items.length}</span>)</span>
        {shown.length < filtered.length && <span className="font-normal tabular-nums">{t('{shown} of {total}', { shown: shown.length, total: filtered.length })}</span>}
      </h4>
      {items.length > PANEL_LIST_PAGE && <Input className="mb-2 text-[13px]" aria-label={t('Search {list}', { list: t(title) })} placeholder={t('Search {list}', { list: t(title) })}
        value={query} onChange={e => { setQuery(e.target.value); setPage(0); }} />}
      {query && <p className="mb-2 text-[12px] text-muted-foreground">{t('{matching} matching, {total} available', { matching: filtered.length, total: items.length })}</p>}
      <StablePage active={pages > 1} resetKey={`${signature}|${query}`}>
        {shown.length ? <ul className="m-0 flex list-none flex-col gap-1.5 p-0 text-[13.5px]" aria-label={t(title)}>
          {shown.map(item => <li key={keyOf(item)}>{children(item)}</li>)}
        </ul> : <p className="m-0 text-[13px] text-muted-foreground">{t(query ? 'No matching items.' : empty)}</p>}
      </StablePage>
      {pages > 1 && <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[12px] text-muted-foreground">
        <Button size="sm" variant="outline" disabled={current === 0} onClick={() => setPage(current - 1)} aria-label={t('Previous {list} page', { list: t(title) })}>{t('Previous')}</Button>
        <span>{t('Page {page} of {pages}', { page: current + 1, pages })}</span>
        <Button size="sm" variant="outline" disabled={current + 1 >= pages} onClick={() => setPage(current + 1)} aria-label={t('Next {list} page', { list: t(title) })}>{t('Next')}</Button>
      </div>}
    </section>
  );
}
