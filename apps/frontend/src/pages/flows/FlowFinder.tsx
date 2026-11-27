import { useState } from 'react';
import { Popover } from 'radix-ui';
import { encodeApiRef } from '../../api/client';
import { useApis, useServices } from '../../api/hooks';
import { PriorityBadge } from '../../components/priority';
import { Empty, ErrorState, Loading } from '../../components/states';
import { Method } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { Icon } from '../../components/Icon';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';

const PAGE_SIZE = 20;
const resultClass = 'flex w-full flex-wrap items-center gap-2 rounded-md px-3 py-2 text-left text-[14px] hover:bg-hover focus-visible:outline-2 focus-visible:outline-ring [overflow-wrap:anywhere]';

function ServiceResults({ runId, query, onSelect }: { runId: string; query: string; onSelect: (id: string) => void }) {
  const t = useT();
  const services = useServices(runId);
  const [page, setPage] = useState(1);
  if (services.isPending) return <Loading />;
  if (services.isError) return <ErrorState error={services.error} what="services" onRetry={() => void services.refetch()} />;
  const matches = services.data.filter(service => service.service.toLocaleLowerCase().includes(query.toLocaleLowerCase()));
  return <>
    {!matches.length && <Empty title="No Services Found" text="Try another service name." />}
    {matches.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE).map(service =>
      <button type="button" aria-label={`${service.service}: ${t('Service neighborhood')}`} className={resultClass} key={service.service} onClick={() => onSelect(`svc:${service.service}`)}>
        <span className="min-w-0 flex-1 font-mono">{service.service}</span>
        <span className="text-[13px] text-muted-foreground">{t('Service neighborhood')}</span>
      </button>)}
    {matches.length > PAGE_SIZE && <div className="flex items-center justify-between border-t pt-2">
      <Button variant="outline" disabled={page === 1} onClick={() => setPage(p => p - 1)}>{t('Previous')}</Button>
      <span className="text-[13px]">{page} / {Math.ceil(matches.length / PAGE_SIZE)}</span>
      <Button variant="outline" disabled={page * PAGE_SIZE >= matches.length} onClick={() => setPage(p => p + 1)}>{t('Next')}</Button>
    </div>}
  </>;
}

function ApiResults({ runId, query, onSelect }: { runId: string; query: string; onSelect: (ref: string) => void }) {
  const t = useT();
  const [page, setPage] = useState(0);
  const apis = useApis(runId, { q: query || undefined, sort: 'priority', limit: PAGE_SIZE });
  const pages = apis.isPlaceholderData ? [] : apis.data?.pages ?? [];
  const current = Math.min(page, Math.max(0, pages.length - 1));
  const rows = pages[current]?.items ?? [];
  const next = async () => {
    if (current + 1 < pages.length) { setPage(current + 1); return; }
    const result = await apis.fetchNextPage();
    if (!result.isError && (result.data?.pages.length ?? 0) > current + 1) setPage(current + 1);
  };
  if (apis.isPending || apis.isPlaceholderData) return <Loading />;
  if (apis.isError && !apis.isFetchNextPageError) return <ErrorState error={apis.error} what="APIs" onRetry={() => void apis.refetch()} />;
  return <>
    {!rows.length && <Empty title="No APIs Found" text="Try another API search." />}
    {rows.map(api => <button type="button" aria-label={`${api.service}: ${api.method} ${api.path_template}${api.priority?.grade ? ` (${api.priority.grade})` : ''}`} className={resultClass} key={api.api_key} onClick={() => onSelect(encodeApiRef(api.api_key))}>
      <span className="w-full text-[12px] text-muted-foreground">{api.service}</span>
      <Method method={api.method} /><span className="min-w-0 flex-1 font-mono">{api.path_template}</span><PriorityBadge priority={api.priority} />
    </button>)}
    <div className="flex items-center justify-between border-t pt-2">
      <Button variant="outline" disabled={current === 0 || apis.isFetchingNextPage} onClick={() => setPage(current - 1)}>{t('Previous')}</Button>
      <span className="text-[13px]">{t('Page {n}', { n: current + 1 })}</span>
      <Button variant="outline" disabled={apis.isFetchingNextPage || (current + 1 === pages.length && !apis.hasNextPage)} onClick={() => void next()}>{t(apis.isFetchingNextPage ? 'Loading…' : 'Next')}</Button>
    </div>
    {apis.isFetchNextPageError && <ErrorState error={apis.error} what="more APIs" onRetry={() => void next()} />}
  </>;
}

export function FlowFinder({ runId, onService, onApi }: { runId: string; onService: (id: string) => void; onApi: (ref: string) => void }) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const [mode, setMode] = useState<'service' | 'api'>('service');
  const [input, setInput] = useState('');
  const [query, setQuery] = useState('');
  return <Popover.Root open={open} onOpenChange={setOpen}>
    <Popover.Trigger asChild><Button variant="outline"><Icon name="search" />{t('Search')}</Button></Popover.Trigger>
    <Popover.Portal><Popover.Content align="start" sideOffset={8} collisionPadding={12} aria-label={t('Find flow asset')}
      className="z-50 w-[min(520px,calc(100vw-32px))] rounded-lg border bg-card p-3 shadow-lg">
      <div role="group" aria-label={t('Search type')} className="mb-3 flex gap-2">
        <Button variant="outline" aria-pressed={mode === 'service'} onClick={() => { setMode('service'); setInput(''); setQuery(''); }}>{t('Services')}</Button>
        <Button variant="outline" aria-pressed={mode === 'api'} onClick={() => { setMode('api'); setInput(''); setQuery(''); }}>{t('APIs')}</Button>
      </div>
      <form className="mb-2 flex gap-2" onSubmit={event => { event.preventDefault(); setQuery(input.trim()); }}>
        <Input aria-label={t(mode === 'service' ? 'Search services' : 'Search APIs')} value={input} onChange={event => setInput(event.target.value)} />
        <Button type="submit" variant="outline">{t('Search')}</Button>
      </form>
      <div className="max-h-[min(55dvh,480px)] overflow-y-auto">
        {open && (mode === 'service'
          ? <ServiceResults key={query} runId={runId} query={query} onSelect={id => { onService(id); setOpen(false); }} />
          : <ApiResults key={query} runId={runId} query={query} onSelect={ref => { onApi(ref); setOpen(false); }} />)}
      </div>
    </Popover.Content></Popover.Portal>
  </Popover.Root>;
}
