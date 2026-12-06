import { useState } from 'react';
import { useClientIps } from '../../api/hooks';
import { ErrorState, Loading } from '../../components/states';
import { KeyValue, KeyValueList } from '../../components/section';
import { useT } from '../../i18n/i18n';
import { StablePage } from '../../components/stable-page';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';

export function ClientIpPanel({ runId, nodeId }: { runId: string; nodeId: string }) {
  return <ClientIpPages key={JSON.stringify([runId, nodeId])} runId={runId} nodeId={nodeId} />;
}

function ClientIpPages({ runId, nodeId }: { runId: string; nodeId: string }) {
  const t = useT();
  const [draft, setDraft] = useState('');
  const [search, setSearch] = useState('');
  const [cursors, setCursors] = useState<(string | null)[]>([null]);
  const [page, setPage] = useState(0);
  const query = useClientIps(runId, nodeId, search, cursors[page]!);
  const data = query.data;
  const snapshot = data?.snapshot;
  const available = snapshot?.status === 'complete' || snapshot?.status === 'capped';
  const repeated = data?.next_cursor != null && cursors.slice(1, page + 1).includes(data.next_cursor);
  const number = (n: number | null | undefined) => n == null ? '—' : n.toLocaleString('en-US');
  const retry = () => void query.refetch();
  return <section className="border-t border-line px-5 py-3.5" aria-label={t('Source IP search')} aria-busy={query.isFetching}>
    <h4 className="mb-2 text-[13px] font-semibold text-muted-foreground">{t('Source IPs')}</h4>
    <form className="mb-3 flex gap-2" onSubmit={e => {
      e.preventDefault();
      const next = draft.trim();
      if (next === search) return;
      setSearch(next); setCursors([null]); setPage(0);
    }}>
      <Input aria-label={t('Search source IPs')} placeholder={t('IP or CIDR')} maxLength={128} value={draft} onChange={e => setDraft(e.target.value)} />
      <Button type="submit" size="sm" variant="outline">{t('Search')}</Button>
    </form>
    {query.isPending ? <Loading label={page ? 'Loading IP page…' : 'Loading source IPs…'} /> : query.isError ?
      <ErrorState error={query.error} what="Source IPs" onRetry={retry} flush /> : data && <>
        <KeyValueList>
          <KeyValue label={t(snapshot?.status === 'capped' ? 'Retained indexed IPs' : 'Snapshot IP total')}>{number(snapshot?.total)}</KeyValue>
          <KeyValue label={t('Search matches')}>{number(data.search_total)}</KeyValue>
          <KeyValue label={t('Unattributed calls')}>{number(snapshot?.unattributed_count)}</KeyValue>
        </KeyValueList>
        {snapshot?.status !== 'complete' && <p className="my-2 text-[12px] text-amber">{t(
          snapshot?.status === 'capped' ? 'Only retained indexed addresses are searchable. Missing addresses are unknown; reanalysis is required.' :
          snapshot?.status === 'legacy' ? 'Legacy data has no searchable address snapshot. Reanalysis is required.' :
          'Address snapshot unavailable. Remap or reanalyse the source data; the graph preview is not a search fallback.')}</p>}
        {available && <>
          <p className="my-2 text-[12px] text-muted-foreground" role="status">{t('Page {page}: {n} addresses shown', { page: page + 1, n: data.items.length })}</p>
          <StablePage active={page > 0 || !!data.next_cursor} resetKey={`${runId}|${nodeId}|${search}`}>
          {data.items.length ? <ul className="m-0 list-none p-0" aria-label={t('Indexed source IPs')}>
            {data.items.map(row => <li key={row.ip} className="flex items-baseline justify-between gap-3 border-b border-line py-2 text-[13px] last:border-b-0">
              <span className="font-mono [overflow-wrap:anywhere]">{row.ip}</span>
              <span className="flex-none tabular-nums" title={t('Observed root aggregate count')}>{t(row.count === 1 ? '1 call' : '{n} calls', { n: row.count.toLocaleString('en-US') })}</span>
            </li>)}
          </ul> : <p className="my-3 text-[13px] text-muted-foreground">{t(search ? 'No indexed IPs match this search.' : 'No valid source IPs in this snapshot.')}</p>}
          </StablePage>
          {repeated && <ErrorState error={new Error('Repeated source IP page cursor.')} what="Source IPs" onRetry={retry} message={t('The server repeated an IP page cursor. Retry this page.')} flush />}
        </>}
      </>}
    <div className="mt-3 flex items-center justify-between gap-2">
      <Button size="sm" variant="outline" aria-label={t('Previous IP page')} disabled={page === 0 || query.isFetching} onClick={() => setPage(page - 1)}>{t('Previous')}</Button>
      <Button size="sm" variant="outline" aria-label={t('Next IP page')} disabled={query.isFetching || query.isError || !available || !data?.next_cursor || repeated} onClick={() => {
        if (!data?.next_cursor || repeated) return;
        setCursors([...cursors.slice(0, page + 1), data.next_cursor]); setPage(page + 1);
      }}>{t('Next')}</Button>
    </div>
  </section>;
}
