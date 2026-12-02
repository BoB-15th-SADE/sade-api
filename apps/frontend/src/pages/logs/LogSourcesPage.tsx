import { publicDemo } from '@/lib/public-demo';
// Log Sources: the connected sources, and the ways to add one, as two tabs that grow with the list.
import { useQuery } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router';
import { PageTabsList, PageTabsTrigger, TabCount } from '../../components/page-tabs';
import { Section } from '../../components/section';
import { ErrorState, Loading } from '../../components/states';
import { formatAgo } from '../../components/values';
import { useLang, useT } from '../../i18n/i18n';
import { PageHead } from '../../layout/Shell';
import { logsApi } from '../../logs/api';
import { healthReason } from './parts';
import { AnalysisState, DeleteStored, GatewayTraffic, UnknownServiceNote } from './stored';
import type { StreamCounts } from '../../logs/api';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent } from '@/components/ui/tabs';
import { cn } from '@/lib/utils';
import { DASH } from '../../lib/dash';

// Each way in, with when to pick it; a new one is one more row.
const SOURCES = [
  { key: 'csv', name: 'CSV file', description: 'Batch import of access log files exported from a SIEM or gateway.' },
  { key: 'syslog', name: 'Syslog', description: 'Real-time collection of server and gateway access logs over Syslog (TCP/TLS).' },
  { key: 'kafka', name: 'Kafka', description: 'Continuous collection of access logs from Kafka topics.' },
] as const;
type SourceKey = (typeof SOURCES)[number]['key'];

function Badge({ tone, children }: { tone: 'ok' | 'amber' | 'neutral'; children: string }) {
  const t = useT();
  return <span className={cn('rounded-sm px-1.5 py-px text-[13px] font-medium', tone === 'ok' ? 'bg-ok-bg text-ok' : tone === 'amber' ? 'bg-amber-bg text-amber' : 'bg-sunk')}>{t(children)}</span>;
}

export function LogSourcesPage() {
  const t = useT(), ko = useLang().lang === 'ko', [params, setParams] = useSearchParams();
  const status = useQuery({ queryKey: ['logs', 'status'], queryFn: logsApi.status, refetchInterval: 10_000 });
  // No buttons on top: the page reads the status again every 10 seconds, and each input row has its own button.
  const head = <PageHead title={t('Log Sources')} />;
  if (status.isError) return <>{head}<ErrorState error={status.error} what="log sources" flush onRetry={() => void status.refetch()} /></>;
  if (!status.data) return <>{head}<Section><Loading /></Section></>;
  const st = status.data;
  const ch = st.clickhouse;
  const by = ch?.sources ?? {};
  const streams = st.streams ?? {};
  const ago = (v: string | null | undefined) => (v ? formatAgo(v, t) : DASH);
  const rows: { key: SourceKey; label: string; method: string; last: string; count: number; state: [string, 'ok' | 'amber' | 'neutral']; actions: [string, string][]; note?: string | null; lag?: number | null; live?: boolean; counts?: StreamCounts | null }[] = [];
  if (by.csv?.rows || st.mapping_updated_at)
    rows.push({
      key: 'csv',
      label: 'CSV file',
      method: 'File upload',
      last: ago(by.csv?.last_ingested_at),
      count: by.csv?.rows ?? 0,
      state: by.csv?.rows ? ['Collected', 'ok'] : ['No stored logs', 'neutral'],
      actions: [['Upload again', '/csv']],
      // Stored rows deleted: the row stays for its column mapping, so say why it is still here.
      note: by.csv?.rows ? null : t('Only the column mapping is kept, for the next upload.'),
    });
  for (const key of ['syslog', 'kafka'] as const) {
    const s = streams[key];
    if (!s) continue;
    const live = s.state === 'live';
    // "Collecting" only while it really is: a live source that stopped storing says so (stream_health).
    const check = live && s.health?.status === 'check';
    rows.push({
      key,
      label: key === 'syslog' ? 'Syslog' : 'Kafka',
      method: key === 'syslog' ? 'Syslog TCP / TLS' : 'Kafka consumer',
      last: live ? ago(by[key]?.last_ingested_at) : DASH,
      count: by[key]?.rows ?? 0,
      state: !live ? ['Waiting for mapping', 'amber'] : check ? ['Check needed', 'amber'] : ['Collecting', 'ok'],
      actions: [[live ? 'Edit mapping' : 'Map fields', `/${key}`]],
      note: healthReason(s.health, t),
      lag: live && key === 'kafka' ? (s.health?.lag ?? null) : null,
      live,
      // received / stored / dropped since vector loaded the mapping (details on the source's page)
      counts: live ? s.counts : null,
    });
  }
  // Two tabs that grow with the sources: what is connected, and what can be added.
  const tab = params.get('tab') === 'add' || !rows.length ? 'add' : 'connected';
  const setTab = (value: string) => setParams(value === 'connected' ? {} : { tab: value }, { replace: true });
  const head3 = 'px-3 py-2 font-normal';
  return (
    <>
      {head}
      {!st.vector && <p role="alert" className="m-0 border border-[#eedbb5] bg-amber-bg dark:border-[#5a4a1e] px-4 py-2.5 text-[14px] text-amber">{t('The log collector is not running. Logs cannot be stored until it starts.')}</p>}
      <UnknownServiceNote rows={st.freshness?.unknown_service_rows} />
      <AnalysisState freshness={st.freshness} />
      <Section>
        <Tabs value={tab} onValueChange={setTab} className="gap-0">
          <PageTabsList aria-label={t('Log sources')}>
            <PageTabsTrigger value="connected" disabled={!rows.length}>{t('Connected sources')}<TabCount>{rows.length}</TabCount></PageTabsTrigger>
            <PageTabsTrigger value="add">{t('Add a source')}<TabCount>{SOURCES.length}</TabCount></PageTabsTrigger>
          </PageTabsList>
          <TabsContent value="connected" className="mt-0">
            <table className="w-full text-[14.5px]">
              <thead>
                <tr className="border-b border-line text-left text-[13.5px] text-muted-foreground">
                  <th className="px-5 py-2 font-normal">{ko ? '소스' : t('Source')}</th>
                  <th className={head3}>{t('Collection')}</th>
                  <th className={head3}>{t('Last collected')}</th>
                  <th className={head3}>{ko ? '상태' : t('Status')}</th>
                  <th className="px-5 py-2" />
                </tr>
              </thead>
              <tbody>
                {rows.map(r => (
                  <tr key={r.key} data-source={r.key} className="border-b border-line last:border-b-0">
                    <td className="px-5 py-3 align-top font-medium">{t(r.label)}</td>
                    <td className="px-3 py-3 align-top">{t(r.method)}</td>
                    <td className="px-3 py-3 align-top">
                      {r.last}
                      <div className="text-[13.5px] text-muted-foreground">{t(r.count === 1 ? '1 log row' : '{n} log rows', { n: r.count.toLocaleString('en-US') })}</div>
                    </td>
                    <td className="px-3 py-3 align-top">
                      <Badge tone={r.state[1]}>{r.state[0]}</Badge>
                      {r.lag != null && r.lag > 0 && <div className="text-[13.5px] text-muted-foreground">{t('{n} messages waiting', { n: r.lag.toLocaleString('en-US') })}</div>}
                      {r.note && <div className="max-w-[360px] text-[13.5px] text-amber">{r.note}</div>}
                    </td>
                    <td className="px-5 py-3 text-right align-top">
                      <div className="flex flex-wrap items-start justify-end gap-1.5">
                        {r.actions.map(([label, to]) => (
                          <Button key={label} variant="outline" size="xs" asChild>
                            <Link to={to}>{t(publicDemo ? 'Open' : label)}</Link>
                          </Button>
                        ))}
                        {!publicDemo && <DeleteStored source={r.key} rows={r.count} live={!!r.live} />}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TabsContent>
          <TabsContent value="add" className="mt-0">
            <table className="w-full text-[14.5px]">
              <tbody>
                {SOURCES.map(x => (
                  <tr key={x.key} data-add={x.key} className="border-b border-line last:border-b-0">
                    <td className="w-48 px-5 py-3 font-medium">{t(x.name)}</td>
                    <td className="px-3 py-3 text-muted-foreground">{t(x.description)}</td>
                    <td className="px-5 py-3 text-right">
                      <Button variant="outline" size="sm" asChild>
                        <Link to={`/${x.key}`}>{t(publicDemo ? 'Open' : x.key === 'csv' ? (rows.some(r => r.key === 'csv') ? 'Upload again' : 'Upload CSV') : streams[x.key] ? 'Open' : 'Connect now')}</Link>
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TabsContent>
        </Tabs>
      </Section>
      <GatewayTraffic />
    </>
  );
}
