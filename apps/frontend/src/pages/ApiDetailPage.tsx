import { Link, useParams, useSearchParams } from 'react-router';
import { ApiError } from '../api/client';
import { useApiDetail } from '../api/hooks';
import { Icon } from '../components/Icon';
import { PageTabsList, PageTabsTrigger, TabCount } from '../components/page-tabs';
import { RunGate } from '../components/RunGate';
import { Empty, ErrorState, Loading } from '../components/states';
import { Method, StatusBadge } from '../components/values';
import { SourceBadges } from './inventory/look';
import { useInventoryT } from './inventory/words';
import { PageHead } from '../layout/Shell';
import { DETAIL_TABS, DetailFields, DetailManage, DetailOverview, type DetailTab } from './api-detail/tabs';
import { redResultsHref } from './api-detail/red-results';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent } from '@/components/ui/tabs';

const mono = 'font-mono';

function Detail({ runId, apiRef }: { runId: string; apiRef: string }) {
  const t = useInventoryT();
  const [params, setParams] = useSearchParams();
  const tab = (DETAIL_TABS.find(x => x.id === params.get('tab'))?.id ?? 'overview') as DetailTab;
  const setTab = (v: string) => setParams(previous => {
    const next = new URLSearchParams(previous);
    if (v === 'overview') next.delete('tab'); else next.set('tab', v);
    return next;
  }, { replace: true });
  const detail = useApiDetail(runId, apiRef);

  const back = (
    <Button variant="outline" size="icon" asChild>
      <Link to={`/inventory?run_id=${encodeURIComponent(runId)}`} aria-label={t('Back to Inventory')}>
        <Icon name="back" />
      </Link>
    </Button>
  );
  const backButton = (
    <Button variant="outline" asChild>
      <Link to={`/inventory?run_id=${encodeURIComponent(runId)}`}>{t('Back to Inventory')}</Link>
    </Button>
  );

  if (detail.isPending) return <Loading />;
  if (detail.isError) {
    const status = detail.error instanceof ApiError ? detail.error.status : 0;
    return (
      <>
        <PageHead title={t('API Details')} back={back} />
        {status === 404 ? (
          <Empty title="API Not Found" text="This API is not in the results run on screen. It may have been renamed or removed.">
            {backButton}
          </Empty>
        ) : status === 400 ? (
          <Empty title="Invalid API Link" text="This link does not point to an API. Open the API from Inventory again.">
            {backButton}
          </Empty>
        ) : (
          <ErrorState error={detail.error} what="API details" onRetry={() => void detail.refetch()} flush />
        )}
        {status === 409 && <p role="status">{t('Stored assessment data is invalid. Reanalysis is required.')}</p>}
      </>
    );
  }
  const api = detail.data;
  return (
    <>
      <PageHead
        back={back}
        actions={<div className="flex flex-wrap justify-end gap-2">
          <Button variant="outline" asChild><Link to={redResultsHref(api)}>{t('DAST results')}</Link></Button>
          <Button variant="outline" asChild><Link to={`/flows?run_id=${encodeURIComponent(runId)}&mode=api&api=${encodeURIComponent(apiRef)}&impact=1`}>{t('View in Flows')}</Link></Button>
        </div>}
        title={
          <span className="flex items-baseline gap-2.5 [overflow-wrap:anywhere]">
            <Method method={api.method} className="text-[16px]" />
            <span className={mono}>{api.path_template}</span>
          </span>
        }
        sub={
          <span className="flex flex-wrap items-center gap-2.5">
            <span className={mono}>{api.service}</span>
            {/* Not knowing has no badge here; the Status row shows the dash and why. */}
            {api.status !== 'unknown' && <StatusBadge status={api.status} />}
            <SourceBadges sources={api.sources} />
          </span>
        }
      />
      <Tabs value={tab} onValueChange={setTab} className="gap-4">
        <PageTabsList className="max-w-full overflow-x-auto">
          {DETAIL_TABS.map(x => (
            <PageTabsTrigger key={x.id} value={x.id}>
              {t(x.label)}
              {x.id === 'fields' && <TabCount>{api.fields.length}</TabCount>}
            </PageTabsTrigger>
          ))}
        </PageTabsList>
        <TabsContent value="overview">
          <DetailOverview api={api} onTab={setTab} runId={runId} />
        </TabsContent>
        <TabsContent value="manage">
          <DetailManage api={api} runId={runId} />
        </TabsContent>
        <TabsContent value="fields">
          <DetailFields api={api} />
        </TabsContent>
      </Tabs>
    </>
  );
}

export function ApiDetailPage() {
  const { apiRef = '' } = useParams();
  const [params] = useSearchParams();
  const linkedRun = params.get('run_id');
  if (linkedRun) return <Detail runId={linkedRun} apiRef={apiRef} />;
  return (
    <RunGate what="API details" flush>
      {runId => <Detail runId={runId} apiRef={apiRef} />}
    </RunGate>
  );
}
