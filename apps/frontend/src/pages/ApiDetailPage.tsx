import { useEffect, useRef } from 'react';
import { Link, useLocation, useParams, useSearchParams } from 'react-router';
import { ApiError } from '../api/client';
import { useApiDetail } from '../api/hooks';
import { Icon } from '../components/Icon';
import { PageTabsList, PageTabsTrigger, TabCount } from '../components/page-tabs';
import { RunGate } from '../components/RunGate';
import { Empty, ErrorState, Loading } from '../components/states';
import { Method } from '../components/values';
import { PriorityBadge } from '../components/priority';
import { useInventoryT } from './inventory/words';
import { PageHead } from '../layout/Shell';
import { DETAIL_TABS, DetailFields, DetailManage, DetailOverview, type DetailTab } from './api-detail/tabs';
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
  const location = useLocation();
  const title = useRef<HTMLSpanElement>(null);
  const reveal = location.state?.revealFromAssistant === true;
  useEffect(() => {
    if (reveal && detail.isSuccess) {
      title.current?.scrollIntoView({ block: 'start' });
      title.current?.focus({ preventScroll: true });
    }
  }, [reveal, detail.isSuccess, location.key]);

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
        actions={<Button variant="outline" asChild><Link to={`/flows?run_id=${encodeURIComponent(runId)}&mode=api&api=${encodeURIComponent(apiRef)}&impact=1`}>{t('View in Flows')}</Link></Button>}
        title={
          <span ref={title} tabIndex={-1} className="flex items-baseline gap-2.5 [overflow-wrap:anywhere]">
            <Method method={api.method} className="text-[16px]" />
            <span className={mono}>{api.path_template}</span>
          </span>
        }
        sub={
          <span className="flex flex-wrap items-center gap-2.5">
            {/* Its grade; the service, the sources and the state sit in the summary below. */}
            {api.priority?.grade && <span data-fact="Management Priority"><PriorityBadge priority={api.priority} /></span>}
          </span>
        }
      />
      <Tabs value={tab} onValueChange={setTab} className="gap-4">
        <PageTabsList className="max-w-full overflow-x-auto overflow-y-hidden">
          {DETAIL_TABS.map(x => (
            <PageTabsTrigger key={x.id} value={x.id}>
              {t(x.label)}
              {x.id === 'fields' && <TabCount>{api.fields.length}</TabCount>}
            </PageTabsTrigger>
          ))}
        </PageTabsList>
        <TabsContent value="overview">
          <DetailOverview api={api} runId={runId} />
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
