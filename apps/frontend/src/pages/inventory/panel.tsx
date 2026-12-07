// The API picked in Inventory, over the list. It shows the same tabs and content as the API details
// page (11-11: what Full Screen shows, the panel shows too), stacked in one column; Full Screen opens that page.
import { useState } from 'react';
import { Link } from 'react-router';
import { useApiDetail } from '../../api/hooks';
import { ApiError } from '../../api/client';
import type { ApiDetail } from '../../api/types';
import { Icon } from '../../components/Icon';
import { PageTabsList, PageTabsTrigger, TabCount } from '../../components/page-tabs';
import { ErrorState, Loading } from '../../components/states';
import { Method } from '../../components/values';
import { PriorityBadge } from '../../components/priority';
import { useInventoryT } from './words';
import { DETAIL_TABS, DetailFields, DetailManage, DetailOverview, type DetailTab } from '../api-detail/tabs';
import { Tabs, TabsContent } from '@/components/ui/tabs';

function Body({ api, runId }: { api: ApiDetail; runId: string }) {
  const t = useInventoryT();
  const [tab, setTab] = useState<DetailTab>('overview');
  return (
    <Tabs value={tab} onValueChange={v => setTab(v as DetailTab)} className="gap-0">
      <PageTabsList className="max-w-full gap-4 overflow-x-auto overflow-y-hidden">
        {DETAIL_TABS.map(x => (
          <PageTabsTrigger key={x.id} value={x.id} className="text-[14px]">
            {t(x.label)}
            {x.id === 'fields' && <TabCount>{api.fields.length}</TabCount>}
          </PageTabsTrigger>
        ))}
      </PageTabsList>
      <div className="px-4 py-4">
        <TabsContent value="overview">
          <DetailOverview api={api} runId={runId} narrow />
        </TabsContent>
        <TabsContent value="manage">
          <DetailManage api={api} runId={runId} narrow />
        </TabsContent>
        <TabsContent value="fields">
          <DetailFields api={api} narrow />
        </TabsContent>
      </div>
    </Tabs>
  );
}

const iconButton = 'grid size-8 place-items-center rounded-md text-muted-foreground hover:bg-hover hover:text-foreground';

export function ApiPanel({ runId, apiRef, onClose }: { runId: string; apiRef: string; onClose: () => void }) {
  const t = useInventoryT();
  const detail = useApiDetail(runId, apiRef);
  const api = detail.data;
  return (
    <>
      <div className="flex items-start justify-between gap-3 px-5 pt-4 pb-3">
        <div className="min-w-0">
          {api && (
            <>
              <div className="flex items-center gap-2 text-[13px] text-muted-foreground">
                {api.service}
                {/* Its grade, as on the full page. */}
                {api.priority?.grade && <span data-fact="Management Priority"><PriorityBadge priority={api.priority} /></span>}
              </div>
              <h3 className="flex items-baseline gap-2 text-[16px] leading-snug font-semibold [overflow-wrap:anywhere]">
                <Method method={api.method} className="text-[13.5px]" />
                <span className="font-mono">{api.path_template}</span>
              </h3>
            </>
          )}
        </div>
        <div className="flex flex-none items-center gap-1">
          {api && <Link to={`/flows?run_id=${encodeURIComponent(runId)}&mode=api&api=${encodeURIComponent(apiRef)}&impact=1`} className="rounded-md px-2 py-1 text-[13px] text-primary-text hover:underline">{t('View in Flows')}</Link>}
          <Link to={`/apis/${apiRef}?run_id=${encodeURIComponent(runId)}`} className={iconButton} aria-label={t('Full Screen')} title={t('Full Screen')}>
            <Icon name="expand" />
          </Link>
          <button type="button" className={iconButton} onClick={onClose} aria-label={t('Close')} title={t('Close')}>
            <Icon name="close" />
          </button>
        </div>
      </div>
      {detail.isPending ? <Loading /> : detail.isError ? <ErrorState error={detail.error} what="API details" onRetry={() => void detail.refetch()} /> : <Body key={`${runId}:${apiRef}`} api={api!} runId={runId} />}
      {detail.isError && detail.error instanceof ApiError && detail.error.status === 409 &&
        <p role="status" className="px-5">{t('Stored assessment data is invalid. Reanalysis is required.')}</p>}
    </>
  );
}
