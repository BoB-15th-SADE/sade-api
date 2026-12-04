import { Link, useSearchParams } from 'react-router';
import { motion, useReducedMotion } from 'motion/react';
import { useRun } from '../api/run';
import { ApiError } from '../api/client';
import { useApiPage, useAssetOverview, useSensitiveTypes } from '../api/hooks';
import { gradesInRun, EXPOSURES, type ApiListItem, type AssetOverview } from '../api/types';
import { Empty, ErrorState, Loading } from '../components/states';
import { Hint, Method, Time, Tag } from '../components/values';
import { Icon } from '../components/Icon';
import { PriorityBadge, priorityReason, reasonOrder } from '../components/priority';
import { useLang, useT, type T } from '../i18n/i18n';
import { PageHead } from '../layout/Shell';
import { Card } from './policy/OverviewCard';
import { CountChart } from './overview/Charts';
import { MetricHistory } from './overview/MetricHistory';
import { ScoreSummary } from './assessments/ScoreSummary';
import { SourceBadges } from './inventory/look';
import { useInventoryT } from './inventory/words';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Button } from '@/components/ui/button';

const grid = 'grid grid-cols-2 gap-4 max-[1000px]:grid-cols-1';
const link = 'text-[14px] text-primary-text hover:underline';
// Category colours are shared by chart segments and legends; unknown is always neutral.
const chartColors = {
  navy: '#043b86', blue: '#4278bc', teal: '#27857c', purple: '#8662b0',
  amber: '#bd811b', red: '#ca4d57', slate: '#8294ab', unknown: '#b8c2cf', pending: '#d5dde7',
};
// The rule label repeats across rows, so each row also names what this API itself carries: its sensitive labels,
// an API-linked DB write, and sensitive data seen in its responses. At most three, already stored on the API.
function basisOf(api: ApiListItem, t: T): string[] {
  const a = api.priority?.assessment;
  return [...api.sensitive_labels.slice(0, 2), ...(a?.sort.db_write ? [t('DB write')] : []),
    ...(a?.sensitive_response.includes('observed') ? [t('Sensitive data seen in responses')] : [])].slice(0, 3);
}

function TopPriorityApis({ runId, hasApis }: { runId: string; hasApis: boolean }) {
  const t = useT(), reduce = useReducedMotion();
  const query = useApiPage(runId, { sort: 'priority', priority_status: ['evaluated', 'provisional'] }, 1, 5);
  return <motion.div initial={reduce ? false : { opacity: 0.6, y: 4 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: reduce ? 0 : 0.35 }}>
    <Card title={t('Top 5 by Management Priority')} aside={<Link className={link} to={`/inventory?run_id=${encodeURIComponent(runId)}&sort=priority`}>{t('View Inventory')}</Link>}>
    {query.isPending || query.isPlaceholderData ? <Loading /> : query.isError ?
      <ErrorState error={query.error} what="priority APIs" onRetry={() => void query.refetch()} /> :
      query.data.items.length ? <Table aria-label={t('Priority APIs')}>
        <TableHeader><TableRow><TableHead>{t('API')}</TableHead><TableHead>{t('Service')}</TableHead><TableHead className="text-center">{t('Management Priority')}</TableHead><TableHead>{t('Evidence')}</TableHead></TableRow></TableHeader>
        <TableBody>{query.data.items.map((api, index) => <TableRow key={api.api_key}>
          <TableCell><Link className="flex items-center gap-3 rounded-sm [overflow-wrap:anywhere] hover:underline focus-visible:outline-2 focus-visible:outline-ring" aria-label={api.method + ' ' + api.path_template} to={`/apis/${api.api_ref}?run_id=${encodeURIComponent(runId)}`}><span aria-hidden="true" className="grid size-6 shrink-0 place-items-center rounded-md bg-sunk text-[13px] font-semibold tabular-nums text-muted-foreground">{index + 1}</span><span className="flex flex-wrap items-baseline gap-2"><Method method={api.method} /><span className="font-mono font-medium">{api.path_template}</span></span></Link></TableCell>
          <TableCell className="[overflow-wrap:anywhere]"><Link className={link} to={`/inventory?run_id=${encodeURIComponent(runId)}&sort=priority&service=${encodeURIComponent(api.service)}`}>{api.service}</Link></TableCell>
          <TableCell className="text-center"><PriorityBadge priority={api.priority} /></TableCell>
          <TableCell><div className="flex flex-col items-start gap-1">
            <div className="flex flex-wrap gap-1">{api.priority?.matched_rules.length ? reasonOrder(api.priority).slice(0, 2).map(code => <Tag key={code} hint={code}>{priorityReason(api.priority!, code, t)}</Tag>) :
              <span className="text-[13px] text-muted-foreground">{t('No priority evidence recorded')}</span>}</div>
            {basisOf(api, t).length > 0 && <span className="text-[13px] text-muted-foreground">{basisOf(api, t).join(', ')}</span>}
            <SourceBadges sources={api.sources} />
          </div></TableCell>
        </TableRow>)}</TableBody>
      </Table> : hasApis ? <Empty title="No Graded APIs" text="APIs without enough evidence stay Unassessed. Find them in Inventory." /> :
      <Empty title="No APIs in This Run" />}
    </Card>
  </motion.div>;
}

function AllLink({ to, label }: { to: string; label: string }) {
  const t = useT();
  return <Link className={link + ' rounded-sm p-1 focus-visible:outline-2 focus-visible:outline-ring'} to={to} aria-label={t(label)} title={t(label)}><Icon name="chevron" className="size-4" /></Link>;
}

function SensitiveCard({ runId, inventory }: { runId: string; inventory: string }) {
  const t = useT(), query = useSensitiveTypes(runId);
  const rows = [...(query.data?.items ?? [])].sort((a, b) => b.apis - a.apis || a.label.localeCompare(b.label)).slice(0, 5);
  return <Card title={<Hint hint={t('An API can have multiple sensitive types. Counts overlap and do not verify runtime transfers.')}><span>{t('Sensitive Types')}</span></Hint>}
    aside={<AllLink to={inventory + '&sensitive=true'} label="View all sensitive APIs" />}>
    {query.isPending ? <Loading /> : query.isError ? <ErrorState error={query.error} what="sensitive types" onRetry={() => void query.refetch()} /> :
      rows.length ? <CountChart label={t('Sensitive Types')} rows={rows.map(row => ({ name: row.label, value: row.apis, href: inventory + '&label=' + encodeURIComponent(row.label), color: chartColors.blue }))} /> :
      <Empty title="No sensitive types recorded" />}
  </Card>;
}

function AssetCards({ data }: { data: AssetOverview & { run: NonNullable<AssetOverview['run']> } }) {
  const t = useT(), { counts, access_scope_counts: scopesByResult, exposure_counts: exposureByResult, run } = data;
  // Confirmed access needs a trusted observation; log client IPs and routes only suggest it. Shown apart, never added in.
  const estimated = (exposureByResult?.public ?? 0) + (exposureByResult?.partner ?? 0);
  const ko = useLang().lang === 'ko';
  const scopeTitle = useInventoryT()('Access Scope');
  const inventory = '/inventory?run_id=' + encodeURIComponent(run.run_id) + '&sort=priority';
  const metrics = [
    { label: 'API Assets', value: counts.apis, href: inventory, historyKey: 'apis' },
    { label: 'Priority P1 + P2', value: counts.by_priority.P1 + counts.by_priority.P2, href: inventory + '&priority_grade=P1,P2', historyKey: 'priority_p1_p2' },
    { label: 'External Access APIs', value: scopesByResult.public + scopesByResult.partner, href: inventory + '&access_scope=public,partner' },
    { label: 'Sensitive APIs', value: counts.sensitive_apis, href: inventory + '&sensitive=true', historyKey: 'sensitive_apis' },
  ] as const;
  const priorities = [...gradesInRun(run.priority_rule_version).map((grade, i) => ({ name: grade, value: counts.by_priority[grade] ?? 0, href: inventory + '&priority_grade=' + grade,
    color: [chartColors.red, chartColors.amber, chartColors.blue, chartColors.slate, chartColors.teal][i]! })),
    { name: t('Unassessed'), value: counts.by_priority.unassessed, href: inventory + '&priority_status=unassessed', color: chartColors.pending }];
  // The same words as Inventory, so a number here reads like its column there.
  const scopeLabels = ko ? { public: '외부 노출', partner: '협력사', internal: '내부', unknown: '알 수 없음' } : { public: 'Public', partner: 'Partner', internal: 'Internal', unknown: 'Unknown' };
  const scopes = EXPOSURES.map((scope, i) => ({ name: scopeLabels[scope]!, value: scopesByResult[scope], href: inventory + '&access_scope=' + scope,
    color: [chartColors.navy, chartColors.purple, chartColors.teal, chartColors.unknown][i]! }));
  const statusLabels = ko ? { documented: '등록됨', not_in_spec: 'Spec 누락', shadow: 'Shadow', unknown: 'Spec 없음' } : { documented: 'Documented', not_in_spec: 'Undocumented', shadow: 'Shadow', unknown: 'No Spec' };
  const specRows = (['documented', 'not_in_spec', 'shadow', 'unknown'] as const).map((status, i) => ({
    name: statusLabels[status], value: counts.by_status[status], href: inventory + '&status=' + status,
    color: [chartColors.teal, chartColors.amber, chartColors.red, chartColors.unknown][i]!,
  }));
  return <div className="contents">
    <div className="grid grid-cols-3 gap-4 max-[1000px]:grid-cols-1" aria-label={t('Asset Snapshot Counts')}>
      <Card title={t('Assessments Score')}>
        <div className="flex h-full items-center justify-center"><ScoreSummary score={data.assessment_score} /></div>
      </Card>
      <div className="col-span-2 grid grid-cols-2 gap-4 max-[1000px]:col-span-1 max-[600px]:grid-cols-1">
        {metrics.map((metric) => <Card key={metric.label} className="relative transition-colors hover:bg-hover">
          <div className="grid h-full min-h-[120px] grid-cols-[minmax(104px,0.6fr)_minmax(0,1.4fr)] items-end gap-3 px-5 py-4">
            <div className="min-w-0">
              <div className="flex flex-wrap items-baseline gap-x-2"><Link className="block text-[28px] font-semibold tabular-nums hover:text-primary-text after:absolute after:inset-0 after:rounded-lg focus-visible:outline-none focus-visible:after:outline-2 focus-visible:after:outline-offset-2 focus-visible:after:outline-ring" aria-label={t(metric.label) + ': ' + metric.value} to={metric.href}>{metric.value.toLocaleString('en-US')}</Link>
              </div>
              <div className="mt-1 flex items-center gap-1 text-[13px] leading-5 text-muted-foreground">
                {metric.label === 'External Access APIs' ? <Hint hint={t('APIs classified as Public or Partner in Inventory Access Scope.')}><span className="relative z-10">{t(metric.label)}</span></Hint> : <span>{t(metric.label)}</span>}
              </div>
              {metric.label === 'External Access APIs' && estimated > metric.value && (
                <Hint hint={t('Log client IPs, gateway routes or spec servers suggest outside access. Confirming it needs an access log with its environment.')}>
                  <Link to={inventory + '&exposure=public,partner'} className="relative z-10 mt-0.5 block text-[12.5px] text-muted-foreground underline-offset-2 hover:text-foreground hover:underline">
                    {t('{n} estimated, not confirmed', { n: estimated })}
                  </Link>
                </Hint>
              )}
            </div>
            {'historyKey' in metric && <div className="relative z-10 w-full"><MetricHistory history={data.metric_history} metric={metric.historyKey} label={t(metric.label)} /></div>}
          </div>
        </Card>)}
      </div>
    </div>
    <TopPriorityApis key={run.run_id} runId={run.run_id} hasApis={counts.apis > 0} />
    <div className={grid}>
      <Card title={t('Priority Distribution')}
        aside={<AllLink to={inventory} label="View all priority APIs" />}>
        <CountChart rows={priorities} label={t('Priority Distribution')} stacked />
      </Card>
      <Card title={<Hint hint={t('Final access scope for each API in the selected run.')}><span>{scopeTitle}</span></Hint>}
        aside={<AllLink to={inventory} label="View all access scopes" />}>
        <CountChart rows={scopes} label={scopeTitle} stacked donut />
      </Card>
    </div>
    <div className={grid}>
      <SensitiveCard key={run.run_id} runId={run.run_id} inventory={inventory} />
      <Card title={t('Spec Status')} aside={<AllLink to={inventory} label="View all specification statuses" />}>
        <CountChart rows={specRows} label={t('Spec Status')} stacked donut />
      </Card>
    </div>
  </div>;
}

function SelectedAssets({ runId }: { runId: string | null }) {
  const t = useT(), query = useAssetOverview(runId), data = query.data;
  return <>
    <div>
      <PageHead title={t('Overview')} />
      {data?.run && <div className="mt-0.5 flex justify-end"><Hint hint={t('Completion time of the selected analysis, not a live collection or page refresh time.')}><span className="text-right text-[13px] leading-5 text-muted-foreground [overflow-wrap:anywhere]">{t('Analysis completed at')}: <Time value={data.run.finished_at} why="Finish time not recorded" /></span></Hint></div>}
    </div>
    {query.isPending ? <Loading /> : query.isError ? <ErrorState error={query.error} what="asset overview" onRetry={() => void query.refetch()} flush /> : !data ? <Loading /> :
      data.state === 'no_completed_run' ? <Card><Empty title="No Completed Analysis" text="Connect sources and complete analysis to view an asset snapshot.">
        <Button asChild><Link to="/logs">{t('Connect data')}</Link></Button>
      </Empty></Card> : data.run ? <AssetCards data={{ ...data, run: data.run }} /> : <Empty title="No Completed Analysis" />}
  </>;
}

export function OverviewPage() {
  const t = useT(), { run } = useRun(), [params] = useSearchParams();
  const selected = params.get('run_id');
  if (selected === '') return <><PageHead title={t('Overview')} /><ErrorState
    error={new ApiError('problem', { type: 'about:blank', title: 'Invalid analysis link', status: 422 })}
    what="asset overview" flush /></>;
  if (selected !== null) return <SelectedAssets key={selected} runId={selected} />;
  if (run.kind === 'error') return <><PageHead title={t('Overview')} /><ErrorState error={run.error} what="status" onRetry={run.retry} flush /></>;
  if (run.kind !== 'ready') return <Loading />;
  return <SelectedAssets key={run.runId ?? 'no-run'} runId={run.runId} />;
}
