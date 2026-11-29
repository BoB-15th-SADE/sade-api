import { useSearchParams } from 'react-router';
import { useQuery } from '@tanstack/react-query';
import { ArrowLeft, BookOpen, ChevronLeft, ChevronRight, ClipboardList, FileSearch, History, SlidersHorizontal } from 'lucide-react';
import { Button } from '../../components/ui/button';
import { PageHead } from '../../layout/Shell';
import { useLang } from '../../i18n/i18n';
import { detailKey, getRun, getRuns, runsKey, type Verdict, type RedCheckTarget } from './api';
import { PassiveCheckPanel } from './PassiveCheckPanel';
import { AktoDastPanel } from './AktoDastPanel';
import { RedCatalog } from './RedCatalog';
import { RedCheckPanel } from './RedCheckPanel';
import { RedCheckResult, ResultBadge } from './RedCheckResult';
import { useRedWords } from './words';

const pageSize = 15;
const verdicts: Verdict[] = ['mismatch', 'inconclusive', 'match'];
type RedTab = 'setup' | 'response' | 'results' | 'catalog' | 'akto';

function RunHistory({ target, showRun, openSetup }: { target: RedCheckTarget | null; showRun: (id: string) => void; openSetup: () => void }) {
  const words = useRedWords();
  const { lang } = useLang();
  const [params, setParams] = useSearchParams();
  const verdict = verdicts.find(value => value === params.get('verdict'));
  const parsedPage = Number(params.get('page'));
  const page = parsedPage >= 1 && Number.isSafeInteger(parsedPage) && parsedPage <= 1_000_000 ? parsedPage : 1;
  const history = useQuery({
    queryKey: [...runsKey, target, verdict ?? 'all', page],
    queryFn: ({ signal }) => getRuns((page - 1) * pageSize, pageSize, verdict, target, signal),
  });
  function updatePage(nextPage: number, nextVerdict = verdict ?? '') {
    const next = new URLSearchParams(params);
    next.delete('runId');
    if (nextVerdict) next.set('verdict', nextVerdict); else next.delete('verdict');
    if (nextPage > 1) next.set('page', String(nextPage)); else next.delete('page');
    setParams(next);
  }
  function showAll() { setParams({ tab: 'results' }); }
  const total = history.data?.total ?? 0;
  const lastPage = Math.max(1, Math.ceil(total / pageSize));
  return <section className="min-w-0 overflow-hidden rounded-lg border border-line bg-card">
    <header className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-3.5">
      <h2 className="text-base font-semibold">{words('실행 기록', 'Run history')}{history.data && <span className="ms-2 text-sm font-normal tabular-nums text-muted-foreground">{total}</span>}</h2>
      <select aria-label={words('판정 필터', 'Filter by verdict')} value={verdict ?? ''} onChange={e => updatePage(1, e.target.value)}
        className="h-8 rounded-md border border-input bg-background px-2 text-sm">
        <option value="">{words('모든 판정', 'All verdicts')}</option>
        <option value="mismatch">{words('기대와 다름', 'Policy mismatch')}</option>
        <option value="inconclusive">{words('판단 보류', 'Inconclusive')}</option>
        <option value="match">{words('기대와 일치', 'Matches policy')}</option>
      </select>
    </header>
    {target && <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-sunk px-4 py-2">
      <span className="break-all font-mono text-sm">{[target.service, target.method + ' ' + target.path].filter(Boolean).join(' / ')}</span>
      <Button size="sm" variant="ghost" onClick={showAll}>{words('모든 API 보기', 'Show all APIs')}</Button>
    </div>}
    {history.isPending && <p role="status" className="p-5 text-sm">{words('실행 기록을 불러오는 중…', 'Loading run history…')}</p>}
    {history.isError && <div role="alert" className="flex flex-wrap items-center gap-3 p-5 text-sm">
      {words('실행 기록을 불러오지 못했습니다.', 'Could not load run history.')}
      <Button variant="outline" onClick={() => history.refetch()}>{words('다시 불러오기', 'Retry')}</Button></div>}
    {history.data && (history.data.items.length > 0 ? <div className="overflow-x-auto">
      <table className="w-full text-start text-sm">
        <thead className="border-b border-line bg-sunk text-xs text-muted-foreground"><tr>
          {[words('테스트 API', 'Test API'), words('테스트 역할', 'Test role'), words('판정', 'Verdict'), words('실행 시각', 'Run time')].map(title =>
            <th key={title} scope="col" className="whitespace-nowrap px-4 py-3 text-start font-medium">{title}</th>)}
        </tr></thead>
        <tbody>{history.data.items.map(run => <tr key={run.id} className="border-b border-line last:border-b-0 hover:bg-hover">
          <td className="min-w-48 px-4 py-3">
            <button type="button" onClick={() => showRun(run.id)} className="max-w-full break-all text-start font-mono font-semibold hover:underline focus-visible:outline-ring">
              {run.method} {run.path}</button>
            <div className="mt-1 text-xs text-muted-foreground">{words(run.environment, run.environment_en)} / {words(run.scenario, run.scenario_en)}</div>
          </td>
          <td className="px-4 py-3">{words(run.role, run.role_en)}</td>
          <td className="whitespace-nowrap px-4 py-3"><ResultBadge verdict={run.verdict} /></td>
          <td className="whitespace-nowrap px-4 py-3 text-xs tabular-nums text-muted-foreground"><time dateTime={run.checked_at}>{new Date(run.checked_at).toLocaleString(lang === 'ko' ? 'ko-KR' : 'en-US')}</time></td>
        </tr>)}</tbody>
      </table>
    </div> : <div className="grid justify-items-center gap-3 px-5 py-12 text-center">
      <ClipboardList className="size-7 text-muted-foreground" aria-hidden="true" />
      <p className="text-sm">{page > 1 ? words('이 페이지에 실행 기록이 없습니다.', 'No runs on this page.') :
        verdict ? words('이 판정과 일치하는 기록이 없습니다.', 'No runs match this verdict.') : target ? words('이 API의 점검 결과가 아직 없습니다.', 'No runs recorded for this API.') : words('아직 실행한 테스트가 없습니다.', 'No test runs yet.')}</p>
      {page > 1 || verdict ? <Button variant="outline" onClick={() => updatePage(1, '')}>{words('판정 필터 해제', 'Reset verdict filter')}</Button> :
        <Button variant="outline" onClick={openSetup}>{words('테스트 설정', 'Configure test')}</Button>}
    </div>)}
    {history.data && lastPage > 1 && page <= lastPage && <div className="flex items-center justify-end gap-2 border-t border-line px-4 py-2">
      <span className="me-2 text-xs tabular-nums text-muted-foreground">{page} / {lastPage}</span>
      <Button variant="outline" size="icon-sm" aria-label={words('이전 페이지', 'Previous page')} disabled={page === 1} onClick={() => updatePage(page - 1)}><ChevronLeft /></Button>
      <Button variant="outline" size="icon-sm" aria-label={words('다음 페이지', 'Next page')} disabled={page >= lastPage} onClick={() => updatePage(page + 1)}><ChevronRight /></Button>
    </div>}
  </section>;
}

function Detail({ id, back }: { id: string; back: () => void }) {
  const words = useRedWords();
  const run = useQuery({ queryKey: detailKey(id), queryFn: ({ signal }) => getRun(id, signal) });
  return <div className="space-y-3">
    <Button variant="ghost" onClick={back}><ArrowLeft />{words('실행 기록', 'Run history')}</Button>
    {run.isPending && <p role="status" className="text-sm">{words('결과를 불러오는 중…', 'Loading result…')}</p>}
    {run.isError && <div role="alert" className="flex items-center gap-3 text-sm">{words('이 결과를 불러오지 못했습니다.', 'Could not load this run.')}
      <Button variant="outline" onClick={() => run.refetch()}>{words('다시 불러오기', 'Retry')}</Button></div>}
    {run.data && <RedCheckResult key={run.data.id} result={run.data} />}
  </div>;
}

export function RedTestingPage() {
  const words = useRedWords();
  const [params, setParams] = useSearchParams();
  const current = params.get('tab');
  const tab = current === 'results' || current === 'catalog' || current === 'response' || current === 'akto' ? current : 'setup';
  const tabs = [
    { id: 'setup', icon: SlidersHorizontal, name: words('점검 설정', 'Test setup') },
    { id: 'response', icon: FileSearch, name: words('응답 점검', 'Response checks') },
    { id: 'results', icon: History, name: words('점검 결과', 'Test results') },
    { id: 'catalog', icon: BookOpen, name: words('점검 카탈로그', 'Check catalog') },
    { id: 'akto', icon: BookOpen, name: words('Akto DAST 실행', 'Run Akto DAST') },
  ] as const;
  const runId = params.get('runId');
  const method = params.get('method'), path = params.get('path');
  const target = method && path ? { method, path, service: params.get('service') || undefined } : null;
  function navigate(tab: RedTab, id?: string) {
    const next = new URLSearchParams(params);
    if (tab !== 'setup') next.set('tab', tab); else next.delete('tab');
    next.delete('runId');
    next.delete('category');
    if (tab === 'results' && id) next.set('runId', id);
    if (tab === 'response' && id) next.set('category', id);
    setParams(next);
  }
  return <>
    <PageHead title="SADE Red AI" sub={words('API의 접근 권한과 수집한 HTTP 응답을 점검합니다.', 'Check API access policies and captured HTTP responses.')} />
    <nav aria-label={words('DAST 메뉴', 'DAST navigation')} className="flex flex-wrap gap-x-4 gap-y-1 border-b border-line sm:gap-x-5">
      {tabs.map(({ id, icon: Icon, name }) => {
        const active = tab === id;
        return <button key={id} type="button" aria-current={active ? 'page' : undefined}
          onClick={() => navigate(id)} className={'flex items-center gap-1.5 border-b-2 px-1 pb-2.5 text-sm font-semibold sm:gap-2 ' +
            (active ? 'border-primary text-foreground' : 'border-transparent text-muted-foreground hover:text-foreground')}>
          <Icon className="hidden size-4 sm:block" aria-hidden="true" />{name}
        </button>;
      })}
    </nav>
    {tab === 'catalog' && <RedCatalog openResponse={id => navigate('response', id)} />}
    {tab === 'akto' && <AktoDastPanel />}
    {tab === 'response' && <PassiveCheckPanel key={params.get('category')} initialCategory={params.get('category') ?? undefined} />}
    {tab === 'results' && (runId ? <Detail id={runId} back={() => navigate('results')} /> :
      <RunHistory target={target} showRun={id => navigate('results', id)} openSetup={() => navigate('setup')} />)}
    {tab === 'setup' &&
      <RedCheckPanel target={target}
        clearTarget={() => setParams({})}
        onComplete={id => navigate('results', id)} />}
  </>;
}
