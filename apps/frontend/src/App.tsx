import { demoRestrictionEvent, publicDemo } from '@/lib/public-demo';
import { Component, lazy, Suspense, useEffect, useRef, useState, type ReactNode } from 'react';
import { QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query';
import { HashRouter, Navigate, Route, Routes, useLocation } from 'react-router';
import { apiGet, isClientError } from './api/client';
import { RunProvider } from './api/run';
import { ErrorState, Loading } from './components/states';
import { LangProvider, useT, type Lang } from './i18n/i18n';
import { Dialog } from 'radix-ui';
import { Icon } from './components/Icon';
import { Button } from './components/ui/button';
import { Shell } from './layout/Shell';
import { PAGE_TITLES } from './layout/nav';
import { TooltipProvider } from '@/components/ui/tooltip';
import { ApiDetailPage } from './pages/ApiDetailPage';
import { ComingSoonPage } from './pages/ComingSoonPage';
import { InventoryPage } from './pages/InventoryPage';
import { OverviewPage } from './pages/OverviewPage';
import { AssessmentsPage } from './pages/AssessmentsPage';
import { AISettingsPage } from './pages/assessments/AISettingsPage';
import { CsvPage } from './pages/logs/CsvPage';
import { LogSourcesPage } from './pages/logs/LogSourcesPage';
import { StreamPage } from './pages/logs/StreamPage';
const SourceCodePage = lazy(() => import('./pages/management/SourceCodePage').then(m => ({ default: m.SourceCodePage })));
const SpecificationsPage = lazy(() => import('./pages/management/SpecificationsPage').then(m => ({ default: m.SpecificationsPage })));
const DataTypesPage = lazy(() => import('./pages/management/DataTypesPage').then(m => ({ default: m.DataTypesPage })));
const AccessScopePage = lazy(() => import('./pages/policy/AccessScopePage').then(m => ({ default: m.AccessScopePage })));
const SettingsPage = lazy(() => import('./pages/policy/SettingsPage').then(m => ({ default: m.SettingsPage })));
const PoliciesPage = lazy(() => import('./pages/policy/PoliciesPage').then(m => ({ default: m.PoliciesPage })));
const FindingsPage = lazy(() => import('./pages/policy/FindingsPage').then(m => ({ default: m.FindingsPage })));

// Flows pulls in React Flow and ELK; load it only when the screen opens.
const FlowsPage = lazy(() => import('./pages/flows/FlowsPage'));

export function createQueryClient() {
  return new QueryClient({
    defaultOptions: {
      queries: {
        // 4xx will not change on retry; anything else gets one more try.
        retry: (count, error) => !isClientError(error) && count < 1,
        staleTime: 30_000,
        refetchOnWindowFocus: false,
      },
    },
  });
}

class ErrorBoundary extends Component<{ children: ReactNode }, { error: unknown }> {
  state = { error: null as unknown };
  static getDerivedStateFromError(error: unknown) {
    return { error };
  }
  render() {
    return this.state.error ? <ErrorState error={this.state.error} what="this screen" onRetry={() => this.setState({ error: null })} /> : this.props.children;
  }
}

function DocumentTitle() {
  const t = useT();
  const page = useLocation().pathname.split('/')[1] ?? '';
  const title = page === 'apis' ? 'API Details' : PAGE_TITLES[page];
  useEffect(() => {
    document.title = title ? `${t(title)} | SADE` : 'SADE';
  }, [title, t]);
  return null;
}

// /findings?severity=high opens /score?severity=high.
function FindingsRedirect() {
  const { search } = useLocation();
  return <Navigate to={`/score${search}`} replace />;
}

function AIConfigurationRedirect() {
  const { search } = useLocation();
  return <Navigate to={`/ai-configuration${search}`} replace />;
}

function LegacyPolicyNotice({ children }: { children: ReactNode }) {
  const t = useT();
  return <><p role="note" className="m-0 rounded-lg border bg-sunk px-4 py-2.5 text-[13.5px] text-muted-foreground">
    {t('Optional legacy policy tools use current/latest policy inputs. They are not framework assessments or an API priority score.')}
  </p>{children}</>;
}

// Previously shared public links used a snapshot ID. Resolve it once, then use the product route.
function SharedDemoLink({ id, flow, search }: { id: string; flow: boolean; search: string }) {
  const params = new URLSearchParams(search);
  const runId = params.get('run_id');
  const link = useQuery({ queryKey: ['shared-demo-api', id, runId], queryFn: ({ signal }) =>
    apiGet<{ api_ref: string }>('/demo/apis/' + id, { run_id: runId }, signal) });
  if (link.isPending) return <Loading />;
  if (link.isError) return <ErrorState what="API details" error={link.error} />;
  const tab = params.get('tab');
  params.delete('api_id');
  params.delete('tab');
  if (flow || tab === 'flow') {
    params.set('mode', 'api');
    params.set('api', link.data.api_ref);
    return <Navigate replace to={'/flows?' + params} />;
  }
  if (tab === 'assessment') {
    params.set('api', link.data.api_ref);
    return <Navigate replace to={'/assessments?' + params} />;
  }
  if (tab === 'priority') params.set('tab', 'manage');
  if (tab === 'ai') params.set('ask', '1');
  return <Navigate replace to={'/apis/' + link.data.api_ref + (params.size ? '?' + params : '')} />;
}

function DemoWriteNotice() {
  const t = useT();
  const [repository, setRepository] = useState<string | null>(null);
  const returnFocus = useRef<HTMLElement | null>(null);
  useEffect(() => {
    const show = (event: Event) => {
      const active = document.activeElement;
      // A pending upload can disable its submit button and move focus to body.
      returnFocus.current = active instanceof HTMLElement && active !== document.body
        ? active
        : Array.from(document.querySelectorAll<HTMLElement>('[role="dialog"]')).at(-1)?.querySelector<HTMLElement>('button[type="submit"]') ?? null;
      setRepository((event as CustomEvent<string>).detail);
    };
    window.addEventListener(demoRestrictionEvent, show);
    return () => window.removeEventListener(demoRestrictionEvent, show);
  }, []);
  if (!repository) return null;
  const [beforeLink, afterLink] = t('To try SADE with your own data, get started on {github}.').split('{github}');
  return <Dialog.Root open onOpenChange={open => { if (!open) setRepository(null); }}>
    <Dialog.Portal>
      <Dialog.Overlay className="fixed inset-0 z-[60] bg-black/30" />
      <Dialog.Content className="fixed left-1/2 top-1/2 z-[60] w-[min(560px,94vw)] -translate-x-1/2 -translate-y-1/2 rounded-lg border bg-card shadow-card"
        onCloseAutoFocus={event => { event.preventDefault(); returnFocus.current?.focus(); }}
        onEscapeKeyDown={event => event.stopPropagation()}>
        <div className="flex items-center justify-between border-b border-line px-5 py-3">
          <Dialog.Title className="text-[16px] font-semibold">{t('Public demo')}</Dialog.Title>
          <Dialog.Close asChild><Button variant="ghost" size="icon-sm" aria-label={t('Close')}><Icon name="close" /></Button></Dialog.Close>
        </div>
        <Dialog.Description className="px-5 py-4">
          {t('Changes are not saved in this public demo.')}<br />
          {beforeLink}<a className="text-primary-text underline" href={repository} target="_blank" rel="noopener noreferrer">GitHub</a>{afterLink}
        </Dialog.Description>
        <div className="flex justify-end border-t border-line px-5 py-3">
          <Dialog.Close asChild><Button>{t('Close')}</Button></Dialog.Close>
        </div>
      </Dialog.Content>
    </Dialog.Portal>
  </Dialog.Root>;
}

export function AppRoutes() {
  const location = useLocation();
  const oldRef = publicDemo && (/^\/apis\/([a-f0-9]{20})$/.exec(location.pathname)?.[1]
    || (location.pathname === '/flows' && new URLSearchParams(location.search).get('api_id')));
  return (
    <Shell>
      <DocumentTitle />
      {publicDemo && <DemoWriteNotice />}
      <ErrorBoundary key={location.pathname}>
        {oldRef && /^[a-f0-9]{20}$/.test(oldRef) ? <SharedDemoLink id={oldRef} flow={location.pathname === '/flows'} search={location.search} /> : <Routes>
          <Route path="/" element={<Navigate to="/overview" replace />} />
          <Route path="/overview" element={<OverviewPage />} />
          <Route path="/start" element={<Navigate to="/overview" replace />} />
          <Route path="/inventory" element={<InventoryPage />} />
          {/* Call History and Sensitive Data were removed; their old links open Inventory. */}
          <Route path="/calls" element={<Navigate to="/inventory" replace />} />
          <Route path="/sensitive" element={<Navigate to="/inventory?sensitive=true" replace />} />
          {publicDemo && <Route path="/deployments" element={<Navigate replace to="/code?tab=inventories" />} />}
          <Route path="/code" element={<Suspense fallback={<Loading />}><SourceCodePage /></Suspense>} />
          <Route path="/specs" element={<Suspense fallback={<Loading />}><SpecificationsPage /></Suspense>} />
          <Route path="/datatypes" element={<Suspense fallback={<Loading />}><DataTypesPage /></Suspense>} />
          <Route path="/scoperules" element={<Suspense fallback={<Loading />}><AccessScopePage /></Suspense>} />
          <Route path="/settings" element={<Suspense fallback={<Loading />}><SettingsPage /></Suspense>} />
          <Route path="/policies" element={<LegacyPolicyNotice><Suspense fallback={<Loading />}><PoliciesPage /></Suspense></LegacyPolicyNotice>} />
          <Route path="/score" element={<LegacyPolicyNotice><Suspense fallback={<Loading />}><FindingsPage /></Suspense></LegacyPolicyNotice>} />
          {/* Findings is now Score; old links keep their filters. */}
          <Route path="/findings" element={<FindingsRedirect />} />
          <Route path="/connect" element={<Navigate to="/logs" replace />} />
          <Route path="/logs" element={<LogSourcesPage />} />
          <Route path="/csv" element={<CsvPage />} />
          <Route path="/syslog" element={<StreamPage source="syslog" />} />
          <Route path="/kafka" element={<StreamPage source="kafka" />} />
          <Route path="/apis/:apiRef" element={<ApiDetailPage />} />
          <Route path="/assessments" element={<AssessmentsPage />} />
          <Route path="/ai-configuration" element={<AISettingsPage />} />
          <Route path="/ai-settings" element={<AIConfigurationRedirect />} />
          <Route
            path="/flows"
            element={
              <Suspense fallback={<Loading />}>
                <FlowsPage />
              </Suspense>
            }
          />
          <Route path="/:page" element={<ComingSoonPage />} />
          <Route path="*" element={<ComingSoonPage />} />
        </Routes>}
      </ErrorBoundary>
    </Shell>
  );
}

export function App({ queryClient, lang }: { queryClient: QueryClient; lang?: Lang }) {
  return (
    <QueryClientProvider client={queryClient}>
      <LangProvider initial={lang}>
        <TooltipProvider>
          <RunProvider>
            <HashRouter>
              <AppRoutes />
            </HashRouter>
          </RunProvider>
        </TooltipProvider>
      </LangProvider>
    </QueryClientProvider>
  );
}
