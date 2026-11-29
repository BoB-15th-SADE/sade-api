import { Component, lazy, Suspense, useEffect, type ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { HashRouter, Navigate, Route, Routes, useLocation, useSearchParams } from 'react-router';
import { useApiDetail } from './api/hooks';
import { isClientError } from './api/client';
import { RunProvider } from './api/run';
import { ErrorState, Loading } from './components/states';
import { LangProvider, useT, type Lang } from './i18n/i18n';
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
const RedTestingPage = lazy(() => import('./pages/red/RedTestingPage').then(m => ({ default: m.RedTestingPage })));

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

function RedTestingRoute() {
  const [params] = useSearchParams();
  const ref = params.get('api');
  const run = params.get('run_id');
  const detail = useApiDetail(run ?? '', ref ?? '', Boolean(run && ref));
  if (run && ref) {
    if (detail.isError) return <ErrorState error={detail.error} what="API details" onRetry={() => void detail.refetch()} />;
    if (!detail.data) return <Loading />;
    const { method, path_template: path, service } = detail.data;
    return <Navigate to={'/red-testing?' + new URLSearchParams({ method, path, service })} replace />;
  }
  return <Suspense fallback={<Loading />}><RedTestingPage /></Suspense>;
}

function LegacyPolicyNotice({ children }: { children: ReactNode }) {
  const t = useT();
  return <><p role="note" className="m-0 rounded-lg border bg-sunk px-4 py-2.5 text-[13.5px] text-muted-foreground">
    {t('Optional legacy policy tools use current/latest policy inputs. They are not framework assessments or an API priority score.')}
  </p>{children}</>;
}

export function AppRoutes() {
  const location = useLocation();
  return (
    <Shell>
      <DocumentTitle />
      <ErrorBoundary key={location.pathname}>
        <Routes>
          <Route path="/" element={<Navigate to="/overview" replace />} />
          <Route path="/overview" element={<OverviewPage />} />
          <Route path="/start" element={<Navigate to="/overview" replace />} />
          <Route path="/inventory" element={<InventoryPage />} />
          {/* Call History and Sensitive Data were removed; their old links open Inventory. */}
          <Route path="/calls" element={<Navigate to="/inventory" replace />} />
          <Route path="/sensitive" element={<Navigate to="/inventory?sensitive=true" replace />} />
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
          <Route path="/red-testing" element={<RedTestingRoute />} />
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
        </Routes>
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
