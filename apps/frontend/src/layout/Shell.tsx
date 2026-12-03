import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { NavLink as RouterLink, useLocation } from 'react-router';
import { request } from '../api/client';
import { latestStatusQuery, useRun } from '../api/run';
import { useStatus } from '../api/hooks';
import type { StatusResponse } from '../api/types';
import { Icon, type IconName } from '../components/Icon';
import { LangScope, useLang, useT } from '../i18n/i18n';
import { publicDemo } from '../lib/public-demo';
import { DemoWelcomeBanner } from './DemoWelcomeBanner';
import { DemoTour, isFirstTourVisit } from './DemoTour';
import { NAV, SIDEBAR_KO, containsPage, isGroup, type NavGroup, type NavLink } from './nav';
import { LogsChangedBanner } from '../pages/logs/stored';
import { AssessmentAssistant } from '../pages/assessments/AssessmentAssistant';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { useTheme } from '@/lib/theme';
import { Popover } from 'radix-ui';

// Below 900px the sidebar shrinks to icons (the old dashboard did the same).
const narrowHidden = 'max-[900px]:hidden';
// Top-level items are the large rows; sub-items stay small.
const navItem =
  'my-0.5 flex h-10 w-full items-center gap-2.5 rounded-md px-2 text-left text-base font-semibold text-foreground transition-colors hover:bg-nav-hover max-[900px]:justify-center max-[900px]:px-0';
const navItemOn = 'bg-nav-on text-primary';
// The icon sits on a soft tile; the tile fills in for the current item or group.
const iconTile = 'grid size-7 flex-none place-items-center text-muted-foreground [&>svg]:size-5';
const iconTileOn = 'text-foreground';

function NavIcon({ name, on }: { name: IconName; on: boolean }) {
  return (
    <span className={cn(iconTile, on && iconTileOn)} aria-hidden="true">
      <Icon name={name} />
    </span>
  );
}
const subItem =
  'my-px flex h-8 w-full items-center justify-between rounded-md pr-2.5 pl-[46px] text-left text-sm text-nav-sub transition-colors hover:bg-nav-hover hover:text-foreground max-[900px]:pl-3';
const subItemOn = 'bg-nav-on font-medium text-primary';

// The page id behind the current route. API details belong to Inventory.
function currentPage(pathname: string): string {
  const first = pathname.split('/')[1] ?? '';
  return first === 'apis' ? 'inventory' : first;
}

function NavCount({ id }: { id: string }) {
  const { run } = useRun();
  const runId = run.kind === 'ready' ? run.runId : null;
  const status = useStatus(runId);
  if (id !== 'inventory' || run.kind !== 'ready' || !status.data) return null;
  return <span className="text-xs text-muted-foreground tabular-nums">{status.data.counts.apis.toLocaleString('en-US')}</span>;
}

// Connect pages show whether their input is connected: a green dot, or a grey one when nothing is in yet.
const INPUT_OF: Record<string, 'spec' | 'code' | 'log'> = { specs: 'spec', code: 'code', logs: 'log' };
function NavDot({ id }: { id: string }) {
  const t = useT();
  const status = useStatus(null);
  const input = INPUT_OF[id];
  if (!input || !status.data) return null;
  const on = !!status.data.inputs?.[input]?.connected || (input === 'log' && (status.data.logs?.stored_rows ?? 0) > 0);
  return <span className={cn('size-[7px] flex-none rounded-full', on ? 'bg-[#7cc4a0]' : 'bg-[#53636f]')} role="img" aria-label={t(on ? 'Connected' : 'Not connected')} title={t(on ? 'Connected' : 'Not connected')} data-connected={on} />;
}

function SubLink({ link, page, nested, onClick }: { link: NavLink; page: string; nested?: boolean; onClick?: () => void }) {
  const t = useT();
  return (
    <RouterLink to={`/${link.id}`} onClick={onClick} className={cn(subItem, nested && 'pl-[58px]', page === link.id && subItemOn)}>
      {t(link.label)}
      <NavCount id={link.id} />
      <NavDot id={link.id} />
    </RouterLink>
  );
}

function Chevron({ open, small }: { open: boolean; small?: boolean }) {
  return (
    <svg
      className={cn(
        'ml-auto text-faint transition-transform duration-300 ease-[cubic-bezier(.2,.8,.2,1)]',
        open && 'rotate-90',
        small ? 'ml-0 size-[13px]' : 'size-3.5',
        narrowHidden,
      )}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      aria-hidden="true"
    >
      <path d="m9 6 6 6-6 6" />
    </svg>
  );
}

function Group({ group, page, depth, icon }: { group: NavGroup; page: string; depth: number; icon?: IconName }) {
  const t = useT();
  const here = containsPage(group, page);
  const [narrow, setNarrow] = useState(() => window.matchMedia?.('(width < 900px)').matches ?? false);
  const [open, setOpen] = useState(here && !narrow);
  useEffect(() => {
    const media = window.matchMedia?.('(width < 900px)');
    if (!media) return;
    const change = () => { setNarrow(media.matches); setOpen(false); };
    media.addEventListener('change', change);
    return () => media.removeEventListener('change', change);
  }, []);
  useEffect(() => {
    if (here && !narrow) setOpen(true);
  }, [here, narrow]);
  const trigger = <button
    data-tour-anchor={group.label}
    type="button"
    className={depth ? cn(subItem, 'justify-start gap-1.5', open && 'text-foreground') : cn(navItem, here && 'text-primary', here && !open && navItemOn)}
    aria-expanded={open}
    onClick={narrow && depth === 0 ? undefined : () => setOpen(o => !o)}
  >
    {icon && <NavIcon name={icon} on={here} />}
    <span className={depth ? undefined : 'max-[900px]:sr-only'}>{t(group.label)}</span>
    <Chevron open={open} small={depth > 0} />
  </button>;
  const children = group.subs.map(x => isGroup(x)
    ? <Group key={x.label} group={x} page={page} depth={depth + 1} />
    : <SubLink key={x.id} link={x} page={page} nested={depth > 0} onClick={narrow ? () => setOpen(false) : undefined} />);
  if (narrow && depth === 0) return <Popover.Root open={open} onOpenChange={setOpen}>
    <Popover.Trigger asChild>{trigger}</Popover.Trigger>
    <Popover.Portal>
      <Popover.Content side="right" align="start" sideOffset={12} collisionPadding={8} aria-label={t(group.label)}
        className="z-50 w-56 rounded-lg border border-line bg-card p-1.5 shadow-card outline-none">
        {children}
      </Popover.Content>
    </Popover.Portal>
  </Popover.Root>;
  return (
    <div>
      {trigger}
      <div
        className={cn(
          'grid grid-rows-[0fr] transition-[grid-template-rows] duration-300 ease-[cubic-bezier(.2,.8,.2,1)] data-[open=true]:grid-rows-[1fr]',
        )}
        data-open={open}
        aria-hidden={!open}
        inert={!open}
      >
        <div className="min-h-0 overflow-hidden">
          {children}
        </div>
      </div>
    </div>
  );
}

function ThemeToggle() {
  const t = useT(), { theme, setTheme } = useTheme(), dark = theme === 'dark';
  const label = t(dark ? 'Light mode' : 'Dark mode');
  return (
    <button type="button" data-tour-anchor="theme" className={cn('grid size-[30px] flex-none place-items-center rounded-md border border-transparent text-muted-foreground hover:border-border hover:bg-background hover:text-primary [&>svg]:size-[18px]', !publicDemo && narrowHidden)}
      aria-label={label} title={label} onClick={() => setTheme(dark ? 'light' : 'dark')}>
      <Icon name={dark ? 'sun' : 'moon'} />
    </button>
  );
}

function LanguageToggle() {
  const { lang, setLang, t } = useLang();
  const option = 'h-6 rounded-sm px-2 text-xs text-muted-foreground aria-pressed:bg-background aria-pressed:text-foreground aria-pressed:shadow-[0_0_0_1px_var(--color-border)]';
  return (
    <div data-tour-anchor="language" className={cn('ml-auto flex rounded-md bg-sunk p-0.5', publicDemo ? 'max-[900px]:mx-auto max-[900px]:w-full max-[900px]:max-w-14 max-[900px]:flex-col' : narrowHidden)} role="group" aria-label={t('Language')}>
      <button type="button" className={option} aria-pressed={lang === 'en'} onClick={() => setLang('en')}>
        EN
      </button>
      <button type="button" className={option} aria-pressed={lang === 'ko'} onClick={() => setLang('ko')}>
        한국어
      </button>
    </div>
  );
}

function Sidebar({ startTour }: { startTour: () => void }) {
  const t = useT();
  const page = currentPage(useLocation().pathname);
  return (
    <aside className="sade-side fixed inset-y-0 left-0 z-40 flex min-h-0 w-(--sade-sbw) flex-col">
      <RouterLink
        className="mx-[18px] mt-3 mb-4 flex h-12 flex-none items-center gap-[9px] text-[22px] font-[650] tracking-[.04em] whitespace-nowrap text-foreground"
        to="/overview"
        aria-label={t('SADE overview')}
      >
        <img data-tour-logo src="/logo-white.svg" alt="" width={28} height={34} className="h-[34px] w-[28px] flex-none object-contain" />
        <span className={cn('translate-y-0.5 leading-none', narrowHidden)}>SADE</span>
      </RouterLink>
      <nav className="flex min-h-0 flex-1 flex-col overflow-y-auto px-2.5 pb-3" aria-label={t('Main navigation')}>
        {NAV.map((n, i) =>
          n.kind === 'divider' ? (
            <div key={i} className="mx-2.5 my-2 h-px bg-border" />
          ) : n.kind === 'group' ? (
            <Group key={n.label} group={n} page={page} depth={0} icon={n.icon} />
          ) : (
            // page, not the router's match, so API details (/apis/...) light up Inventory too.
            <RouterLink key={n.id} to={`/${n.id}`} className={cn(navItem, page === n.id && navItemOn)}>
              <NavIcon name={n.icon} on={page === n.id} />
              <span className="max-[900px]:sr-only">{t(n.label)}</span>
              <span className={cn('ml-auto', narrowHidden)}><NavCount id={n.id} /></span>
            </RouterLink>
          ),
        )}
      </nav>
      <footer className={cn('flex-none border-t px-3.5 pt-3.5 pb-4', publicDemo && 'max-[900px]:px-1')}>
        {publicDemo && <button type="button" id="demo-tour-replay" onClick={startTour} title={t('Guided tour')}
          className="mx-auto mb-2 flex items-center gap-2 rounded-md px-1 py-1 text-xs text-muted-foreground hover:text-primary-text">
          <Icon name="info" /><span className="max-[900px]:sr-only">{t('Guided tour')}</span>
        </button>}
        <div className="flex items-center gap-2 max-[900px]:flex-col">
          <span
            className={cn('grid size-[30px] flex-none place-items-center rounded-full border text-muted-foreground', narrowHidden)}
            aria-label={t('Account')}
            title={t('Account')}
          >
            <Icon name="user" />
          </span>
          <ThemeToggle />
          <LanguageToggle />
        </div>
      </footer>
    </aside>
  );
}

function failureNotice(failure: StatusResponse['analysis_failure'], t: ReturnType<typeof useT>): string | null {
  if (!failure) return null;
  if (failure.reason === 'service_in_two_scans')
    return t('The latest analysis failed: service {service} is in two code scans. Keep one scan that has this service, then scan again.', { service: failure.service ?? '?' });
  if (failure.reason === 'scan_order') return t('The latest analysis failed: two scans of one repository were requested at the same moment. Scan the repository again.');
  return t('The latest analysis failed. The displayed results are from the previous analysis; check the analysis-worker log.');
}

function AnalysisProgress({ analysis }: { analysis: NonNullable<StatusResponse['analysis']> }) {
  const t = useT();
  const startedAt = analysis.state === 'running' ? analysis.started_at : null;
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (!startedAt) return;
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), 15_000);
    return () => clearInterval(timer);
  }, [startedAt]);

  const minutes = startedAt ? Math.floor((now - Date.parse(startedAt)) / 60_000) : 0;
  if (analysis.state === 'queued') return <span>{t('Analysis is queued.')}</span>;
  return <span>{minutes > 0
    ? t('Analyzing new inputs ({n} min elapsed).', { n: minutes })
    : t('Analyzing new inputs…')}</span>;
}

export function NewResultsBanner() {
  const t = useT();
  const { latest, hasNewer, adopt } = useRun();
  const [adopting, setAdopting] = useState(false);
  const queryClient = useQueryClient();
  const retry = useMutation({
    mutationFn: () => request<void>('POST', '/analysis/retry'),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: latestStatusQuery.queryKey }),
  });
  const [dismissed, setDismissed] = useState<string | null>(() => {
    try { return localStorage.getItem('sade.dismissed-input-notice'); } catch { return null; }
  });
  const noticeKey = JSON.stringify([latest?.run?.run_id, latest?.inputs]);
  useEffect(() => {
    if (latest?.results_stale === false) {
      setDismissed(null);
      try { localStorage.removeItem('sade.dismissed-input-notice'); } catch { /* Storage may be unavailable. */ }
    }
  }, [latest?.results_stale]);
  // Log Sources shows the same thing in its Log analysis card, so the strip stays off there.
  const onLogSources = useLocation().pathname === '/logs';
  const analysis = latest?.analysis;
  const failure = latest?.analysis_failure;
  const inProgress = Boolean(analysis) || retry.isPending;
  if (!inProgress && !hasNewer) {
    // Stored logs require their own analysis before mapping can read them.
    if (latest?.logs?.out_of_date) return onLogSources ? null : <LogsChangedBanner logs={latest.logs} />;
    if ((!latest?.results_stale && !failure) || dismissed === noticeKey) return null;
  }
  const canRetry = latest?.results_stale && (!failure || failure.reason === 'unknown');
  const showNewResults = async () => {
    setAdopting(true);
    try {
      await adopt();
    } finally {
      setAdopting(false);
    }
  };
  return (
    <div
      className="flex items-center gap-2.5 rounded-lg border border-primary-softer bg-primary-soft py-2 pr-2 pl-3.5 text-[14.5px] text-primary-text"
      role="status"
    >
      <Icon name={inProgress ? 'refresh' : 'info'} className={inProgress ? 'motion-safe:animate-spin' : undefined} />
      {analysis ? <AnalysisProgress analysis={analysis} /> : <span>{
        retry.isPending ? t('Requesting analysis…') :
        hasNewer ? t('New results are available.') :
        retry.isError ? t('Could not request analysis. Try again.') :
        failureNotice(failure, t) ?? t('Inputs changed after the latest results. These changes are not included in the displayed results.')
      }</span>}
      {!inProgress && (hasNewer || canRetry) && <Button variant="outline" className="ml-auto"
        onClick={hasNewer ? showNewResults : () => retry.mutate()} disabled={adopting}>
        <Icon name="refresh" />
        {t(hasNewer ? 'Show New Results' : 'Analyze Again')}
      </Button>}
      {!inProgress && !hasNewer && <Button variant="ghost" size="sm" aria-label={t('Dismiss input change notice')} onClick={() => {
        setDismissed(noticeKey);
        try { localStorage.setItem('sade.dismissed-input-notice', noticeKey); } catch { /* Keep dismissal for this view. */ }
      }}>×</Button>}
    </div>
  );
}

export function PageHead({ title, sub, actions, back }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode; back?: ReactNode }) {
  return (
    <header className="flex min-h-9 items-end justify-between gap-3 border-b-2 border-foreground pb-4">
      <div className="flex min-w-0 items-center gap-3">
        {back}
        <div className="min-w-0">
          <h1 className="text-[24px] font-[650] tracking-[-.02em]">{title}</h1>
          {sub && <div className="mt-0.5 text-[14px] text-muted-foreground">{sub}</div>}
        </div>
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </header>
  );
}

// Log screens write one statement per line: their Korean text separates statements with a line break.
const LOG_PAGES = new Set(['/logs', '/csv', '/syslog', '/kafka']);

export function Shell({ children }: { children: ReactNode }) {
  const logs = LOG_PAGES.has(useLocation().pathname);
  const [tourSession, setTourSession] = useState<number | null>(() => publicDemo && isFirstTourVisit() ? 1 : null);
  const closeTour = useCallback(() => setTourSession(null), []);
  return (
    <>
      <LangScope words={SIDEBAR_KO}><Sidebar startTour={() => setTourSession(n => (n ?? 0) + 1)} /></LangScope>
      <div className="fixed top-(--sade-shell-inset) right-[calc(var(--sade-shell-inset)+var(--sade-chat-push,0px))] bottom-(--sade-shell-inset) left-(--sade-sbw) overflow-auto overscroll-y-contain rounded-xl border bg-background [scrollbar-gutter:stable]">
        {publicDemo && <DemoWelcomeBanner />}
        <main className={cn('flex min-h-full flex-col gap-7 px-8 py-7', logs && 'whitespace-pre-line')} id="content">
          <NewResultsBanner />
          {children}
        </main>
      </div>
      <AssessmentAssistant />
      {tourSession !== null && <DemoTour key={tourSession} onClose={closeTour} />}
    </>
  );
}
