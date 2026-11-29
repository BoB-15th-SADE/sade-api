import { act, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { markAnalysisFailed, markStale, publishNewRun } from '../mocks/handlers';
import { recordRequests, renderApp } from '../test/render';

const resultCalls = (urls: URL[]) => urls.filter(u => /^\/api\/v1\/(apis|services)/.test(u.pathname));
const statusRuns = (urls: URL[]) =>
  urls.filter(u => u.pathname === '/api/v1/status').map(u => u.searchParams.get('run_id'));

describe('results run', () => {
  it('pins the run from /status and keeps using it until the banner is pressed', async () => {
    const requests = recordRequests();
    const { client } = renderApp('/inventory');
    // Paths are drawn in pieces (they break only after '/'), so wait for a row; blank filler rows do not count.
    await waitFor(() => expect(document.querySelectorAll('tbody tr:not([data-pad])').length).toBeGreaterThan(0));
    const first = 'run-20261106-0900';
    expect(resultCalls(requests()).length).toBeGreaterThan(0);
    expect(resultCalls(requests()).every(u => u.searchParams.get('run_id') === first)).toBe(true);
    // Counts come from /status for the pinned run.
    expect(statusRuns(requests())).toContain(first);

    publishNewRun();
    await act(() => client.refetchQueries({ queryKey: ['status'] }));
    expect(await screen.findByText('New results are available.')).toBeInTheDocument();

    // A new run exists, but the screen still reads the pinned one.
    await act(() => client.refetchQueries({ queryKey: ['apis'] }));
    expect(resultCalls(requests()).every(u => u.searchParams.get('run_id') === first)).toBe(true);

    const before = requests().length;
    act(() => screen.getByRole('button', { name: /Show New Results/ }).click());
    await waitFor(() => expect(screen.queryByText('New results are available.')).not.toBeInTheDocument());
    await waitFor(() => expect(resultCalls(requests().slice(before)).some(u => u.searchParams.get('run_id') !== first)).toBe(true));
    const after = resultCalls(requests().slice(before));
    expect(after.every(u => u.searchParams.get('run_id') === 'run-20261106-1100')).toBe(true);
    await waitFor(() => expect(statusRuns(requests().slice(before))).toContain('run-20261106-1100'));
    expect(statusRuns(requests()).filter(r => r !== null).every(r => r === first || r === 'run-20261106-1100')).toBe(true);
  });

  it('shows the banner when /status says results are stale', async () => {
    markStale();
    renderApp('/overview');
    expect(await screen.findByText('Inputs changed after the latest results. These changes are not included in the displayed results.')).toBeInTheDocument();
  });

  it('says why the newest analysis failed instead of only that inputs changed', async () => {
    markAnalysisFailed({ failed_at: '2026-11-18T07:58:50Z', reason: 'service_in_two_scans', service: 'tax' });
    renderApp('/overview', { lang: 'ko' });
    expect(await screen.findByText('최근 분석에 실패했습니다. 서비스 tax가 코드 스캔 두 곳에 함께 있습니다. 이 서비스가 든 스캔을 하나만 남기고 다시 스캔해 주세요.')).toBeInTheDocument();
    expect(screen.queryByText('최신 결과 이후 입력이 바뀌었습니다. 현재 표시된 결과에는 반영되지 않았습니다.')).toBeNull();
  });

  it('keeps an unknown failure reason out of the screen', async () => {
    markAnalysisFailed({ failed_at: '2026-11-18T07:58:50Z', reason: 'unknown', service: null });
    renderApp('/overview');
    expect(await screen.findByText('The latest analysis failed. The displayed results are from the previous analysis; check the analysis-worker log.')).toBeInTheDocument();
  });

  it('dismisses the stale notice without hiding later completed results', async () => {
    markStale();
    const { client } = renderApp('/overview');
    const close = await screen.findByRole('button', { name: 'Dismiss input change notice' });
    act(() => close.click());
    expect(screen.queryByText('Inputs changed after the latest results. These changes are not included in the displayed results.')).toBeNull();
    await act(() => client.refetchQueries({ queryKey: ['status'] }));
    expect(screen.queryByRole('button', { name: 'Dismiss input change notice' })).toBeNull();
    publishNewRun();
    await act(() => client.refetchQueries({ queryKey: ['status'] }));
    expect(await screen.findByText('New results are available.')).toBeInTheDocument();
  });

  // The Overview no longer has the Results Run card ("Inputs After Latest Run"); the banner carries the state.
  it('reads results_stale as the latest run against current inputs, not as the pinned run', async () => {
    const { client } = renderApp('/overview');
    await screen.findByRole('heading', { level: 1, name: 'Overview' });
    expect(screen.queryByText('Inputs changed after the latest results. These changes are not included in the displayed results.')).toBeNull();

    // A newer run makes the pinned run old, but the inputs have not moved past the latest run.
    publishNewRun();
    await act(() => client.refetchQueries({ queryKey: ['status'] }));
    expect(await screen.findByText('New results are available.')).toBeInTheDocument();

    markStale();
    await act(() => client.refetchQueries({ queryKey: ['status'] }));
    await waitFor(() => expect(screen.getByText('New results are available.')).toBeInTheDocument());
  });
});
