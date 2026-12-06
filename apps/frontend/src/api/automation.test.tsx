import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { describe, expect, it } from 'vitest';
import { Providers, testQueryClient } from '../test/render';
import { server } from '../test/setup';
import { RunProvider, useRun } from './run';
import { analysisState, EMPTY_ANALYSIS_COUNTS } from './analysis';
import { sensitiveLook } from '../pages/inventory/display';
import type { StatusResponse, ApiListItem } from './types';

function Probe() {
  const { run, hasNewer, watchNextRun } = useRun();
  return <><div data-testid="run">{run.kind === 'ready' ? run.runId ?? 'empty' : run.kind}:{String(hasNewer)}</div>
    <button onClick={() => run.kind === 'ready' && run.runId && watchNextRun(run.runId)}>Watch next run</button></>;
}

function status(run: StatusResponse['run']): StatusResponse {
  const empty = { connected: false, updated_at: null };
  return { run, inputs: { code: empty, spec: empty, log: empty }, results_stale: false,
    counts: { apis: 0, services: 0, sensitive_apis: 0, exposed_apis: 0, bypass_apis: 0,
      by_priority: { P1: 0, P2: 0, P3: 0, P4: 0, unassessed: 0 }, by_priority_status: { evaluated: 0, provisional: 0, unassessed: 0 }, hidden: { gateway_probe: 0, external_target: 0 },
      by_status: { documented: 0, not_in_spec: 0, shadow: 0, unknown: 0 }, by_state: { shadow: 0, zombie: 0, none: 0 }, by_analysis: { ...EMPTY_ANALYSIS_COUNTS } } };
}

describe('automatic staged results', () => {
  it('adopts the run produced automatically after stored logs are deleted', async () => {
    let current = status({ run_id: 'before-delete', finished_at: '2026-11-08T00:00:00Z', input_scope: 'before' });
    server.use(http.get('/api/v1/status', () => HttpResponse.json(current)));
    const client = testQueryClient();
    render(<Providers client={client}><RunProvider><Probe /></RunProvider></Providers>);
    await waitFor(() => expect(screen.getByTestId('run')).toHaveTextContent('before-delete:false'));
    fireEvent.click(screen.getByRole('button', { name: 'Watch next run' }));
    current = status({ run_id: 'after-delete', finished_at: '2026-11-08T00:01:00Z', input_scope: 'after' });
    await act(() => client.refetchQueries({ queryKey: ['status', 'latest'] }));
    await waitFor(() => expect(screen.getByTestId('run')).toHaveTextContent('after-delete:false'));
  });

  it('adopts the first run and classification of the same inputs, preserving the other-input banner', async () => {
    let current = status(null);
    server.use(http.get('/api/v1/status', () => HttpResponse.json(current)));
    const client = testQueryClient();
    render(<Providers client={client}><RunProvider><Probe /></RunProvider></Providers>);
    await waitFor(() => expect(screen.getByTestId('run')).toHaveTextContent('empty:false'));
    current = status({ run_id: 'preliminary', finished_at: '2026-11-08T00:00:00Z', input_scope: 'scope-one' });
    await act(() => client.refetchQueries({ queryKey: ['status', 'latest'] }));
    await waitFor(() => expect(screen.getByTestId('run')).toHaveTextContent('preliminary:false'));
    current = status({ run_id: 'classified', finished_at: '2026-11-08T00:01:00Z', input_scope: 'scope-one' });
    await act(() => client.refetchQueries({ queryKey: ['status', 'latest'] }));
    await waitFor(() => expect(screen.getByTestId('run')).toHaveTextContent('classified:false'));
    current = status({ run_id: 'different-scan', finished_at: '2026-11-08T00:02:00Z', input_scope: 'scope-two' });
    await act(() => client.refetchQueries({ queryKey: ['status', 'latest'] }));
    await waitFor(() => expect(screen.getByTestId('run')).toHaveTextContent('classified:true'));
  });

  it.each(['pending', 'running', 'partial', 'failed', 'unknown', 'not_analyzed'] as const)(
    'does not display %s as a confirmed negative', state => {
      const api = { sensitive_state: 'analyzed', sensitive_labels: [], sources: { code: true, spec: false, log: false },
        sensitive_analysis: { code: { status: state } } } as Pick<ApiListItem, 'sensitive_state' | 'sensitive_labels' | 'sources' | 'sensitive_analysis'>;
      expect(analysisState(api)).toBe(state);
      const look = sensitiveLook(api);
      expect('empty' in look ? look.empty.hint ?? '' : '').not.toContain('No sensitive data found');
      expect('empty' in look && look.empty.normal).not.toBe(true);
    });

  it.each(['pending', 'running', 'partial', 'failed', 'unknown', 'not_analyzed'] as const)(
    'keeps uploaded specification %s separate from a confirmed negative', state => {
      const api = { sensitive_state: 'analyzed', sensitive_labels: [], sources: { code: false, spec: true, log: false },
        sensitive_analysis: { spec: { status: state } } } as Pick<ApiListItem, 'sensitive_state' | 'sensitive_labels' | 'sources' | 'sensitive_analysis'>;
      expect(analysisState(api)).toBe(state);
      const look = sensitiveLook(api);
      expect('empty' in look && look.empty.normal).not.toBe(true);
    });

  it('shows completed uploaded specification labels without a code input', () => {
    const api = { sensitive_state: 'analyzed', sensitive_labels: ['EMAIL'], sources: { code: false, spec: true, log: false },
      sensitive_analysis: { spec: { status: 'completed' } } } as Pick<ApiListItem, 'sensitive_state' | 'sensitive_labels' | 'sources' | 'sensitive_analysis'>;
    expect(analysisState(api)).toBe('completed');
    expect(sensitiveLook(api)).toHaveProperty('labels');
  });
});
