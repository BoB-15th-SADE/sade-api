// What the screens say about rule scope, default-off policies, unchecked OWASP items and the remap after a save.
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw';
import { describe, expect, it, vi } from 'vitest';
import { server } from '../../test/setup';
import { recordRequests, renderApp } from '../../test/render';
import { markStale } from '../../mocks/handlers';

describe('Data Types: where the rules apply', () => {
  it('shows each engine with its state, and that code scans use only the built-in rules', async () => {
    renderApp('/datatypes');
    const list = await screen.findByRole('list', { name: 'Rule status by engine' });
    const engine = (id: string) => list.querySelector(`[data-engine="${id}"]`) as HTMLElement;
    await waitFor(() => expect(within(engine('csv_upload')).getByText('Applied')).toBeInTheDocument());
    expect(within(engine('kafka')).getByText('Nothing to apply to')).toBeInTheDocument();
    expect(within(engine('code_scan')).getByText('Built-in rules only')).toBeInTheDocument();
  });

  it('lists rules an engine cannot use', async () => {
    server.use(http.get('/api/v1/rules/sensitive/applied', () => HttpResponse.json({ rules_version: 2, current: 'sha256:abc', engines: [],
      skipped: [{ rule: 'EMP-\\d{6}', engines: ['code_scan'], reason: 'Code scans see declarations, not values.' }] })));
    renderApp('/datatypes');
    const skipped = await screen.findByRole('list', { name: 'Rules an engine cannot use' });
    expect(skipped).toHaveTextContent('EMP-\\d{6} is not used by Code scan: Code scans see declarations, not values.');
  });

  it('says nothing before a save, and after one says whether results are being recalculated', async () => {
    renderApp('/datatypes');
    const sw = await screen.findByRole('switch', { name: 'Detect CI' });
    expect(screen.queryByText(/^Saved\./)).not.toBeInTheDocument();
    fireEvent.click(sw);
    expect(await screen.findByText('Saved. The current results already use these rules.')).toBeInTheDocument();
  });

  it('says results are being recalculated while the latest results are stale', async () => {
    markStale();
    renderApp('/datatypes');
    fireEvent.click(await screen.findByRole('switch', { name: 'Detect CI' }));
    expect(await screen.findByText(/^Saved\. Results are being recalculated with these rules/)).toBeInTheDocument();
  });
});

describe('Policies: off by default', () => {
  it('shows why a policy starts off and asks once before turning it on', async () => {
    const puts: unknown[] = [];
    server.events.on('request:start', async ({ request }) => { if (request.method === 'PUT') puts.push(await request.clone().json()); });
    const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true);
    renderApp('/policies');
    const sw = await screen.findByRole('switch', { name: 'Use policy API in spec or code but never called' });
    expect(sw).toHaveAttribute('aria-checked', 'false');
    expect(screen.getAllByText('Off by default').length).toBeGreaterThanOrEqual(2);

    fireEvent.click(sw);
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(confirm.mock.calls[0]![0]).toMatch(/off by default: No calls in the collected logs/);
    expect(puts).toEqual([]);

    fireEvent.click(sw);
    await waitFor(() => expect(puts).toEqual([{ enabled: true }]));
  });

  it('writes the reason in the editor too', async () => {
    renderApp('/policies');
    fireEvent.click(await screen.findByRole('button', { name: /API docs or WSDL exposed/ }));
    expect(await screen.findByText(/^Off by default: API docs are often public/)).toBeInTheDocument();
  });

  it('does not ask when turning a default-on policy back on', async () => {
    const confirm = vi.spyOn(window, 'confirm');
    renderApp('/policies');
    const sw = await screen.findByRole('switch', { name: 'Use policy API seen only in logs (shadow)' });
    fireEvent.click(sw);
    await waitFor(() => expect(sw).toHaveAttribute('aria-checked', 'false'));
    fireEvent.click(sw);
    await waitFor(() => expect(sw).toHaveAttribute('aria-checked', 'true'));
    expect(confirm).not.toHaveBeenCalled();
  });
});

describe('Overview: asset snapshot without framework judgments', () => {
  it('does not present or request OWASP assessment results', async () => {
    const requests = recordRequests();
    renderApp('/overview');
    await screen.findByRole('list', { name: 'Priority Distribution' });
    expect(screen.queryByRole('tab', { name: 'By OWASP' })).toBeNull();
    expect(document.querySelector('main')).not.toHaveTextContent('API1:2023');
    expect(requests().some(u => /overview\/policy-summary|policies\/checks|\/assessments/.test(u.pathname))).toBe(false);
  });
});

describe('Access Scope: recalculation after a save', () => {
  it('follows the mapping job when the save answers 202', { timeout: 20_000 }, async () => {
    let polls = 0;
    server.use(
      http.patch('/api/v1/settings', () => HttpResponse.json({ job_id: 'job-map-1' }, { status: 202, headers: { Location: '/api/v1/jobs/job-map-1' } })),
      http.get('/api/v1/jobs/job-map-1', () => HttpResponse.json({ job_id: 'job-map-1', kind: 'mapping', status: ++polls > 1 ? 'done' : 'running',
        stage: 'mapping', progress: null, error: null, result_ref: null, created_at: '2026-11-10T00:00:00Z', started_at: null, finished_at: null })),
    );
    const requests = recordRequests();
    renderApp('/scoperules');
    fireEvent.click(await screen.findByRole('button', { name: 'Remove 172.16.0.0/12' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/^Saved\. Recalculating the results with the new scopes \(mapping\)\.$/)).toBeInTheDocument();
    expect(await screen.findByText('Saved. Results now use the new scopes.', {}, { timeout: 8000 })).toBeInTheDocument();
    expect(requests().some(u => u.pathname === '/api/v1/jobs/job-map-1')).toBe(true);
  });

  it('shows the failure when the mapping job fails', { timeout: 20_000 }, async () => {
    server.use(
      http.patch('/api/v1/settings', () => HttpResponse.json({ job_id: 'job-map-2' }, { status: 202 })),
      http.get('/api/v1/jobs/job-map-2', () => HttpResponse.json({ job_id: 'job-map-2', kind: 'mapping', status: 'failed', stage: null, progress: null,
        error: 'mapper exited with 1', result_ref: null, created_at: '2026-11-10T00:00:00Z', started_at: null, finished_at: null })),
    );
    renderApp('/scoperules');
    fireEvent.click(await screen.findByRole('button', { name: 'Remove 172.16.0.0/12' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Saved, but recalculating the results failed: mapper exited with 1')).toBeInTheDocument();
  });
});
