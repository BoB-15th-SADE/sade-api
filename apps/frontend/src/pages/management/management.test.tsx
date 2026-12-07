import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw';
import { describe, expect, it, vi } from 'vitest';
import { server } from '../../test/setup';
import { choose, recordRequests, renderApp } from '../../test/render';
import { API_DETAILS, toListItem } from '../../mocks/data';
// Keep lazy route compilation outside the scan-to-Inventory interaction test.
import './SourceCodePage';

function serveScanWithRoutes() {
  server.use(
    http.get('/api/v1/sources/code', () => HttpResponse.json({ items: [], next_cursor: null })),
    http.get('/api/v1/sources/code/scans', () => HttpResponse.json({ items: [] })),
    http.get('/api/v1/sources/code/inventories', () => HttpResponse.json({ items: [{ id: 'inventory',
      scan_id: 'scan-1', job_id: 'job-1', mapped_run_id: 'mapped-run', created_at: '2026-11-08T00:00:00Z', status: 'partial',
      repo: { name: 'BoB-15th-SADE/shop', commit: null }, services: ['orders', 'payments'], operation_count: 4,
      unbound_handlers: 1, added_apis: 2, removed_apis: 1,
      previous_scan_id: 'scan-0', previous_mapped_run_id: 'previous-run' }],
      routes: [{ id: 'flow', scan_id: 'scan-1', job_id: 'job-1', count: 2, created_at: '2026-11-08T00:00:00Z' }] })),
    http.get('/api/v1/sources/code/scans/scan-1/artifacts/code_flow', () => HttpResponse.json({
      repo: { name: 'BoB-15th-SADE/shop', url: 'https://github.com/BoB-15th-SADE/shop', commit: 'abcdef1234567' },
      scan: { id: 'scan-1', status: 'partial', issues: [
        { at: '/edges/0/route/payload_passthrough', code: 'GATEWAY_PAYLOAD_UNRESOLVED', detail: 'Gateway payload behavior unresolved in gw/application.yaml' },
        { at: '/edges', code: 'CALL_TARGET_UNRESOLVED', detail: 'Implementation of Mapper unresolved at orders/src/Svc.java:12' },
        { at: '/edges', code: 'GATEWAY_REWRITE_UNRESOLVED', detail: 'Regex rewrite unresolved in gw/application-dev.yaml' },
        { at: '/edges/1/route/rewrite', code: 'GATEWAY_REWRITE_UNRESOLVED', detail: 'Regex rewrite unresolved in gw/application-dev.yaml:15' },
      ] },
      nodes: { gw: { kind: 'service', name: 'gateway' }, orders: { kind: 'service', name: 'orders' }, nginx: { kind: 'http_endpoint', scheme: 'http', host: 'nginx', port: null } },
      edges: [
        { kind: 'route', from: 'gw', to: 'nginx', resolution: 'resolved', route: { match: { kind: 'segment_prefix', path: '/api', methods: ['*'] }, rewrite: { kind: 'replace_prefix', from: '/api', to: '' }, payload_passthrough: null }, evidence: [{ file: 'gw/application.yaml', line: 22 }] },
        { kind: 'route', from: 'gw', to: 'nginx', resolution: 'resolved', route: { profile: 'dev', route_id: 'api', raw_rewrite: 'RewritePath=/api/(?<segment>.*), /$\\{segment}', match: { kind: 'segment_prefix', path: '/dev', methods: ['*'] }, rewrite: null, payload_passthrough: null }, evidence: [{ file: 'gw/application-dev.yaml', line: 15 }] },
        { kind: 'http_call', from: 'gw', to: 'orders', resolution: 'candidate', http_call: { method: 'GET', path: '/orders', library: 'RestClient' }, evidence: [] },
      ],
    })),
  );
}

describe('Management dashboard', () => {
  it('filters data types through the shared page tabs and search', async () => {
    server.use(http.get('/api/v1/rules/sensitive', () => HttpResponse.json({ read_only: true, types: [
      { id: 'email', label: 'EMAIL', category: 'personal' },
      { id: 'card_number', label: 'CARD_NO', category: 'financial' },
      { id: 'api_key', label: 'API_KEY', category: 'credential' },
    ] })));
    renderApp('/datatypes');
    expect(await screen.findByText('CARD_NO')).toBeInTheDocument();
    fireEvent.mouseDown(screen.getByRole('tab', { name: /financial/ }), { button: 0, ctrlKey: false });
    expect(screen.getByText('CARD_NO')).toBeInTheDocument();
    expect(screen.queryByText('EMAIL')).not.toBeInTheDocument();
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'key' } });
    expect(screen.getByText('No matching data types')).toBeInTheDocument();
    fireEvent.mouseDown(screen.getByRole('tab', { name: /credential/ }), { button: 0, ctrlKey: false });
    expect(screen.getByText('API_KEY')).toBeInTheDocument();
  });

  it('opens the selected scan in Inventory with its metadata and pinned scan context', async () => {
    serveScanWithRoutes();
    renderApp('/code');
    expect(await screen.findByLabelText(/Access token/)).toHaveAttribute('type', 'password');
    fireEvent.mouseDown(screen.getByRole('tab', { name: /Code inventories/ }), { button: 0, ctrlKey: false });
    const row = (await screen.findByText('shop')).closest('tr')!;
    expect(within(row.closest('table')!).getAllByRole('columnheader').slice(1).map(header => header.textContent)).toEqual([
      'Organization', 'Repository name', 'Services', 'Endpoints', 'Changed APIs', 'Scan result', 'Code scan time', 'Details',
    ]);
    expect([...row.cells].slice(1, 7).map(cell => cell.textContent)).toEqual(['BoB-15th-SADE', 'shop', '2', '4', '+2 / −1', 'partial']);
    expect(within(row).getByText('+2')).toHaveClass('text-ok');
    expect(within(row).getByText('−1')).toHaveClass('text-danger');
    expect(row.cells[7].querySelector('time')).toHaveAttribute('datetime', '2026-11-08T00:00:00Z');
    fireEvent.focus(row.cells[3].querySelector('span')!);
    expect(await screen.findByRole('tooltip')).toHaveTextContent('orders, payments');
    expect(screen.queryByRole('link', { name: 'code_inventory.json' })).not.toBeInTheDocument();
    const details = within(row).getByRole('link', { name: 'View details' });
    expect(details).toHaveAttribute('href', '/inventory?run_id=mapped-run&scan_id=scan-1');
    const requests = recordRequests();
    fireEvent.mouseDown(screen.getByRole('tab', { name: /Code inventories/ }), { button: 0, ctrlKey: false });
    fireEvent.click(screen.getByRole('link', { name: 'View details' }));
    await waitFor(() => expect(requests().some(url => url.pathname === '/api/v1/apis' &&
      url.searchParams.get('run_id') === 'mapped-run' && url.searchParams.get('scan_id') === 'scan-1')).toBe(true));
    expect(screen.queryByLabelText('Asset Counts')).not.toBeInTheDocument();
  });

  it('opens only added APIs in the mapped inventory when the positive count is clicked', async () => {
    serveScanWithRoutes();
    server.use(http.get('/api/v1/apis', ({ request }) => {
      const url = new URL(request.url);
      if (url.searchParams.get('added_since_run_id') !== 'previous-run') return HttpResponse.json({ items: [], next_cursor: null, total: 0 });
      return HttpResponse.json({ items: API_DETAILS.slice(0, 2).map(toListItem), next_cursor: null, total: 2 });
    }));
    renderApp('/code');
    await screen.findByLabelText(/Access token/);
    fireEvent.mouseDown(screen.getByRole('tab', { name: /Code inventories/ }), { button: 0, ctrlKey: false });
    const added = await screen.findByRole('link', { name: 'Show 2 added APIs' });
    expect(added).toHaveAttribute('href', '/inventory?run_id=mapped-run&scan_id=scan-1&added_since_run_id=previous-run&added_since_scan_id=scan-0');
    const requests = recordRequests();
    fireEvent.click(added);
    await waitFor(() => expect(requests().some(url => url.pathname === '/api/v1/apis' &&
      url.searchParams.get('run_id') === 'mapped-run' && url.searchParams.get('scan_id') === 'scan-1' &&
      url.searchParams.get('added_since_run_id') === 'previous-run' && url.searchParams.get('added_since_scan_id') === 'scan-0')).toBe(true));
    expect(await screen.findByRole('link', { name: API_DETAILS[0].path_template })).toBeInTheDocument();
  });

  it('keeps routing downloads separate and shows route evidence without claiming unresolved behavior', async () => {
    serveScanWithRoutes();
    renderApp('/code');
    await screen.findByLabelText(/Access token/);
    fireEvent.mouseDown(screen.getByRole('tab', { name: /Code inventories/ }), { button: 0, ctrlKey: false });
    await screen.findByText('shop');
    fireEvent.mouseDown(screen.getByRole('tab', { name: /Route maps/ }), { button: 0, ctrlKey: false });
    fireEvent.click(await screen.findByRole('button', { name: 'View gateway rules for BoB-15th-SADE/shop' }));
    expect(await screen.findByRole('link', { name: 'code_flow.json' })).toHaveAttribute('href', '/api/v1/sources/code/scans/scan-1/artifacts/code_flow');
    expect(screen.getByRole('button', { name: 'View gateway rules for BoB-15th-SADE/shop' })).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByRole('link', { name: 'abcdef1' })).toHaveAttribute('href', 'https://github.com/BoB-15th-SADE/shop/commit/abcdef1234567');
    expect(screen.getByText('/api/**')).toBeInTheDocument();
    const mainGroup = screen.getByRole('button', { name: 'gateway' }), devGroup = screen.getByRole('button', { name: /^gateway\s*dev/ });
    expect(mainGroup).toHaveAttribute('aria-expanded', 'true');
    expect(devGroup).toHaveAttribute('aria-expanded', 'true');
    fireEvent.click(devGroup);
    expect(screen.queryByText('/dev/**')).not.toBeInTheDocument();
    fireEvent.click(mainGroup);
    expect(screen.queryByText('/api/**')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Expand all' }));
    expect(devGroup).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByRole('button', { name: 'Collapse all' })).toBeInTheDocument();
    const rule =screen.getByText('/api/**').closest('tr')!;
    expect([...rule.cells].map(cell => cell.textContent)).toEqual(['ALL/api/**application.yaml:22', 'http://nginx', '/api/']);
    expect(screen.getAllByText('gateway')).toHaveLength(2);
    expect(screen.getByText('dev').closest('tr')).toHaveTextContent('gatewaydev');
    const devRule = screen.getByText('/dev/**').closest('tr')!;
    expect(devRule.cells[0]).toHaveTextContent('api');
    expect(screen.queryByRole('columnheader', { name: 'Route ID' })).not.toBeInTheDocument();
    expect(devRule).not.toHaveTextContent('RewritePath');
    expect(screen.queryByText('Target confirmed')).not.toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: 'Target' })).not.toBeInTheDocument();
    expect(devRule).toHaveTextContent('Rewrite not analyzed');
    expect(within(devRule).getByRole('link', { name: 'application-dev.yaml:15' })).toHaveAttribute('href', 'https://github.com/BoB-15th-SADE/shop/blob/abcdef1234567/gw/application-dev.yaml#L15');
    expect(screen.getByText(/Body forwarding not analyzed/)).toBeInTheDocument();
    expect(within(rule).queryByText('Body forwarding not analyzed')).not.toBeInTheDocument();
    expect(within(rule).getByRole('link', { name: 'application.yaml:22' })).toHaveAttribute('href', 'https://github.com/BoB-15th-SADE/shop/blob/abcdef1234567/gw/application.yaml#L22');
    expect(screen.queryByRole('tab', { name: /Service calls/ })).not.toBeInTheDocument();
    expect(screen.queryByText('/orders')).not.toBeInTheDocument();
    expect(screen.queryByText(/Svc.java/)).not.toBeInTheDocument();
    expect(within(screen.getByRole('region', { name: 'Rules not modelled' })).getByText('Gateway rewrite not modelled')).toBeInTheDocument();
  });

  it('filters and resets the recorded route maps', async () => {
    serveScanWithRoutes();
    renderApp('/code');
    await screen.findByLabelText(/Access token/);
    fireEvent.mouseDown(screen.getByRole('tab', { name: /Code inventories/ }), { button: 0, ctrlKey: false });
    await screen.findByText('shop');
    fireEvent.mouseDown(screen.getByRole('tab', { name: /Route maps/ }), { button: 0, ctrlKey: false });
    fireEvent.click(await screen.findByRole('button', { name: 'View gateway rules for BoB-15th-SADE/shop' }));
    const rulePaths = () => [...document.querySelectorAll<HTMLTableRowElement>('tr[data-rule]')].map(tr => tr.cells[0].querySelector('[data-path]')?.textContent);
    fireEvent.change(await screen.findByRole('searchbox', { name: 'Search gateway rules' }), { target: { value: 'segment' } });
    expect(rulePaths()).toEqual(['ALL/dev/**']);
    expect(screen.getByText('1 of 2 rules')).toBeInTheDocument();
    fireEvent.change(await screen.findByRole('searchbox', { name: 'Search gateway rules' }), { target: { value: 'nothing' } });
    expect(screen.getByText('No matching rules')).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole('button', { name: 'Clear filters' })[0]);
    expect(rulePaths()).toHaveLength(2);
    fireEvent.keyDown(screen.getByRole('button', { name: 'Forwards to' }), { key: 'Enter' });
    expect(await screen.findByRole('menuitemcheckbox', { name: /^http:\/\/nginx/ })).toHaveTextContent('2');
    fireEvent.keyDown(screen.getByRole('menu'), { key: 'Escape' });
    await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
  });

  it('deletes only selected code inventory bundles after confirmation', async () => {
    const inventory = (id: string) => ({ id, scan_id: `scan-${id}`, job_id: `job-${id}`, mapped_run_id: null,
      created_at: '2026-11-08T00:00:00Z', status: 'completed', repo: { name: `acme/${id}`, commit: null },
      services: [], operation_count: 0, unbound_handlers: 0, added_apis: null, removed_apis: null });
    let items = [inventory('first'), inventory('second')];
    let deleted: string[] = [];
    server.use(
      http.get('/api/v1/sources/code', () => HttpResponse.json({ items: [], next_cursor: null })),
      http.get('/api/v1/sources/code/scans', () => HttpResponse.json({ items: [] })),
      http.get('/api/v1/sources/code/inventories', () => HttpResponse.json({ items, routes: [] })),
      http.delete('/api/v1/sources/code/inventories/batch', async ({ request }) => {
        deleted = (await request.json() as { ids: string[] }).ids;
        items = items.filter(item => !deleted.includes(item.id));
        return HttpResponse.json({ deleted: deleted.length });
      }),
    );
    renderApp('/code');
    fireEvent.mouseDown(await screen.findByRole('tab', { name: /Code inventories/ }), { button: 0, ctrlKey: false });
    expect(await screen.findByText('first')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select all shown inventories' }));
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select code inventory acme/second scan-second' }));
    fireEvent.click(screen.getByRole('button', { name: 'Delete selected' }));
    const dialog = await screen.findByRole('dialog', { name: 'Delete code inventories?' });
    expect(dialog).toHaveTextContent('Scan jobs and mapping history remain.');
    expect(deleted).toEqual([]);
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete selected' }));
    await waitFor(() => expect(deleted).toEqual(['first']));
    await waitFor(() => expect(screen.queryByText('first')).not.toBeInTheDocument());
    expect(screen.getByText('second')).toBeInTheDocument();
  });

  it('shows one row per uploaded name and disconnects all its uploads after confirming', async () => {
    const scan = (job: string, repo: string, status: string) => ({ job_id: job, scan_id: `scan-${job}`, source_id: 'upload',
      repo, branch: null, status, stage: null, progress: 100, error: null, created_at: '2026-12-01T00:00:00Z',
      inventory_available: status === 'done', commit: null, api_count: null });
    let items = [scan('2', 'upload/shop', 'done'), scan('1', 'upload/shop', 'done'), scan('3', 'upload/busy', 'running')];
    const removed: string[] = [];
    server.use(
      http.get('/api/v1/sources/code', () => HttpResponse.json({ items: [], next_cursor: null })),
      http.get('/api/v1/sources/code/scans', () => HttpResponse.json({ items })),
      http.get('/api/v1/sources/code/inventories', () => HttpResponse.json({ items: [], routes: [] })),
      // A pinned run to compare with, whatever earlier tests left in the mock state.
      http.get('/api/v1/status', () => HttpResponse.json({ run: { run_id: 'before-disconnect', finished_at: '2026-12-01T00:00:00Z', input_scope: 'a' },
        inputs: { code: { connected: true, updated_at: null }, spec: { connected: false, updated_at: null }, log: { connected: false, updated_at: null } },
        results_stale: false, counts: { apis: 0, services: 0, sensitive_apis: 0, exposed_apis: 0, bypass_apis: 0,
          by_priority: { P1: 0, P2: 0, P3: 0, P4: 0, unassessed: 0 }, by_priority_status: { evaluated: 0, provisional: 0, unassessed: 0 },
          hidden: { gateway_probe: 0, external_target: 0 }, by_status: { documented: 0, not_in_spec: 0, shadow: 0, unknown: 0 },
          by_analysis: { pending: 0, running: 0, completed: 0, partial: 0, failed: 0, unknown: 0, not_analyzed: 0 } } })),
      http.delete('/api/v1/sources/code/uploads/:name', ({ params }) => {
        removed.push(String(params.name));
        items = items.filter(item => item.repo !== `upload/${params.name}`);
        return HttpResponse.json({ removed_scans: 2, removed_inventories: 2 });
      }),
    );
    renderApp('/code');
    const list = await screen.findByRole('list', { name: 'Uploaded code scans' });
    const rows = await within(list).findAllByRole('listitem');
    expect(rows).toHaveLength(2);
    const shop = rows.find(row => row.textContent?.startsWith('shop'))!;
    expect(shop).toHaveTextContent('2 uploads');
    const busy = rows.find(row => row.textContent?.startsWith('busy'))!;
    expect(within(busy).getByRole('button', { name: 'Disconnect' })).toBeDisabled();
    fireEvent.click(within(shop).getByRole('button', { name: 'Disconnect' }));
    const dialog = await screen.findByRole('dialog', { name: 'Disconnect uploaded code' });
    expect(removed).toEqual([]);
    const requests = recordRequests();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Disconnect' }));
    await waitFor(() => expect(removed).toEqual(['shop']));
    await waitFor(() => expect(within(list).getAllByRole('listitem')).toHaveLength(1));
    // Mapping runs again without it: the page keeps reading the latest results to show the new ones once ready.
    await waitFor(() => expect(requests().filter(u => u.pathname === '/api/v1/status' && !u.searchParams.has('run_id')).length).toBeGreaterThanOrEqual(2), { timeout: 4000 });
  });

  it('connects to a GitHub organization without a token and scans one public repository', async () => {
    let connected = false;
    const writes: Array<{ token?: string; repo?: string; branch?: string; scan_root?: string }> = [];
    server.use(
      http.get('/api/v1/sources/code', () => HttpResponse.json({ items: connected ? [{ source_id: 'public', provider: 'github', base_url: 'https://github.com/acme', connected: true, authenticated: false }] : [], next_cursor: null })),
      http.get('/api/v1/sources/code/scans', () => HttpResponse.json({ items: [] })),
      http.get('/api/v1/sources/code/inventories', () => HttpResponse.json({ items: [], routes: [] })),
      http.post('/api/v1/sources/code', async ({ request }) => { writes.push(await request.json() as typeof writes[number]); connected = true; return HttpResponse.json({ source_id: 'public', connected: true, authenticated: false }, { status: 201 }); }),
      http.get('/api/v1/sources/code/public/repos', ({ request }) => {
        expect(new URL(request.url).searchParams.has('repo')).toBe(false);
        return HttpResponse.json({ items: [
          { name: 'acme/app', private: false, default_branch: 'main', branches: ['main', 'dev'], branches_truncated: false },
          { name: 'acme/other', private: false, default_branch: 'main', branches: ['main'], branches_truncated: false },
        ], next_cursor: null });
      }),
      http.post('/api/v1/sources/code/public/scans', async ({ request }) => { writes.push(await request.json() as typeof writes[number]); return HttpResponse.json({ job_id: 'job', scan_id: 'scan' }, { status: 202 }); }),
    );
    renderApp('/code');
    expect(await screen.findByLabelText(/Access token \(optional\)/)).not.toBeRequired();
    fireEvent.click(screen.getByRole('radio', { name: /Enterprise Cloud \(GHE.com\)/ }));
    expect(screen.getByLabelText(/GHE.com address/)).toBeRequired();
    expect(screen.getByLabelText(/^Access token/)).toBeRequired();
    fireEvent.click(screen.getByRole('radio', { name: /^GitHub.com/ }));
    fireEvent.change(screen.getByRole('textbox', { name: /GitHub organization URL/ }), { target: { value: 'https://github.com/acme' } });
    fireEvent.click(screen.getByRole('button', { name: 'Check and connect' }));
    await waitFor(() => expect(writes[0]).toMatchObject({ base_url: 'https://github.com/acme', token: '' }));
    expect(screen.getByRole('heading', { name: 'Add GitHub connection' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Connected GitHub' })).toBeInTheDocument();
    expect(screen.getByText('https://github.com/acme')).toBeInTheDocument();
    const actions = screen.getByRole('button', { name: 'Scan selected' }).parentElement!;
    expect(within(actions).getByText('0 selected')).toBeInTheDocument();
    expect(within(actions.parentElement!).getByRole('searchbox', { name: 'Search repositories' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Refresh list' }).parentElement).toContainElement(screen.getByRole('button', { name: 'Disconnect' }));
    const row = (await screen.findByText('app')).closest('tr')!;
    expect(row.cells[1].textContent).toBe('app');
    // One page and no cursor: the pager has nowhere to go, so it is left out.
    expect(screen.queryByRole('button', { name: 'First page' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Next page' })).toBeNull();
    const headerNames = [...screen.getAllByRole('columnheader')].map(header => header.textContent);
    expect(headerNames.slice(1, 4)).toEqual(['Repository', 'Visibility', 'Branch']);
    expect(within(row).getByText('Public repository')).toBeInTheDocument();
    expect(screen.queryByRole('textbox', { name: 'Filter repositories' })).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/Scan root/)).not.toBeInTheDocument();
    fireEvent.change(screen.getByRole('searchbox', { name: 'Search repositories' }), { target: { value: 'APP' } });
    expect(screen.getByText('app')).toBeInTheDocument();
    expect(screen.queryByText('other')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select acme/app' }));
    fireEvent.change(screen.getByRole('searchbox', { name: 'Search repositories' }), { target: { value: '' } });
    expect(screen.getByText('other')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '1 selected' }));
    expect(screen.getByRole('button', { name: '1 selected' })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.queryByText('other')).not.toBeInTheDocument();
    expect(screen.getByText('app')).toBeInTheDocument();
    await choose('Branch acme/app', 'dev');
    fireEvent.click(screen.getByRole('button', { name: 'Scan selected' }));
    await waitFor(() => expect(writes[1]).toEqual({ repo: 'acme/app', branch: 'dev' }));
  });

  it('unlocks CodeScan with a bearer token and locks it again at sign out', async () => {
    let authenticated = false, reads = 0;
    server.use(
      http.get('/api/v1/sources/code/auth', () => HttpResponse.json({ required: true, authenticated })),
      http.post('/api/v1/sources/code/auth', async ({ request }) => {
        expect(request.headers.get('authorization')).toBe('Bearer test-code-scan-token');
        expect(await request.text()).toBe('');
        authenticated = true;
        return new HttpResponse(null, { status: 204 });
      }),
      http.delete('/api/v1/sources/code/auth', () => {
        authenticated = false;
        return new HttpResponse(null, { status: 204 });
      }),
      http.get('/api/v1/sources/code', ({ request }) => {
        expect(authenticated).toBe(true);
        expect(request.headers.has('authorization')).toBe(false);
        reads++;
        return HttpResponse.json({ items: [], next_cursor: null });
      }),
      http.get('/api/v1/sources/code/scans', () => HttpResponse.json({ items: [] })),
      http.get('/api/v1/sources/code/inventories', () => HttpResponse.json({ items: [], routes: [] })),
    );
    renderApp('/code');
    const field = await screen.findByLabelText('CodeScan API token');
    expect(reads).toBe(0);
    fireEvent.change(field, { target: { value: 'test-code-scan-token' } });
    fireEvent.click(screen.getByRole('button', { name: 'Unlock CodeScan' }));
    expect(await screen.findByRole('heading', { name: 'Add GitHub connection' })).toBeInTheDocument();
    expect(reads).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole('button', { name: 'Sign out of CodeScan' }));
    expect(await screen.findByLabelText('CodeScan API token')).toHaveValue('');
    expect(screen.queryByRole('heading', { name: 'Add GitHub connection' })).not.toBeInTheDocument();
  });

  it('generates a downloadable CI workflow for the selected repository branch', async () => {
    const source = { source_id: 'current', provider: 'github', base_url: 'https://github.com/acme', connected: true, authenticated: true };
    const yaml = 'name: SADE CodeScan build evidence\n';
    const action_yaml = '- uses: BoB-15th-SADE/sade-api/.github/actions/sade-action@v1\n';
    server.use(
      http.get('/api/v1/sources/code', () => HttpResponse.json({ items: [source], next_cursor: null })),
      http.get('/api/v1/sources/code/scans', () => HttpResponse.json({ items: [] })),
      http.get('/api/v1/sources/code/inventories', () => HttpResponse.json({ items: [], routes: [] })),
      http.get('/api/v1/sources/code/current/repos', () => HttpResponse.json({ items: [
        { name: 'acme/app', private: false, default_branch: 'main', branches: ['main', 'dev'], branches_truncated: false },
      ], next_cursor: null })),
      http.post('/api/v1/sources/code/current/ci-workflow', async ({ request }) => {
        expect(await request.json()).toEqual({ repo: 'acme/app', branch: 'dev' });
        return HttpResponse.json({ yaml, action_yaml, commit: 'a'.repeat(40), path: '.github/workflows/sade-cicd.yml',
          modules: [{ path: 'orders', java: 25, needs_maven_profile: true }], profile_url: 'https://github.com/acme/sade/pom.xml' });
      }),
    );
    renderApp('/code');
    const button = await screen.findByRole('button', { name: 'Generate CI workflow' });
    expect(button).toBeDisabled();
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Select acme/app' }));
    await choose('Branch acme/app', 'dev');
    fireEvent.click(button);
    const dialog = within(await screen.findByRole('dialog', { name: 'Generate CI workflow' }));
    expect(await dialog.findByRole('textbox', { name: 'CI workflow YAML' })).toHaveValue(yaml);
    expect(dialog.getByText('orders (JDK 25)')).toBeInTheDocument();
    expect(dialog.getByRole('textbox', { name: 'Existing CI Action step' })).toHaveValue(action_yaml);
    expect(dialog.getByRole('link', { name: 'Download YAML' })).toHaveAttribute('download', 'sade-cicd.yml');
  });

  it('saves and removes same-repository deployment evidence settings', async () => {
    const source = { source_id: 'current', provider: 'github', base_url: 'https://github.com/acme', connected: true, authenticated: true };
    const path = '/api/v1/sources/code/current/deployment-repository';
    const link = { repo: 'acme/app', deployment_source_id: 'current', deployment_repo: 'acme/app' };
    let saved: typeof link | null = null;
    server.use(
      http.get('/api/v1/sources/code', () => HttpResponse.json({ items: [source], next_cursor: null })),
      http.get('/api/v1/sources/code/scans', () => HttpResponse.json({ items: [] })),
      http.get('/api/v1/sources/code/inventories', () => HttpResponse.json({ items: [], routes: [] })),
      http.get('/api/v1/sources/code/current/repos', () => HttpResponse.json({ items: [
        { name: 'acme/app', private: true, default_branch: 'main', branches: ['main'], branches_truncated: false },
      ], next_cursor: null })),
      http.get(path, ({ request }) => {
        expect(new URL(request.url).searchParams.get('repo')).toBe(link.repo);
        return HttpResponse.json(saved);
      }),
      http.put(path, async ({ request }) => {
        expect(await request.json()).toEqual(link);
        saved = link;
        return HttpResponse.json(saved);
      }),
      http.delete(path, ({ request }) => {
        expect(new URL(request.url).searchParams.get('repo')).toBe(link.repo);
        saved = null;
        return new HttpResponse(null, { status: 204 });
      }),
    );
    renderApp('/code');
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Select acme/app' }));
    fireEvent.click(screen.getByRole('button', { name: 'Deployment evidence settings' }));
    const dialog = within(await screen.findByRole('dialog', { name: 'Deployment evidence settings' }));
    const checkbox = await dialog.findByRole('checkbox', { name: 'Use deployment evidence from this repository' });
    expect(checkbox).not.toBeChecked();
    fireEvent.click(checkbox);
    await waitFor(() => expect(checkbox).toBeChecked());
    expect(saved).toEqual(link);
    fireEvent.click(checkbox);
    await waitFor(() => expect(checkbox).not.toBeChecked());
    expect(saved).toBeNull();
  });

  it('shows the latest scan time and progress separately, including scans from an old connection', async () => {
    const source = { source_id: 'current', provider: 'github', base_url: 'https://github.com/acme', connected: true, authenticated: true };
    const scan = (repo: string, status: string, progress: number, source_id = 'current', inventory_available = status === 'done') => ({
      job_id: `${repo}-${status}`, scan_id: `${repo}-${status}`, source_id, repo, branch: 'main', status,
      stage: null, progress, error: null, created_at: '2026-11-09T09:30:00Z', inventory_available,
    });
    server.use(
      http.get('/api/v1/sources/code', () => HttpResponse.json({ items: [source], next_cursor: null })),
      http.get('/api/v1/sources/code/scans', () => HttpResponse.json({ items: [
        scan('acme/done', 'done', 100, 'old-connection'),
        scan('acme/running', 'running', 42),
        scan('acme/failed', 'failed', 58),
        scan('acme/deleted', 'done', 100, 'current', false),
      ] })),
      http.get('/api/v1/sources/code/inventories', () => HttpResponse.json({ items: [], routes: [] })),
      http.get('/api/v1/sources/code/current/repos', () => HttpResponse.json({ items: ['done', 'running', 'failed', 'deleted'].map(name => ({
        name: `acme/${name}`, private: name === 'failed', default_branch: 'main', branches: ['main'], branches_truncated: false,
      })), next_cursor: null })),
    );
    renderApp('/code');
    const done = (await screen.findByRole('checkbox', { name: 'Select acme/done' })).closest('tr')!;
    expect(within(done).getByText('Public repository')).toBeInTheDocument();
    const failed = screen.getByRole('checkbox', { name: 'Select acme/failed' }).closest('tr')!;
    expect(within(failed).getByText('Private repository')).toBeInTheDocument();
    expect(screen.getByRole('columnheader', { name: 'Last scan' })).toBeInTheDocument();
    expect(screen.getByRole('columnheader', { name: 'Progress' })).toBeInTheDocument();
    expect(done.querySelector('time')).toHaveAttribute('datetime', '2026-11-09T09:30:00Z');
    expect(within(done).getByRole('button', { name: 'done (100%)' })).toBeInTheDocument();
    const running = screen.getByRole('checkbox', { name: 'Select acme/running' }).closest('tr')!;
    expect(within(running).getByRole('button', { name: 'running (42%)' })).toBeInTheDocument();
    expect(within(failed).getByRole('button', { name: 'failed' })).toBeInTheDocument();
    const deleted = screen.getByRole('checkbox', { name: 'Select acme/deleted' }).closest('tr')!;
    expect(deleted.querySelector('time')).not.toBeInTheDocument();
    expect(within(deleted).queryByRole('button', { name: 'done (100%)' })).not.toBeInTheDocument();
    expect([...deleted.cells].slice(-2).map(cell => cell.textContent)).toEqual(['—', '—']);

    const names = () => screen.getAllByRole('checkbox', { name: /^Select acme\// }).map(box => box.getAttribute('aria-label'));
    const pick = async (column: string, option: string) => {
      fireEvent.keyDown(screen.getByRole('button', { name: column }), { key: 'Enter' });
      fireEvent.click(await screen.findByRole('menuitemcheckbox', { name: new RegExp(`^${option}`) }));
      fireEvent.keyDown(screen.getByRole('menu'), { key: 'Escape' });
      await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
    };
    await pick('Visibility', 'Private repository');
    expect(names()).toEqual(['Select acme/failed']);
    await pick('Visibility', 'Private repository');
    await pick('Progress', 'Not scanned');
    expect(names()).toEqual(['Select acme/deleted']);
    await pick('Progress', 'Not scanned');
    fireEvent.click(screen.getByRole('button', { name: 'Last scan' }));
    fireEvent.change(await screen.findByLabelText('From'), { target: { value: '2999-01-01' } });
    expect(screen.getByText('No matching repositories')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(names()).toHaveLength(4);
  });

  it.each([true, false])('distinguishes unresolved routes from an empty scan (unresolved=%s)', async unresolved => {
    const source = { source_id: 'current', provider: 'github', base_url: 'https://github.com/acme', connected: true, authenticated: true };
    const reason = 'src/routes.ts:18: Fastify plugin is not statically known';
    server.use(
      http.get('/api/v1/sources/code', () => HttpResponse.json({ items: [source] })),
      http.get('/api/v1/sources/code/current/repos', () => HttpResponse.json({ items: [
        { name: 'acme/shop', default_branch: 'main', branches: ['main'] },
      ] })),
      http.get('/api/v1/sources/code/scans', () => HttpResponse.json({ items: [
        { job_id: 'job-1', scan_id: 'scan-1', source_id: 'current', repo: 'acme/shop', branch: 'main',
          status: 'done', progress: 100, api_count: 0, inventory_available: true },
      ] })),
      http.get('/api/v1/sources/code/scans/scan-1', () => HttpResponse.json({
        repo: { name: 'acme/shop' }, scan_status: unresolved ? 'partial' : 'completed',
        issues: unresolved ? [{ artifact: 'code_inventory', code: 'API_MAPPING_UNRESOLVED', detail: reason, at: '/apis' }] : [],
        artifacts: [{ name: 'code_inventory', scan_status: unresolved ? 'partial' : 'completed' }],
      })),
    );
    renderApp('/code', { lang: 'ko' });
    fireEvent.click(await screen.findByRole('button', { name: /\(100%\)/ }));
    const dialog = within(await screen.findByRole('dialog'));
    expect(await dialog.findByText(unresolved ? '일부 API 확인 필요' : '발견된 API 없음')).toBeInTheDocument();
    if (unresolved) {
      expect(dialog.getByText(reason)).toBeInTheDocument();
      expect(dialog.queryByText('발견된 API 없음')).toBeNull();
    }
  });

  it.each([
    {
      lang: 'en', code: 'BUILD_ARTIFACT_UNAVAILABLE', kind: 'CI build', title: 'CI build evidence unavailable',
      reason: 'GitHub returned HTTP 403 while listing artifacts. Check whether the SADE GitHub token has access to the repository and Actions: Read permission.',
      expected: 'Could not load all GitHub Actions CI build evidence. GitHub returned HTTP 403 while listing artifacts. Check whether the SADE GitHub token has access to the repository and Actions: Read permission.',
    },
    {
      lang: 'ko', code: 'DEPLOY_ARTIFACT_UNAVAILABLE', kind: 'deployment', title: '배포 근거를 읽을 수 없습니다',
      reason: 'GitHub returned HTTP 403 while listing artifacts. Check whether the SADE GitHub token has access to the repository and Actions: Read permission.',
      expected: 'GitHub Actions의 배포 근거를 모두 불러오지 못했습니다. 아티팩트 목록을 조회하는 중 GitHub가 HTTP 403을 반환했습니다. SADE에 등록한 GitHub 토큰에 저장소 접근 권한과 Actions: Read 권한이 있는지 확인하세요.',
    },
    {
      lang: 'ko', code: 'DEPLOY_ARTIFACT_UNAVAILABLE', kind: 'deployment', title: '배포 근거를 읽을 수 없습니다',
      reason: 'No deployment evidence in this repository matched the scanned commit. Check that CD ran and uploaded the sade-deploy-evidence artifact.',
      expected: '이 저장소에서 스캔한 커밋에 해당하는 배포 근거를 찾지 못했습니다. CD가 실행되어 sade-deploy-evidence 아티팩트를 업로드했는지 확인하세요.',
    },
    {
      lang: 'ko', code: 'DEPLOY_ARTIFACT_UNAVAILABLE', kind: 'deployment', title: '배포 근거를 읽을 수 없습니다',
      reason: 'Deployment evidence did not match the indexed CI build for orders.v2.',
      expected: 'orders.v2 서비스의 배포 근거가 인덱스의 CI 빌드와 일치하지 않습니다.',
    },
  ] as const)('shows one artifact warning in $lang ($reason) and keeps the source result available', async ({ lang, code, kind, title, reason, expected }) => {
    const source = { source_id: 'current', provider: 'github', base_url: 'https://github.com/acme', connected: true, authenticated: true };
    const issue = { code, at: '/repo', detail: `Could not load all GitHub Actions ${kind} evidence. ${reason}` };
    server.use(
      http.get('/api/v1/sources/code', () => HttpResponse.json({ items: [source], next_cursor: null })),
      http.get('/api/v1/sources/code/current/repos', () => HttpResponse.json({ items: [
        { name: 'acme/shop', private: true, default_branch: 'main', branches: ['main'], branches_truncated: false },
      ], next_cursor: null })),
      http.get('/api/v1/sources/code/scans', () => HttpResponse.json({ items: [
        { job_id: 'job-1', scan_id: 'scan-1', source_id: 'current', repo: 'acme/shop', branch: 'main',
          status: 'done', progress: 100, created_at: '2026-11-09T09:30:00Z', inventory_available: true },
      ] })),
      http.get('/api/v1/sources/code/inventories', () => HttpResponse.json({ items: [], routes: [] })),
      http.get('/api/v1/jobs/job-1', () => HttpResponse.json({ status: 'done', progress: 100 })),
      http.get('/api/v1/sources/code/scans/scan-1', () => HttpResponse.json({
        repo: { name: 'acme/shop', commit: 'a'.repeat(40) }, scan_status: 'partial',
        issues: ['code_inventory', 'code_flow'].map(artifact => ({ ...issue, artifact })),
        artifacts: [{ name: 'code_inventory', scan_status: 'partial' }], build_evidence: [],
      })),
    );
    renderApp('/code', { lang });
    fireEvent.click(await screen.findByRole('button', { name: /\(100%\)/ }));
    const dialog = await screen.findByRole('dialog', { name: lang === 'ko' ? '스캔 상세' : 'Scan details' });
    const warning = await within(dialog).findByRole('alert');
    expect(warning).toHaveTextContent(title);
    expect(warning).toHaveTextContent(expected);
    expect(within(dialog).getAllByRole('alert')).toHaveLength(1);
    expect(within(dialog).getByRole('link', { name: 'code_inventory' }))
      .toHaveAttribute('href', '/api/v1/sources/code/scans/scan-1/artifacts/code_inventory');
  });

  it('opens and closes the configuration repository section with its button, and closing clears the choice', async () => {
    const sent: unknown[] = [];
    server.events.on('request:start', ({ request }) => { if (request.method === 'POST' && request.url.endsWith('/sources/code/demo/scans')) void request.clone().json().then(body => sent.push(body)); });
    renderApp('/code', { lang: 'ko' });
    const app = await screen.findByRole('checkbox', { name: '선택 shop-team/payment-service' });
    fireEvent.click(app);
    expect(screen.getByRole('button', { name: '1개 선택됨' })).toBeInTheDocument();
    const toggle = screen.getByRole('button', { name: '설정 저장소 추가' });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    expect(app.closest('table')!.compareDocumentPosition(toggle) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.queryByRole('region', { name: '설정 저장소(선택)' })).toBeNull();

    fireEvent.click(toggle);
    const section = within(await screen.findByRole('region', { name: '설정 저장소(선택)' }));
    expect(screen.getByRole('button', { name: '설정 저장소 닫기' })).toHaveAttribute('aria-expanded', 'true');
    expect(section.getByText('앱 설정 파일(application.yml 등)이 들어 있는 저장소를 고르세요. 위에서 체크한 저장소와 함께 읽어요. 비워 두면 각 앱 안의 설정만 써요.')).toBeInTheDocument();
    fireEvent.click(section.getByRole('checkbox', { name: '설정 저장소 shop-team/config-repo' }));
    expect(section.getByRole('combobox', { name: '브랜치 shop-team/config-repo' })).toHaveTextContent('main');

    fireEvent.click(screen.getByRole('button', { name: '설정 저장소 닫기' }));
    await waitFor(() => expect(screen.queryByRole('region', { name: '설정 저장소(선택)' })).toBeNull());
    fireEvent.click(screen.getByRole('button', { name: '설정 저장소 추가' }));
    const again = within(await screen.findByRole('region', { name: '설정 저장소(선택)' }));
    expect(again.getAllByRole('checkbox').some(box => (box as HTMLInputElement).checked)).toBe(false);

    fireEvent.click(again.getByRole('checkbox', { name: '설정 저장소 shop-team/config-repo' }));
    fireEvent.click(screen.getByRole('button', { name: '설정 저장소 닫기' }));
    await waitFor(() => expect(screen.queryByRole('region', { name: '설정 저장소(선택)' })).toBeNull());
    fireEvent.click(screen.getByRole('button', { name: /선택 항목 스캔|Scan selected/ }));
    await waitFor(() => expect(sent).toEqual([{ repo: 'shop-team/payment-service', branch: 'main' }]));
  });

  it('lists only repositories not selected for scanning in the configuration repository table', async () => {
    renderApp('/code', { lang: 'ko' });
    fireEvent.click(await screen.findByRole('checkbox', { name: '선택 shop-team/payment-service' }));
    fireEvent.click(screen.getByRole('button', { name: '설정 저장소 추가' }));
    const section = within(await screen.findByRole('region', { name: '설정 저장소(선택)' }));
    expect(section.getAllByRole('columnheader').map(header => header.textContent)).toEqual(['선택', '저장소', '공개 여부', '브랜치']);
    const choices = () => section.getAllByRole('checkbox').map(box => box.getAttribute('aria-label'));
    expect(choices()).toEqual(['설정 저장소 shop-team/order-service', '설정 저장소 shop-team/config-repo']);
    const order = section.getByRole('checkbox', { name: '설정 저장소 shop-team/order-service' }).closest('tr')!;
    expect(within(order).getByText('비공개')).toBeInTheDocument();
    fireEvent.click(section.getByRole('checkbox', { name: '설정 저장소 shop-team/order-service' }));
    fireEvent.click(screen.getByRole('checkbox', { name: '선택 shop-team/order-service' }));
    await waitFor(() => expect(choices()).toEqual(['설정 저장소 shop-team/config-repo']));
    expect(section.getAllByRole('checkbox').some(box => (box as HTMLInputElement).checked)).toBe(false);
    fireEvent.click(screen.getByRole('checkbox', { name: '선택 shop-team/order-service' }));
    await waitFor(() => expect(choices()).toHaveLength(2));
  });

  it('sends the picked configuration repository with its prefilled branch and shows what was read', async () => {
    server.use(http.get('/api/v1/sources/code/demo/repos', () => HttpResponse.json({ next_cursor: null, items: ['shop-team/order-service', 'shop-team/payment-service', 'shop-team/config-repo']
      .map(name => ({ name, private: true, default_branch: name.endsWith('config-repo') ? 'release' : 'main', branches: ['main'], branches_truncated: false })) })));
    const sent: unknown[] = [];
    server.events.on('request:start', ({ request }) => { if (request.method === 'POST' && request.url.endsWith('/sources/code/demo/scans')) void request.clone().json().then(body => sent.push(body)); });
    renderApp('/code', { lang: 'ko' });
    fireEvent.click(await screen.findByRole('checkbox', { name: '선택 shop-team/payment-service' }));
    fireEvent.click(screen.getByRole('button', { name: '설정 저장소 추가' }));
    fireEvent.click(await screen.findByRole('checkbox', { name: '설정 저장소 shop-team/config-repo' }));
    expect(screen.getByRole('combobox', { name: '브랜치 shop-team/config-repo' })).toHaveTextContent('release');
    expect(within(screen.getByRole('region', { name: '설정 저장소(선택)' })).queryByRole('textbox')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /선택 항목 스캔|Scan selected/ }));
    await waitFor(() => expect(sent).toEqual([{ repo: 'shop-team/payment-service', branch: 'main',
      config: { repo: 'shop-team/config-repo', ref: 'release' } }]));

    const row = (await screen.findByRole('checkbox', { name: '선택 shop-team/order-service' })).closest('tr')!;
    fireEvent.click(within(row).getByRole('button', { name: /100%/ }));
    const order = within(await screen.findByRole('dialog'));
    expect(await order.findByText('shop-team/config-repo @a1b2c3d, 프로필 prod')).toBeInTheDocument();
    expect(order.queryByText('설정 저장소를 읽지 못해 앱 설정만으로 분석함')).toBeNull();
  });

  it('keeps one configuration repository at a time', async () => {
    renderApp('/code', { lang: 'ko' });
    fireEvent.click(await screen.findByRole('checkbox', { name: '선택 shop-team/payment-service' }));
    fireEvent.click(screen.getByRole('button', { name: '설정 저장소 추가' }));
    const order = await screen.findByRole('checkbox', { name: '설정 저장소 shop-team/order-service' });
    const config = screen.getByRole('checkbox', { name: '설정 저장소 shop-team/config-repo' });
    fireEvent.click(order);
    fireEvent.click(config);
    expect(order).not.toBeChecked();
    expect(config).toBeChecked();
    fireEvent.click(config);
    expect(screen.getAllByRole('checkbox', { name: /^설정 저장소 / }).filter(box => (box as HTMLInputElement).checked)).toHaveLength(0);
  });

  it('warns when the configuration repository could not be read', async () => {
    renderApp('/code', { lang: 'ko' });
    const row = (await screen.findByRole('checkbox', { name: '선택 shop-team/payment-service' })).closest('tr')!;
    fireEvent.click(within(row).getByRole('button', { name: /100%/ }));
    const dialog = within(await screen.findByRole('dialog'));
    expect(await dialog.findByText('설정 저장소를 읽지 못해 앱 설정만으로 분석함')).toBeInTheDocument();
    expect(dialog.getByText('shop-team/old-config @main')).toBeInTheDocument();

  });

  it('separates uploaded specifications from generated code documents', async () => {
    const metadata = { scan_id: null, created_at: '2026-11-08T00:00:00Z', info: { title: 'Orders', version: '1' },
      openapi: '3.1.0', operation_count: 2, base_url: null, repo: null };
    const filename = 'very-long-original-openapi-document-name.json';
    server.use(http.get('/api/v1/specs', () => HttpResponse.json({ items: [
      { ...metadata, spec_id: 'upload', service: 'uploaded-orders', source: 'upload',
        original_filename: filename, original_sha256: 'deadbeef' },
      { ...metadata, spec_id: 'code', service: 'generated-orders', source: 'generated' },
    ], next_cursor: null })));
    renderApp('/specs');
    expect(await screen.findByText('uploaded-orders')).toBeInTheDocument();
    const source = screen.getByTitle(`File upload: ${filename}`);
    expect(source).toHaveTextContent(`File upload: ${filename}`);
    expect(source).toHaveClass('truncate');
    expect(source.closest('tr')).not.toHaveTextContent('sha256');
    expect(screen.queryByText('generated-orders')).not.toBeInTheDocument();
    const update = screen.getByRole('button', { name: 'Update Spec for uploaded-orders' });
    expect(update).toHaveAttribute('data-size', 'icon-sm');
    expect(update).toHaveAttribute('title', 'Update Spec');
    expect(update).toHaveTextContent('');
    fireEvent.mouseDown(screen.getByRole('tab', { name: /Generated from Code/ }), { button: 0, ctrlKey: false });
    expect(screen.getByText('generated-orders')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Update Spec for uploaded-orders' })).not.toBeInTheDocument();
  });

  it('uses the requested Korean headers for registered specifications', async () => {
    server.use(http.get('/api/v1/specs', () => HttpResponse.json({ items: [{
      spec_id: 'upload', service: 'orders', source: 'upload', scan_id: null,
      created_at: '2026-11-08T00:00:00Z', info: { title: 'Orders', version: '1' },
      openapi: '3.1.0', operation_count: 2, base_url: null, repo: null,
    }], next_cursor: null })));
    renderApp('/specs', { lang: 'ko' });
    await screen.findByRole('columnheader', { name: '서비스' });
    expect(screen.getAllByRole('columnheader').slice(0, 6).map(header => header.textContent)).toEqual([
      '서비스', '버전', '출처', 'API 수', '상태', '업데이트',
    ]);
  });

  it('deletes a registered specification only after confirmation and keeps generated documents', async () => {
    const metadata = { scan_id: null, created_at: '2026-11-08T00:00:00Z',
      info: { title: 'Orders', version: '1' }, openapi: '3.1.0', operation_count: 2,
      base_url: null, repo: null };
    let uploaded = true;
    const deleted: string[] = [];
    server.use(
      http.get('/api/v1/specs', () => HttpResponse.json({ items: [
        ...(uploaded ? [{ ...metadata, spec_id: 'upload', service: 'orders', source: 'upload' }] : []),
        { ...metadata, spec_id: 'code', service: 'orders', source: 'generated' },
      ], next_cursor: null })),
      http.delete('/api/v1/specs/:id', ({ params }) => {
        deleted.push(String(params.id));
        uploaded = false;
        return HttpResponse.json({ deleted: 2 });
      }),
    );
    renderApp('/specs');
    const remove = await screen.findByRole('button', { name: 'Delete specification orders' });
    fireEvent.click(remove);
    let dialog = await screen.findByRole('dialog', { name: 'Delete specification?' });
    expect(dialog).toHaveTextContent('orders');
    expect(deleted).toEqual([]);
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(deleted).toEqual([]);
    fireEvent.click(remove);
    dialog = await screen.findByRole('dialog', { name: 'Delete specification?' });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete specification' }));
    await waitFor(() => expect(deleted).toEqual(['upload']));
    expect(await screen.findByText('No registered specifications')).toBeInTheDocument();
    fireEvent.mouseDown(screen.getByRole('tab', { name: /Generated from Code/ }), { button: 0, ctrlKey: false });
    expect(screen.getByRole('button', { name: 'orders' })).toBeInTheDocument();
  });

  it('renames an uploaded specification from its details without uploading a file', async () => {
    let service = 'wrong-service';
    let submitted: unknown;
    server.use(
      http.get('/api/v1/specs', () => HttpResponse.json({ items: [{
        spec_id: 'upload', logical_spec_id: 'logical-id', service, source: 'upload',
        scan_id: null, created_at: '2026-11-08T00:00:00Z', info: { title: 'Payments API', version: '1' },
        openapi: '3.1.0', operation_count: 1, base_url: null, repo: null,
      }], next_cursor: null })),
      http.get('/api/v1/specs/upload', () => HttpResponse.json({ openapi: '3.1.0',
        info: { title: 'Payments API', version: '1' }, paths: {} })),
      http.patch('/api/v1/specs/upload/service', async ({ request }) => {
        submitted = await request.json();
        service = (submitted as { service: string }).service;
        return HttpResponse.json({ service });
      }),
    );
    renderApp('/specs');
    fireEvent.click(await screen.findByRole('button', { name: 'wrong-service' }));
    const dialog = await screen.findByRole('dialog', { name: 'Specification details' });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Edit service name' }));
    fireEvent.change(within(dialog).getByRole('textbox', { name: 'Service name' }), {
      target: { value: 'payment-service' },
    });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save service name' }));
    await waitFor(() => expect(submitted).toEqual({ service: 'payment-service' }));
    expect(await within(dialog).findByText('payment-service')).toBeInTheDocument();
    expect(within(dialog).getByText('Service name saved. API results are being updated.')).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
    expect(await screen.findByRole('button', { name: 'payment-service' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Update Spec for payment-service' }));
    expect(within(await screen.findByRole('dialog', { name: 'Update Spec' }))
      .getByRole('textbox', { name: 'Service name' })).toHaveAttribute('readonly');
  });

  it('updates a specification by file upload only', async () => {
    server.use(http.get('/api/v1/specs', () => HttpResponse.json({ items: [{
      spec_id: 'upload', service: 'cart', source: 'upload',
      scan_id: null, created_at: '2026-11-08T00:00:00Z', info: { title: 'Cart', version: '1' },
      openapi: '3.1.0', operation_count: 1, base_url: null, repo: null,
    }], next_cursor: null })));
    renderApp('/specs');
    fireEvent.click(await screen.findByRole('button', { name: 'Update Spec for cart' }));
    const dialog = await screen.findByRole('dialog', { name: 'Update Spec' });
    expect(within(dialog).queryByRole('group', { name: 'Import method' })).not.toBeInTheDocument();
    expect(within(dialog).getByLabelText('OpenAPI JSON file')).toBeInTheDocument();
    expect(within(dialog).getByLabelText('OpenAPI JSON file')).not.toHaveAttribute('multiple');
    expect(within(dialog).getByRole('button', { name: 'Update Spec' })).toBeDisabled();
    expect(within(dialog).queryByRole('button', { name: 'From URL' })).not.toBeInTheDocument();
  });

  it('compares the uploaded and generated specifications of the same service', async () => {
    const metadata = { scan_id: null, created_at: '2026-11-08T00:00:00Z', info: { title: 'Orders', version: '1.2.0' },
      openapi: '3.1.0', operation_count: 2, base_url: null };
    const body = (properties: Record<string, unknown>) => ({ 200: { content: { 'application/json': { schema: { type: 'object', properties } } } } });
    const docs: Record<string, Record<string, unknown>> = {
      upload: { openapi: '3.0.0', paths: { '/orders': { get: { responses: body({ id: { type: 'integer' }, coupon: { type: 'string' } }) } }, '/legacy': { get: { responses: {} } } } },
      code: { openapi: '3.1.0', paths: { '/orders': { get: { responses: body({ id: { type: 'integer' } }) } }, '/health': { get: { responses: {} } } } },
    };
    server.use(
      http.get('/api/v1/specs', () => HttpResponse.json({ items: [
        { ...metadata, spec_id: 'upload', service: 'orders', source: 'upload', repo: null },
        { ...metadata, spec_id: 'code', service: 'orders', source: 'generated', repo: { name: 'acme/shop', commit: 'abcdef1234' } },
        { ...metadata, spec_id: 'alone', service: 'payments', source: 'upload', repo: null },
      ], next_cursor: null })),
      http.get('/api/v1/specs/:id', ({ params }) => HttpResponse.json(docs[String(params.id)])),
    );
    renderApp('/specs?tab=compare');
    const row = (await screen.findByRole('button', { name: 'orders' })).closest('tr')!;
    expect([...row.cells].slice(1, 5).map(cell => cell.textContent)).toEqual(['0', '1', '1', '1']);
    expect(screen.queryByText('payments')).not.toBeInTheDocument();
    fireEvent.click(within(row).getByRole('button', { name: 'orders' }));
    const dialog = await screen.findByRole('dialog', { name: 'Spec vs code' });
    expect(within(dialog).getByText('/legacy')).toBeInTheDocument();
    expect(within(dialog).getByText('/health')).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: /\/orders/ }));
    expect(within(dialog).getByText('coupon')).toBeInTheDocument();
  });

  it('opens an uploaded spec with a merge suggestion when there is no comparison pair', async () => {
    const metadata = { scan_id: null, created_at: '2026-11-08T00:00:00Z',
      info: { title: 'Orders', version: '1' }, openapi: '3.1.0', operation_count: 4, base_url: null };
    server.use(
      http.get('/api/v1/specs', () => HttpResponse.json({ items: [
        { ...metadata, spec_id: 'upload', service: 'orders-openapi', source: 'upload', repo: null },
        { ...metadata, spec_id: 'code', service: 'orders', source: 'generated', repo: { name: 'shop' } },
      ], next_cursor: null })),
      http.get('/api/v1/services', () => HttpResponse.json({ items: [{ service: 'orders-openapi',
        alias_suggestions: [{ service: 'orders', display: 'orders', shared_apis: 3, spec_apis: 4, examples: [] }],
      }], next_cursor: null })),
      http.get('/api/v1/settings', () => HttpResponse.json({ version: 1, service_aliases: [] })),
    );
    renderApp('/specs?tab=compare');
    const open = await screen.findByRole('button', { name: 'View merge suggestion for orders-openapi' }, { timeout: 1000 });
    fireEvent.click(open);
    expect(await screen.findByRole('dialog', { name: 'Specification details' })).toBeInTheDocument();
    expect(screen.getByText('Suggested merges')).toBeInTheDocument();
  });

  it('suggests a service name from the file and uploads its original bytes with an edited name', async () => {
    const raw = '{ "openapi":"3.1.0", "info":{"title":"Payments API","version":"1"}, "paths":{} }\n';
    const file = new File([raw], 'payment.json', { type: 'application/json' });
    server.use(http.get('/api/v1/specs', () => HttpResponse.json({ items: [], next_cursor: null })));
    const originalFetch = globalThis.fetch;
    const send = vi.spyOn(globalThis, 'fetch').mockImplementation((url, init) => {
      if (new URL(String(url)).pathname === '/api/v1/specs/files') {
        const form = init?.body as FormData;
        expect(form.get('service')).toBe('payment-service');
        expect(form.get('file')).toBe(file);
        return Promise.resolve(HttpResponse.json({ job_id: 'convert-job', spec_id: 'upload' }, { status: 202 }));
      }
      return originalFetch(url, init);
    });
    renderApp('/specs');
    fireEvent.click(await screen.findByRole('button', { name: 'Add specification' }));
    const picker = screen.getByLabelText('OpenAPI JSON files');
    expect(picker).toHaveAttribute('multiple');
    fireEvent.change(picker, {
      target: { files: [file] },
    });
    const service = await screen.findByRole('textbox', { name: 'Service name for payment.json' });
    expect(service).toHaveValue('payment');
    fireEvent.change(service, { target: { value: 'payment-service' } });
    await waitFor(() => expect(screen.getByRole('button', { name: 'Upload' })).toBeEnabled());
    fireEvent.submit(screen.getByRole('button', { name: 'Upload' }).closest('form')!);
    await waitFor(() => expect(send.mock.calls.some(([url]) => new URL(String(url)).pathname === '/api/v1/specs/files')).toBe(true));
    expect(await screen.findByText('File upload results')).toBeInTheDocument();
  });

  it('uses info.title when it exactly matches a generated service', async () => {
    const file = new File(['{"openapi":"3.1.0","info":{"title":"orders","version":"1"},"paths":{}}'],
      'orders-openapi.json', { type: 'application/json' });
    const metadata = { scan_id: null, created_at: '2026-11-08T00:00:00Z',
      info: { title: 'orders', version: '1' }, openapi: '3.1.0', operation_count: 0, base_url: null };
    server.use(http.get('/api/v1/specs', () => HttpResponse.json({ items: [
      { ...metadata, spec_id: 'generated', service: 'orders', source: 'generated', repo: { name: 'shop' } },
      { ...metadata, spec_id: 'existing', logical_spec_id: 'logical-orders', service: 'orders', source: 'upload', repo: null },
    ], next_cursor: null })));
    renderApp('/specs');
    fireEvent.click(await screen.findByRole('button', { name: 'Add specification' }));
    fireEvent.change(screen.getByLabelText('OpenAPI JSON files'), { target: { files: [file] } });
    await waitFor(() => expect(screen.getByRole('textbox', { name: 'Service name for orders-openapi.json' })).toHaveValue('orders'));
    expect(screen.getByText('Adds a new version of the registered specification.')).toBeInTheDocument();
  });

  it.each([
    ['en', 'YAML is not supported. Upload OpenAPI JSON (.json).'],
    ['ko', 'YAML은 지원하지 않습니다. OpenAPI JSON(.json)을 올려 주세요.'],
  ] as const)('explains unsupported YAML in %s', async (lang, message) => {
    server.use(http.get('/api/v1/specs', () => HttpResponse.json({ items: [], next_cursor: null })));
    renderApp('/specs', { lang });
    fireEvent.click(await screen.findByRole('button', { name: lang === 'en' ? 'Add specification' : '명세 추가' }));
    fireEvent.change(screen.getByLabelText(lang === 'en' ? 'OpenAPI JSON files' : 'OpenAPI JSON 파일'), {
      target: { files: [new File(['openapi: 3.1.0'], 'api.yaml')] },
    });
    expect(screen.getByRole('alert')).toHaveTextContent(message);
    expect(screen.getByRole('button', { name: lang === 'en' ? 'Upload' : '업로드' })).toBeDisabled();
  });

  it.each([
    ['en', 'Invalid OpenAPI JSON.'],
    ['ko', 'OpenAPI JSON 형식이 올바르지 않습니다.'],
  ] as const)('shows the JSON format error in %s', async (lang, message) => {
    server.use(http.get('/api/v1/specs', () => HttpResponse.json({ items: [], next_cursor: null })));
    const originalFetch = globalThis.fetch;
    vi.spyOn(globalThis, 'fetch').mockImplementation((url, init) =>
      new URL(String(url)).pathname === '/api/v1/specs/files'
        ? Promise.resolve(HttpResponse.json({ detail: 'Invalid OpenAPI JSON.' }, { status: 422 }))
        : originalFetch(url, init));
    renderApp('/specs', { lang });
    fireEvent.click(await screen.findByRole('button', { name: lang === 'en' ? 'Add specification' : '명세 추가' }));
    fireEvent.change(screen.getByLabelText(lang === 'en' ? 'OpenAPI JSON files' : 'OpenAPI JSON 파일'), {
      target: { files: [new File(['{not json'], 'api.json')] },
    });
    await waitFor(() => expect(screen.getByRole('button', { name: lang === 'en' ? 'Upload' : '업로드' })).toBeEnabled());
    fireEvent.submit(screen.getByRole('button', { name: lang === 'en' ? 'Upload' : '업로드' }).closest('form')!);
    expect(await screen.findByText(message, {}, { timeout: 1000 })).toBeInTheDocument();
  });

  it('uploads selected files with editable unique service names and reports each result', async () => {
    const orders = new File(['{"openapi":"3.1.0"}'], 'orders.json', { type: 'application/json' });
    const payments = new File(['{"openapi":"3.1.0"}'], 'payments.json', { type: 'application/json' });
    const logicalId = '11111111-1111-4111-8111-111111111111';
    server.use(http.get('/api/v1/specs', () => HttpResponse.json({ items: [{
      spec_id: 'existing', logical_spec_id: logicalId, service: 'orders', source: 'upload',
      scan_id: null, created_at: '2026-11-08T00:00:00Z', info: { title: 'Orders', version: '1' },
      openapi: '3.1.0', operation_count: 1, base_url: null, repo: null,
    }], next_cursor: null })));
    const sent: { service: string; file: FormDataEntryValue | null; logicalId: FormDataEntryValue | null }[] = [];
    const originalFetch = globalThis.fetch;
    vi.spyOn(globalThis, 'fetch').mockImplementation((url, init) => {
      if (new URL(String(url)).pathname === '/api/v1/specs/files') {
        const form = init?.body as FormData;
        sent.push({ service: String(form.get('service')), file: form.get('file'), logicalId: form.get('logical_spec_id') });
        return Promise.resolve(sent.length === 1
          ? HttpResponse.json({ job_id: 'orders-job', spec_id: 'orders-spec' }, { status: 202 })
          : HttpResponse.json({ detail: 'Invalid OpenAPI document' }, { status: 422 }));
      }
      return originalFetch(url, init);
    });
    renderApp('/specs');
    fireEvent.click(await screen.findByRole('button', { name: 'Add specification' }));
    const dialog = await screen.findByRole('dialog', { name: 'Add specification' });
    fireEvent.change(within(dialog).getByLabelText('OpenAPI JSON files'), { target: { files: [orders, payments] } });
    const first = await within(dialog).findByRole('textbox', { name: 'Service name for orders.json' });
    const second = within(dialog).getByRole('textbox', { name: 'Service name for payments.json' });
    expect(first).toHaveValue('orders');
    expect(second).toHaveValue('payments');
    expect(within(dialog).getByText('Adds a new version of the registered specification.')).toBeInTheDocument();
    fireEvent.change(second, { target: { value: 'orders' } });
    expect(within(dialog).getByRole('button', { name: 'Upload' })).toBeDisabled();
    fireEvent.change(second, { target: { value: 'billing' } });
    fireEvent.submit(within(dialog).getByRole('button', { name: 'Upload' }).closest('form')!);
    await waitFor(() => expect(sent).toHaveLength(2));
    const results = await screen.findByRole('dialog', { name: 'File upload results' });
    expect(sent).toEqual([
      { service: 'orders', file: orders, logicalId },
      { service: 'billing', file: payments, logicalId: null },
    ]);
    expect(within(results).getByText('Invalid OpenAPI document')).toBeInTheDocument();
  });

  it('keeps historical URL origins visible while the URL option imports directories', async () => {
    server.use(
      http.get('/api/v1/specs', () => HttpResponse.json({ items: [{ spec_id: 'url-spec',
        service: 'orders', source: 'upload', import_method: 'url', scan_id: null,
        created_at: '2026-11-11T00:00:00Z', info: { title: 'Orders', version: '1' },
        openapi: '3.1.0', operation_count: 1, base_url: null, repo: null }], next_cursor: null })),
      http.get('/api/v1/specs/url-spec', () => HttpResponse.json({ openapi: '3.1.0',
        info: { title: 'Orders', version: '1' }, paths: {} })),
    );
    renderApp('/specs');
    fireEvent.click(await screen.findByRole('button', { name: 'Add specification' }));
    const upload = await screen.findByRole('dialog', { name: 'Add specification' });
    const methods = within(upload).getByRole('group', { name: 'Import method' });
    expect(within(methods).getAllByRole('button')).toHaveLength(2);
    fireEvent.click(within(methods).getByRole('button', { name: 'From URL' }));
    expect(within(upload).getByRole('textbox', { name: 'Specification directory URL' })).toBeInTheDocument();
    fireEvent.click(within(upload).getByRole('button', { name: 'Close' }));
    expect(await screen.findByText('Fetched from URL')).toBeInTheDocument();
    fireEvent.click(await screen.findByRole('button', { name: 'orders' }));
    expect(within(await screen.findByRole('dialog', { name: 'Specification details' })).getByText('Fetched from URL')).toBeInTheDocument();
  });

  it('previews directory files and imports selected files under edited service names', async () => {
    let submitted: unknown;
    server.use(
      http.get('/api/v1/specs', () => HttpResponse.json({ items: [], next_cursor: null })),
      http.post('/api/v1/specs/directories/preview', () => HttpResponse.json({ items: [
        { filename: 'cart.json', service: 'cart' },
        { filename: 'customer.json', service: 'customer' },
      ] })),
      http.post('/api/v1/specs/directories', async ({ request }) => {
        submitted = await request.json();
        return HttpResponse.json({ items: [{ filename: 'cart.json', service: 'basket', status: 'queued',
          spec_id: 'cart-spec', job_id: 'cart-job' }] }, { status: 202 });
      }),
    );
    renderApp('/specs');
    fireEvent.click(await screen.findByRole('button', { name: 'Add specification' }));
    const dialog = await screen.findByRole('dialog', { name: 'Add specification' });
    fireEvent.click(within(dialog).getByRole('button', { name: 'From URL' }));
    fireEvent.change(within(dialog).getByRole('textbox', { name: 'Specification directory URL' }), {
      target: { value: 'https://specs.example.com/spec/' },
    });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Find specifications' }));
    expect(await within(dialog).findByText('cart.json')).toBeInTheDocument();
    fireEvent.change(within(dialog).getByRole('textbox', { name: 'Service name for cart.json' }), {
      target: { value: 'basket' },
    });
    fireEvent.click(within(dialog).getByRole('checkbox', { name: 'Import customer.json' }));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Import selected specifications' }));
    await waitFor(() => expect(submitted).toEqual({ url: 'https://specs.example.com/spec/',
      items: [{ filename: 'cart.json', service: 'basket' }] }));
    expect(await screen.findByText('Directory import results')).toBeInTheDocument();
    expect(screen.getByText('basket')).toBeInTheDocument();
  });

  it('disables unavailable rule actions without opening a draft or submitting writes', async () => {
    const requests = recordRequests();
    server.use(http.get('/api/v1/rules/sensitive', () => HttpResponse.json({ read_only: true,
      types: [{ id: 'email', label: 'EMAIL', category: 'personal' }] })));
    renderApp('/datatypes');
    expect(await screen.findByText('EMAIL')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Add rule' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'History' })).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(requests().some(u => u.pathname.endsWith('/rules/sensitive/apis'))).toBe(false);
  });
});
