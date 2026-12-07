import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import { choose, Providers, recordRequests, testQueryClient } from '../../test/render';
import { server } from '../../test/setup';
import type { Inventories } from '../../api/management';
import { RouteMaps } from './RouteMapView';
import { formatDate } from '../../components/values';

type RouteMap = Inventories['routes'][number];
const map = (id: string, repo: string, day: number, count = 1, group = repo, scan_status: RouteMap['scan_status'] = 'completed') => ({
  id, scan_id: id, job_id: null, created_at: `2026-12-${String(day).padStart(2, '0')}T00:00:00Z`, count, scan_status,
  repo: { name: repo, commit: id }, group_key: group, scope_label: group.endsWith(':dev') ? 'dev' : 'main',
});

function setup(routes: RouteMap[], initialScanId?: string) {
  server.use(http.get('/api/v1/sources/code/scans/:scan/artifacts/code_flow', ({ params }) => {
    const current = routes.find(r => r.scan_id === params.scan)!;
    return HttpResponse.json({ repo: { name: 'acme/partner', commit: current.scan_id }, scan: { id: current.scan_id, issues: [] },
      nodes: { gw: { kind: 'service', name: 'partner-gateway' }, svc: { kind: 'service', name: 'partner-service' } },
      edges: Array.from({ length: current.count }, () => ({ kind: 'route', from: 'gw', to: 'svc', resolution: 'resolved', evidence: [],
        route: { match: { kind: 'exact', path: `/${current.scan_id}` }, rewrite: { kind: 'identity' }, payload_passthrough: true } })) });
  }));
  return render(<Providers client={testQueryClient()}><MemoryRouter>
    <RouteMaps routes={routes} repoOfScan={new Map(routes.map(r => [r.scan_id, r.repo?.name ?? '']))} initialScanId={initialScanId} />
  </MemoryRouter></Providers>);
}

describe('repository route histories', () => {
  it('starts folded, toggles inline details, and keeps only one repository open', async () => {
    const requests = recordRequests();
    setup([map('latest', 'acme/partner', 7), map('transfer', 'acme/transfer', 3)]);
    expect(screen.queryByRole('link', { name: 'code_flow.json' })).toBeNull();
    expect(requests().some(u => u.pathname.endsWith('/code_flow'))).toBe(false);
    const partner = screen.getByRole('button', { name: 'View gateway rules for acme/partner main' });
    expect(partner).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(partner);
    const details = screen.getByRole('region', { name: 'Gateway rules for acme/partner main' });
    expect(partner.closest('tr')!.nextElementSibling).toContainElement(details);
    expect((await within(details).findByText('/latest')).closest('td')).toHaveTextContent(/^ALL\/latest$/);
    const transfer = screen.getByRole('button', { name: 'View gateway rules for acme/transfer main' });
    fireEvent.click(transfer);
    expect(screen.queryByRole('region', { name: 'Gateway rules for acme/partner main' })).toBeNull();
    expect(await screen.findByText('/transfer')).toBeInTheDocument();
    fireEvent.click(transfer);
    expect(transfer).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByRole('link', { name: 'code_flow.json' })).toBeNull();
    const count = within(partner.closest('tr')!).getByText('1');
    fireEvent.click(count);
    expect(partner).toHaveAttribute('aria-expanded', 'true');
    fireEvent.click(count);
    expect(partner).toHaveAttribute('aria-expanded', 'false');
  });
  it('does not replace a missing pinned scan with an unrelated latest result', () => {
    setup([map('latest', 'acme/partner', 7)], 'deleted-scan');
    expect(screen.getByText('No route map')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'code_flow.json' })).toBeNull();
  });
  it('shows one latest row per repository, fetching only the selected scan until history is chosen', async () => {
    const routes = [map('old', 'acme/partner', 1), map('transfer', 'acme/transfer', 3), map('latest', 'acme/partner', 7)];
    const requests = recordRequests();
    setup(routes);
    const table = screen.getByRole('table', { name: 'Gateway route repositories' });
    expect(within(table).getAllByRole('row')).toHaveLength(3);
    fireEvent.click(within(table).getByRole('button', { name: 'View gateway rules for acme/partner main' }));
    expect(await screen.findByRole('link', { name: 'code_flow.json' })).toHaveAttribute('href', expect.stringContaining('/latest/'));
    expect(requests().some(u => u.pathname.includes('/old/'))).toBe(false);
    const selector = within(table).getByRole('combobox', { name: 'Scan selection for acme/partner main' });
    expect(selector).toHaveTextContent('Latest scan');
    expect(within(table).queryByRole('table', { name: /Previous scans/ })).toBeNull();
    expect(within(table).queryByRole('columnheader', { name: 'Previous scans' })).toBeNull();
    expect(within(table).getAllByText(formatDate('2026-12-07T00:00:00Z'))).toHaveLength(1);
    await choose('Scan selection for acme/partner main', /^Previous scan.*old/);
    expect(await screen.findByText('/old')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'code_flow.json' })).toHaveAttribute('href', expect.stringContaining('/old/'));
    expect(screen.getByRole('combobox', { name: 'Scan selection for acme/partner main' })).toHaveTextContent('Previous scan');
    await choose('Scan selection for acme/partner main', /^Latest scan/);
    expect(await screen.findByText('/latest')).toBeInTheDocument();
    fireEvent.click(within(table).getByRole('button', { name: 'View gateway rules for acme/transfer main' }));
    expect(await screen.findByRole('link', { name: 'code_flow.json' })).toHaveAttribute('href', expect.stringContaining('/transfer/'));
  });

  it('keeps an empty latest result selected instead of displaying its old rules', async () => {
    setup([map('old', 'acme/partner', 1), map('empty', 'acme/partner', 7, 0)]);
    fireEvent.click(screen.getByRole('button', { name: /View gateway rules/ }));
    expect(await screen.findByText('No gateway rules')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'code_flow.json' })).toHaveAttribute('href', expect.stringContaining('/empty/'));
    const table = screen.getByRole('table', { name: 'Gateway route repositories' });
    expect(within(table).getByText('0')).toBeInTheDocument();
    await choose('Scan selection for acme/partner main', /^Previous scan.*old/);
    expect(await screen.findByText('/old')).toBeInTheDocument();
  });

  it('shows a failed scan as failed rather than as zero rules, and marks a partial scan', async () => {
    setup([map('old', 'acme/partner', 1, 2, 'acme/partner', 'partial'), map('failed', 'acme/partner', 7, 0, 'acme/partner', 'failed')]);
    const table = screen.getByRole('table', { name: 'Gateway route repositories' });
    expect(within(table).getByText('Scan failed')).toBeInTheDocument();
    expect(within(table).queryByText('0')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /View gateway rules/ }));
    await choose('Scan selection for acme/partner main', /^Previous scan.*2 rules \(partial\)/);
    expect(await screen.findAllByText('/old')).toHaveLength(2);
  });

  it('keeps different branches separate and opens a pinned older scan in the scan selector', async () => {
    setup([map('old', 'acme/partner', 1), map('dev', 'acme/partner', 3, 1, 'acme/partner:dev'), map('latest', 'acme/partner', 7)], 'old');
    const table = screen.getByRole('table', { name: 'Gateway route repositories' });
    expect(within(table).getByRole('button', { name: 'View gateway rules for acme/partner dev' })).toBeInTheDocument();
    expect(within(table).getByRole('combobox', { name: 'Scan selection for acme/partner main' })).toHaveTextContent('Previous scan');
    expect(await screen.findByRole('link', { name: 'code_flow.json' })).toHaveAttribute('href', expect.stringContaining('/old/'));
    fireEvent.click(within(table).getByRole('button', { name: 'View gateway rules for acme/partner main' }));
    expect(screen.queryByRole('link', { name: 'code_flow.json' })).toBeNull();
  });
});
