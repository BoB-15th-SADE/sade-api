import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw';
import { expect, it, vi } from 'vitest';
import { Providers, choose, renderApp, testQueryClient } from '../../test/render';
import { server } from '../../test/setup';
import { ScanOptionsEditor } from './ScanOptionsEditor';
import { scanBody, type ScanOptions } from './scan-options';
import type { ScanDetail } from '../../api/management';
import { AppliedScanOptions } from './AppliedScanOptions';
import { MemoryRouter } from 'react-router';

const sha = 'c'.repeat(40);
const endpoint = '/api/v1/sources/code/example';
const matches = (file: string, unmatched: string[] = []) => ({
  commit: sha, tree_truncated: false, services: [], ignore: [], problems: unmatched.length ? ['no match'] : [],
  gateways: [{ name: 'edge', kind: 'nginx', files: file ? [file] : [], unmatched, env: null, role: null, hosts: [] }],
});
const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const click = (name: string) => fireEvent.click(screen.getByRole('button', { name }));
function editor(onApply = vi.fn()) {
  render(<Providers client={testQueryClient()}><ScanOptionsEditor sourceId="example" repo="example/shop" branch="main" onApply={onApply} onClose={vi.fn()} /></Providers>);
  return onApply;
}
function addGateway() {
  click('Add gateway');
  type('Gateway name', 'edge');
  type('Repository paths or globs (one per line)', 'infra/*.conf');
}
it('keeps ordered Spring overrides and the routing preview on the same commit', async () => {
  const profileQueries: unknown[] = [];
  server.use(http.post(endpoint + '/routing/preview', () => HttpResponse.json(matches('infra/edge.conf', ['infra/missing.conf']))),
    http.post(endpoint + '/profiles/preview', async ({ request }) => {
      profileQueries.push(await request.json());
      return HttpResponse.json({ commit: sha, tree_truncated: false, partial: false, services: [{ service: 'orders', module: 'app', profiles: [{ name: 'dev', sources: ['app/application-dev.yml'] }] }, { service: null, module: 'other', profiles: [{ name: 'edge', sources: ['other/application-edge.yml'] }] }] });
    }));
  const apply = editor(); addGateway(); type('Gateway environment (optional)', 'edge-prod');
  click('Check configuration files');
  expect(await screen.findByText('infra/edge.conf')).toBeVisible();
  expect(screen.getByText('infra/missing.conf')).toBeVisible();
  click('Find Spring profiles');
  fireEvent.change(await screen.findByRole('combobox', { name: 'Profile selection for orders' }), { target: { value: 'manual' } });
  expect(screen.getByText('other/application-edge.yml')).toBeVisible();
  expect(screen.queryByRole('combobox', { name: 'Profile selection for null' })).not.toBeInTheDocument();
  expect(profileQueries).toEqual([{ repo: 'example/shop', branch: 'main', commit: sha }]);
  click('dev'); type('Profile name', 'runtime-prod'); click('Add profile'); click('Move runtime-prod earlier');
  click('Apply options');
  const options = apply.mock.calls[0][0] as ScanOptions;
  expect(scanBody('example/shop', 'main', options)).toMatchObject({ commit: sha, profiles_framework: 'spring', profiles: { orders: ['runtime-prod', 'dev'] }, routing: expect.stringContaining('env: "edge-prod"') });
  expect(scanBody('example/shop', 'main', { ...options, profiles: {} })).not.toHaveProperty('profiles_framework');
  expect(scanBody('example/shop', 'dev', options)).toEqual({ repo: 'example/shop', branch: 'dev' });
});

it('drops a late preview after changing input and blocks completely unmatched paths', async () => {
  let release!: () => void;
  const first = new Promise<void>(resolve => { release = resolve; });
  let lookups = 0;
  server.use(http.post(endpoint + '/routing/preview', async () => {
    if (++lookups === 1) { await first; return HttpResponse.json(matches('stale.conf')); }
    return HttpResponse.json(matches('', ['new/*.conf']));
  }));
  editor(); addGateway();
  type('Repository paths or globs (one per line)', 'https://outside.invalid/config');
  expect(screen.getByRole('button', { name: 'Check configuration files' })).toBeDisabled();
  type('Repository paths or globs (one per line)', 'infra/*.conf'); click('Check configuration files');
  await waitFor(() => expect(lookups).toBe(1));
  type('Repository paths or globs (one per line)', 'new/*.conf');
  expect(screen.getByRole('button', { name: 'Apply options' })).toBeDisabled();
  click('Check configuration files');
  expect(await screen.findByText('Unmatched patterns')).toBeVisible();
  await act(async () => release());
  expect(screen.queryByText('stale.conf')).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Apply options' })).toBeDisabled();
});

it('keeps options with one repository in a bulk scan and removes them on a branch change', async () => {
  const starts: unknown[] = [];
  server.use(http.get('/api/v1/sources/code', () => HttpResponse.json({ items: [{ source_id: 'example', provider: 'github', base_url: 'https://github.com/example', authenticated: true }] })),
    http.get('/api/v1/sources/code/scans', () => HttpResponse.json({ items: [] })),
    http.get('/api/v1/sources/code/inventories', () => HttpResponse.json({ items: [], routes: [] })),
    http.get(endpoint + '/repos', () => HttpResponse.json({ items: ['app','other','config'].map(name => ({ name: 'example/' + name, private: false, default_branch: 'main', branches: ['main','dev'], branches_truncated: false })), next_cursor: null })),
    http.post(endpoint + '/scans', async ({ request }) => { starts.push(await request.json()); return HttpResponse.json({ job_id: 'job', scan_id: 'scan' }, { status: 202 }); }));
  renderApp('/code');
  const app = within((await screen.findByText('app')).closest('tr')!);
  const other = within(screen.getByText('other').closest('tr')!);
  for (const row of [app, other]) {
    fireEvent.click(row.getByRole('checkbox')); fireEvent.click(row.getByRole('button', { name: 'Scan options' }));
    type('Service name', 'shop'); click('Set service profiles'); type('Profile name', 'production'); click('Add profile'); click('Apply options');
  }
  await choose('Branch example/other', 'dev');
  expect(other.queryByRole('button', { name: 'Edit scan options' })).toBeNull();
  click('Add configuration repository');
  fireEvent.click(screen.getByRole('checkbox', { name: 'Configuration repository example/config' }));
  const config = { repo: 'example/config', ref: 'main' };
  click('Scan selected');
  await waitFor(() => expect(starts).toEqual([{ repo: 'example/app', branch: 'main', config, profiles_framework: 'spring', profiles: { shop: ['production'] } }, { repo: 'example/other', branch: 'dev', config }]));
});

it('shows actual and requested profiles separately and links to the matching route map', () => {
  const detail: ScanDetail = { repo: { name: 'example/shop', commit: sha }, scan_id: 'scan-1', job_id: 'job', scan_status: 'partial', artifacts: [], issues: [],
    routing_source: 'request', routing_gateways: [{ name: 'front', kind: 'nginx', env: 'edge-network', files: ['config/edge.conf'] }], profile_results: [{ service: 'shop', module: 'app', profiles: ['prod'], unknown: false, requested_profiles: ['prod'], sources: [{ file: 'application.yml', line: 4 }] }], unapplied_profile_services: ['missing-service'] };
  render(<Providers client={testQueryClient()} lang="ko"><MemoryRouter><AppliedScanOptions detail={detail} hasRoutes onClose={vi.fn()} /></MemoryRouter></Providers>);
  expect(screen.getByText('사용자 스캔 옵션', { exact: false })).toBeVisible();
  expect(screen.getByText('edge-network')).toBeVisible();
  expect(screen.getByText('config/edge.conf')).toBeVisible();
  expect(screen.getByText('application.yml:4')).toBeVisible();
  expect(screen.getByText('missing-service', { exact: false })).toBeVisible();
  expect(screen.getByRole('link', { name: '라우트 맵 보기' })).toHaveAttribute('href', '/code?tab=routes&scan_id=scan-1');
});
