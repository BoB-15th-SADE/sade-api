// Source Code (/code) in mock mode: one GitHub connection, two finished scans and their details. The first was read
// with a configuration repository, the second with one that could not be read.
// Test/development transport only; production builds do not include MSW.
import { http, HttpResponse } from 'msw/http';
import type { Connections, Inventories, Repositories, Scan, ScanDetail, Scans } from '../api/management';

const BASE = '/api/v1/sources/code';
const SOURCE = { source_id: 'demo', provider: 'github', base_url: 'https://github.com/shop-team', connected: true, authenticated: true };
const REPOS = ['shop-team/order-service', 'shop-team/payment-service', 'shop-team/config-repo'];

interface MockScan { scan: Scan; detail: ScanDetail }
interface ConfigInput { repo: string; ref: string; path?: string }

// repo.config_source as the code scan writes it: the pinned commit and the profiles applied per module.
const configSource = (config: ConfigInput, readable: boolean) => ({ ...config, readable,
  commit: readable ? 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678' : null, profiles: readable ? { '.': ['prod'] } : {} });

function scanOf(n: number, repo: string, branch: string, issues: ScanDetail['issues'], config?: ReturnType<typeof configSource>): MockScan {
  const scan_id = `scan-${n}`, job_id = `code-job-${n}`;
  return {
    scan: { job_id, scan_id, source_id: SOURCE.source_id, repo, branch, status: 'done', stage: null, progress: 100, error: null,
      created_at: new Date(Date.now() - n * 3_600_000).toISOString(), inventory_available: true },
    detail: { scan_id, job_id, scan_status: issues.length ? 'partial' : 'completed', issues,
      repo: { name: repo, commit: String(n).repeat(40).slice(0, 40), url: `https://github.com/${repo}`, scan_root: null,
        ...(config ? { config_source: config } : {}) },
      artifacts: [{ name: 'code_inventory', scan_status: issues.length ? 'partial' : 'completed' }], build_evidence: [] },
  };
}

function initial(): MockScan[] {
  return [
    scanOf(1, 'shop-team/order-service', 'main', [], configSource({ repo: 'shop-team/config-repo', ref: 'main', path: 'services' }, true)),
    scanOf(2, 'shop-team/payment-service', 'main', [{ artifact: 'code_inventory', at: '/repo/config_source', code: 'CONFIG_REPO_UNREADABLE',
      detail: "Configuration repository shop-team/old-config at main could not be read (HTTPError); only the application repository's settings are used" }],
    configSource({ repo: 'shop-team/old-config', ref: 'main' }, false)),
  ];
}

let scans = initial();
export function resetCodeSourceMocks() { scans = initial(); }

// ?code=routes (or routes-empty) before # opens the gateway history demo without changing normal mocks.
const routeDemoMode = () => new URLSearchParams(window.location.search).get('code');
function routeDemo(): Inventories['routes'] {
  if (!['routes', 'routes-empty'].includes(routeDemoMode() ?? '')) return [];
  return [
    { id: 'partner-latest', scan_id: 'partner-latest', job_id: null, created_at: '2026-11-23T12:00:00Z',
      count: routeDemoMode() === 'routes-empty' ? 0 : 3, group_key: 'partner-main', scope_label: 'main',
      repo: { name: 'meridian-platform/partner-service', commit: '26b8f84' } },
    { id: 'transfer-latest', scan_id: 'transfer-latest', job_id: null, created_at: '2026-11-23T11:30:00Z', count: 2,
      group_key: 'transfer-main', scope_label: 'main', repo: { name: 'meridian-platform/transfer-service', commit: '35c9a95' } },
    { id: 'partner-previous', scan_id: 'partner-previous', job_id: null, created_at: '2026-11-23T08:00:00Z', count: 2,
      group_key: 'partner-main', scope_label: 'main', repo: { name: 'meridian-platform/partner-service', commit: '15a7e73' } },
    { id: 'partner-older', scan_id: 'partner-older', job_id: null, created_at: '2026-11-22T08:00:00Z', count: 1,
      group_key: 'partner-main', scope_label: 'main', repo: { name: 'meridian-platform/partner-service', commit: '04f6d62' } },
    { id: 'transfer-previous', scan_id: 'transfer-previous', job_id: null, created_at: '2026-11-22T09:00:00Z', count: 1,
      group_key: 'transfer-main', scope_label: 'main', repo: { name: 'meridian-platform/transfer-service', commit: '24b8f84' } },
    { id: 'legacy-latest', scan_id: 'legacy-latest', job_id: null, created_at: '2026-11-23T10:00:00Z', count: 0,
      group_key: 'legacy-main', scope_label: 'main', repo: { name: 'meridian-platform/legacy-gateway', commit: '46d0ba6' } },
    { id: 'legacy-previous', scan_id: 'legacy-previous', job_id: null, created_at: '2026-11-22T10:00:00Z', count: 1,
      group_key: 'legacy-main', scope_label: 'main', repo: { name: 'meridian-platform/legacy-gateway', commit: '35c9a95' } },
  ];
}

export const codeSourceHandlers = [
  http.get(BASE, () => HttpResponse.json<Connections>({ items: [SOURCE], next_cursor: null })),
  http.get(`${BASE}/scans`, () => HttpResponse.json<Scans>({ items: scans.map(s => s.scan) })),
  http.get(`${BASE}/inventories`, () => HttpResponse.json({ items: [], routes: routeDemo() })),
  http.get(`${BASE}/scans/:scanId/artifacts/code_flow`, ({ params }) => {
    const map = routeDemo().find(r => r.scan_id === params.scanId);
    if (!map) return;
    const partner = map.group_key === 'partner-main', legacy = map.group_key === 'legacy-main';
    const target = partner ? 'partner-service' : legacy ? 'legacy-service' : 'transfer-service';
    const previous = map.scan_id !== 'partner-latest' && map.scan_id !== 'transfer-latest';
    const prefix = partner ? previous ? '/legacy-banking' : '/open-banking' : legacy ? '/legacy' : previous ? '/v1/transfers' : '/transfers';
    const targets = [target, partner ? 'account-service' : 'ledger-service', 'payment-service'];
    return HttpResponse.json({ repo: map.repo, scan: { id: map.scan_id, status: 'completed', issues: [] },
      nodes: { gateway: { kind: 'service', name: partner ? 'partner-gateway' : legacy ? 'legacy-gateway' : 'transfer-gateway' },
        ...Object.fromEntries(targets.map(name => [name, { kind: 'service', name }])) },
      edges: Array.from({ length: map.count }, (_, i) => ({ kind: 'route', from: 'gateway', to: targets[i], resolution: i === 0 ? 'candidate' : 'resolved',
        route: { route_id: `${partner ? 'banking' : 'transfer'}-${i + 1}`, match: { kind: 'prefix',
          path: `${prefix}${i === 1 ? '/accounts/' : i === 2 ? '/payments/' : '/'}`, methods: i === 0 ? ['*'] : i === 1 ? ['GET'] : ['POST'] },
          rewrite: i === 0 ? { kind: 'identity' } : { kind: 'replace_prefix', from: prefix, to: '/internal' }, payload_passthrough: true },
        evidence: [{ file: 'nginx.conf', line: 2 + i * 5 }] })) });
  }),
  http.get(`${BASE}/${SOURCE.source_id}/repos`, () => HttpResponse.json<Repositories>({ next_cursor: null,
    items: REPOS.map(name => ({ name, private: true, default_branch: 'main', branches: ['main', 'dev'], branches_truncated: false })) })),
  http.post(`${BASE}/${SOURCE.source_id}/scans`, async ({ request }) => {
    const body = await request.json() as { repo: string; branch: string; config?: ConfigInput };
    const made = scanOf(scans.length + 1, body.repo, body.branch, [], body.config && configSource(body.config, true));
    scans = [made, ...scans];
    return HttpResponse.json({ job_id: made.scan.job_id, scan_id: made.scan.scan_id }, { status: 202 });
  }),
  http.get(`${BASE}/scans/:scanId`, ({ params }) => {
    const found = scans.find(s => s.scan.scan_id === params.scanId);
    return found ? HttpResponse.json(found.detail) : undefined;
  }),
  // A finished code scan job; other job ids fall through to the main handlers.
  http.get('/api/v1/jobs/:jobId', ({ params }) => {
    const found = scans.find(s => s.scan.job_id === params.jobId);
    if (!found) return undefined;
    const at = found.scan.created_at;
    return HttpResponse.json({ kind: 'code_scan', status: 'done', stage: null, progress: 100, error: null,
      result_ref: found.scan.scan_id, created_at: at, started_at: at, finished_at: at });
  }),
];
