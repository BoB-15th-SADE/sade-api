// Source Code (/code) in mock mode: one GitHub connection, two finished scans and their details. The first was read
// with a configuration repository, the second with one that could not be read.
// Test/development transport only; production builds do not include MSW.
import { http, HttpResponse } from 'msw/http';
import type { Connections, Repositories, Scan, ScanDetail, Scans } from '../api/management';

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

export const codeSourceHandlers = [
  http.get(BASE, () => HttpResponse.json<Connections>({ items: [SOURCE], next_cursor: null })),
  http.get(`${BASE}/scans`, () => HttpResponse.json<Scans>({ items: scans.map(s => s.scan) })),
  http.get(`${BASE}/inventories`, () => HttpResponse.json({ items: [], routes: [] })),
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
