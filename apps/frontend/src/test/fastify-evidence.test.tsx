import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { expect, it } from 'vitest';
import type { ApiDetail, FlowUnresolved } from '../api/types';
import { buildView } from '../flow/view';
import { drawnLines } from '../flow/lines';
import { API_DETAILS, toListItem } from '../mocks/data';
import { FLOW_GRAPH, ORDER } from '../mocks/flow';
import { pressTab, recordRequests, renderApp } from './render';
import { server } from './setup';
import '../pages/flows/FlowsPage';

const RUN = 'run-20261106-0900';
const api = API_DETAILS.find(item => item.path_template === '/api/orders')!;
const evidence = { method: 'POST', path: '/api/orders', operation: 'write', tables: ['orders'], file: 'src/orders.ts', line: 24,
  reason: 'database_destination_unresolved', count: 2 };
const unresolved: FlowUnresolved = { from: ORDER, kind: 'database', count: 5, evidence: [evidence,
  { method: null, path: null, operation: null, tables: [], file: null, reason: 'no_related_api', count: 1 },
  { operation: 'write', tables: ['orders'], file: 'src/pool.ts', line: 24, reason: 'unknown_pool', count: 1,
    entry_origin: { kind: 'startup', source: { file: 'src/server.ts', line: 11 } } },
  { operation: 'read', tables: ['orders'], file: 'src/pool.ts', line: 48, reason: 'unknown_pool', count: 1,
    entry_origin: { kind: 'scheduled', source: { file: 'src/scheduler.ts', line: 17 } }, conditional_call: true },
] };

it('uses the new scope query and final scope even when the legacy values disagree', async () => {
  const requests = recordRequests();
  const result = { ...toListItem(api), external: 'none', access_scope: 'partner' };
  server.use(http.get('/api/v1/apis', () => HttpResponse.json({ items: [result], next_cursor: null, total: 1 }, { headers: { 'SADE-Run-Id': RUN } })));
  renderApp('/inventory?run_id=' + RUN + '&access_scope=partner');
  const row = (await screen.findByRole('link', { name: /api.*orders/ })).closest('tr')!;
  expect(within(row).getByText('Partner')).toBeVisible();
  expect(within(row).queryByText('Internal')).toBeNull();
  expect(requests().some(url => url.pathname === '/api/v1/apis' && url.searchParams.get('access_scope') === 'partner')).toBe(true);
});

it('shows internal-only observations, the auth declaration and its checks, and separate conditional responses', async () => {
  const result: ApiDetail = { ...api, external: 'public', access_scope: 'internal', external_access_unconfirmed: true,
    access_scope_evidence: [
      { scope: 'internal', state: 'confirmed', selected: true, source: 'log', disposition: 'forward', reason: 'api_reached', environment: 'test' },
      { scope: 'public', state: 'unresolved', source: 'code', disposition: 'overridden', reason: 'overridden_by_gateway_rule', environment: 'test' },
      { scope: 'unknown', state: 'unresolved', source: 'code', disposition: 'blocked', reason: 'gateway return 403',
        environment: 'test', location: { file: 'config/gateway_return.conf', line: 7 } },
      { scope: 'unknown', state: 'candidate', source: 'code', disposition: 'forward', reason: 'virtual host unresolved', environment: 'test' },
      { scope: 'unknown', state: 'candidate', source: 'code', disposition: 'forward', reason: 'custom_scope_note', environment: 'test' },
    ],
    auth_evidence: {
      mode: 'optional', conditions: ['authorization_header', 'request_cookie', 'credential_branch_skipped', 'session cookie supplied'],
      declarations: [{ name: 'session', values: ['optional'], source: { file: 'src/routes.ts', line: 12 } }],
      checks: [{ kind: 'credential_check', file: 'src/session.ts', line: 31 }],
    },
    response_evidence: [{ basis: 'conditional', source: { file: 'src/routes.ts', line: 18 }, responses: [{ status_code: '206', headers: [], body: { state: 'none' } }], conditions: ['export requested'] }],
  };
  server.use(http.get('/api/v1/apis/:ref', () => HttpResponse.json(result, { headers: { 'SADE-Run-Id': RUN } })));
  renderApp('/apis/' + api.api_ref + '?run_id=' + RUN);
  expect(await screen.findByText('Only internal access was observed. External access is unconfirmed.')).toBeVisible();
  expect(within(screen.getByLabelText('Key Facts')).queryByText('Public')).toBeNull();
  fireEvent.click(screen.getByText('Access scope evidence'));
  expect(screen.getByText(/Reached the API/)).toBeVisible();
  expect(screen.getByText(/Overridden by another gateway rule/)).toBeVisible();
  expect(screen.getByText('Optional authentication')).toBeVisible();
  expect(screen.getByText('src/session.ts:31')).toBeVisible();
  expect(screen.getByText('Gateway configured to return HTTP 403')).toBeVisible();
  expect(screen.getByText('Virtual host unresolved')).toBeVisible();
  expect(screen.getByText('custom_scope_note')).toBeVisible();
  expect(screen.getByText(/config\/gateway_return\.conf:7/)).toBeVisible();
  expect(screen.getByText(/Authorization header read, Request cookie read, Code skips a credential handling branch, session cookie supplied/)).toBeVisible();
  expect(screen.queryByText(/credential_branch_skipped/)).not.toBeInTheDocument();

  fireEvent.click(screen.getByRole('button', { name: '한국어' }));
  expect(screen.getByText('게이트웨이 설정에서 HTTP 403 응답을 반환함')).toBeVisible();
  expect(screen.getByText('가상 호스트 미확정')).toBeVisible();
  expect(screen.getByText(/Authorization 헤더 읽기, 요청 쿠키 읽기, 코드에서 인증 정보 처리 분기를 건너뜀, session cookie supplied/)).toBeVisible();
  expect(screen.getByText(/config\/gateway_return\.conf:7/)).toBeVisible();

  fireEvent.click(screen.getByRole('button', { name: 'EN' }));
  pressTab(screen.getByRole('tab', { name: /^Fields/ }));
  expect(await screen.findByText('Conditional response')).toBeVisible();
  expect(screen.getByText('export requested')).toBeVisible();
  expect(screen.queryByRole('table', { name: 'Response 206' })).toBeNull();
});

it('draws one dashed evidence node per source, opens evidence from a line, and keeps the related Inventory run pinned', async () => {
  const oldGraph = buildView(FLOW_GRAPH);
  expect(oldGraph.nodes.some(node => node.unresolvedDatabase)).toBe(false);
  const graph = { ...FLOW_GRAPH, truncated: false, unresolved: [
    ...FLOW_GRAPH.unresolved.filter(row => row.from !== ORDER || row.kind !== 'database'), unresolved,
    { ...unresolved, count: 1, evidence: [{ ...evidence, count: 1 }] },
  ] };
  const view = buildView(graph);
  const db = view.nodes.filter(node => node.unresolvedDatabase?.source === ORDER);
  expect(db).toHaveLength(1);
  expect(db[0]?.unresolvedDatabase?.count).toBe(6);
  const line = drawnLines(view).find(item => item.target === db[0]?.id)!;
  expect(line).toMatchObject({ observed: false, unresolvedDatabase: true, count: 0 });
  server.use(http.get('/api/v1/flow', () => HttpResponse.json(graph, { headers: { 'SADE-Run-Id': RUN } })));
  renderApp('/flows?run_id=' + RUN);
  const node = await screen.findByText('Unresolved database');
  expect(node.closest('[data-node]')).toHaveClass('border-dashed');
  const edge = await waitFor(() => {
    const item = document.querySelector(`[data-testid="rf__edge-${line.id}"]`);
    expect(item).not.toBeNull();
    return item!;
  });
  expect(edge.querySelector<SVGPathElement>('path')?.style.strokeDasharray).toBe('4 4');
  fireEvent.click(edge);
  expect(await screen.findByText('6 unresolved code relationships')).toBeVisible();
  expect(screen.getByText('Database calls observed in logs: unknown')).toBeVisible();
  expect(screen.getAllByText('src/orders.ts:24')).toHaveLength(2);
  expect(screen.getAllByText('Database destination could not be determined')).toHaveLength(2);
  expect(screen.queryByText('database_destination_unresolved')).not.toBeInTheDocument();
  const entries = screen.getByRole('list', { name: 'Unresolved database evidence' });
  expect(within(entries).getByText('Related API unconfirmed')).toBeVisible();
  const startup = within(entries).getByText(/Server startup entry/).closest('li')!;
  expect(startup).toHaveTextContent('src/server.ts:11');
  expect(startup).not.toHaveTextContent('Conditional call candidate');
  expect(startup).not.toHaveTextContent('Related API unconfirmed');
  const scheduled = within(entries).getByText(/Scheduled task entry/).closest('li')!;
  expect(scheduled).toHaveTextContent('src/scheduler.ts:17');
  expect(scheduled).toHaveTextContent('Conditional call candidate');
  expect(scheduled).not.toHaveTextContent('Related API unconfirmed');
  const link = screen.getAllByRole('link', { name: 'POST /api/orders' })[0]!;
  expect(link).toHaveAttribute('href', expect.stringContaining('run_id=' + RUN));
  fireEvent.click(screen.getByRole('button', { name: '한국어' }));
  expect(screen.getAllByText('연결할 DB 대상을 확인할 수 없음')).toHaveLength(2);
  expect(screen.getAllByText('src/orders.ts:24')).toHaveLength(2);
});

it('shows binary response formats in the handler evidence even without body fields', async () => {
  const result: ApiDetail = { ...api, fields: [], response_evidence: [{
    basis: 'handler',
    source: { file: 'src/media.ts', line: 14 },
    responses: ['image/jpeg', 'image/png', 'image/jpeg'].map(media_type => ({
      status_code: '200',
      headers: [],
      body: { content: [{ media_type, schema: { type: 'string', format: 'binary' } }] },
    })),
    conditions: ['!(missing)'],
  }] };
  server.use(http.get('/api/v1/apis/:ref', () => HttpResponse.json(result, { headers: { 'SADE-Run-Id': RUN } })));
  renderApp('/apis/' + api.api_ref + '?run_id=' + RUN + '&tab=fields');
  const handler = (await screen.findByText('Response found in handler')).closest('li')!;
  expect(within(handler).getByText('200')).toBeVisible();
  expect(within(handler).getByText('image/jpeg, image/png')).toBeVisible();
  expect(within(handler).getByText('!(missing)')).toBeVisible();
});

it('labels the FastAPI credential conditions', async () => {
  const result: ApiDetail = { ...api, auth_evidence: {
    mode: 'required', conditions: ['credential_presence_only', 'token_verification'],
    declarations: [{ name: 'OAuth2PasswordBearer', values: ['oauth2_scheme'], source: { file: 'app/deps.py', line: 5 } }],
    checks: [{ kind: 'credential_read', file: 'app/routers/orders.py', line: 16 }] } };
  server.use(http.get('/api/v1/apis/:ref', () => HttpResponse.json(result, { headers: { 'SADE-Run-Id': RUN } })));
  renderApp('/apis/' + api.api_ref + '?run_id=' + RUN);
  expect(await screen.findByText(/Only the presence of a credential is enforced; its validity is unverified, The token is verified in code/)).toBeVisible();
  fireEvent.click(screen.getByRole('button', { name: '한국어' }));
  expect(screen.getByText(/자격증명 존재만 강제, 유효성 검증 미확인, 코드에서 토큰 검증/)).toBeVisible();
  fireEvent.click(screen.getByRole('button', { name: 'EN' }));
});
