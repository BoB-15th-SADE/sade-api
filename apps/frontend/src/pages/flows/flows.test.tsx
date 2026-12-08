import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { UNKNOWN_CALLERS_ID } from '../../flow/callers';
import { MemoryRouter } from 'react-router';
import { describe, expect, it, onTestFinished, vi } from 'vitest';
import { http, HttpResponse } from 'msw/http';
import { countShown, EXTERNAL_COLOR, lineWidth } from '../../flow/appearance';
import { drawnLines } from '../../flow/lines';
import { buildView } from '../../flow/view';
import { chooseFlowDataset, mockState } from '../../mocks/handlers';
import { CACHE_DB, CATALOG, CLIENTS, FLOW_DATASETS, FLOW_GRAPH, GATEWAY, ORDER, ORDERS_DB, PAYMENT, PG, SMTP, TRACES, USER } from '../../mocks/flow';
import { traceKey } from '../../flow/trace';
import { API_DETAILS, toListItem } from '../../mocks/data';
import { choose, hintOf, pressTab, Providers, recordRequests, renderApp as renderBaseApp, testQueryClient } from '../../test/render';
import { apiGet } from '../../api/client';
import { server } from '../../test/setup';
import type { ApiDetail, ApiImpact, DataFlowType, StatusResponse } from '../../api/types';
import { apisOf, buildGraph } from './api-flow';
import { EdgePanel } from './panel';
import { applyFlowChange, readFlowParams, toggleLayer } from './params';
// Compile the lazy route and layout dependency before timing UI behavior.
import './FlowsPage';
import 'elkjs/lib/elk.bundled.js';

const flowCalls = (urls: URL[], path: string) => urls.filter(u => u.pathname === `/api/v1${path}`);
// These existing assertions describe the original expanded graph.
const renderApp = (path: string, options?: Parameters<typeof renderBaseApp>[1]) =>
  renderBaseApp(`${path}${path.includes('?') ? '&' : '?'}externals=expanded`, options);
const nodeEl = (id: string) => document.querySelector<HTMLElement>(`[data-node="${id}"]`)!;
const drawn = () => [...document.querySelectorAll<HTMLElement>('[data-node]')].map(e => e.dataset.node);
const dimmed = (el: HTMLElement) => el.className.includes('opacity-25');
const lineEls = () => [...document.querySelectorAll<SVGGElement>('.react-flow__edge')];
const nodeDimmed = (id: string) => dimmed(nodeEl(id));
const panel = () => within(screen.getByRole('complementary', { name: 'Details' }));
// The whole map lists the data types on its left once they have loaded; picking the open one again turns it off.
const dataRail = () => within(screen.getByRole('navigation', { name: 'Sensitive data' }));
const chooseData = async (option: string | RegExp) => {
  const button = await waitFor(() => dataRail().getByRole('button', { name: option }));
  fireEvent.click(button);
};
const summaryBar = async () => within(await screen.findByRole('list', { name: 'Summary' }));
async function openApi(path: string) {
  pressTab(await screen.findByRole('tab', { name: 'API' }));
  fireEvent.change(await screen.findByRole('textbox', { name: /Search method or path|메서드 또는 경로 검색/ }), { target: { value: path } });
}
// A verdict cell: the value line, then the reason lines.
const marks = (el: HTMLElement) => ({
  sensitive: !!within(el).queryByLabelText('Sensitive'),
  exposed: !!within(el).queryByLabelText('Public'),
});

describe('Flows page', () => {
  it('warns when equal service names in different repositories leave logs unassigned', async () => {
    server.use(http.get('/api/v1/flow', () => HttpResponse.json({ ...FLOW_GRAPH,
      service_name_collisions: [{ name: 'api', log_matching: 'unassigned_without_explicit_scope',
        scopes: [{ service: 'api--team-a-123', repository: 'team/a', scan_root: null },
          { service: 'api--team-b-456', repository: 'team/b', scan_root: null }] }] })));
    renderApp('/flows');
    expect(await screen.findByText(/Service name collision \(api\)/)).toHaveTextContent('Shadow/Zombie results may be incomplete');
  });

  it('draws every node once with its marks and no view or server nodes', async () => {
    renderApp('/flows');
    await screen.findByText('api-gateway');
    await waitFor(() => expect(drawn()).toHaveLength(12));
    expect(drawn().some(id => id?.startsWith('host:'))).toBe(false);
    expect(screen.queryByRole('group', { name: 'View' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Server' })).toBeNull();
    // Existing flow fixtures have stored Public marks for both nodes.
    expect(marks(nodeEl(GATEWAY))).toEqual({ sensitive: false, exposed: true });
    expect(marks(nodeEl(USER))).toEqual({ sensitive: false, exposed: true });
    expect(marks(nodeEl(PAYMENT))).toEqual({ sensitive: false, exposed: false });
    // No server boxes in the service view.
    expect(document.querySelector('[data-box]')).toBeNull();
  });

  it('switches between Service map and Flows by API and back without breaking the page', async () => {
    renderApp('/flows');
    await screen.findByText('api-gateway');
    fireEvent.click(screen.getByRole('tab', { name: 'Flows by API' }));
    await waitFor(() => expect(screen.getByRole('tab', { name: 'Flows by API' })).toHaveAttribute('aria-selected', 'true'));
    fireEvent.click(screen.getByRole('tab', { name: 'Service map' }));
    await waitFor(() => expect(screen.getByRole('tab', { name: 'Service map' })).toHaveAttribute('aria-selected', 'true'));
    expect(await screen.findByText('api-gateway')).toBeInTheDocument();
  }, 20_000);

  it('keeps node labels and legends without old mark subtitles', async () => {
    renderApp('/flows');
    await waitFor(() => expect(drawn()).toHaveLength(12));
    // Names are 13px, never under 11px on screen; no old marks, subtitles or yes/no values.
    expect(within(nodeEl(PAYMENT)).getByText('payment-service').style.fontSize).toBe('13px');
    const graphArea = within(document.querySelector<HTMLElement>('.react-flow')!);
    for (const text of ['Gateway Bypass', 'Exposed', /APIs$/, /^\?\d/, /^(Yes|No)$/]) expect(graphArea.queryByText(text)).toBeNull();
    expect([...document.querySelectorAll<HTMLElement>('[data-legend-line]')].map(e => e.dataset.legendLine)).toEqual(['external', 'width', 'selection']);
  });

  it('draws one right-angled line per pair, arrows both ways for a loop, counts only on hover', async () => {
    renderApp('/flows');
    const expected = drawnLines(buildView(FLOW_GRAPH));
    await waitFor(() => expect(lineEls()).toHaveLength(expected.length));
    const paths = [...document.querySelectorAll('.react-flow__edge-path')];
    for (const p of paths) expect(p.getAttribute('d')).toMatch(/^M[\d.-]+,[\d.-]+( L[\d.-]+,[\d.-]+)+$/);
    // order <-> payment is one line with an arrow at each end.
    const loop = expected.find(l => l.both)!;
    const loopPath = document.querySelector(`[data-id="${loop.id}"] .react-flow__edge-path`)!;
    expect(loopPath.getAttribute('marker-start')).toBeTruthy();
    expect(loopPath.getAttribute('marker-end')).toBeTruthy();
    // No count until the mouse is on a line, a data type's flow included.
    expect(document.querySelector('[data-count]')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Sensitive data' }));
    await chooseData(/^Card number/);
    fireEvent.click(await screen.findByRole('tab', { name: 'Service flow' }));
    await waitFor(() => expect(document.querySelector(`[data-id="${loop.id}"]`)).toBeTruthy());
    expect(document.querySelector('[data-count]')).toBeNull();
    fireEvent.mouseEnter(document.querySelector(`[data-id="${loop.id}"]`)!);
    await waitFor(() => expect(document.querySelector('[data-count]')).toHaveTextContent('448'));
  });

  it('lights a node under the mouse with its own lines and neighbours, and fades the rest', async () => {
    renderApp('/flows');
    await waitFor(() => expect(lineEls().length).toBeGreaterThan(0));
    const card = document.querySelector<HTMLElement>(`.react-flow__node[data-id="${PAYMENT}"]`)!;
    fireEvent.mouseEnter(card);
    await waitFor(() => expect(nodeDimmed(CLIENTS)).toBe(true));
    for (const id of [PAYMENT, GATEWAY, ORDER, PG]) expect(nodeDimmed(id)).toBe(false);
    expect(nodeDimmed(CATALOG)).toBe(true);
    // Lines touching payment-service stay strong; the others fade.
    const opacity = (id: string) => (document.querySelector<SVGPathElement>(`[data-id="${id}"] .react-flow__edge-path`)!.style.opacity);
    const lines = drawnLines(buildView(FLOW_GRAPH));
    for (const l of lines) expect(opacity(l.id)).toBe(l.source === PAYMENT || l.target === PAYMENT ? '0.9' : '0.12');
    fireEvent.mouseLeave(card);
    await waitFor(() => expect(nodeDimmed(CLIENTS)).toBe(false));
  });

  it('keeps a chosen node and its neighbours lit while its panel is open', async () => {
    renderApp('/flows');
    await waitFor(() => expect(lineEls().length).toBeGreaterThan(0));
    const card = document.querySelector<HTMLElement>(`.react-flow__node[data-id="${PAYMENT}"]`)!;
    fireEvent.mouseEnter(card);
    fireEvent.click(card);
    fireEvent.mouseLeave(card);
    await waitFor(() => expect(panel().getByRole('heading', { level: 3 })).toHaveTextContent('payment-service'));
    // The mouse has left, and the chosen node still lights its neighbourhood.
    expect(nodeDimmed(CLIENTS)).toBe(true);
    for (const id of [PAYMENT, GATEWAY, ORDER, PG]) expect(nodeDimmed(id)).toBe(false);
    // Another node under the mouse takes over while the mouse stays.
    const catalog = document.querySelector<HTMLElement>(`.react-flow__node[data-id="${CATALOG}"]`)!;
    fireEvent.mouseEnter(catalog);
    await waitFor(() => expect(nodeDimmed(PAYMENT)).toBe(true));
    fireEvent.mouseLeave(catalog);
    await waitFor(() => expect(nodeDimmed(PAYMENT)).toBe(false));
    // Closing the panel clears it.
    fireEvent.click(panel().getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(nodeDimmed(CLIENTS)).toBe(false));
  });

  it('outlines the services on the same server when a service is chosen', async () => {
    renderApp('/flows');
    await waitFor(() => expect(nodeEl(ORDER)).toBeTruthy());
    expect(screen.queryByText('Same Server')).toBeNull();
    fireEvent.click(nodeEl(ORDER));
    await waitFor(() => expect(nodeEl(CATALOG).className).toContain('outline-dashed'));
    // payment-service runs on app-01 and app-02, so it shares app-01.
    expect(nodeEl(PAYMENT).className).toContain('outline-dashed');
    expect(nodeEl(USER).className).not.toContain('outline-dashed');
    expect(screen.getAllByText('Same Server').length).toBeGreaterThan(0);
  });

  it('opens the graph when the address has keys or values it does not know', async () => {
    renderApp('/flows?view=server&server=host:app-01&dir=sideways&depth=9&layers=bogus&attack=yes&zoom=3');
    await waitFor(() => expect(drawn()).toHaveLength(12));
    expect(screen.queryByRole('alert')).toBeNull();
    expect(nodeDimmed(CLIENTS)).toBe(false);
  });

  it('opens a data type as its API flow: Clients, the APIs, and where code takes it, with a short detail', async () => {
    renderApp('/flows?data=card_number');
    const flow = await screen.findByRole('tab', { name: 'API flow', selected: true });
    expect(flow).toBeInTheDocument();
    const canvas = (await waitFor(() => document.querySelector<HTMLElement>('[data-api-flow]')!))!;
    await waitFor(() => expect(within(canvas).getByText('/api/orders')).toBeInTheDocument());
    for (const text of ['Clients', '/payments', 'payments', 'pay.example-pg.com:443']) expect(within(canvas).getByText(text)).toBeInTheDocument();
    fireEvent.click(within(canvas).getByText('/api/orders'));
    const detail = within(await screen.findByRole('complementary', { name: 'Details' }));
    expect(detail.getByText('Request body')).toBeInTheDocument();
    expect(detail.getByRole('button', { name: /Ask/ })).toBeInTheDocument();
    expect(detail.getByRole('link', { name: 'Open API details' })).toHaveAttribute('href', expect.stringContaining('/apis/ref-orders'));
    fireEvent.click(detail.getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(screen.queryByRole('complementary', { name: 'Details' })).toBeNull());
  });

  it('groups the APIs that only take or return a value by the start of their path, and lists a group beside the map', async () => {
    const row = (kind: 'collect' | 'respond' | 'store', path: string, extra: object = {}) => ({ kind, evidence: ['code'], service: 'api', method: kind === 'respond' ? 'GET' : 'POST', path,
      api_ref: `ref${path}`, field: 'email', part: 'body', direction: kind === 'respond' ? 'response' as const : 'request' as const, target: null, tables: [], outside: [],
      file: null, line: null, node_ids: [ORDER], edge_ids: [], ...extra });
    const rows = [
      row('collect', '/api/orders'), row('store', '/api/orders', { target: 'order' }),
      row('respond', '/api/admin/users'), row('respond', '/api/admin/users/{id}'), row('respond', '/api/admin/notices'),
      row('respond', '/api/me'),
    ];
    server.use(http.get('/api/v1/flow/data-flows', () => HttpResponse.json({ flow_available: true, types: [{ label: 'email', category: 'personal', rows }] })));
    renderApp('/flows?data=email');
    const canvas = await waitFor(() => {
      const el = document.querySelector<HTMLElement>('[data-api-flow]');
      expect(el).not.toBeNull();
      return el!;
    }, { timeout: 15_000 });
    await waitFor(() => expect(within(canvas).getByText('/api/admin')).toBeInTheDocument());
    // /api/orders stores the value, and /api/me is alone in its area: both are drawn as themselves.
    for (const text of ['/api/orders', '/api/me', 'order']) expect(within(canvas).getByText(text)).toBeInTheDocument();
    expect(within(canvas).queryByText('/api/admin/users')).toBeNull();
    fireEvent.click(within(canvas).getByText('/api/admin'));
    const detail = within(await screen.findByRole('complementary', { name: 'Details' }));
    for (const path of ['/api/admin/users', '/api/admin/users/{id}', '/api/admin/notices']) expect(detail.getByRole('link', { name: path })).toBeInTheDocument();
    expect(detail.getAllByText('Response body')).toHaveLength(3);
  });

  it('keeps APIs of different services apart, counts only APIs that carry the value, and marks a guessed store', async () => {
    const base = { evidence: ['code'], api_ref: null, field: 'phone', part: 'body', target: null, tables: [], outside: [], file: null, line: null,
      node_ids: [ORDER], edge_ids: [] };
    const rows = [
      { ...base, kind: 'respond', service: 'user-service', method: 'GET', path: '/api/users/{id}', direction: 'response' },
      { ...base, kind: 'respond', service: 'admin-service', method: 'GET', path: '/api/users/{userId}', direction: 'response' },
      { ...base, kind: 'collect', service: 'user-service', method: 'POST', path: '/api/users', direction: 'request' },
      { ...base, kind: 'store', service: 'user-service', method: 'POST', path: '/api/users', direction: null, target: 'users' },
      { ...base, kind: 'store', service: 'user-service', method: 'POST', path: '/api/users', direction: null, evidence: [], line: 70 },
      // An API that only passes the value on in a call carries no field of its own: not counted.
      { ...base, kind: 'transfer', service: 'order-service', method: 'POST', path: '/api/orders', field: null, direction: 'request', target: 'user-service POST /api/users' },
    ];
    server.use(http.get('/api/v1/flow/data-flows', () => HttpResponse.json({ flow_available: true, types: [{ label: 'phone', category: 'personal', rows }] })));
    renderApp('/flows?data=phone');
    await waitFor(() => expect(dataRail().getByRole('button', { name: /^Phone number/ })).toHaveTextContent(/3$/));
    fireEvent.click(await screen.findByRole('tab', { name: 'Table' }));
    const table = within(await screen.findByRole('table'));
    expect(table.getAllByText('/api/users/{id}')).toHaveLength(1);
    expect(table.getAllByText('/api/users/{userId}')).toHaveLength(1);
    const post = table.getByText('/api/users').closest('tr')!;
    for (const text of ['users', 'Unknown table', 'Guessed']) expect(post).toHaveTextContent(text);
  });

  it('marks a place only a part of the value reaches, and leaves a place the whole value reaches as it is', async () => {
    const base = { evidence: ['code'], service: 'user-service', method: 'POST', path: '/api/users', api_ref: null, field: 'email', part: 'body',
      tables: [], outside: [], file: null, node_ids: [ORDER], edge_ids: [] };
    const rows = [
      { ...base, kind: 'collect', direction: 'request', target: null, line: null },
      { ...base, kind: 'log', direction: null, target: 'log.info', file: 'UserService.java', line: 9, fragment: true },
      { ...base, kind: 'store', direction: null, target: 'users', line: 52, fragment: false },
    ];
    server.use(http.get('/api/v1/flow/data-flows', () => HttpResponse.json({ flow_available: true, types: [{ label: 'email', category: 'personal', rows }] })));
    renderApp('/flows?data=email');
    fireEvent.click(await screen.findByRole('tab', { name: 'Table' }));
    const row = within((await within(await screen.findByRole('table')).findByText('/api/users')).closest('tr')!);
    // Each tag is the span around its name; a log is named by its code line.
    expect(row.getByText('UserService.java:9').parentElement).toHaveTextContent('Part of the value');
    expect(row.getByText('users').parentElement).not.toHaveTextContent('Part of the value');
  });

  it('names a traced place the same way the API details page does, and folds repeats of one place', async () => {
    const base = { evidence: ['code'], service: 'user-service', method: 'POST', path: '/api/users', api_ref: null, field: 'email', part: 'body',
      tables: [{ name: 'users', operations: ['insert'], calls: ['insert'] }], outside: [], node_ids: [ORDER], edge_ids: [] };
    const sink = (extra: object) => ({ file: 'src/kv.ts', line: 1, ...extra });
    const rows = [
      { ...base, kind: 'collect', direction: 'request', target: null, file: null, line: null },
      { ...base, kind: 'store', direction: null, target: null, file: 'src/kv.ts', line: 79,
        sink: sink({ kind: 'database', line: 79, operation: 'write', repository: 'redis' }) },
      { ...base, kind: 'store', direction: null, target: null, file: 'src/kv.ts', line: 95,
        sink: sink({ kind: 'database', line: 95, operation: 'write', repository: 'redis' }) },
      { ...base, kind: 'store', direction: null, target: 'users', file: 'src/users.ts', line: 23,
        sink: sink({ kind: 'database', file: 'src/users.ts', line: 23, operation: 'write', repository: 'drizzle', table: 'users' }) },
      { ...base, kind: 'log', direction: null, target: 'this.log?.info', file: 'src/mail.ts', line: 68,
        sink: sink({ kind: 'log', file: 'src/mail.ts', line: 68, call: 'this.log?.info' }) },
    ];
    server.use(http.get('/api/v1/flow/data-flows', () => HttpResponse.json({ flow_available: true, types: [{ label: 'email', category: 'personal', rows }] })));
    renderApp('/flows?data=email', { lang: 'ko' });
    fireEvent.click(await screen.findByRole('tab', { name: 'Table' }));
    const row = within((await within(await screen.findByRole('table')).findByText('/api/users')).closest('tr')!);
    expect(row.getAllByText('Redis 저장')).toHaveLength(1);
    expect(row.getByText('DB users 테이블 저장').parentElement).not.toHaveTextContent('insert');
    expect(row.getByText('로그 (this.log.info)')).toBeInTheDocument();
    expect(row.queryByText('Unknown table')).toBeNull();
  });

  it('draws one node per place on the map, named as the Table view names it', async () => {
    const base = { evidence: ['code'], service: 'user-service', method: 'POST', path: '/api/users', api_ref: null, field: 'email', part: 'body',
      tables: [], outside: [], node_ids: [ORDER], edge_ids: [] };
    const sink = (extra: object) => ({ file: 'src/kv.ts', line: 1, ...extra });
    const rows = [
      { ...base, kind: 'collect', direction: 'request', target: null, file: null, line: null },
      // Redis has no table; two writes are one place.
      { ...base, kind: 'store', direction: null, target: null, file: 'src/kv.ts', line: 79,
        sink: sink({ kind: 'database', line: 79, operation: 'write', repository: 'redis' }) },
      { ...base, kind: 'store', direction: null, target: null, file: 'src/kv.ts', line: 95,
        sink: sink({ kind: 'database', line: 95, operation: 'write', repository: 'ioredis' }) },
      // A read and a write of one table are one place, with both operations.
      { ...base, kind: 'store', direction: null, target: 'user', file: 'src/users.ts', line: 23,
        sink: sink({ kind: 'database', file: 'src/users.ts', line: 23, operation: 'write', repository: 'drizzle', table: 'user' }) },
      { ...base, kind: 'store', direction: null, target: 'user', file: 'src/users.ts', line: 11,
        sink: sink({ kind: 'database', file: 'src/users.ts', line: 11, operation: 'select', repository: 'drizzle', table: 'user' }) },
      // A known engine is named.
      { ...base, kind: 'store', direction: null, target: 'user', file: 'src/audit.ts', line: 4,
        sink: sink({ kind: 'database', file: 'src/audit.ts', line: 4, operation: 'write', repository: 'pg', table: 'user' }) },
      // A guessed call: no table, no evidence.
      { ...base, kind: 'store', direction: null, target: null, evidence: [], file: 'src/doc.ts', line: 7,
        sink: sink({ kind: 'database', file: 'src/doc.ts', line: 7, operation: 'write', repository: 'mongoose', guessed: true }) },
      // Two lines of one logger call are one place.
      { ...base, kind: 'log', direction: null, target: 'this.log?.info', file: 'src/index.ts', line: 68,
        sink: sink({ kind: 'log', file: 'src/index.ts', line: 68, call: 'this.log?.info' }) },
      { ...base, kind: 'log', direction: null, target: 'this.log.info', file: 'src/index.ts', line: 72,
        sink: sink({ kind: 'log', file: 'src/index.ts', line: 72, call: 'this.log.info' }) },
      { ...base, kind: 'external', direction: 'request', target: 'nodemailer', file: 'src/mail.ts', line: 12,
        sink: sink({ kind: 'http', file: 'src/mail.ts', line: 12, method: 'SMTP', call: 'sendMail', library: 'nodemailer' }) },
      { ...base, kind: 'external', direction: 'request', target: 'api.example.test', file: 'src/hook.ts', line: 3,
        sink: sink({ kind: 'http', file: 'src/hook.ts', line: 3, method: 'post', target: 'api.example.test' }) },
    ];
    const type = { label: 'email', category: 'personal' as const, rows: rows as DataFlowType['rows'] };
    const graph = buildGraph(type, apisOf(type), false);
    const ends = graph.nodes.filter(n => ['table', 'external', 'log'].includes(n.data.kind))
      .map(n => [n.data.title, (n.data.notes ?? []).map(x => x.text).join(', '), n.data.sub ?? '', (n.data.places ?? []).join(' ')]);
    expect(ends).toEqual(expect.arrayContaining([
      ['Redis', 'Store', '', 'kv.ts:79 kv.ts:95'],
      ['DB table user', 'Lookup, Store', '', 'users.ts:23 users.ts:11'],
      ['PostgreSQL table user', 'Store', '', 'audit.ts:4'],
      ['MongoDB', 'Store, Guessed', '', 'doc.ts:7'],
      ['Log (this.log.info)', '', 'index.ts:68, index.ts:72', 'index.ts:68 index.ts:72'],
      ['Email sent (SMTP, nodemailer)', '', '', 'mail.ts:12'],
      ['api.example.test', '', 'POST', 'hook.ts:3'],
    ]));
    expect(ends).toHaveLength(7);
    // Each API reaches a place by one line, however many code lines lead there.
    expect(graph.edges.filter(e => e.source === 'user-service POST /api/users')).toHaveLength(7);

    server.use(http.get('/api/v1/flow/data-flows', () => HttpResponse.json({ flow_available: true, types: [type] })));
    renderApp('/flows?data=email', { lang: 'ko' });
    const canvas = await waitFor(() => {
      const el = document.querySelector<HTMLElement>('[data-api-flow]');
      expect(el).not.toBeNull();
      return el!;
    }, { timeout: 15_000 });
    const map = within(canvas);
    await waitFor(() => expect(map.getByText('Redis')).toBeInTheDocument());
    for (const text of ['DB user 테이블', 'PostgreSQL user 테이블', 'MongoDB', '로그 (this.log.info)', '메일 발송 (SMTP, nodemailer)', 'api.example.test'])
      expect(map.getByText(text)).toBeInTheDocument();
    expect(map.getByText('DB user 테이블').nextSibling).toHaveTextContent('조회, 저장');
    expect(map.getByText('MongoDB').nextSibling).toHaveTextContent('저장, 추정');
    expect(map.queryByText('Unknown table')).toBeNull();
    // The code lines stay on hover and in the place's detail.
    expect(map.getByText('로그 (this.log.info)')).toHaveAttribute('title', '로그 (this.log.info)\nindex.ts:68\nindex.ts:72');
    fireEvent.click(map.getByText('로그 (this.log.info)'));
    const detail = within(await screen.findByRole('complementary', { name: 'Details' }));
    for (const text of ['index.ts:68', 'index.ts:72']) expect(detail.getByText(text)).toBeInTheDocument();
    // The Table view names the same places.
    fireEvent.click(await screen.findByRole('tab', { name: /^(Table|테이블|표)$/ }));
    const row = within((await within(await screen.findByRole('table')).findByText('/api/users')).closest('tr')!);
    for (const text of ['Redis 저장', 'DB user 테이블 저장', 'DB user 테이블 조회', '로그 (this.log.info)', '메일 발송 (SMTP, nodemailer)'])
      expect(row.getByText(text)).toBeInTheDocument();
  }, 20_000);

  it('draws Clients into a called API only when a gateway route reaches it, and lists where a called API returns the value', async () => {
    const base = { evidence: ['code'], api_ref: null, field: 'email', part: 'body', target: null, tables: [], outside: [], file: null, line: null };
    const rows = [
      // Called by order-service, and reached through the gateway too.
      { ...base, kind: 'respond', service: 'user-service', method: 'GET', path: '/api/users/{userId}', direction: 'response',
        node_ids: [], edge_ids: ['svc:gateway->svc:user-service#route', 'svc:order-service->svc:user-service#http'] },
      // Called by order-service only.
      { ...base, kind: 'respond', service: 'mail-service', method: 'GET', path: '/internal/contacts/{id}', direction: 'response',
        node_ids: [], edge_ids: ['svc:order-service->svc:mail-service#http'] },
      { ...base, kind: 'transfer', service: 'order-service', method: 'POST', path: '/api/orders', field: null, direction: 'response',
        target: 'user-service GET /api/users/{}', node_ids: [], edge_ids: [] },
      { ...base, kind: 'transfer', service: 'order-service', method: 'POST', path: '/api/orders', field: null, direction: 'response',
        target: 'mail-service GET /internal/contacts/{}', node_ids: [], edge_ids: [] },
    ];
    const type = { label: 'email', category: 'personal' as const, rows: rows as DataFlowType['rows'] };
    // The lines the map draws (the test DOM lays out no edges).
    const graph = buildGraph(type, apisOf(type), false);
    const edges = graph.edges.map(e => e.id);
    expect(edges).toContain('clients>user-service GET /api/users/{}');
    // Each API box names its service: equal paths of two services stay apart.
    expect(graph.nodes.find(node => node.id === 'user-service GET /api/users/{}')?.data.service).toBe('user-service');
    expect(edges).not.toContain('clients>mail-service GET /internal/contacts/{}');
    server.use(http.get('/api/v1/flow/data-flows', () => HttpResponse.json({ flow_available: true, types: [type] })));
    renderApp('/flows?data=email');
    fireEvent.click(await screen.findByRole('tab', { name: 'Table' }));
    const table = within(await screen.findByRole('table'));
    expect(table.getByText('/api/users/{userId}').closest('tr')).toHaveTextContent('order-service POST /api/orders');
  });

  it('lists a data type as a table, one API a row, with only the places code takes the value', async () => {
    renderApp('/flows?data=card_number');
    fireEvent.click(await screen.findByRole('tab', { name: 'Table' }));
    const table = within(await screen.findByRole('table'));
    const payments = table.getByText('/payments').closest('tr')!;
    for (const text of ['cardNumber', 'Request body', 'payments', 'pay.example-pg.com:443']) expect(payments).toHaveTextContent(text);
    // /api/orders only uses the orders table; code is seen sending the value on to /payments, not storing it.
    const orders = table.getByText('/api/orders').closest('tr')!;
    expect(orders).toHaveTextContent('payment-service POST /payments');
    expect(orders).not.toHaveTextContent('insert');
  });

  it('pages the table twenty lines at a time', async () => {
    const many = Array.from({ length: 27 }, (_, i) => ({ kind: 'respond' as const, evidence: ['code'], service: 'order-service', method: 'GET', path: `/api/r${i}`,
      api_ref: null, field: `phone${i}`, part: 'body', direction: 'response' as const, target: null, tables: [], outside: [], file: null, line: null, node_ids: [ORDER], edge_ids: [] }));
    server.use(http.get('/api/v1/flow/data-flows', () => HttpResponse.json({ flow_available: true, types: [{ label: 'phone', category: 'personal', rows: many }] })));
    renderApp('/flows?data=phone');
    fireEvent.click(await screen.findByRole('tab', { name: 'Table' }));
    const table = within(await screen.findByRole('table'));
    expect(table.getAllByRole('row')).toHaveLength(21);
    expect(screen.getByText('1-20 / 27')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
    expect(table.getAllByRole('row')).toHaveLength(8);
  });

  it('says so when the data type in the address is not in the run', async () => {
    renderApp('/flows?data=passport');
    expect(await screen.findByText('This data type does not appear in this run.')).toBeInTheDocument();
  });

  it.each(['code-only', 'logs-only', 'no-servers', 'large', 'scenario'] as const)('draws %s data by the same rules', async name => {
    chooseFlowDataset(name);
    const { nodes } = mockState.flow;
    renderApp('/flows?sensitive=1');
    // Every data node, plus the Unknown callers box when a calling service has no caller. Services with no line
    // are one box in the screen corner.
    const { edges } = mockState.flow;
    const reached = new Set(edges.map(e => e.target));
    const linked = new Set(edges.flatMap(e => [e.source, e.target]));
    const lonely = new Set(nodes.filter(n => n.type === 'service' && !linked.has(n.id)).map(n => n.id));
    const entry = nodes.some(n => n.type === 'service' && !reached.has(n.id) && edges.some(e => e.source === n.id));
    await waitFor(() => expect(drawn()).toHaveLength(nodes.length - lonely.size + Number(lonely.size > 0) + Number(entry)));
    expect(drawn().includes(UNKNOWN_CALLERS_ID)).toBe(entry);
    for (const n of nodes.filter(x => !lonely.has(x.id))) expect(marks(nodeEl(n.id))).toEqual({ sensitive: n.type === 'service' && n.sensitive, exposed: n.exposed });
    // Laying out runs on this thread in tests; the larger datasets take a few seconds.
  }, 20_000);

  it('shows Public from exposed in the scenario, where no Clients line reaches order or payment', async () => {
    chooseFlowDataset('scenario');
    const { edges } = mockState.flow;
    const [order, payment] = ['svc:order-service', 'svc:payment-service'];
    expect(edges.some(e => e.source === CLIENTS && (e.target === order || e.target === payment))).toBe(false);
    renderApp('/flows');
    await waitFor(() => expect(drawn()).toContain(order));
    for (const id of [order, payment]) expect(marks(nodeEl(id)).exposed).toBe(true);
    fireEvent.click(nodeEl(order));
    const side = await waitFor(() => panel());
    expect(side.getByText('Public')).toBeInTheDocument();
    expect(document.querySelector('[data-node-sources]')!).toHaveTextContent('Code, Log');
  }, 20_000);

  it('keeps a direct Clients edge from adding a Public service badge', async () => {
    expect(FLOW_GRAPH.edges.some(edge => edge.source === CLIENTS && edge.target === USER)).toBe(true);
    mockState.flow = { ...FLOW_GRAPH, nodes: FLOW_GRAPH.nodes.map(node => node.id === USER ? { ...node, exposed: false } : node) };
    renderApp('/flows');
    await waitFor(() => expect(drawn()).toContain(USER));
    expect(marks(nodeEl(USER)).exposed).toBe(false);
    fireEvent.click(nodeEl(USER));
    expect(panel().queryByText('Public', { exact: true })).toBeNull();
  });

  it('sends the chosen layers as the layers query', async () => {
    const requests = recordRequests();
    renderApp('/flows');
    await screen.findByText('api-gateway');
    expect(flowCalls(requests(), '/flow')[0]!.searchParams.has('layers')).toBe(false);
    fireEvent.click(screen.getByRole('button', { name: 'Log' }));
    await waitFor(() => expect(flowCalls(requests(), '/flow').at(-1)!.searchParams.get('layers')).toBe('code,spec'));
    fireEvent.click(screen.getByRole('button', { name: 'Code' }));
    await waitFor(() => expect(flowCalls(requests(), '/flow').at(-1)!.searchParams.get('layers')).toBe('spec'));
    // The last layer on cannot be turned off.
    expect(screen.getByRole('button', { name: 'Spec' })).toBeDisabled();
  });

  it('shows the truncated band', async () => {
    mockState.flowTruncated = true;
    renderApp('/flows');
    expect(await hintOf(await screen.findByText('Graph truncated'))).toContain('There are too many nodes or connections, so only part of the graph is shown.');
  });
});

describe('Flows explore', () => {
  it('sends direction and depth, and changes them from the toolbar', async () => {
    const requests = recordRequests();
    renderApp('/flows?focus=svc:user-service&dir=downstream&depth=1');
    pressTab(await screen.findByRole('tab', { name: 'Requests' }));
    await screen.findByText('Requests through user-service');
    const first = flowCalls(requests(), '/flow/explore')[0]!;
    expect(first.searchParams.get('focus')).toBe('svc:user-service');
    expect(first.searchParams.get('direction')).toBe('downstream');
    expect(first.searchParams.get('depth')).toBe('1');
    await choose('Depth', 'Depth 3');
    await waitFor(() => expect(flowCalls(requests(), '/flow/explore').at(-1)!.searchParams.get('depth')).toBe('3'));
    await choose('Direction', 'Upstream');
    await waitFor(() => expect(flowCalls(requests(), '/flow/explore').at(-1)!.searchParams.get('direction')).toBe('upstream'));
  });

  it('shows an error for a focus the graph does not have', async () => {
    renderApp('/flows?focus=svc:nope');
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('svc:nope is not in the graph for these layers');
    expect(screen.getByRole('button', { name: /Show All/ })).toBeInTheDocument();
  });

  it('lists requests, loads the next page, and lights the chosen path', async () => {
    const requests = recordRequests();
    renderApp(`/flows?focus=${ORDER}&depth=2`);
    pressTab(await screen.findByRole('tab', { name: 'Requests' }));
    await screen.findByText('Requests through order-service');
    const list = () => panel().getAllByRole('button').filter(b => b.textContent?.includes('→'));
    expect(list()).toHaveLength(3);
    fireEvent.click(screen.getByRole('button', { name: 'Load More' }));
    await waitFor(() => expect(list()).toHaveLength(4));
    expect(flowCalls(requests(), '/flow/explore').at(-1)!.searchParams.get('traces_cursor')).toBeTruthy();

    const loop = list().find(b => b.textContent?.includes('order-service → payment-service → order-service'))!;
    fireEvent.click(loop);
    await waitFor(() => expect(nodeDimmed(PAYMENT)).toBe(false));
    // payment -> PG is not on this path.
    expect(nodeDimmed(PG)).toBe(true);
    expect(nodeDimmed(CLIENTS)).toBe(false);
    // Pressing it again clears the highlight.
    expect(loop).toHaveAttribute('aria-pressed', 'true');
    fireEvent.click(loop);
    await waitFor(() => expect(nodeDimmed(PG)).toBe(false));
  });

  it('marks a path that leaves the graph, with the request taken from the address', async () => {
    // Clients -> api-gateway -> order-service -> store; one step down from order-service leaves out the first two.
    const key = traceKey(TRACES[1]!);
    renderApp(`/flows?focus=${ORDER}&dir=downstream&depth=1&trace=${key}`);
    expect(await screen.findByText(/Part of this request path is outside the graph: Public Clients, api-gateway/)).toBeInTheDocument();
    expect(panel().getByRole('button', { pressed: true })).toHaveTextContent('order-service → store');
  });

  it('lets a chosen request replace the data flow', async () => {
    renderApp(`/flows?focus=${ORDER}&data=card_number`);
    pressTab(await screen.findByRole('tab', { name: 'Requests' }));
    await screen.findByText('Requests through order-service');
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Sensitive data flow' })).toHaveTextContent('Card number'));
    fireEvent.click(panel().getAllByRole('button').find(b => b.textContent?.includes('→'))!);
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Sensitive data flow' })).toHaveTextContent('Sensitive data: off'));
  });

  it('prioritizes focus APIs and connections with a small unavailable-traces notice', async () => {
    mockState.traces = [];
    renderApp(`/flows?focus=${ORDER}`);
    expect(await screen.findByText('Request traces are unavailable in this response.')).toBeInTheDocument();
    expect(panel().getByRole('heading', { level: 3 })).toHaveTextContent('order-service');
    expect(panel().queryByRole('tab', { name: 'Requests' })).toBeNull();
    await openApi('/api/orders');
    expect(await screen.findByRole('button', { name: 'View relations for POST /api/orders' })).toBeInTheDocument();
    pressTab(panel().getByRole('tab', { name: 'Connections' }));
    expect(panel().getByRole('list', { name: 'Outgoing' })).toBeInTheDocument();
    fireEvent.click(within(panel().getByRole('list', { name: 'Outgoing' })).getByRole('button', { name: 'payment-service' }));
    expect(await screen.findByRole('button', { name: 'Back to Explore Summary' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Back to Explore Summary' }));
    expect(panel().getByRole('heading', { level: 3 })).toHaveTextContent('order-service');
  });
});

describe('Flows summary', () => {
  const shownCounts = () => Object.fromEntries([...document.querySelectorAll<HTMLElement>('[data-count-of]')]
    .map(e => [e.dataset.countOf, e.textContent === '—' ? null : Number(e.textContent!.replace(/,/g, ''))]));

  it.each(['sample', 'scenario'] as const)('shows only the whole-run counts that can light the map (%s)', async dataset => {
    chooseFlowDataset(dataset);
    renderApp('/flows?sensitive=1');
    const bar = await summaryBar();
    const status = await apiGet<StatusResponse>('/status');
    const all = { external: API_DETAILS.filter(a => a.access_scope === 'public' || a.access_scope === 'partner').length,
      partner: API_DETAILS.filter(a => a.access_scope === 'partner').length,
      sensitive: status.counts.sensitive_apis };
    const expected = Object.fromEntries(Object.entries(all).filter(([, n]) => n !== 0));
    await waitFor(() => expect(shownCounts()).toEqual(expected));
    const LABEL = { external: 'External Access APIs', partner: 'Partner Access APIs', sensitive: 'Sensitive APIs' } as const;
    expect(bar.queryByRole('button', { name: /^Gateway Bypass APIs/ })).toBeNull();
    expect(bar.getAllByRole('button').map(b => b.firstElementChild!.textContent)).toEqual(Object.keys(expected).map(k => LABEL[k as keyof typeof LABEL]));
    expect(bar.queryByRole('button', { name: /^APIs Discovered/ })).toBeNull();
    expect(bar.queryByRole('button', { name: /^APIs with Findings/ })).toBeNull();
    expect(screen.queryByText(/^Where requests from outside/)).toBeNull();
  }, 20_000);
  it('lights a row’s nodes and fades the rest; the same row, the canvas or a data flow clears it', async () => {
    renderApp('/flows?sensitive=1');
    await waitFor(() => expect(drawn()).toHaveLength(12));
    const bar = await summaryBar();
    const row = (name: string) => bar.getByRole('button', { name: new RegExp(`^${name}`) });
    const { nodes } = FLOW_GRAPH;
    const sensitive = new Set(API_DETAILS.filter(a => a.sensitive_labels.length).map(a => 'svc:' + a.service));
    await waitFor(() => expect(row('Sensitive APIs')).toBeEnabled());
    fireEvent.click(row('Sensitive APIs'));
    await waitFor(() => expect(nodeDimmed(CLIENTS)).toBe(true));
    for (const n of nodes) expect(nodeDimmed(n.id)).toBe(!sensitive.has(n.id));
    expect(row('Sensitive APIs')).toHaveAttribute('aria-pressed', 'true');
    fireEvent.click(row('Sensitive APIs'));
    await waitFor(() => expect(nodes.some(n => nodeDimmed(n.id))).toBe(false));

    // External Access APIs light their actual ingress too, without following other APIs of the service.
    const ends = new Set([CLIENTS, GATEWAY, ORDER, PAYMENT]);
    fireEvent.click(row('External Access APIs'));
    await waitFor(() => expect(nodeDimmed(CATALOG)).toBe(true));
    for (const n of nodes) expect(nodeDimmed(n.id)).toBe(!ends.has(n.id));
    fireEvent.click(document.querySelector('.react-flow__pane')!);
    await waitFor(() => expect(nodes.some(n => nodeDimmed(n.id))).toBe(false));

    // Choosing a data type replaces a picked row.
    fireEvent.click(row('Sensitive APIs'));
    await waitFor(() => expect(row('Sensitive APIs')).toHaveAttribute('aria-pressed', 'true'));
    await chooseData(/^Card number/);
    await screen.findByRole('tab', { name: 'Service flow' });
    expect(row('Sensitive APIs')).toHaveAttribute('aria-pressed', 'false');
    // Picking a row turns the data flow off again.
    fireEvent.click(row('External Access APIs'));
    await waitFor(() => expect(dataRail().queryByRole('button', { pressed: true })).toBeNull());
    expect(row('External Access APIs')).toHaveAttribute('aria-pressed', 'true');
  }, 20_000);

  it('stays above the graph; the side panel opens only for a picked node and closes with it', async () => {
    renderApp('/flows');
    await waitFor(() => expect(nodeEl(ORDER)).toBeTruthy());
    await summaryBar();
    expect(screen.queryByRole('complementary', { name: 'Details' })).toBeNull();
    fireEvent.click(nodeEl(ORDER));
    await waitFor(() => expect(panel().getByRole('heading', { level: 3 })).toHaveTextContent('order-service'));
    expect(screen.getByRole('list', { name: 'Summary' })).toBeInTheDocument();
    fireEvent.click(panel().getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(screen.queryByRole('complementary', { name: 'Details' })).toBeNull());
    expect(screen.getByRole('list', { name: 'Summary' })).toBeInTheDocument();
  });

  it('keeps one of a summary row and a picked node: picking either drops the other', async () => {
    renderApp('/flows?sensitive=1');
    await waitFor(() => expect(nodeEl(ORDER)).toBeTruthy());
    const row = (await summaryBar()).getByRole('button', { name: /^Sensitive APIs/ });
    await waitFor(() => expect(row).toBeEnabled());
    fireEvent.click(row);
    await waitFor(() => expect(row).toHaveAttribute('aria-pressed', 'true'));
    fireEvent.click(nodeEl(ORDER));
    await waitFor(() => expect(panel().getByRole('heading', { level: 3 })).toHaveTextContent('order-service'));
    expect(row).toHaveAttribute('aria-pressed', 'false');
    fireEvent.click(row);
    await waitFor(() => expect(screen.queryByRole('complementary', { name: 'Details' })).toBeNull());
    expect(row).toHaveAttribute('aria-pressed', 'true');
  });
});

describe('Flows details panel width', () => {
  const grid = () => document.querySelector<HTMLElement>('[style*="--panel-w"]')!;
  const openPanel = async () => {
    renderApp('/flows');
    await waitFor(() => expect(nodeEl(ORDER)).toBeTruthy());
    fireEvent.click(nodeEl(ORDER));
    return screen.findByRole('separator', { name: 'Resize details panel' });
  };

  it('drags wider and narrower from the handle, within its limits', async () => {
    const handle = await openPanel();
    expect(handle).toHaveAttribute('aria-valuenow', '400');
    expect(grid().style.getPropertyValue('--panel-w')).toBe('400px');
    fireEvent.pointerDown(handle, { clientX: 900, pointerId: 1 });
    fireEvent.pointerMove(handle, { clientX: 800, pointerId: 1 });
    expect(handle).toHaveAttribute('aria-valuenow', '500');
    expect(grid().style.getPropertyValue('--panel-w')).toBe('500px');
    fireEvent.pointerMove(handle, { clientX: 1500, pointerId: 1 });
    expect(handle).toHaveAttribute('aria-valuenow', '320');
    fireEvent.pointerUp(handle, { clientX: 1500, pointerId: 1 });
    // After the drag ends, moving the pointer changes nothing.
    fireEvent.pointerMove(handle, { clientX: 100, pointerId: 1 });
    expect(handle).toHaveAttribute('aria-valuenow', '320');
  });

  it('moves with the arrow keys and keeps the width for the next visit', async () => {
    // The test DOM has no localStorage; a map stands in for it.
    const kept = new Map<string, string>();
    vi.stubGlobal('localStorage', { getItem: (k: string) => kept.get(k) ?? null, setItem: (k: string, v: string) => void kept.set(k, v), clear: () => kept.clear() });
    onTestFinished(() => {
      vi.unstubAllGlobals();
    });
    const handle = await openPanel();
    fireEvent.keyDown(handle, { key: 'ArrowLeft' });
    fireEvent.keyDown(handle, { key: 'ArrowLeft' });
    expect(handle).toHaveAttribute('aria-valuenow', '448');
    fireEvent.keyDown(handle, { key: 'Home' });
    expect(handle).toHaveAttribute('aria-valuenow', '760');
    fireEvent.keyDown(handle, { key: 'ArrowLeft' });
    expect(handle).toHaveAttribute('aria-valuenow', '760');
    fireEvent.keyDown(handle, { key: 'End' });
    fireEvent.keyDown(handle, { key: 'ArrowRight' });
    expect(handle).toHaveAttribute('aria-valuenow', '320');
    fireEvent.keyDown(handle, { key: 'ArrowLeft' });
    cleanup();
    const again = await openPanel();
    expect(again).toHaveAttribute('aria-valuenow', '344');
  });
});

describe('Flows panels', () => {
  it('shows compact flow context by default and keeps API details in their perspective', async () => {
    renderApp('/flows');
    await waitFor(() => expect(nodeEl(ORDER)).toBeTruthy());
    fireEvent.click(nodeEl(ORDER));
    const side = panel();
    expect(side.getByRole('heading', { level: 3 })).toHaveTextContent('order-service');
    expect(side.getByText('Sensitive').className).toContain('rounded-sm');
    expect(side.getByText('Public')).toBeInTheDocument();
    const explore = side.getByRole('button', { name: /Explore nearby connections/ });
    const inventory = side.getByRole('link', { name: 'View in Inventory' });
    expect(inventory).toHaveAttribute('href', '/inventory?service=order-service&run_id=run-20261106-0900');
    expect(explore.parentElement).toBe(inventory.parentElement);
    expect(document.querySelector('[data-node-sources]')!).toHaveTextContent('Code, Spec, Log');
    expect(side.getByText('Unresolved', { selector: 'dt' }).nextElementSibling).toHaveTextContent('2');
    expect(side.queryByRole('list', { name: 'API' })).toBeNull();
    expect(side.queryByText('Server', { selector: 'dt' })).toBeNull();
    const inbound = within(side.getByRole('list', { name: 'Incoming' }));
    expect(inbound.getByRole('button', { name: 'payment-service' }).closest('li')).toHaveTextContent(/payment-service38 calls/);
    expect(inbound.queryByText('ADDRESS')).toBeNull();
    expect(inbound.queryByText('NAME')).toBeNull();
    const outbound = within(side.getByRole('list', { name: 'Outgoing' }));
    expect(outbound.getByRole('button', { name: 'store' }).closest('li')).toHaveTextContent(/store.*2,100 calls/);
    await openApi('/api/orders');
    const button = await side.findByRole('button', { name: 'View relations for POST /api/orders' });
    const row = button.closest('li')!;
    expect(row.querySelector('[data-watch]')).toBeNull();
    expect(row.textContent).not.toMatch(/Shadow|Auth|Required|Documented/);
    expect(await hintOf(button)).toContain('Relations show current graph evidence, not a recorded request trace.');
    fireEvent.click(within(row).getByRole('link'));
    expect(await screen.findByRole('heading', { level: 1 })).toHaveTextContent('/api/orders');
  });
  it('shows a database with the services, tables and guessed labels', async () => {
    renderApp('/flows');
    await waitFor(() => expect(nodeEl(ORDERS_DB)).toBeTruthy());
    fireEvent.click(nodeEl(ORDERS_DB));
    const side = await waitFor(() => panel());
    // The same frame: one button (no Inventory for a database), facts, tables, Inbound.
    expect(side.getByRole('button', { name: /Explore nearby connections/ })).toBeInTheDocument();
    expect(side.queryByRole('link', { name: 'View in Inventory' })).toBeNull();
    expect(side.getByText('System', { selector: 'dt' }).nextElementSibling).toHaveTextContent('postgresql');

    const inbound = within(side.getByRole('list', { name: 'Incoming' }));
    expect(inbound.getByRole('button', { name: 'order-service' })).toBeInTheDocument();
    expect(inbound.queryByText('Estimated')).toBeNull();
    pressTab(side.getByRole('tab', { name: 'Tables' }));
    expect(side.getByText('public.orders')).toBeInTheDocument();
    expect(side.getByText('Read and Write')).toBeInTheDocument();
  });

  it('shows unavailable full IP search without treating the graph preview as indexed addresses', async () => {
    const requests = recordRequests();
    renderApp('/flows');
    await waitFor(() => expect(nodeEl(CLIENTS)).toBeTruthy());
    fireEvent.click(nodeEl(CLIENTS));
    const side = await waitFor(() => panel());
    const ips = FLOW_GRAPH.nodes.find(n => n.id === CLIENTS)!.ips;
    expect(ips.length).toBeGreaterThan(0);
    pressTab(side.getByRole('tab', { name: 'Source IPs' }));
    await side.findByText('Address snapshot unavailable. Remap or reanalyse the source data; the graph preview is not a search fallback.');
    const search = within(side.getByRole('region', { name: 'Source IP search' }));
    expect(search.getByText('Snapshot IP total', { selector: 'dt' }).nextElementSibling).toHaveTextContent('—');
    expect(search.getByText('Search matches', { selector: 'dt' }).nextElementSibling).toHaveTextContent('—');
    expect(side.queryByRole('list', { name: 'Provided IPs' })).toBeNull();
    expect(search.queryByRole('list', { name: 'Indexed source IPs' })).toBeNull();
    for (const ip of ips) expect(search.queryByText(ip, { exact: true })).toBeNull();
    const ipRequests = flowCalls(requests(), '/flow/client-ips');
    expect(ipRequests).toHaveLength(1);
    expect(ipRequests[0]!.searchParams.get('node_id')).toBe(CLIENTS);
    expect(ipRequests[0]!.searchParams.get('run_id')).toBe('run-20261106-0900');
    // A service has no address list.
    fireEvent.click(nodeEl(ORDER));
    await waitFor(() => expect(panel().getByRole('heading', { level: 3 })).toHaveTextContent('order-service'));
    expect(panel().queryByRole('list', { name: 'Provided IPs' })).toBeNull();
    expect(panel().queryByRole('tab', { name: 'Source IPs' })).toBeNull();
    expect(panel().queryByRole('list', { name: 'Indexed source IPs' })).toBeNull();
  });

  const renderLine = (from: string, to: string, graph = FLOW_GRAPH) => {
    const view = buildView(graph);
    const edge = view.edges.find(e => e.source === from && e.target === to)!;
    render(
      <Providers client={testQueryClient()}>
        <MemoryRouter>
          <EdgePanel runId="run-20261106-0900" parts={edge.parts} title={`${from} → ${to}`} flow="outbound" labelOf={id => graph.nodes.find(n => n.id === id)?.label ?? id} onClose={() => {}} />
        </MemoryRouter>
      </Providers>,
    );
  };

  it('shows the APIs on a line with request and response labels', () => {
    renderLine(PAYMENT, PG);
    expect(screen.getByText('To Outside Target')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /\/payments/ })).toHaveAttribute('href', expect.stringMatching(/^\/apis\//));
    expect(screen.getByText(/^Request:/).parentElement).toHaveTextContent('CARD_NO');
    expect(screen.getByText(/^Response:/).parentElement).not.toHaveTextContent('CARD_NO');
    expect(screen.getByText(/^Response:/)).toHaveTextContent('pay.example-pg.com:443 → payment-service');
    expect(screen.getByText('Code: Resolved')).toBeInTheDocument();
    expect(screen.getByText('Log')).toBeInTheDocument();
    expect(screen.getByText('402 calls')).toBeInTheDocument();
  });

  it('falls back to service-level facts when the line has no APIs', () => {
    renderLine(PAYMENT, PG, FLOW_DATASETS['logs-only']().graph);
    expect(screen.queryByRole('list', { name: 'APIs on This Line' })).toBeNull();
    expect(document.querySelectorAll('[data-api-pair]')).toHaveLength(0);
    expect(screen.getByText('402 calls')).toBeInTheDocument();
    expect(screen.queryByText(/^(Yes|No)$/)).toBeNull();
  });

  it('shows external input estimates and empty response labels without claiming observed transfer', async () => {
    const graph = { ...FLOW_GRAPH, edges: FLOW_GRAPH.edges.map(e => e.target === PG ? { ...e, apis: e.apis.map(a => ({ ...a, estimated: true })) } : e) };
    renderLine(PAYMENT, PG, graph);
    expect(await hintOf(screen.getByText('Estimated inputs'))).toContain('Caller input estimate; external fields and receipt unverified.');
    expect(screen.getByText(/^Response:/).parentElement).toHaveTextContent('No classification labels provided.');
    expect(screen.getByText(/API unidentified/)).toHaveTextContent('pay.example-pg.com:443');
  });

  it('keeps database Read metadata and labels separate from an outbound-value claim', async () => {
    const graph = { ...FLOW_GRAPH, edges: FLOW_GRAPH.edges.map(e => e.target === ORDERS_DB ? { ...e, tables: [{ name: 'orders', schema: 'public', operation: 'read' as const, by_api: ['order-service:GET:/api/orders/{}'] }], labels: ['EMAIL'] } : e) };
    renderLine(ORDER, ORDERS_DB, graph);
    expect(screen.getByText('public.orders')).toBeInTheDocument();
    expect(screen.getByText('Read')).toBeInTheDocument();
    expect(screen.getByText('EMAIL')).toBeInTheDocument();
    expect(screen.getByText('Estimated')).toBeInTheDocument();
    expect(await hintOf(screen.getByText('Labels'))).toContain('Read = DB → service (response)');
    expect(screen.queryByRole('list', { name: 'APIs on This Line' })).toBeNull();
  });

  it('keeps missing database operation, labels and calls unknown', () => {
    const graph = { ...FLOW_GRAPH, edges: FLOW_GRAPH.edges.map(e => e.target === ORDERS_DB ? { ...e, code: null, observed: false, count: 0, tables: [], labels: [] } : e) };
    renderLine(ORDER, ORDERS_DB, graph);
    expect(screen.getByText('Table and operation information unavailable.')).toBeInTheDocument();
    expect(screen.getByText('No classification labels provided.')).toBeInTheDocument();
    expect(screen.getByText('Calls unknown')).toBeInTheDocument();
    expect(screen.queryByText(/^Service log aggregate:/)).toBeNull();
    expect(screen.queryByText('Read')).toBeNull();
  });

  it('shows Redis commands with their kind and call site in place of tables, never a key', () => {
    const sites = [
      { file: 'api-a/app/routers/orders.py', line: 22, resolution: 'resolved' as const, technology: 'redis', operation: 'read' as const, command: 'get' },
      { file: 'api-a/app/routers/orders.py', line: 25, resolution: 'resolved' as const, technology: 'redis', operation: 'write' as const, command: 'set' },
    ];
    const graph = { ...FLOW_GRAPH, edges: FLOW_GRAPH.edges.map(e => e.target === ORDERS_DB ? { ...e, tables: [], labels: [], sites } : e) };
    renderLine(ORDER, ORDERS_DB, graph);
    const calls = within(document.querySelector<HTMLElement>('[data-call-sites]')!);
    expect(calls.getByText('GET').parentElement).toHaveTextContent('GETReadapi-a/app/routers/orders.py:22');
    expect(calls.getByText('SET').parentElement).toHaveTextContent('SETWriteapi-a/app/routers/orders.py:25');
    expect(screen.getByText('Not applicable (key-value)')).toBeInTheDocument();
    expect(screen.queryByText('Table and operation information unavailable.')).toBeNull();
  });

  it('shows an address-only call with its call site and why the target is unconfirmed', async () => {
    const graph = { ...FLOW_GRAPH, edges: FLOW_GRAPH.edges.map(e => e.target === PG ? { ...e,
      sites: [{ file: 'payment/app/client.py', line: 10, resolution: 'resolved' as const, method: 'POST', path: '/v1/pay' }],
      issues: [{ code: 'SERVICE_TARGET_UNVERIFIED', detail: 'no service declares the host pay.example-pg.com' }] } : e) };
    renderLine(PAYMENT, PG, graph);
    const calls = within(document.querySelector<HTMLElement>('[data-call-sites]')!);
    expect(calls.getByText('POST /v1/pay').parentElement).toHaveTextContent('payment/app/client.py:10');
    expect(await hintOf(calls.getByText('Target service unverified'))).toContain('no service declares the host pay.example-pg.com');
  });

  it('marks a call site that runs after the response', () => {
    const graph = { ...FLOW_GRAPH, edges: FLOW_GRAPH.edges.map(e => e.target === PG ? { ...e,
      sites: [{ file: 'payment/app/client.py', line: 10, resolution: 'resolved' as const, method: 'POST', path: '/v1/pay', after_response: true },
        { file: 'payment/app/client.py', line: 20, resolution: 'resolved' as const, method: 'GET', path: '/v1/pay' }] } : e) };
    renderLine(PAYMENT, PG, graph);
    const calls = within(document.querySelector<HTMLElement>('[data-call-sites]')!);
    expect(calls.getByText('POST /v1/pay').parentElement).toHaveTextContent('payment/app/client.py:10Runs after the response');
    expect(calls.getByText('GET /v1/pay').parentElement).not.toHaveTextContent('Runs after the response');
  });

  it('shows no call sites for a line of the existing languages', () => {
    renderLine(PAYMENT, PG, FLOW_GRAPH);
    expect(document.querySelector('[data-call-sites]')).toBeNull();
  });

  it('shows an explicitly observed zero as a service aggregate', () => {
    const graph = { ...FLOW_GRAPH, edges: FLOW_GRAPH.edges.map(e => e.target === PG ? { ...e, observed: true, count: 0 } : e) };
    renderLine(PAYMENT, PG, graph);
    expect(screen.getByText('0 calls')).toBeInTheDocument();
    expect(screen.getByText('Log')).toBeInTheDocument();
    expect(screen.queryByText('No log observation evidence; call count unknown.')).toBeNull();
  });
});

describe('API relations in the current view', () => {
  it('opens the API-specific unresolved database evidence from its graph node', async () => {
    const api = API_DETAILS.find(item => item.path_template === '/api/orders' && item.method === 'POST')!;
    const runId = 'run-20261106-0900';
    const endpoint = `/apis/${api.api_ref}/impact`;
    const impact = await apiGet<ApiImpact>(endpoint, { run_id: runId });
    server.use(http.get('/api/v1' + endpoint, () => HttpResponse.json({
      ...impact, upstream: [], downstream: [], tables: [],
      unresolved_databases: [{
        parent: api.api_key, count: 2, evidence: [{
          method: 'POST', path: '/api/orders', operation: 'write', tables: ['orders'],
          file: 'orders.ts', line: 12, reason: 'database_destination_unresolved', count: 2,
        }],
      }],
    }, { headers: { 'SADE-Run-Id': runId } })));
    renderApp(`/flows?run_id=${runId}&mode=api&api=${api.api_ref}&impact=1`);

    const answers = within(await screen.findByRole('region', { name: 'This API at a glance' }));
    expect(answers.getByText('2 unresolved code relationships')).toBeVisible();
    const node = await waitFor(() => {
      const pending = document.querySelector<HTMLElement>('[data-unresolved-database]');
      expect(pending).toBeInTheDocument();
      return pending!;
    });
    fireEvent.click(node);
    expect(await screen.findByText('orders.ts:12')).toBeVisible();
    expect(screen.getByText('Database destination could not be determined')).toBeVisible();
  });

  it.each([
    ['public', false, 'Public access scope.'],
    ['partner', true, 'Partner access scope.'],
    ['internal', true, 'Internal access scope.'],
    ['unknown', true, 'Access scope is unconfirmed.'],
    [undefined, true, 'Access scope is unconfirmed.'],
  ] as const)('uses the final %s scope for the API badge and separates Clients observations', async (scope, observed, answer) => {
    const api = API_DETAILS.find(item => item.path_template === '/api/orders' && item.method === 'POST')!;
    const endpoint = `/apis/${api.api_ref}`;
    const runId = 'run-20261106-0900';
    const impact = await apiGet<ApiImpact>(endpoint + '/impact', { run_id: runId });
    const detail = { ...api, access_scope: scope, external: scope === 'public' ? 'none' : 'public', reachable: true } satisfies ApiDetail;
    const headers = { 'SADE-Run-Id': runId };
    server.use(
      http.get('/api/v1/apis', () => HttpResponse.json({ items: [toListItem(detail)], next_cursor: null }, { headers })),
      http.get('/api/v1' + endpoint, () => HttpResponse.json(detail, { headers })),
      http.get('/api/v1' + endpoint + '/impact', () => HttpResponse.json({ ...impact, upstream: [{
        key: 'node:' + CLIENTS, api_key: null, node: 'Clients', node_kind: 'clients', parent: api.api_key, depth: 1,
        edge: 'client-to-orders', via: 'http', method: null, path: null, request_labels: [], response_labels: [],
        evidence: { code: null, observed, count: observed ? 1 : 0, estimated: false },
      } satisfies ApiImpact['upstream'][number]] }, { headers })),
    );
    renderApp(`/flows?run_id=${runId}&mode=api&api=${api.api_ref}`);
    const answers = within(await screen.findByRole('region', { name: 'This API at a glance' }));
    expect(answers.getByText(new RegExp(answer.replace('.', '\\.')))).toBeVisible();
    expect(!!answers.queryByText(/Direct client calls were observed/)).toBe(observed);
    expect(answers.queryByText(/Called from outside/)).toBeNull();
    const entry = within(await screen.findByRole('list', { name: 'APIs' })).getByRole('button', { name: /POST.*\/api\/orders/ });
    expect(!!within(entry).queryByText('Public', { exact: true })).toBe(scope === 'public');
    const nodeId = 'api:' + api.api_key;
    await waitFor(() => expect(drawn()).toContain(nodeId));
    expect(marks(nodeEl(nodeId)).exposed).toBe(scope === 'public');
  });

  it('opens an API from a service with its four answers and its impact, and goes back to the service from its name', async () => {
    renderApp('/flows');
    await waitFor(() => expect(nodeEl(ORDER)).toBeTruthy());
    fireEvent.click(nodeEl(ORDER));
    await openApi('/api/orders');
    fireEvent.click(await screen.findByRole('button', { name: 'View relations for POST /api/orders' }));
    const answers = await screen.findByRole('region', { name: 'This API at a glance' });
    for (const q of ['Where do requests come from?', 'How far does it go?', 'What data does it reach?', 'What does it send back?'])
      expect(within(answers).getByText(q)).toBeInTheDocument();
    expect(document.querySelector('[data-selected-api]')).toHaveTextContent('/api/orders');
    // One view: no direct-relations switch, no service-map controls.
    expect(screen.queryByRole('button', { name: 'API direct relations' })).toBeNull();
    expect(screen.queryByRole('combobox', { name: 'Sensitive data flow' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'order-service' }));
    expect(await screen.findByRole('combobox', { name: 'Depth' })).toBeInTheDocument();
  });

  it('keeps Candidate/observed and Resolved/unobserved directions apart on a merged line', async () => {
    mockState.flow = { ...FLOW_GRAPH, edges: FLOW_GRAPH.edges.map(e => e.source === ORDER && e.target === PAYMENT ? { ...e, code: 'candidate' as const, count: 5, apis: e.apis.map(a => ({ ...a, response_labels: ['EMAIL'] })) } : e.source === PAYMENT && e.target === ORDER ? { ...e, observed: false, count: 0, apis: [] } : e) };
    renderApp('/flows');
    const loop = drawnLines(buildView(mockState.flow)).find(l => l.both)!;
    await waitFor(() => expect(document.querySelector(`[data-id="${loop.id}"]`)).toBeTruthy());
    fireEvent.click(document.querySelector(`[data-id="${loop.id}"]`)!);
    const forward = within(await screen.findByRole('region', { name: 'order-service → payment-service (HTTP calls)' }));
    const reverse = within(screen.getByRole('region', { name: 'payment-service → order-service (HTTP calls)' }));
    expect(forward.getByText('Code: Candidate')).toBeInTheDocument();
    expect(forward.queryByText('Code: Resolved')).toBeNull();
    expect(forward.getByText('5 calls')).toBeInTheDocument();
    expect(forward.getByText(/^Request:/).parentElement).toHaveTextContent('CARD_NO');
    expect(forward.getByText(/^Request:/).parentElement).not.toHaveTextContent('EMAIL');
    expect(forward.getByText(/^Response:/).parentElement).toHaveTextContent('EMAIL');
    expect(forward.getByText(/^Response:/).parentElement).not.toHaveTextContent('CARD_NO');
    expect(reverse.getByText('Code: Resolved')).toBeInTheDocument();
    expect(reverse.queryByText('Log')).toBeNull();
    expect(reverse.getByText('Calls unknown')).toBeInTheDocument();
    expect(reverse.queryByRole('list', { name: 'APIs on This Line' })).toBeNull();
    expect(reverse.queryByText(/^Service log aggregate:/)).toBeNull();
  });
});

describe('Flow usability', () => {
  it('opens the exact merged connection from a peer action while keeping node-name navigation', async () => {
    renderApp('/flows');
    await waitFor(() => expect(nodeEl(ORDER)).toBeTruthy());
    fireEvent.click(nodeEl(ORDER));
    fireEvent.click(panel().getByRole('button', { name: 'View Outgoing connection with payment-service' }));
    expect(panel().getByRole('heading', { level: 3 })).toHaveTextContent('order-service ↔ payment-service');
    expect([...document.querySelectorAll<HTMLElement>('[data-relation]')].map(el => el.dataset.relation).sort()).toEqual([`${ORDER}->${PAYMENT}#http`, `${PAYMENT}->${ORDER}#http`].sort());
    fireEvent.click(nodeEl(ORDER));
    fireEvent.click(within(panel().getByRole('list', { name: 'Outgoing' })).getByRole('button', { name: 'payment-service' }));
    expect(panel().getByRole('heading', { level: 3 })).toHaveTextContent('payment-service');
    fireEvent.click(panel().getByRole('button', { name: 'View Incoming connection with api-gateway' }));
    expect(panel().getByRole('heading', { level: 3 })).toHaveTextContent('api-gateway → payment-service');
  });

  it('opens sensitive data on demand, keeps connection colours and returns to the service map', async () => {
    const requests = recordRequests();
    renderApp('/flows');
    await waitFor(() => expect(nodeEl(ORDER)).toBeTruthy());
    const toggle = screen.getByRole('button', { name: 'Sensitive data' });
    expect(toggle).toHaveAttribute('aria-pressed', 'false');
    expect(screen.queryByRole('navigation', { name: 'Sensitive data' })).toBeNull();
    expect(screen.queryByRole('button', { name: /^Sensitive APIs/ })).toBeNull();
    expect(flowCalls(requests(), '/flow/data-flows')).toHaveLength(0);
    const strokes = () => [...document.querySelectorAll<SVGPathElement>('.react-flow__edge-path')].map(edge => [edge.id, edge.style.stroke]).sort();
    const originalStrokes = strokes();
    expect(originalStrokes.length).toBeGreaterThan(0);
    fireEvent.click(toggle);
    expect(screen.queryByRole('tablist', { name: 'Data view' })).toBeNull();
    const sensitive = (await summaryBar()).getByRole('button', { name: /^Sensitive APIs/ });
    await waitFor(() => expect(sensitive).toBeEnabled());
    fireEvent.click(sensitive);
    await waitFor(() => expect(nodeEl(ORDER).style.borderColor).toBe('var(--primary)'));
    await chooseData(/^Card number/);
    fireEvent.click(await screen.findByRole('tab', { name: 'Service flow' }));
    await waitFor(() => expect(nodeEl(ORDER).style.borderColor).toBe('var(--primary)'));
    expect(strokes()).toEqual(originalStrokes);
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-pressed', 'false');
    expect(screen.queryByRole('navigation', { name: 'Sensitive data' })).toBeNull();
    expect(screen.queryByRole('tablist', { name: 'Data view' })).toBeNull();
    expect(screen.getByRole('tab', { name: 'Service map', selected: true })).toBeInTheDocument();
    await waitFor(() => expect(nodeEl(PAYMENT)).toBeInTheDocument());
    fireEvent.click(nodeEl(PAYMENT));
    fireEvent.click(panel().getByRole('button', { name: 'View Outgoing connection with pay.example-pg.com:443' }));
    const line = drawnLines(buildView(FLOW_GRAPH)).find(l => l.source === PAYMENT && l.target === PG)!;
    expect(document.querySelector(`[data-id="${line.id}"] .react-flow__edge-path`)).toHaveStyle({ stroke: EXTERNAL_COLOR });
  });

  it('shows service-call and original API-pair context only on the active line', async () => {
    renderApp('/flows');
    const lines = drawnLines(buildView(FLOW_GRAPH));
    const loop = lines.find(l => l.both)!;
    await waitFor(() => expect(lineEls()).toHaveLength(lines.length));
    expect(document.querySelector('[data-count]')).toBeNull();
    fireEvent.mouseEnter(document.querySelector(`[data-id="${loop.id}"]`)!);
    await waitFor(() => expect(document.querySelector('[data-count]')).toHaveTextContent('448 calls'));
    fireEvent.mouseLeave(document.querySelector(`[data-id="${loop.id}"]`)!);
    const candidate = lines.find(l => l.target === SMTP)!;
    fireEvent.mouseEnter(document.querySelector(`[data-id="${candidate.id}"]`)!);
    await waitFor(() => expect(document.querySelector('[data-count]')).toHaveTextContent('Calls unknown'));
    fireEvent.mouseLeave(document.querySelector(`[data-id="${candidate.id}"]`)!);
    expect(document.querySelector('[data-count]')).toBeNull();
  });

  it('keeps whole-run API counts when layers change and preserves node unresolved facts', async () => {
    renderApp('/flows?sensitive=1');
    const bar = await summaryBar();
    await waitFor(() => expect(bar.getByRole('button', { name: /^Sensitive APIs/ })).toBeEnabled());
    const initial = bar.getAllByRole('button').map(b => b.querySelector('[data-count-of]')!.textContent);
    await waitFor(() => expect(nodeEl(ORDER)).toBeTruthy());
    fireEvent.click(nodeEl(ORDER));
    expect(panel().getByText(/Unresolved/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Log' }));
    fireEvent.click(screen.getByRole('button', { name: 'Code' }));
    await waitFor(() => expect(drawn().length).toBeLessThan(12));
    expect(bar.getAllByRole('button').map(b => b.querySelector('[data-count-of]')!.textContent)).toEqual(initial);
  });
  it('keeps layer controls on a missing explore focus and recovers by reselecting Log', async () => {
    renderApp(`/flows?focus=${CACHE_DB}`);
    await screen.findByText('Request traces are unavailable in this response.');
    fireEvent.click(screen.getByRole('button', { name: 'Log' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('is not in the graph for these layers');
    expect(screen.getByText('Focus is unavailable in this run or selected layers. Change layers or show all.')).toBeInTheDocument();
    expect(screen.getByRole('group', { name: 'Layers' })).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Direction' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Show All' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Log' }));
    expect(await screen.findByText('Request traces are unavailable in this response.')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('keeps network errors honest and retryable alongside explore controls', async () => {
    server.use(http.get('/api/v1/flow/explore', () => HttpResponse.error()));
    renderApp(`/flows?focus=${ORDER}`);
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load');
    expect(screen.getByRole('button', { name: 'Try Again' })).toBeInTheDocument();
    expect(screen.getByRole('group', { name: 'Layers' })).toBeInTheDocument();
    expect(screen.queryByText('Focus is unavailable in this run or selected layers. Change layers or show all.')).toBeNull();
  });

  it('fits an automatic selection after resize, preserves manual zoom and explicitly recovers it', async () => {
    let width = 1100;
    const sizeOf = (element: HTMLElement) => element.classList.contains('react-flow__node') ? { width: Number.parseFloat(element.style.width) || 160, height: 40 } : { width, height: 600 };
    vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockImplementation(function (this: HTMLElement) { return sizeOf(this).width; });
    vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockImplementation(function (this: HTMLElement) { return sizeOf(this).height; });
    vi.spyOn(HTMLElement.prototype, 'offsetWidth', 'get').mockImplementation(function (this: HTMLElement) { return sizeOf(this).width; });
    vi.spyOn(HTMLElement.prototype, 'offsetHeight', 'get').mockImplementation(function (this: HTMLElement) { return sizeOf(this).height; });
    vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (this: HTMLElement) {
      const size = sizeOf(this);
      return new DOMRect(0, 0, size.width, size.height);
    });
    const observers: { target: Element; callback: ResizeObserverCallback }[] = [];
    const entryOf = (target: Element) => ({ target, contentRect: target.getBoundingClientRect(), borderBoxSize: [{ inlineSize: (target as HTMLElement).offsetWidth, blockSize: (target as HTMLElement).offsetHeight }] }) as unknown as ResizeObserverEntry;
    vi.stubGlobal('ResizeObserver', class {
      constructor(private callback: ResizeObserverCallback) {}
      observe(target: Element) {
        observers.push({ target, callback: this.callback });
        queueMicrotask(() => { if (target.isConnected) this.callback([entryOf(target)], this as unknown as ResizeObserver); });
      }
      disconnect() {}
      unobserve() {}
    });
    onTestFinished(() => { vi.unstubAllGlobals(); });
    renderApp('/flows');
    await waitFor(() => expect(nodeEl(ORDER)).toBeTruthy());
    fireEvent.click(nodeEl(ORDER));
    const viewport = () => (document.querySelector('.react-flow__viewport') as HTMLElement).style.transform;
    const initial = viewport();
    const resize = async (next: number) => {
      width = next;
      await act(async () => {
        for (const observer of observers.filter(o => o.target.isConnected)) observer.callback([entryOf(observer.target)], {} as ResizeObserver);
        await new Promise(resolve => setTimeout(resolve, 260));
      });
    };
    await resize(700);
    await waitFor(() => expect(viewport()).not.toBe(initial));
    expect(viewport()).not.toMatch(/NaN|Infinity/);
    const beforeWheel = viewport();
    fireEvent.wheel(document.querySelector('.react-flow__pane')!, { deltaY: -100, clientX: 250, clientY: 200 });
    await waitFor(() => expect(viewport()).not.toBe(beforeWheel));
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 300)); });
    const manual = viewport();
    expect(manual).not.toMatch(/NaN|Infinity/);
    await resize(550);
    expect(viewport()).toBe(manual);
    fireEvent.click(screen.getByRole('button', { name: 'Show Selection' }));
    await waitFor(() => expect(viewport()).not.toBe(manual));
    expect(viewport()).not.toMatch(/NaN|Infinity/);
    fireEvent.click(screen.getByRole('button', { name: 'Zoom In' }));
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 260)); });
    const buttonZoom = viewport();
    await resize(500);
    expect(viewport()).toBe(buttonZoom);
  });
});

describe('Line counts and widths', () => {
  it('hides counts unless the line is hovered or chosen', () => {
    const none = { hovered: null, selected: null };
    expect(countShown('a', none)).toBe(false);
    expect(countShown('a', { ...none, hovered: 'a' })).toBe(true);
    expect(countShown('a', { ...none, selected: 'a' })).toBe(true);
  });

  it('draws more calls as a thicker line, in three steps', () => {
    expect(lineWidth(0)).toBe(lineWidth(99));
    expect(lineWidth(99)).toBeLessThan(lineWidth(100));
    expect(lineWidth(999)).toBeLessThan(lineWidth(1000));
    expect(lineWidth(1e9)).toBe(lineWidth(1000));
  });
});

describe('Flows address', () => {
  it('reads defaults for unknown values and drops defaults when writing', () => {
    const p = readFlowParams(new URLSearchParams('dir=sideways&depth=9&layers=log,bogus&attack=yes&view=zone'));
    expect(p).toEqual({ direction: 'both', depth: 1, layers: ['log'], focus: null, api: null, trace: null, data: null, sensitiveOpen: false, externalsExpanded: false, isolatedExpanded: false, impact: false, mode: 'map' });
    const next = applyFlowChange(new URLSearchParams(''), { dir: 'both', depth: '1', focus: 'svc:a', trace: 'abc' });
    expect(next.toString()).toBe('focus=svc%3Aa&trace=abc');
  });

  it('keeps at least one layer on', () => {
    expect(toggleLayer(undefined, 'log')).toBe('code,spec');
    expect(toggleLayer(['spec', 'log'], 'code')).toBeNull();
    expect(toggleLayer(['log'], 'log')).toBe('log');
  });
});
