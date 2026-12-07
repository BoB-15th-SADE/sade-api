import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import { http, HttpResponse } from 'msw/http';
import type { ClientIpPage, ClientIpSnapshot, FlowNode } from '../../api/types';
import { FLOW_GRAPH, CLIENTS } from '../../mocks/flow';
import { FULL_CLIENT_IPS } from '../../mocks/client-ips';
import { mockState } from '../../mocks/handlers';
import { buildView } from '../../flow/view';
import { pressTab, Providers, recordRequests, testQueryClient } from '../../test/render';
import { server } from '../../test/setup';
import { ClientIpPanel } from './client-ips';
import { NodePanel } from './panel';
import { OriginFacts } from './client-origin';
import { KeyValueList } from '../../components/section';

const RUN = 'run-20261106-0900', NODE = 'opaque Partner: A/IPv6?';
const complete: ClientIpSnapshot = { status: 'complete', total: 5001, unattributed_count: 0, reanalysis_required: false };
function fixture(snapshot: ClientIpSnapshot | null = complete, id = NODE): FlowNode {
  const node: FlowNode = { ...FLOW_GRAPH.nodes.find(n => n.id === CLIENTS)!, id, ips: FULL_CLIENT_IPS.slice(0, 100).map(r => r.ip),
    client_origin: { scope: 'partner', partner_name: 'Historical A', partner_cidrs: ['198.18.0.0/15'], settings_version: 7,
      ip_count: 5001, ips_truncated: true, complete: true, reasons: [], ip_snapshot: snapshot } };
  mockState.flow = { ...mockState.flow, nodes: [...mockState.flow.nodes.filter(n => n.id !== id), node] };
  mockState.clientIps.set(JSON.stringify([RUN, id]), snapshot?.total ? FULL_CLIENT_IPS.slice(0, snapshot.total) : []);
  return node;
}
function setup(runId = RUN, nodeId = NODE) {
  const client = testQueryClient();
  const tree = (run: string, node: string) => <Providers client={client}><ClientIpPanel runId={run} nodeId={node} /></Providers>;
  const view = render(tree(runId, nodeId));
  return { ...view, update: (run: string, node: string) => view.rerender(tree(run, node)) };
}
const rows = () => within(screen.getByRole('list', { name: 'Indexed source IPs' })).getAllByRole('listitem');
const fact = (label: string) => screen.getByText(label, { selector: 'dt' }).nextElementSibling!;
const next = () => fireEvent.click(screen.getByRole('button', { name: 'Next IP page' }));
const previous = () => fireEvent.click(screen.getByRole('button', { name: 'Previous IP page' }));
const search = (q: string) => {
  fireEvent.change(screen.getByRole('textbox', { name: 'Search source IPs' }), { target: { value: q } });
  fireEvent.click(screen.getByRole('button', { name: 'Search' }));
};
const body = (patch: Partial<ClientIpPage> = {}): ClientIpPage => ({ run_id: RUN, node_id: NODE, settings_version: 7,
  snapshot: complete, search_total: 5001, items: FULL_CLIENT_IPS.slice(0, 20), next_cursor: null, ...patch });

describe('source IP snapshot server pages', () => {
  it('loads lazily, renders only20 rows, and searches all5001 addresses beyond preview100 and old4096 cap', async () => {
    const node = fixture();
    const requests = recordRequests();
    const graph = mockState.flow;
    render(<Providers client={testQueryClient()}><MemoryRouter><NodePanel view={buildView(graph).nodes.find(n => n.id === NODE)!}
      nodes={graph.nodes} edges={graph.edges} runId={RUN} apiTotal={null} labelOf={id => id}
      onPick={() => {}} onConnection={() => {}} onRelations={() => {}} onExplore={() => {}} /></MemoryRouter></Providers>);
    expect(requests().filter(u => u.pathname.endsWith('/client-ips'))).toHaveLength(0);
    pressTab(screen.getByRole('tab', { name: 'Source IPs' }));
    await screen.findByRole('list', { name: 'Indexed source IPs' });
    expect(rows()).toHaveLength(20);
    expect(fact('Snapshot IP total')).toHaveTextContent('5,001');
    expect(fact('Search matches')).toHaveTextContent('5,001');
    expect(screen.getByText('Page 1: 20 addresses shown')).toBeInTheDocument();
    expect(requests().filter(u => u.pathname.endsWith('/client-ips'))).toHaveLength(1);
    next(); await screen.findByText('Page 2: 20 addresses shown');
    expect(rows()).toHaveLength(20); expect(rows()[0]).toHaveTextContent(FULL_CLIENT_IPS[20]!.ip);
    previous(); await screen.findByText('Page 1: 20 addresses shown');
    expect(rows()[0]).toHaveTextContent(FULL_CLIENT_IPS[0]!.ip);
    const target = FULL_CLIENT_IPS[4999]!.ip;
    expect(node.ips).not.toContain(target);
    fireEvent.change(screen.getByRole('textbox', { name: 'Search source IPs' }), { target: { value: target } });
    expect(fact('Search matches')).toHaveTextContent('5,001'); // editing alone does not submit
    fireEvent.click(screen.getByRole('button', { name: 'Search' }));
    await screen.findByText(target);
    expect(rows()).toHaveLength(1);
    expect(fact('Snapshot IP total')).toHaveTextContent('5,001');
    expect(fact('Search matches')).toHaveTextContent('1');
    expect(screen.getByRole('button', { name: 'Previous IP page' })).toBeDisabled();
    const ipRequests = requests().filter(u => u.pathname.endsWith('/client-ips'));
    expect(ipRequests.every(u => u.searchParams.get('limit') === '20' && u.searchParams.get('run_id') === RUN && u.searchParams.get('node_id') === NODE && !u.searchParams.has('layers'))).toBe(true);
    expect(ipRequests.at(-1)!.searchParams.has('cursor')).toBe(false);
    expect(screen.getByRole('heading', { level: 3 })).toHaveTextContent('Historical A');
    expect(document.querySelector('[data-node-sources]')!).toHaveTextContent('Log');
    pressTab(screen.getByRole('tab', { name: 'Configuration' }));
    expect(fact('Settings snapshot')).toHaveTextContent('7');
    expect(requests().some(u => /settings|access-scope/.test(u.pathname))).toBe(false);
  });

  it('submits exact IPv6, CIDR, literal substring and wildcard characters without client classification', async () => {
    fixture(); setup(); await screen.findByRole('list');
    search('  2001:0db8:0000:0000:0000:0000:0000:5001  ');
    await screen.findByText('2001:db8::5001'); expect(rows()).toHaveLength(1);
    search('2001:db8::1234/32'); await screen.findByText('Page 1: 1 addresses shown'); expect(rows()).toHaveLength(1);
    search('198.18.19'); await screen.findByText('Page 1: 20 addresses shown');
    expect(fact('Search matches')).toHaveTextContent('136');
    search('%_!'); await screen.findByText('No indexed IPs match this search.');
    expect(fact('Search matches')).toHaveTextContent('0');
    expect(fact('Snapshot IP total')).toHaveTextContent('5,001');
    search('2001:db8::/129'); expect(await screen.findByRole('alert')).toHaveTextContent('Invalid CIDR');
    expect(screen.queryByRole('list')).toBeNull();
  });

  it('resets query and cursors on run/node changes and ignores a late cancelled page', async () => {
    fixture(); const requests = recordRequests();
    let release: (() => void) | undefined, aborted = false;
    server.use(http.get('/api/v1/flow/client-ips', async ({ request }) => {
      const url = new URL(request.url), run = url.searchParams.get('run_id')!, node = url.searchParams.get('node_id')!;
      if (url.searchParams.has('cursor')) {
        request.signal.addEventListener('abort', () => { aborted = true; });
        await new Promise<void>(resolve => { release = resolve; });
        return HttpResponse.json(body({ items: [{ ip: 'late-old-page', count: 1 }] }));
      }
      return HttpResponse.json(body({ run_id: run, node_id: node,
        items: [{ ip: run === RUN && node === NODE ? 'old-first' : 'new-context', count: 1 }], next_cursor: 'page2' }));
    }));
    const view = setup(); await screen.findByText('old-first'); next();
    await waitFor(() => expect(release).toBeTypeOf('function'));
    view.update('new-run', 'new-node');
    await screen.findByText('new-context');
    await waitFor(() => expect(aborted).toBe(true));
    release!();
    expect(screen.queryByText('late-old-page')).toBeNull();
    expect(screen.getByRole('textbox', { name: 'Search source IPs' })).toHaveValue('');
    expect(screen.getByRole('button', { name: 'Previous IP page' })).toBeDisabled();
    expect(requests().at(-1)!.searchParams.has('cursor')).toBe(false);
    search('new-filter'); await waitFor(() => expect(requests().at(-1)!.searchParams.get('q')).toBe('new-filter'));
    view.update('new-run', 'another-node');
    await waitFor(() => expect(requests().at(-1)!.searchParams.get('node_id')).toBe('another-node'));
    expect(requests().at(-1)!.searchParams.has('q')).toBe(false);
    expect(requests().at(-1)!.searchParams.has('cursor')).toBe(false);
  });

  it('allows a new submitted query during a slow page request and never shows old rows under it', async () => {
    let release: (() => void) | undefined, aborted = false;
    server.use(http.get('/api/v1/flow/client-ips', async ({ request }) => {
      const url = new URL(request.url);
      if (url.searchParams.has('cursor')) {
        request.signal.addEventListener('abort', () => { aborted = true; });
        await new Promise<void>(resolve => { release = resolve; });
        return HttpResponse.json(body({ items: [{ ip: 'slow-wrong-result', count: 1 }] }));
      }
      return HttpResponse.json(body({ items: [{ ip: url.searchParams.get('q') ? 'new-search-result' : 'first', count: 1 }],
        search_total: url.searchParams.get('q') ? 1 : 5001, next_cursor: url.searchParams.get('q') ? null : 'second' }));
    }));
    setup(); await screen.findByText('first'); next();
    await waitFor(() => expect(release).toBeTypeOf('function'));
    expect(screen.queryByText('first')).toBeNull();
    search('new-search'); await screen.findByText('new-search-result');
    await waitFor(() => expect(aborted).toBe(true)); release!();
    expect(screen.queryByText('slow-wrong-result')).toBeNull();
    expect(fact('Search matches')).toHaveTextContent('1');
    expect(screen.getByRole('button', { name: 'Previous IP page' })).toBeDisabled();
  });

  it('retries initial/page errors explicitly and allows Previous after a failed page', async () => {
    let fail = true;
    server.use(http.get('/api/v1/flow/client-ips', ({ request }) => {
      if (fail) return HttpResponse.error();
      const second = new URL(request.url).searchParams.has('cursor');
      return HttpResponse.json(body({ items: FULL_CLIENT_IPS.slice(second ? 20 : 0, second ? 40 : 20), next_cursor: second ? null : 'second' }));
    }));
    setup(); await screen.findByRole('alert'); expect(screen.queryByRole('list')).toBeNull();
    fail = false; fireEvent.click(screen.getByRole('button', { name: 'Try Again' })); await screen.findByRole('list');
    fail = true; next(); await screen.findByRole('alert'); expect(screen.queryByRole('list')).toBeNull();
    previous(); await screen.findByText('Page 1: 20 addresses shown');
    next(); await screen.findByRole('alert');
    fail = false; fireEvent.click(screen.getByRole('button', { name: 'Try Again' })); await screen.findByText('Page 2: 20 addresses shown');
    previous(); await screen.findByText('Page 1: 20 addresses shown');
  });

  it.each([400, 409, 503])('shows HTTP%s as an error rather than zero or preview results', async status => {
    server.use(http.get('/api/v1/flow/client-ips', () => HttpResponse.json({ type: 'about:blank', title: 'IP snapshot error', status },
      { status, headers: { 'Content-Type': 'application/problem+json' } })));
    fixture(); setup();
    expect(await screen.findByRole('alert')).toHaveTextContent(`HTTP ${status}`);
    expect(screen.queryByRole('list')).toBeNull();
    expect(screen.queryByText('Snapshot IP total')).toBeNull();
    expect(screen.getByRole('button', { name: 'Next IP page' })).toBeDisabled();
  });

  it.each(['wrong-run', 'wrong-node', 'duplicates', 'same-cursor'] as const)('rejects %s pages and offers a retry', async kind => {
    server.use(http.get('/api/v1/flow/client-ips', ({ request }) => HttpResponse.json(body({
      ...(kind === 'wrong-run' ? { run_id: 'other' } : kind === 'wrong-node' ? { node_id: 'other' } :
        kind === 'duplicates' ? { items: [FULL_CLIENT_IPS[0]!, FULL_CLIENT_IPS[0]!] } : { next_cursor: 'repeated' }),
      ...(new URL(request.url).searchParams.has('cursor') ? { next_cursor: 'repeated' } : {}),
    }))));
    setup();
    if (kind === 'same-cursor') { await screen.findByRole('list'); next(); }
    await screen.findByRole('alert');
    expect(screen.queryByRole('list')).toBeNull();
    expect(screen.getByRole('button', { name: 'Next IP page' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Try Again' })).toBeEnabled();
  });

  it('stops an ancestor cursor cycle without fetching it again', async () => {
    let calls = 0;
    server.use(http.get('/api/v1/flow/client-ips', () => { calls++; return HttpResponse.json(body({ next_cursor: calls === 2 ? 'second' : 'first' })); }));
    setup(); await screen.findByRole('list'); next(); await screen.findByText('Page 2: 20 addresses shown');
    next(); expect(await screen.findByRole('alert')).toHaveTextContent('The server repeated an IP page cursor.');
    expect(screen.getByRole('button', { name: 'Next IP page' })).toBeDisabled(); expect(calls).toBe(3);
    previous(); await screen.findByText('Page 2: 20 addresses shown');
  });

  it.each([
    ['complete', 0, false, 'No valid source IPs in this snapshot.'],
    ['capped', 20, true, 'Only retained indexed addresses are searchable. Missing addresses are unknown; reanalysis is required.'],
    ['legacy', null, true, 'Legacy data has no searchable address snapshot. Reanalysis is required.'],
    ['not_available', null, null, 'Address snapshot unavailable. Remap or reanalyse the source data; the graph preview is not a search fallback.'],
  ] as const)('distinguishes %s coverage and known zero from unknown totals', async (status, total, reanalysis_required, message) => {
    fixture({ status, total, reanalysis_required, unattributed_count: status === 'complete' ? 42 : null }); setup();
    await screen.findByText(message);
    expect(fact(status === 'capped' ? 'Retained indexed IPs' : 'Snapshot IP total')).toHaveTextContent(total === null ? '—' : String(total));
    expect(fact('Search matches')).toHaveTextContent(total === null ? '—' : String(total));
    expect(fact('Unattributed calls')).toHaveTextContent(status === 'complete' ? '42' : '—');
    expect(rowsOrNone()).toBe(total === 20 ? 20 : 0);
  });

  it('uses endpoint availability for old metadata, never the100-address graph preview as fallback', async () => {
    fixture(null); setup();
    await screen.findByText('Address snapshot unavailable. Remap or reanalyse the source data; the graph preview is not a search fallback.');
    expect(fact('Snapshot IP total')).toHaveTextContent('—'); expect(screen.queryByRole('list')).toBeNull();
  });

  it('keeps a full valid-address index searchable when scope attribution is partial', async () => {
    const node = fixture({ ...complete, unattributed_count: 42 });
    node.client_origin = { ...node.client_origin!, scope: 'unknown', partner_name: null, partner_cidrs: [], complete: false,
      settings_version: null, reasons: ['settings_unavailable', 'missing_or_invalid_ip'] };
    render(<Providers client={testQueryClient()}><KeyValueList><OriginFacts node={node} details /></KeyValueList><ClientIpPanel runId={RUN} nodeId={NODE} /></Providers>);
    expect(fact('IP attribution')).toHaveTextContent('Partial IP attribution');
    await screen.findByRole('list');
    expect(fact('Snapshot IP total')).toHaveTextContent('5,001');
    expect(fact('Unattributed calls')).toHaveTextContent('42');
    search(FULL_CLIENT_IPS[4999]!.ip); await screen.findByText('Page 1: 1 addresses shown');
    expect(fact('IP attribution')).toHaveTextContent('Partial IP attribution');
  });
});

function rowsOrNone() { return screen.queryByRole('list') ? rows().length : 0; }
