import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { describe, expect, it, vi } from 'vitest';
import { http, HttpResponse } from 'msw/http';
import type { FlowGraph } from '../../api/types';
import { buildView } from '../../flow/view';
import { drawnLines } from '../../flow/lines';
import { nodeLabel } from '../../flow/grouping';
import { API_DETAILS } from '../../mocks/data';
import { CLIENTS, FLOW_GRAPH, GATEWAY, ORDER, ORDERS_DB, PG, TRACES } from '../../mocks/flow';
import { pressTab, Providers, recordRequests, testQueryClient } from '../../test/render';
import { server } from '../../test/setup';
import { mockState } from '../../mocks/handlers';
import { EdgePanel, NodePanel, TracePanel } from './panel';

type Graph = Pick<FlowGraph, 'nodes' | 'edges' | 'unresolved'>;

it('labels a logical receiver without presenting it as an additional observed call', () => {
  const original = FLOW_GRAPH.edges.find(e => e.kind === 'http')!;
  const logical: FlowGraph['edges'][number] = { ...original, id: `${original.id}:logical_receiver`,
    stage: 'logical_receiver', observed: true, count: 17, apis: [] };
  const graph = { nodes: FLOW_GRAPH.nodes, edges: [logical], unresolved: [] };
  const line = drawnLines(buildView(graph))[0]!;
  expect(line.logicalReceiver).toBe(true);
  expect(line.observed).toBe(false);
  expect(line.count).toBe(0);
  render(<Providers client={testQueryClient()}><MemoryRouter><EdgePanel
    runId="run-20261106-0900" title="Relation" parts={[logical]} labelOf={id => id} onClose={() => {}} />
  </MemoryRouter></Providers>);
  expect(screen.getAllByText('Final receiver API connection').length).toBeGreaterThan(0);
  expect(screen.queryByText('HTTP calls')).toBeNull();
  expect(screen.queryByText('Calls unknown')).toBeNull();
  expect(screen.queryByText('17 calls')).toBeNull();
  expect(screen.getByText('Source', { selector: 'dt' }).nextElementSibling).not.toHaveTextContent('Log');
});
function setup(id: string, initial: Graph = FLOW_GRAPH, total: number | null = null) {
  const client = testQueryClient();
  const onRelations = vi.fn(), onConnection = vi.fn(), onPick = vi.fn();
  const tree = (graph: Graph, selected = id) => <Providers client={client}><MemoryRouter><NodePanel key={selected}
    view={buildView(graph).nodes.find(n => n.id === selected)!} nodes={graph.nodes} edges={graph.edges}
    runId="run-20261106-0900" apiTotal={total} labelOf={key => graph.nodes.find(n => n.id === key)?.label ?? key}
    onRelations={onRelations} onConnection={onConnection} onPick={onPick} onExplore={() => {}} /></MemoryRouter></Providers>;
  const result = render(tree(initial));
  return { ...result, onRelations, onConnection, onPick, update: (graph: Graph, selected = id) => result.rerender(tree(graph, selected)) };
}
const tab = (name: string) => pressTab(screen.getByRole('tab', { name }));
const items = (name: string) => within(screen.getByRole('list', { name })).getAllByRole('listitem');

describe('flow node perspectives', () => {
  it('shows direction counts without redundant totals and keeps connection actions distinct', () => {
    const graph = { ...FLOW_GRAPH, edges: FLOW_GRAPH.edges.map(e => e.source === ORDER && e.target === ORDERS_DB
      ? { ...e, observed: false, count: 0, labels: ['account_number'], labels_estimated: true } : e) };
    const view = setup(ORDER, graph, 120);
    expect(screen.getByRole('button', { name: 'Explore nearby connections' })).toBeInTheDocument();
    const incoming = screen.getByRole('list', { name: 'Incoming' });
    const section = incoming.closest('section')!;
    expect(within(section).getByRole('heading')).toHaveTextContent(`Incoming (${within(incoming).getAllByRole('listitem').length})`);
    expect(section).not.toHaveTextContent(/\d+ of \d+/);
    const outgoing = screen.getByRole('list', { name: 'Outgoing' });
    const row = within(outgoing).getByRole('button', { name: 'store' }).closest('li')!;
    expect(within(row).getByText('Calls unknown')).toBeInTheDocument();
    expect(within(row).getByText('Data store')).toBeInTheDocument();
    expect(within(row).queryByText('Sensitive data:')).toBeNull();
    expect(within(row).queryByText('account_number')).toBeNull();
    expect(within(row).queryByText('Estimated')).toBeNull();
    const details = within(row).getByRole('button', { name: 'View Outgoing connection with store' });
    expect(details).toHaveTextContent('View Details');
    fireEvent.click(details);
    expect(view.onConnection).toHaveBeenCalledWith(ORDERS_DB);
  });

  it('keeps bounded lists informative while showing only part of their contents', () => {
    const hosts = Array.from({ length: 45 }, (_, i) => `host-${i}`);
    setup(ORDER, { ...FLOW_GRAPH, nodes: FLOW_GRAPH.nodes.map(n => n.id === ORDER ? { ...n, hosts } : n) });
    tab('Hosts');
    const section = screen.getByRole('list', { name: 'Hosts' }).closest('section')!;
    expect(within(section).getByRole('heading')).toHaveTextContent('Hosts (45)');
    expect(section).toHaveTextContent('20 of 45');
  });

  it.each([ORDER, GATEWAY, CLIENTS, ORDERS_DB, PG])('keeps type/name and Source visible for %s without eager API reads', async id => {
    const requests = recordRequests();
    const view = setup(id);
    expect(screen.getByRole('heading', { level: 3 })).toHaveTextContent(nodeLabel(FLOW_GRAPH.nodes.find(n => n.id === id)!));
    expect(document.querySelector('[data-node-sources]')!.textContent).not.toBe('');
    expect(screen.getByRole('tab', { name: 'Connections' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.queryByRole('list', { name: 'API' })).toBeNull();
    expect(requests().some(u => u.pathname === '/api/v1/apis')).toBe(false);
    if (id === GATEWAY) {
      expect(screen.getByRole('list', { name: 'Routed Services' })).toBeInTheDocument();
      expect(screen.getByRole('tab', { name: 'API' })).not.toHaveTextContent(/\d/);
      fireEvent.click(within(screen.getByRole('list', { name: 'Routed Services' })).getByRole('button', { name: 'View Routed Services connection with order-service' }));
      expect(view.onConnection).toHaveBeenCalledWith(ORDER);
    }
  });

  it('keeps unavailable source unknown on nodes and relationships', () => {
    const graph = { ...FLOW_GRAPH, nodes: FLOW_GRAPH.nodes.map(n => ({ ...n, sources: { code: false, spec: false, log: false } })) };
    const rendered = setup(CLIENTS, graph);
    expect(document.querySelector('[data-node-sources]')!).toHaveTextContent('—');
    rendered.unmount();
    render(<Providers client={testQueryClient()}><MemoryRouter><EdgePanel runId="run-20261106-0900" title="Unknown" parts={[]} labelOf={id => id} onClose={() => {}} /></MemoryRouter></Providers>);
    expect(screen.getByText('Source', { selector: 'dt' }).nextElementSibling).toHaveTextContent('—');
  });

  it('does not turn1000 legacy preview IPs into a full searchable population', async () => {
    const ips = Array.from({ length: 1000 }, (_, i) => `10.0.${Math.floor(i / 250)}.${i % 250 + 1}`);
    const graph = { ...FLOW_GRAPH, nodes: FLOW_GRAPH.nodes.map(n => n.id === CLIENTS ? { ...n, client_origin: null, ips: [...ips, ips[0]!] } : n) };
    mockState.flow = graph;
    const view = setup(CLIENTS, graph);
    tab('Source IPs');
    await screen.findByText('Legacy data has no searchable address snapshot. Reanalysis is required.');
    expect(screen.queryByRole('list', { name: 'Provided IPs' })).toBeNull();
    view.update({ ...graph, nodes: graph.nodes.map(n => n.id === CLIENTS ? { ...n, ips: ips.slice(0, 3) } : n) });
    expect(screen.queryByRole('list', { name: 'Indexed source IPs' })).toBeNull();
    view.update(FLOW_GRAPH, ORDER);
    expect(screen.queryByRole('tab', { name: 'Source IPs' })).toBeNull();
    expect(screen.getByRole('tab', { name: 'Connections' })).toHaveAttribute('aria-selected', 'true');
  });

  it('bounds and searches hosts and database tables without guessing storage/query facts', () => {
    const hosts = Array.from({ length: 45 }, (_, i) => `host-${String(i).padStart(3, '0')}`);
    const tables = Array.from({ length: 45 }, (_, i) => ({ name: `table_${String(i).padStart(3, '0')}`, schema: 'public', operation: 'read' as const, by_api: [] }));
    const graph = { ...FLOW_GRAPH, nodes: FLOW_GRAPH.nodes.map(n => n.id === ORDER ? { ...n, hosts } : n),
      edges: FLOW_GRAPH.edges.map(e => e.target === ORDERS_DB ? { ...e, tables } : e) };
    const view = setup(ORDER, graph);
    tab('Hosts');
    expect(items('Hosts')).toHaveLength(20);
    fireEvent.change(screen.getByRole('textbox', { name: 'Search Hosts' }), { target: { value: 'host-044' } });
    expect(items('Hosts')).toHaveLength(1);
    view.update(graph, ORDERS_DB);
    expect(screen.getByText('System', { selector: 'dt' }).nextElementSibling).toHaveTextContent('postgresql');
    expect(screen.getByRole('list', { name: 'Incoming' })).toBeInTheDocument();
    tab('Tables');
    expect(items('Tables')).toHaveLength(20);
    fireEvent.change(screen.getByRole('textbox', { name: 'Search Tables' }), { target: { value: 'table_044' } });
    expect(items('Tables')).toHaveLength(1);
    expect(screen.getByText('Read')).toBeInTheDocument();
    expect(screen.queryByText(/SQL execution|storage usage/i)).toBeNull();
  });

  it('shows which APIs reach a table, which of them are external, and the external APIs that reach it through calls', async () => {
    const api = (path: string, external: boolean) => ({ api_ref: 'ref' + path.replace(/\W/g, ''), method: 'POST', path, service: 'order-service', external });
    server.use(http.get('/api/v1/flow/table-reach', ({ request }) => {
      expect(new URL(request.url).searchParams.get('node')).toBe(ORDERS_DB);
      return HttpResponse.json({ node: ORDERS_DB, tables: [{ schema: 'public', name: 'orders', operations: ['write'], labels: ['PHONE'],
        apis: [api('/orders', false)], unidentified_apis: 1,
        external_entries: [{ ...api('/api/orders', true), service: 'api-gateway', via: api('/orders', false), calls: 1 }] }] });
    }));
    setup(ORDERS_DB);
    tab('Related APIs');
    const direct = await screen.findByRole('list', { name: 'APIs that read or write it' });
    expect(direct).toHaveTextContent('/orders');
    expect(within(direct).queryByText('External')).toBeNull();
    expect(screen.getByText('1 APIs not identified')).toBeInTheDocument();
    const outside = screen.getByRole('list', { name: 'External APIs that reach it' });
    expect(outside).toHaveTextContent('/api/orders');
    expect(within(outside).getByText('External')).toBeInTheDocument();
    expect(outside).toHaveTextContent('Through POST /orders, 1 call away');
  });

  it('names a database whose address the code does not give by its kind, and says the address is unknown', async () => {
    const mongo = 'db:unresolved/order-service/mongodb';
    const graph = {
      ...FLOW_GRAPH,
      nodes: [...FLOW_GRAPH.nodes, { ...FLOW_GRAPH.nodes.find(n => n.id === ORDERS_DB)!, id: mongo, label: 'MongoDB',
        system: 'mongodb', hosts: [], address_unresolved: true, sources: { code: true, spec: false, log: false } }],
      edges: [...FLOW_GRAPH.edges, { ...FLOW_GRAPH.edges.find(e => e.target === ORDERS_DB)!, id: `${ORDER}->${mongo}#database`,
        target: mongo, code: 'candidate' as const, observed: false, count: 0,
        tables: [{ name: 'Member', schema: null, operation: 'write' as const, by_api: ['order-service:POST:/members'] }] }],
    };
    server.use(http.get('/api/v1/flow/table-reach', ({ request }) => {
      expect(new URL(request.url).searchParams.get('node')).toBe(mongo);
      return HttpResponse.json({ node: mongo, tables: [{ schema: null, name: 'Member', operations: ['write'], labels: [],
        apis: [{ api_ref: 'refmembers', method: 'POST', path: '/members', service: 'order-service', external: false }],
        unidentified_apis: 0, external_entries: [] }] });
    }));
    setup(mongo, graph);
    expect(screen.getByRole('heading', { level: 3 })).toHaveTextContent('MongoDB (address unknown)');
    expect(screen.getByText('Address', { selector: 'dt' }).nextElementSibling).toHaveTextContent('Not found in code');
    expect(screen.getByText('System', { selector: 'dt' }).nextElementSibling).toHaveTextContent('mongodb');
    const view = buildView(graph);
    expect(view.nodes.filter(n => n.unresolvedDatabase)).toEqual([]);
    tab('Tables');
    expect(items('Tables')[0]).toHaveTextContent('Member');
    tab('Related APIs');
    expect(await screen.findByRole('list', { name: 'APIs that read or write it' })).toHaveTextContent('/members');
    // a resolved database keeps its own name
    expect(nodeLabel(FLOW_GRAPH.nodes.find(n => n.id === ORDERS_DB)!)).toBe('store');
  });

  it('bounds peer lists and retains independent node/connection actions and Source', () => {
    const destinations = Array.from({ length: 45 }, (_, i) => ({ ...FLOW_GRAPH.nodes.find(n => n.id === ORDER)!, id: `svc:peer-${String(i).padStart(3, '0')}`, label: `peer-${String(i).padStart(3, '0')}` }));
    const graph = { nodes: [FLOW_GRAPH.nodes.find(n => n.id === GATEWAY)!, ...destinations], unresolved: [],
      edges: destinations.map(n => ({ ...FLOW_GRAPH.edges[0]!, id: `${GATEWAY}->${n.id}`, source: GATEWAY, target: n.id, kind: 'route' as const, code: 'resolved' as const })) };
    const view = setup(GATEWAY, graph);
    expect(items('Routed Services')).toHaveLength(20);
    fireEvent.change(screen.getByRole('textbox', { name: 'Search Routed Services' }), { target: { value: 'peer-044' } });
    expect(items('Routed Services')).toHaveLength(1);
    fireEvent.click(screen.getByRole('button', { name: 'peer-044' }));
    expect(view.onPick).toHaveBeenCalledWith('svc:peer-044');
    fireEvent.click(screen.getByRole('button', { name: 'View Routed Services connection with peer-044' }));
    expect(view.onConnection).toHaveBeenCalledWith('svc:peer-044');
  });

  it('shows external caller/API evidence with estimates and no invented organization identity', () => {
    setup(PG);
    expect(screen.getByRole('list', { name: 'Incoming' })).toHaveTextContent('payment-service');
    expect(screen.getByText('Labels', { selector: 'span' })).toBeInTheDocument();
    tab('Related APIs');
    expect(screen.getByRole('list', { name: 'Related APIs' })).toHaveTextContent('/payments');
    expect(screen.queryByText(/Registered|Organization|Company/)).toBeNull();
  });

  it('marks external classifications estimated only when the edge metadata says so', () => {
    const graph = { ...FLOW_GRAPH, edges: FLOW_GRAPH.edges.map(e => e.target === PG ? { ...e, apis: e.apis.map(a => ({ ...a, estimated: true })) } : e) };
    setup(PG, graph);
    expect(screen.getAllByText('Estimated').length).toBeGreaterThan(0);
  });

  it('bounds relationship API pairs and searches the provided edge metadata', () => {
    const original = FLOW_GRAPH.edges.find(e => e.apis.length)!;
    const apis = Array.from({ length: 45 }, (_, i) => ({ ...original.apis[0]!, from_api: `order-service:GET:/pair-${i}` }));
    render(<Providers client={testQueryClient()}><MemoryRouter><EdgePanel runId="run-20261106-0900" title="Relation" parts={[{ ...original, apis }]} labelOf={id => id} onClose={() => {}} /></MemoryRouter></Providers>);
    expect(screen.getByText('Source', { selector: 'dt' }).nextElementSibling).toHaveTextContent('Code, Log');
    expect(document.querySelectorAll('[data-api-pair]')).toHaveLength(20);
    fireEvent.change(screen.getByRole('textbox', { name: 'Search APIs on This Line' }), { target: { value: '/pair-44' } });
    expect(document.querySelectorAll('[data-api-pair]')).toHaveLength(1);
    expect(screen.getByRole('link', { name: /pair-44/ })).toBeInTheDocument();
  });

  it('shows the package implementation location on the associated API pair', () => {
    const edge = FLOW_GRAPH.edges.find(e => e.apis.length)!;
    const site = { file: 'packages/report-plugin@1.2.3/lib/list.js', line: 19 };
    const apis = [{ ...edge.apis[0]!, package_sites: [site] }];
    render(<Providers client={testQueryClient()}><MemoryRouter><EdgePanel runId="run-20261106-0900" title="Relation" parts={[{ ...edge, apis }]} labelOf={id => id} onClose={() => {}} /></MemoryRouter></Providers>);
    expect(screen.getByText(`${site.file}:19`)).toBeInTheDocument();
  });
});

describe('service API server paging', () => {
  it('requests one page, deduplicates rows across pages, retries errors and resets search/context', async () => {
    const data = Array.from({ length: 35 }, (_, i) => ({ ...API_DETAILS[0]!, service: 'order-service', api_key: `order-service:GET:/flow-${i}`, method: 'GET', path_template: `/flow-${i}` }));
    let fail = true;
    server.use(http.get('/api/v1/apis', ({ request }) => {
      const url = new URL(request.url);
      expect(url.searchParams.get('limit')).toBe('10');
      expect(url.searchParams.get('run_id')).toBe('run-20261106-0900');
      if (url.searchParams.get('q')) return HttpResponse.json({ items: data.filter(a => a.path_template === url.searchParams.get('q')), next_cursor: null });
      if (!url.searchParams.get('cursor')) return HttpResponse.json({ items: data.slice(0, 10), next_cursor: 'second' });
      if (fail) { fail = false; return HttpResponse.error(); }
      return HttpResponse.json({ items: [data[0], ...data.slice(10, 19)], next_cursor: null });
    }));
    const requests = recordRequests();
    const view = setup(ORDER, FLOW_GRAPH, 35);
    tab('API');
    await waitFor(() => expect(items('API')).toHaveLength(10));
    expect(requests().filter(u => u.pathname === '/api/v1/apis')).toHaveLength(1);
    expect(requests().some(u => u.searchParams.has('sensitive'))).toBe(false);
    fireEvent.click(screen.getByRole('button', { name: 'Next API page' }));
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(items('API')).toHaveLength(10);
    fireEvent.click(screen.getByRole('button', { name: 'Try Again' }));
    await waitFor(() => expect(items('API')).toHaveLength(9));
    expect(items('API').some(li => li.getAttribute('data-api') === data[0]!.api_key)).toBe(false);
    expect(screen.getByText('19 of 35 loaded')).toBeInTheDocument();
    fireEvent.change(screen.getByRole('textbox', { name: 'Search method or path' }), { target: { value: '/flow-34' } });
    expect(screen.queryByRole('list', { name: 'API' })).toBeNull();
    await waitFor(() => expect(items('API')).toHaveLength(1));
    const button = screen.getByRole('button', { name: 'View relations for GET /flow-34' });
    fireEvent.click(button);
    expect(view.onRelations).toHaveBeenCalledWith(expect.objectContaining({ api_key: 'order-service:GET:/flow-34' }));
    expect(within(button.closest('li')!).getByRole('link')).toHaveAttribute('href', expect.stringMatching(/^\/apis\//));
    view.update(FLOW_GRAPH, GATEWAY);
    tab('API');
    expect(screen.getByRole('textbox', { name: 'Search method or path' })).toHaveValue('');
  });

  it('retries an initial API page error and distinguishes a successful empty search', async () => {
    let fail = true;
    server.use(http.get('/api/v1/apis', () => { if (fail) { fail = false; return HttpResponse.error(); }
      return HttpResponse.json({ items: [], next_cursor: null }); }));
    setup(ORDER);
    tab('API');
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Try Again' }));
    await screen.findByText('No additional APIs on this page.');
    fireEvent.change(screen.getByRole('textbox', { name: 'Search method or path' }), { target: { value: '/absent' } });
    expect(await screen.findByText('No APIs match this search.')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).toBeNull();
  });
});

it('bounds actual request rows and preserves exact path selection; empty traces stay unavailable', () => {
  const onSelect = vi.fn();
  const props = { focusLabel: 'order-service', selected: null, onSelect, labelOf: (id: string) => id,
    hasMore: false, loadingMore: false, onMore: () => {}, moreError: null };
  const traces = Array.from({ length: 45 }, (_, i) => ({ ...TRACES[0]!, trace_id: `trace-${i}` }));
  const view = render(<Providers client={testQueryClient()}><TracePanel {...props} traces={traces} /></Providers>);
  expect(items('Requests')).toHaveLength(20);
  fireEvent.click(within(items('Requests')[0]!).getByRole('button'));
  expect(onSelect).toHaveBeenCalledWith('trace-0');
  view.rerender(<Providers client={testQueryClient()}><TracePanel {...props} traces={[]} /></Providers>);
  expect(screen.getByText('Request traces are unavailable in this response.')).toBeInTheDocument();
  expect(screen.queryByRole('list', { name: 'Requests' })).toBeNull();
});
