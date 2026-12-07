import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import type { ClientOrigin, FlowNode } from '../../api/types';
import { FLOW_GRAPH, CLIENTS, GATEWAY, ORDER, ORDERS_DB } from '../../mocks/flow';
import { flowLayers } from '../../mocks/flow';
import { mockState } from '../../mocks/handlers';
import { buildView } from '../../flow/view';
import { nodeLabel } from '../../flow/grouping';
import { hintOf, pressTab, Providers, recordRequests, renderApp, testQueryClient } from '../../test/render';
import { NodePanel } from './panel';

const metadata = (scope: ClientOrigin['scope']): ClientOrigin => ({ scope,
  partner_name: scope === 'partner' ? 'Configured A' : null, partner_cidrs: scope === 'partner' ? ['198.51.100.0/24'] : [],
  settings_version: 7, ip_count: 1, ips_truncated: false, complete: true, reasons: [] });
const client = (origin: ClientOrigin | null | undefined): FlowNode => ({ ...FLOW_GRAPH.nodes.find(n => n.id === CLIENTS)!,
  id: 'opaque-id-with-no-scope', label: 'misleading-current-name', ips: ['198.51.100.1'], exposed: true, client_origin: origin });
function renderNode(node: FlowNode, total: number | null = null) {
  const nodes = FLOW_GRAPH.nodes.some(n => n.id === node.id) ? FLOW_GRAPH.nodes.map(n => n.id === node.id ? node : n) : [...FLOW_GRAPH.nodes, node];
  const graph = { ...FLOW_GRAPH, nodes };
  mockState.flow = graph;
  return render(<Providers client={testQueryClient()}><MemoryRouter><NodePanel view={buildView(graph).nodes.find(n => n.id === node.id)!}
    nodes={nodes} edges={graph.edges} runId="run-20261106-0900" apiTotal={total} labelOf={id => id}
    onPick={() => {}} onConnection={() => {}} onRelations={() => {}} onExplore={() => {}} /></MemoryRouter></Providers>);
}
const fact = (label: string) => screen.getByText(label, { selector: 'dt' }).nextElementSibling!;

describe('client origin presentation', () => {
  it.each(['public', 'partner', 'internal', 'unknown', 'legacy', null, undefined] as const)('renders %s scope without reading labels/ids as classification', scope => {
    const node = client(scope ? metadata(scope) : scope);
    renderNode(node);
    expect(screen.getByRole('heading', { level: 3 })).toHaveTextContent(nodeLabel(node));
    expect(document.querySelector('[data-node-sources]')!).toHaveTextContent('Log');
    expect(screen.queryByText('Public', { exact: true })).toBeNull(); // API Public badge is not a source-scope badge.
    if (!scope || scope === 'legacy') {
      expect(fact('Known retained IPs')).toHaveTextContent('—');
      expect(screen.queryByText('Legacy aggregate, scope unseparated.')).toBeNull();
      pressTab(screen.getByRole('tab', { name: 'Source IPs' }));
      expect(fact('IP attribution')).toHaveTextContent('Legacy aggregate, scope unseparated.');
      expect(screen.getAllByText('Legacy aggregate, scope unseparated.')).toHaveLength(1);
    }
  });

  it('keeps known retained counts, partial attribution and sampled preview separate', async () => {
    const node = { ...client({ ...metadata('public'), ip_count: 4096, complete: false, ips_truncated: true, reasons: ['incomplete_ip_counts'] }),
      ips: Array.from({ length: 100 }, (_, i) => `198.51.100.${i + 1}`) };
    renderNode(node);
    expect(fact('Known retained IPs')).toHaveTextContent('4,096');
    expect(screen.getByText('Partial IP attribution')).toBeInTheDocument();
    pressTab(screen.getByRole('tab', { name: 'Source IPs' }));
    expect(fact('IP attribution')).toHaveTextContent('Partial IP attribution');
    expect(fact('IP preview')).toHaveTextContent('100 provided IPsSampled IP preview.');
    await screen.findByText('Address snapshot unavailable. Remap or reanalyse the source data; the graph preview is not a search fallback.');
    expect(screen.queryByRole('list', { name: 'Provided IPs' })).toBeNull();
    expect(fact('Snapshot IP total')).toHaveTextContent('—');
    expect(fact('Known retained IPs')).toHaveTextContent('4,096');
  });

  it('marks a retained subset partial even when all retained preview IPs fit', () => {
    renderNode(client({ ...metadata('partner'), ip_count: 1, ips_truncated: false, complete: false }));
    pressTab(screen.getByRole('tab', { name: 'Source IPs' }));
    expect(fact('IP attribution')).toHaveTextContent('Partial IP attribution');
    expect(fact('IP preview')).toHaveTextContent('All retained IPs provided.');
  });

  it('keeps unknown remainder totals unknown and distinguishes known zero valid IPs', () => {
    const view = renderNode(client({ ...metadata('unknown'), ip_count: null, ips_truncated: true, complete: false, reasons: ['incomplete_ip_counts'] }));
    expect(fact('Known retained IPs')).toHaveTextContent('—');
    pressTab(screen.getByRole('tab', { name: 'Source IPs' }));
    expect(fact('IP attribution')).toHaveTextContent('Partial IP attribution');
    view.unmount();
    renderNode({ ...client({ ...metadata('unknown'), ip_count: 0, reasons: ['missing_or_invalid_ip'] }), ips: [] });
    expect(fact('Known retained IPs')).toHaveTextContent('0');
    pressTab(screen.getByRole('tab', { name: 'Source IPs' }));
    expect(fact('IP preview')).toHaveTextContent('Some source IPs are missing or invalid.');
  });

  it('shows historical Partner name/version/ranges separately from Log Source without settings fetches', () => {
    const requests = recordRequests();
    renderNode(client({ ...metadata('partner'), partner_cidrs: Array.from({ length: 30 }, (_, i) => `198.51.${i}.0/24`) }));
    expect(screen.getByRole('heading', { level: 3 })).toHaveTextContent('Configured A');
    pressTab(screen.getByRole('tab', { name: 'Configuration' }));
    expect(document.querySelector('[data-node-sources]')!).toHaveTextContent('Log');
    expect(document.querySelector('[data-node-sources]')!).not.toHaveTextContent('Code');
    expect(fact('Settings snapshot')).toHaveTextContent('7');
    expect(within(screen.getByRole('list', { name: 'Matched Partner ranges' })).getAllByRole('listitem')).toHaveLength(20);
    expect(requests().some(u => /settings|access-scope/.test(u.pathname))).toBe(false);
  });

  it('renders configured names as literal text and never translates them as UI labels', () => {
    const name = '<img src=x onerror=alert(1)>';
    renderNode(client({ ...metadata('partner'), partner_name: name }));
    expect(screen.getByRole('heading', { level: 3 })).toHaveTextContent(name);
    expect(document.querySelector('img')).toBeNull();
  });
});

it.each([0, null, 1])('hides only confirmed-zero Gateway API destinations (total %s)', total => {
  renderNode(FLOW_GRAPH.nodes.find(n => n.id === GATEWAY)!, total);
  expect(!!screen.queryByRole('tab', { name: 'API' })).toBe(total !== 0);
  expect(!!screen.queryByRole('link', { name: 'View in Inventory' })).toBe(total !== 0);
  expect(screen.getByRole('list', { name: 'Routed Services' })).toBeInTheDocument();
});

it('retains the API perspective and Inventory link for an ordinary service with zero APIs', () => {
  renderNode(FLOW_GRAPH.nodes.find(n => n.id === ORDER)!, 0);
  expect(screen.getByRole('tab', { name: 'API' })).toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'View in Inventory' })).toBeInTheDocument();
});

it('keeps table-to-API evidence linked and bounded without fetching Inventory rows', async () => {
  const keys = Array.from({ length: 45 }, (_, i) => `order-service:GET:/table-api-${i}`);
  const graph = { ...FLOW_GRAPH, edges: FLOW_GRAPH.edges.map(e => e.target === ORDERS_DB ? { ...e,
    tables: [{ name: 'orders', schema: 'public', operation: 'read' as const, by_api: keys }] } : e) };
  const requests = recordRequests();
  render(<Providers client={testQueryClient()}><MemoryRouter><NodePanel view={buildView(graph).nodes.find(n => n.id === ORDERS_DB)!}
    nodes={graph.nodes} edges={graph.edges} runId="run-20261106-0900" apiTotal={null} labelOf={id => id}
    onPick={() => {}} onConnection={() => {}} onRelations={() => {}} onExplore={() => {}} /></MemoryRouter></Providers>);
  pressTab(screen.getByRole('tab', { name: 'Tables' }));
  fireEvent.click(screen.getByRole('button', { name: 'View APIs for orders' }));
  expect(screen.getByRole('tab', { name: 'Related APIs' })).toHaveAttribute('aria-selected', 'true');
  expect(within(screen.getByRole('list', { name: 'Related APIs' })).getAllByRole('link')).toHaveLength(20);
  fireEvent.change(screen.getByRole('textbox', { name: 'Search Related APIs' }), { target: { value: '/table-api-44' } });
  expect(within(screen.getByRole('list', { name: 'Related APIs' })).getByRole('link')).toHaveAttribute('href', expect.stringMatching(/^\/apis\//));
  expect(await hintOf(screen.getByText('Mapping evidence'))).toContain('Table/API links are mapping evidence, not query traces.');
  expect(requests().some(u => u.pathname === '/api/v1/apis')).toBe(false);
});

it('selects and explores typed origins using actual ids and recovers after a layer removes them', async () => {
  const source = client(metadata('partner'));
  const service = FLOW_GRAPH.nodes.find(n => n.id === ORDER)!;
  const nodes = [source, service];
  const edges = [{ ...FLOW_GRAPH.edges[0]!, id: 'entry-to-service', source: source.id, target: ORDER }];
  mockState.flow = { nodes, edges, unresolved: [], layers: flowLayers(nodes, edges) };
  mockState.traces = [];
  const requests = recordRequests();
  renderApp('/flows');
  await waitFor(() => expect(document.querySelector(`[data-node="${source.id}"]`)).toBeTruthy());
  fireEvent.click(document.querySelector(`[data-node="${source.id}"]`)!);
  expect(within(screen.getByRole('complementary', { name: 'Details' })).getByRole('heading', { level: 3 })).toHaveTextContent('Configured A');
  fireEvent.click(screen.getByRole('button', { name: 'Explore nearby connections' }));
  await screen.findByText('Request traces are unavailable in this response.');
  expect(requests().find(u => u.pathname.endsWith('/flow/explore'))!.searchParams.get('focus')).toBe(source.id);
  fireEvent.click(screen.getByRole('button', { name: 'Log' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('is not in the graph for these layers');
  fireEvent.click(screen.getByRole('button', { name: 'Log' }));
  expect(await screen.findByText('Request traces are unavailable in this response.')).toBeInTheDocument();
});
