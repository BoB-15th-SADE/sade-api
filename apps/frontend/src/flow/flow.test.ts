import { describe, expect, it } from 'vitest';
import type { FlowEdge, FlowNode } from '../api/types';
import {
  CACHE_DB,
  CATALOG,
  CATALOG_DB,
  CLIENTS,
  FLOW_DATASETS,
  FLOW_GRAPH,
  GATEWAY,
  ORDER,
  ORDERS_DB,
  PAYMENT,
  PG,
  SMTP,
  USER,
  USERS_DB,
  type FlowDatasetName,
} from '../mocks/flow';
import type { ApiListItem } from '../api/types';
import { LEGACY_PRIORITY } from '../mocks/priority';
import { CALL_STEPS, callStep, countShown, edgeLook, EXTERNAL_COLOR, LINE_GREY, lineFlow, LINE_FLOWS } from './appearance';
import { layoutInput } from './drawing';
import { attackPaths } from './exposure';
import { sameServer } from './grouping';
import { layoutGraph, toElk, trunksFor } from './layout';
import { drawnLines, lineEdge, lineLit } from './lines';
import { accessReading, apiPriority, apiRelations, databaseReading, neighbours, peers } from './panels';
import { neighbourhood, pathsOnView, tracePath } from './trace';
import { buildView, strongestCode, type FlowView } from './view';

const { nodes, edges } = FLOW_GRAPH;
const DATASETS = Object.keys(FLOW_DATASETS) as FlowDatasetName[];
const graphOf = (name: FlowDatasetName) => FLOW_DATASETS[name]().graph;
const edgeBetween = (view: FlowView, source: string, target: string) => view.edges.find(e => e.source === source && e.target === target);

// Small graphs for the rules. Ids say the type: c = Clients, s = service, d = database, x = outside.
const n = (id: string, extra: Partial<FlowNode> = {}): FlowNode => ({
  id,
  type: id.startsWith('c') ? 'clients' : id.startsWith('d') ? 'database' : id.startsWith('x') ? 'external' : 'service',
  label: id,
  sources: { code: true, spec: false, log: true },
  hosts: [],
  ips: id.startsWith('c') ? ['203.0.113.1'] : [],
  system: null,
  sensitive: false,
  exposed: false,
  bypass: false,
  client_origin: id.startsWith('c') ? { scope: 'public', partner_name: null, partner_cidrs: [], settings_version: 1, ip_count: 1, ips_truncated: false, complete: true, reasons: [] } : null,
  ...extra,
});
const e = (source: string, target: string, kind: FlowEdge['kind'] = 'http', code: FlowEdge['code'] = 'resolved', count = 1): FlowEdge => ({
  id: `${source}->${target}#${kind}`, source, target, kind, code, observed: count > 0, count,
  apis: [], tables: [], labels: [], labels_estimated: kind === 'database',
});

describe('the fake datasets', () => {
  it('cover the shapes customer data comes in', () => {
    const code = graphOf('code-only');
    expect(code.nodes.some(x => x.type === 'clients')).toBe(false);
    expect(code.nodes.every(x => x.hosts.length === 0)).toBe(true);
    expect(code.edges.every(x => x.code !== null && !x.observed)).toBe(true);
    const logs = graphOf('logs-only');
    expect(logs.edges.every(x => x.code === null && x.observed)).toBe(true);
    expect(graphOf('no-servers').nodes.every(x => x.hosts.length === 0)).toBe(true);
    expect(graphOf('large').nodes.filter(x => x.type === 'service').length).toBeGreaterThanOrEqual(30);
  });
});

describe.each(DATASETS)('views of %s', name => {
  const graph = graphOf(name);

  it('draws every Flow node once and every edge once, every mark from the same rule', () => {
    const view = buildView(graph);
    expect(view.nodes.map(v => v.id)).toEqual(graph.nodes.map(x => x.id));
    expect(view.edges.map(x => x.id)).toEqual(graph.edges.filter(x => x.source !== x.target).map(x => x.id));
    // No server nodes: servers live in the panel and the same-server outline.
    expect(view.nodes.some(v => v.id.startsWith('host:'))).toBe(false);
    for (const v of view.nodes) {
      expect(v.exposed).toBe(v.node.exposed);
      expect(v.sensitive).toBe(v.node.type === 'service' && v.node.sensitive);
    }
  });
});

describe('roles and servers', () => {
  it('finds gateways by route edges from code, never by name', () => {
    const graph = {
      nodes: [n('s-edge-router'), n('s-api-gateway'), n('s-orders')],
      // edge-router routes in code; api-gateway's route was only seen in logs (code null).
      edges: [e('s-edge-router', 's-orders', 'route', 'candidate'), e('s-api-gateway', 's-orders', 'route', null)],
      unresolved: [],
    };
    const roles = Object.fromEntries(buildView(graph).nodes.map(v => [v.id, v.role]));
    expect(roles).toEqual({ 's-edge-router': 'gateway', 's-api-gateway': 'service', 's-orders': 'service' });
  });

  it('finds the services that share a server with one service', () => {
    const order = nodes.find(x => x.id === ORDER)!;
    // payment-service is on app-01 and app-02, so it shares app-01 with order-service.
    expect([...sameServer(order, nodes)].sort()).toEqual([CATALOG, PAYMENT].sort());
    expect(sameServer(nodes.find(x => x.id === USER)!, nodes).size).toBe(0);
  });

  it('marks Public from the node, not from the lines drawn', () => {
    expect(buildView(FLOW_GRAPH).nodes.filter(v => v.exposed).map(v => v.id)).toEqual([GATEWAY, ORDER, USER, CATALOG]);
    // A Clients line alone does not make a node Public, and a node with no line can be Public.
    const graph = { nodes: [n('c'), n('s1'), n('s2', { exposed: true })], edges: [e('c', 's1')], unresolved: [] };
    expect(buildView(graph).nodes.filter(v => v.exposed).map(v => v.id)).toEqual(['s2']);
  });

  it('draws a call between two services on one server as a line', () => {
    const graph = { nodes: [n('s1', { hosts: ['h'] }), n('s2', { hosts: ['h'] })], edges: [e('s1', 's2')], unresolved: [] };
    expect(buildView(graph).edges).toHaveLength(1);
  });

  it('ranks the surest code first', () => {
    expect(strongestCode([null, 'candidate'])).toBe('candidate');
    expect(strongestCode(['candidate', 'resolved', null])).toBe('resolved');
    expect(strongestCode([null, null])).toBeNull();
  });
});


describe('attackPaths', () => {
  it('keeps paths from Clients through a sensitive service to a database or outside target', () => {
    const paths = attackPaths(FLOW_GRAPH);
    expect(paths.edges.has(`${GATEWAY}->${CATALOG}#route`)).toBe(false);
    expect(paths.edges.has(`${CATALOG}->${CATALOG_DB}#database`)).toBe(false);
    expect([...paths.nodes].sort()).toEqual([CLIENTS, GATEWAY, ORDER, PAYMENT, USER, ORDERS_DB, USERS_DB, CACHE_DB, PG, SMTP].sort());
    expect(paths.edges.size).toBe(edges.length - 2);
  });

  it('needs Clients: code-only data has no attack path', () => {
    expect(attackPaths(graphOf('code-only')).edges.size).toBe(0);
    expect(attackPaths(graphOf('logs-only')).edges.size).toBeGreaterThan(0);
  });

  it('every lit line in the big dataset lies between lit nodes', () => {
    const graph = graphOf('large');
    const paths = attackPaths(graph);
    expect(paths.edges.size).toBeGreaterThan(0);
    for (const x of graph.edges.filter(y => paths.edges.has(y.id))) {
      expect(paths.nodes.has(x.source) && paths.nodes.has(x.target)).toBe(true);
    }
  });

  it('needs the sensitive node before the end, and an end after it', () => {
    const graph = {
      nodes: [n('c'), n('s-plain'), n('s-secret', { sensitive: true }), n('d1', { sensitive: true })],
      edges: [e('c', 's-plain'), e('s-plain', 'd1', 'database'), e('s-plain', 's-secret')],
    };
    expect(attackPaths(graph)).toEqual({ nodes: new Set(), edges: new Set() });
  });

  it('follows a loop that is the only way past the sensitive node, and stops', () => {
    const graph = {
      nodes: [n('c'), n('s-a'), n('s-b', { sensitive: true }), n('x1')],
      edges: [e('c', 's-a'), e('s-a', 's-b'), e('s-b', 's-a'), e('s-a', 'x1')],
    };
    expect([...attackPaths(graph).edges].sort()).toEqual(graph.edges.map(x => x.id).sort());
  });
});

describe('highlights on the drawn view', () => {
  const loop = [CLIENTS, GATEWAY, ORDER, PAYMENT, ORDER, ORDERS_DB];

  it('lights a request path and every line between neighbours', () => {
    const hit = tracePath(loop, buildView(FLOW_GRAPH));
    expect([...hit.nodes].sort()).toEqual([CLIENTS, GATEWAY, ORDER, ORDERS_DB, PAYMENT].sort());
    expect(hit.edges).toEqual(
      new Set([`${CLIENTS}->${GATEWAY}#http`, `${GATEWAY}->${ORDER}#route`, `${ORDER}->${PAYMENT}#http`, `${PAYMENT}->${ORDER}#http`, `${ORDER}->${ORDERS_DB}#database`]),
    );
  });

  it('reports path nodes the graph does not have', () => {
    const partial = { ...FLOW_GRAPH, nodes: nodes.filter(x => x.id !== PG), edges: edges.filter(x => x.target !== PG) };
    const hit = tracePath([CLIENTS, GATEWAY, ORDER, PAYMENT, PG], buildView(partial));
    expect(hit.missing).toEqual([PG]);
    expect([...hit.edges].some(x => x.includes(PG))).toBe(false);
  });

  it('lights the attack paths on the drawn view', () => {
    const hit = pathsOnView(attackPaths(FLOW_GRAPH), buildView(FLOW_GRAPH));
    expect(hit.nodes.has(ORDER)).toBe(true);
    expect(hit.edges.has(`${CATALOG}->${CATALOG_DB}#database`)).toBe(false);
    expect(hit.nodes.has(CATALOG_DB)).toBe(false);
  });

  it('lights a node under the mouse: itself, its neighbours and the lines between', () => {
    const view = buildView(FLOW_GRAPH);
    const hit = neighbourhood(PAYMENT, view);
    expect([...hit.nodes].sort()).toEqual([PAYMENT, GATEWAY, ORDER, CACHE_DB, PG].sort());
    expect([...hit.edges].sort()).toEqual(view.edges.filter(x => x.source === PAYMENT || x.target === PAYMENT).map(x => x.id).sort());
    expect(hit.nodes.has(CLIENTS)).toBe(false);
  });

});

describe('drawn lines', () => {
  const view = buildView(FLOW_GRAPH);
  const lines = drawnLines(view);
  const lineOf = (a: string, b: string) => lines.find(l => (l.source === a && l.target === b) || (l.source === b && l.target === a));

  it('draws one line per pair of nodes, with arrows both ways when calls go both ways', () => {
    const pairs = new Set(view.edges.map(x => [x.source, x.target].sort().join('|')));
    expect(lines).toHaveLength(pairs.size);
    const loop = lineOf(ORDER, PAYMENT)!;
    expect(loop).toMatchObject({ source: ORDER, target: PAYMENT, both: true, count: 410 + 38 });
    expect(loop.edges.map(x => x.id).sort()).toEqual([`${ORDER}->${PAYMENT}#http`, `${PAYMENT}->${ORDER}#http`]);
    expect(lineOf(GATEWAY, ORDER)).toMatchObject({ source: GATEWAY, both: false });
  });

  it('reads a both-ways line as one merged edge, and lights it when either way is lit', () => {
    const loop = lineOf(ORDER, PAYMENT)!;
    expect(lineEdge(loop)).toMatchObject({ merged: true, source: ORDER, target: PAYMENT, count: 448 });
    expect(lineEdge(lineOf(GATEWAY, ORDER)!).merged).toBe(false);
    expect(lineLit(loop, new Set([`${PAYMENT}->${ORDER}#http`]))).toBe(true);
    expect(lineLit(loop, new Set())).toBe(false);
  });

  it('marks only lines into an outside target', () => {
    expect(lines.filter(l => l.external).map(l => l.target).sort()).toEqual([PG, SMTP].sort());
  });
});

describe('line looks', () => {
  it.each(DATASETS)('%s: grey, or coloured into an outside target', d => {
    const view = buildView(graphOf(d));
    for (const l of drawnLines(view)) {
      const intoExternal = l.edges.some(x => typeIn(view)(x.target) === 'external');
      expect(edgeLook(l).color).toBe(intoExternal ? EXTERNAL_COLOR : LINE_GREY);
    }
  });

  it('has three widths by calls, and hides counts until hovered or chosen', () => {
    expect([0, 99, 100, 999, 1000, 50_000].map(callStep)).toEqual([0, 0, 1, 1, 2, 2]);
    expect(new Set(CALL_STEPS.map(s => s.width)).size).toBe(3);
    expect(countShown('a', { hovered: null, selected: null })).toBe(false);
    expect(countShown('a', { hovered: 'a', selected: null })).toBe(true);
    expect(countShown('a', { hovered: null, selected: 'a' })).toBe(true);
  });
});

describe('layoutGraph (ELK)', () => {
  const placed = async (view: FlowView) => {
    const lines = drawnLines(view);
    const { nodes: ln, edges: le } = layoutInput(view, lines);
    return { lines, layout: await layoutGraph(ln, le), ln, le };
  };

  it.each(DATASETS.filter(d => d !== 'random'))(
    '%s: every node placed, columns left to right, every line right-angled',
    async d => {
      const view = buildView(graphOf(d));
      const { lines, layout } = await placed(view);
      expect(layout.boxes.size).toBe(view.nodes.length);
      const columns = [...new Set(view.nodes.map(v => v.column))].sort((a, b) => a - b);
      for (let i = 0; i + 1 < columns.length; i++) {
        const right = Math.max(...view.nodes.filter(v => v.column === columns[i]).map(v => layout.boxes.get(v.id)!.x + layout.boxes.get(v.id)!.width));
        const left = Math.min(...view.nodes.filter(v => v.column === columns[i + 1]).map(v => layout.boxes.get(v.id)!.x));
        expect(right).toBeLessThan(left);
      }
      for (const column of columns) expect(new Set(view.nodes.filter(v => v.column === column).map(v => layout.boxes.get(v.id)!.x)).size).toBe(1);
      for (const l of lines) {
        const points = layout.routes.get(l.id)!;
        expect(points.length).toBeGreaterThanOrEqual(2);
        for (let i = 1; i < points.length; i++) {
          const straight = Math.abs(points[i]!.x - points[i - 1]!.x) < 0.01 || Math.abs(points[i]!.y - points[i - 1]!.y) < 0.01;
          expect(straight).toBe(true);
        }
      }
    },
  );

  it('bundles a line at no more than one end, the busier one', () => {
    const edges = [
      { id: 'g->a', source: 'g', target: 'a' },
      { id: 'g->b', source: 'g', target: 'b' },
      { id: 'g->c', source: 'g', target: 'c' },
      { id: 'a->db', source: 'a', target: 'db' },
      { id: 'b->db', source: 'b', target: 'db' },
      { id: 'x->y', source: 'x', target: 'y' },
    ];
    const trunks = trunksFor(edges);
    // g sends three lines: they leave g together. db takes two: they enter db together. x->y alone.
    expect(Object.fromEntries(trunks)).toEqual({ 'g->a': 'source', 'g->b': 'source', 'g->c': 'source', 'a->db': 'target', 'b->db': 'target', 'x->y': null });
    const graph = toElk(['g', 'a', 'b', 'c', 'db', 'x', 'y'].map(id => ({ id, column: 0, width: 10, height: 10 })), edges);
    // Shared ports bundle one end at most; a free node endpoint is not a shared port.
    const uses = new Map<string, number>();
    for (const e of graph.edges ?? []) for (const id of [...(e as { sources: string[] }).sources, ...(e as { targets: string[] }).targets]) uses.set(id, (uses.get(id) ?? 0) + 1);
    for (const e of graph.edges ?? []) {
      const ends = [...(e as { sources: string[] }).sources, ...(e as { targets: string[] }).targets];
      expect(ends.filter(x => JSON.parse(x).length === 3 && uses.get(x)! > 1).length).toBeLessThanOrEqual(1);
    }
  });

  it('gives the same layout for the same graph, in any order', async () => {
    const view = buildView(graphOf('large'));
    const { layout, ln, le } = await placed(view);
    const again = await layoutGraph([...ln].reverse(), [...le].reverse());
    expect([...again.boxes].sort()).toEqual([...layout.boxes].sort());
    expect([...again.routes].sort()).toEqual([...layout.routes].sort());
  });
});

const typeIn = (view: FlowView) => (id: string) => {
  const v = view.nodes.find(n => n.id === id);
  return v?.node.type;
};

describe.each(DATASETS)('panels for %s', name => {
  const graph = graphOf(name);

  it('builds every node panel without errors, from contract fields only', () => {
    for (const node of graph.nodes) {
      const { inbound, outbound } = peers(node.id, graph.edges);
      expect(inbound.every(r => graph.edges.some(x => x.target === node.id && x.source === r.id))).toBe(true);
      expect(outbound.every(r => graph.edges.some(x => x.source === node.id && x.target === r.id))).toBe(true);
      expect(() => accessReading(node.id, graph.nodes, graph.edges)).not.toThrow();
      if (node.type === 'database') expect(databaseReading(node.id, graph.edges).services).toEqual(neighbours(node.id, graph.edges).calledBy);
    }
  });
});

describe('line flows (line panel heading)', () => {
  it('reads the sample: route and Clients lines come in, DB lines store, PG goes out', () => {
    const view = buildView(FLOW_GRAPH);
    const flow = (s: string, t: string) => lineFlow(edgeBetween(view, s, t)!, typeIn(view));
    expect(flow(CLIENTS, GATEWAY)).toBe('inbound');
    expect(flow(GATEWAY, ORDER)).toBe('inbound');
    expect(flow(ORDER, PAYMENT)).toBe('internal');
    expect(flow(ORDER, ORDERS_DB)).toBe('store');
    expect(flow(PAYMENT, PG)).toBe('outbound');
    expect(LINE_FLOWS).toEqual(['inbound', 'internal', 'store', 'outbound']);
  });
});

describe('panel facts', () => {
  it('lists who touches a database, its tables and the guessed labels', () => {
    const db = databaseReading(ORDERS_DB, edges);
    expect(db.services).toEqual([ORDER]);
    expect(db.tables.map(t => [t.schema, t.name, t.operations])).toEqual([['public', 'members', ['write']], ['public', 'orders', ['read_write']]]);
    expect(db.labels).toEqual(['ADDRESS', 'EMAIL', 'NAME', 'PHONE']);
    expect(db.estimated).toBe(true);
  });

  it('says why a node is reached from outside: Clients directly, a gateway, or nothing', () => {
    expect(accessReading(ORDER, nodes, edges)).toEqual({ direct: false, gateways: [GATEWAY] });
    expect(accessReading(USER, nodes, edges)).toEqual({ direct: true, gateways: [GATEWAY] });
    expect(accessReading(GATEWAY, nodes, edges)).toEqual({ direct: true, gateways: [] });
    expect(accessReading(ORDERS_DB, nodes, edges)).toEqual({ direct: false, gateways: [] });
  });

  it('fills Inbound and Outbound: other end, calls (none when never seen), labels both ways', () => {
    expect(peers(CLIENTS, edges).outbound.map(r => [r.id, r.calls])).toEqual([[GATEWAY, 1840], [USER, 12]]);
    expect(peers(PG, edges).inbound).toEqual([{ id: PAYMENT, calls: 402, labels: ['CARD_NO'], estimated: false, sources: ['code', 'log'] }]);
    expect(peers(SMTP, edges).inbound).toEqual([{ id: USER, calls: null, labels: ['EMAIL'], estimated: true, sources: ['code'] }]);
    // order <- payment carries the response labels of the webhook.
    expect(peers(ORDER, edges).inbound.find(r => r.id === PAYMENT)).toMatchObject({ calls: 38, labels: ['ADDRESS', 'NAME'] });
    // Busiest first, never-seen last.
    const out = peers(GATEWAY, edges).outbound.map(r => r.calls);
    expect(out).toEqual([1210, 630, 520, null]);
  });

  it('selects exact API keys and pairs, keeping original direction evidence and excluding service neighbours and DB by_api', () => {
    const key = 's1:GET:/orders/{}';
    const pair = { from_api: key, to_api: 's2:GET:/payments/{}', request_labels: ['NAME'], response_labels: ['EMAIL'], estimated: false };
    const forward = { ...e('s1', 's2', 'http', 'candidate', 5), apis: [pair, { ...pair, from_api: null, to_api: 's2:POST:/payments' }] };
    const reverse = { ...e('s2', 's1', 'http', 'resolved', 0), apis: [{ ...pair, from_api: null, to_api: 's1:POST:/orders' }] };
    const route = { ...e('s0', 's1', 'route'), apis: [{ ...pair, from_api: null, to_api: key }] };
    const db = { ...e('s1', 'd1', 'database'), tables: [{ name: 'orders', schema: null, operation: 'read' as const, by_api: [key] }] };
    const related = apiRelations(key, [route, forward, reverse, db, e('s2', 'x1')]);
    expect(related.map(p => p.id)).toEqual([route.id, forward.id]);
    expect(related[1]).toMatchObject({ source: 's1', target: 's2', code: 'candidate', observed: true, count: 5, apis: [pair] });
    expect(forward.apis).toHaveLength(2);
    expect(apiRelations('s1:GET:/orders/{id}', [forward])).toEqual([]);
    // The caller passes only the current layers/explore graph, so hidden parts never return.
    expect(apiRelations(key, [reverse, db])).toEqual([]);
    expect(apiRelations(key, [])).toEqual([]);
  });

  it('keeps peer Source based on code/log evidence, and leaves missing evidence unknown', () => {
    const code = e('a', 'b', 'http', 'resolved', 0);
    const log = e('c', 'b', 'http', null, 5);
    const unknown = e('d', 'b', 'http', null, 0);
    expect(peers('b', [code, log, unknown]).inbound.map(r => [r.id, r.sources, r.calls])).toEqual([
      ['c', ['log'], 5], ['a', ['code'], null], ['d', [], null],
    ]);
  });

  it('puts Sensitive APIs without declared auth first', () => {
    const api = (path: string, labels: string[], auth: 'declared' | 'not_declared' | 'unknown') =>
      ({
        api_ref: path,
        api_key: `s:GET:${path}`,
        service: 's',
        method: 'GET',
        path_template: path,
        summary: null,
        sources: { code: true, spec: true, log: false },
        status: 'documented',
        external_target: false,
        gateway_probe: false,
        hosts: [],
        access: { auth: { spec: auth, code: auth, log: 'unknown' }, auth_summary: 'unknown', scope: null },
        base_urls: [],
        external: 'unknown',
        exposure: 'unknown',
        reachable: null,
        gateway_bypass: null,
        sensitive_labels: labels,
        sensitive_state: 'analyzed',
        sensitive_analysis: {},
        priority: LEGACY_PRIORITY,
        usage: { calls: 0, last_seen: null, reason: 'not_called' },
        history: { first_found_at: null, last_found_at: null, first_called_at: null, last_called_at: null, last_call: 'not_called' },
      }) as ApiListItem;
    const items = [api('/a', [], 'not_declared'), api('/b', ['EMAIL'], 'declared'), api('/c', ['PHONE'], 'not_declared'), api('/d', ['NAME'], 'unknown')];
    expect(apiPriority([...items, items[1]!]).map(a => a.path_template)).toEqual(['/c', '/d', '/b', '/a']);
  });
});
