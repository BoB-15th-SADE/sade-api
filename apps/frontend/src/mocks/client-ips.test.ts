import { describe, expect, it } from 'vitest';
import type { ClientIpPage, FlowNode } from '../api/types';
import { FLOW_GRAPH, CLIENTS } from './flow';
import { FULL_CLIENT_IPS, mockClientIpPage } from './client-ips';

const node: FlowNode = { ...FLOW_GRAPH.nodes.find(n => n.id === CLIENTS)!, id: 'opaque 파트너/이름?',
  client_origin: { scope: 'partner', partner_name: '당시 이름', partner_cidrs: [], settings_version: 7,
    ip_count: 5001, ips_truncated: true, complete: true, reasons: [],
    ip_snapshot: { status: 'complete', total: 5001, unattributed_count: 0, reanalysis_required: false } } };
const url = (changes: Record<string, string> = {}) => {
  const value = new URL('http://localhost/api/v1/flow/client-ips');
  for (const [key, v] of Object.entries({ run_id: 'pinned-run', node_id: node.id, limit: '20', ...changes })) value.searchParams.set(key, v);
  return value;
};
const page = (changes: Record<string, string> = {}, run = 'pinned-run', selected = node) => mockClientIpPage(url(changes), run, selected, FULL_CLIENT_IPS);

describe('IP snapshot mock contract (not live SQL evidence)', () => {
  it('pages canonical native-address order without duplicates, including unicode opaque node IDs', async () => {
    let cursor: string | null = null;
    const ips: string[] = [];
    do {
      const response = page(cursor ? { cursor } : {});
      expect(response.status).toBe(200);
      const body = await response.json() as ClientIpPage;
      expect(body.items.length).toBeLessThanOrEqual(20);
      expect(body.snapshot.total).toBe(5001); expect(body.search_total).toBe(5001);
      expect(body.node_id).toBe(node.id); expect(body.settings_version).toBe(7);
      ips.push(...body.items.map(row => row.ip)); cursor = body.next_cursor;
      expect(ips.length).toBeLessThanOrEqual(5001);
    } while (cursor);
    expect(ips).toEqual(FULL_CLIENT_IPS.map(row => row.ip));
    expect(new Set(ips).size).toBe(5001);
  }, 15_000);

  it.each(['q', 'limit', 'run', 'node'])('binds cursor to %s', async change => {
    const first = await page().json() as ClientIpPage;
    const response = page({ cursor: first.next_cursor!, ...(change === 'q' ? { q: '198.18' } : change === 'limit' ? { limit: '10' } : {}) },
      change === 'run' ? 'other-run' : 'pinned-run', change === 'node' ? { ...node, id: 'other-node' } : node);
    expect(response.status).toBe(400);
  });

  it('does not manufacture a complete zero when the indexed rows are missing', () => {
    expect(mockClientIpPage(url(), 'pinned-run', node, []).status).toBe(409);
  });
});
