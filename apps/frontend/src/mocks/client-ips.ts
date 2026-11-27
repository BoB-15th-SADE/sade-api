// In-memory contract fixture only. Production filtering/counting belongs to the backend SQL.
import { HttpResponse } from 'msw/http';
import type { ClientIpItem, ClientIpPage, FlowNode } from '../api/types';

function host(raw: string) {
  try {
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(raw) && raw.split('.').every(n => Number(n) <= 255)) {
      const parts = raw.split('.').map(Number);
      return { ip: parts.join('.'), family: 4, value: parts.reduce((n, v) => (n << 8n) + BigInt(v), 0n) };
    }
    if (!raw.includes(':') || /[%/\[\]]/.test(raw)) return null;
    const ip = new URL(`http://[${raw}]/`).hostname.slice(1, -1);
    const [left, right] = ip.split('::');
    const a = left ? left.split(':') : [], b = right ? right.split(':') : [];
    const parts = ip.includes('::') ? [...a, ...Array(8 - a.length - b.length).fill('0'), ...b] : a;
    return { ip, family: 6, value: parts.reduce((n, v) => (n << 16n) + BigInt(`0x${v}`), 0n) };
  } catch { return null; }
}

const problem = (status: number, detail: string) => HttpResponse.json({ type: 'about:blank', title: 'Source IP request failed', status, detail },
  { status, headers: { 'Content-Type': 'application/problem+json' } });

export function mockClientIpPage(url: URL, runId: string, node: FlowNode, rows: readonly ClientIpItem[]) {
  const q = (url.searchParams.get('q') ?? '').trim();
  const limit = Number(url.searchParams.get('limit') ?? 20);
  const cursor = url.searchParams.get('cursor');
  if (q.length > 128 || !Number.isInteger(limit) || limit < 1 || limit > 100) return problem(422, 'Invalid IP query or page size');
  let normalized = q.toLowerCase(), mode = q ? 'substring' : 'all';
  let matches: (ip: string) => boolean = ip => !q || ip.toLowerCase().includes(normalized);
  const exact = host(q);
  if (exact) {
    mode = 'exact'; normalized = exact.ip;
    matches = ip => ip === exact.ip;
  } else if (q.includes('/')) {
    const [address, prefix, extra] = q.split('/');
    const parsed = host(address!);
    const bits = parsed?.family === 4 ? 32 : 128;
    if (!parsed || extra !== undefined || !/^\d+$/.test(prefix ?? '') || Number(prefix) > bits) return problem(422, 'Invalid CIDR');
    const shift = BigInt(bits - Number(prefix));
    const network = parsed.value >> shift;
    mode = 'cidr'; normalized = `${parsed.family}:${network}/${prefix}`;
    matches = ip => { const h = host(ip); return !!h && h.family === parsed.family && (h.value >> shift) === network; };
  }
  const binding = encodeURIComponent(JSON.stringify([runId, node.id, mode, normalized, limit]));
  let last: string | null = null;
  if (cursor) {
    try {
      const value = JSON.parse(atob(cursor)) as { binding: string; last: string };
      if (value.binding !== binding || typeof value.last !== 'string' || !host(value.last)) return problem(400, 'Cursor does not match this request');
      last = value.last;
    } catch { return problem(400, 'Invalid cursor'); }
  }
  const snapshot = node.client_origin?.ip_snapshot ?? {
    status: !node.client_origin || node.client_origin.scope === 'legacy' ? 'legacy' : 'not_available',
    total: null, unattributed_count: null, reanalysis_required: !node.client_origin || node.client_origin.scope === 'legacy' ? true : null,
  };
  const available = snapshot.status === 'complete' || snapshot.status === 'capped';
  const compare = (a: string, b: string) => {
    const x = host(a)!, y = host(b)!;
    return x.family - y.family || (x.value < y.value ? -1 : x.value > y.value ? 1 : 0);
  };
  if (available && (rows.length !== snapshot.total || new Set(rows.map(r => r.ip)).size !== rows.length)) return problem(409, 'Snapshot rows do not match the manifest');
  const matched = available ? rows.filter(row => matches(row.ip)).sort((a, b) => compare(a.ip, b.ip)) : [];
  const rest = last ? matched.filter(row => compare(row.ip, last!) > 0) : matched;
  const items = rest.slice(0, limit);
  const body: ClientIpPage = {
    run_id: runId, node_id: node.id, settings_version: node.client_origin?.settings_version ?? null, snapshot,
    search_total: available ? matched.length : null, items,
    next_cursor: rest.length > limit ? btoa(JSON.stringify({ binding, last: items.at(-1)!.ip })) : null,
  };
  return HttpResponse.json(body, { headers: { 'SADE-Run-Id': runId } });
}

// 5001 canonical addresses; the graph keeps only the first100, never this sidecar.
export const FULL_CLIENT_IPS: ClientIpItem[] = [
  ...Array.from({ length: 5000 }, (_, i) => ({ ip: `198.18.${Math.floor(i / 256)}.${i % 256}`, count: i + 1 })),
  { ip: '2001:db8::5001', count: 7 },
];
