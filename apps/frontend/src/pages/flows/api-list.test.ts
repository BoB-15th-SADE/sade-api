import { expect, it } from 'vitest';
import type { FlowGraph } from '../../api/types';
import { API_DETAILS } from '../../mocks/data';
import { linkCounts, sortApis } from './api-list';

it('counts the APIs and tables each API is directly linked to, and lists linked APIs first', () => {
  const [a, b, c] = API_DETAILS;
  const edges = [
    { source: 'svc:x', target: 'svc:y', apis: [{ from_api: a!.api_key, to_api: b!.api_key }], tables: [] },
    { source: 'client:clients', target: 'svc:x', apis: [{ from_api: null, to_api: a!.api_key }], tables: [] },
    { source: 'svc:y', target: 'db:y', apis: [], tables: [{ name: 'orders', schema: null, operation: 'read', by_api: [b!.api_key] }] },
  ] as unknown as FlowGraph['edges'];
  const links = linkCounts({ edges });
  // a: called by clients, calls b. b: called by a, reads a table. c: nothing.
  expect(links.get(a!.api_key)).toBe(2);
  expect(links.get(b!.api_key)).toBe(2);
  expect(links.has(c!.api_key)).toBe(false);
  const order = sortApis([c!, b!, a!], new Map(), links).map(x => x.api_key);
  expect(order.indexOf(c!.api_key)).toBe(2);
});
