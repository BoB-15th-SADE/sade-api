import { describe, expect, it } from 'vitest';
import type { ApiImpact } from '../api/types';
import { groupTables } from './api-view';

type Table = ApiImpact['tables'][number];
const code = { code: 'candidate', observed: false, count: 0, estimated: true } as Table['evidence'];
const row = (table: string, operation: Table['operation'], labels: string[] = [], parent = 'api:a'): Table =>
  ({ parent, edge: 'svc:a->db:x#database', table, store: 'MongoDB', schema: null, operation, labels, evidence: code }) as Table;

describe('groupTables', () => {
  it('shows a table once with all its known operations, as the graph draws it', () => {
    const tables = [row('Order', null, ['email']), row('Order', 'read'), row('Order', 'write', ['phone']), row('Store', 'read')];
    const groups = groupTables(tables);
    expect(groups.map(g => [g.table, g.operations, g.operation, g.labels])).toEqual([
      ['Order', ['read', 'write'], 'read_write', ['email', 'phone']],
      ['Store', ['read'], 'read', []],
    ]);
    expect(groups.filter(g => g.operations.includes('write'))).toHaveLength(1);
  });

  it('keeps a table whose operation is unknown, and counts one table reached from two steps once', () => {
    const tables = [row('Order', null), row('Order', 'read', [], 'api:b')];
    expect(groupTables(tables).map(g => [g.parent, g.operations])).toEqual([['api:a', []], ['api:b', ['read']]]);
    expect(groupTables(tables, false)).toHaveLength(1);
  });
});
