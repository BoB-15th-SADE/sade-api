import { describe, expect, it } from 'vitest';
import { decodeApiRef } from '../api/client';
import { API_DETAILS, largeInventorySample } from './data';

describe('large inventory sample', () => {
  it('provides 106 pages of distinct APIs without changing the original sample', () => {
    const before = structuredClone(API_DETAILS);
    const rows = largeInventorySample(API_DETAILS);
    expect(rows).toHaveLength(1054);
    expect(rows.slice(0, API_DETAILS.length)).toEqual(API_DETAILS);
    expect(new Set(rows.map(a => a.api_key)).size).toBe(1054);
    expect(new Set(rows.map(a => a.api_ref)).size).toBe(1054);
    expect(rows.every(a => decodeApiRef(a.api_ref) === a.api_key)).toBe(true);
    expect(rows.at(-1)!.path_template).toContain('/pagination-demo/1054/');
    expect(API_DETAILS).toEqual(before);
  });
});
