import { describe, expect, it } from 'vitest';
import { analysisCovered } from './analysis';
import type { ApiListItem } from './types';

type Run = NonNullable<ApiListItem['sensitive_analysis']>[string];
const run = (r: Partial<Run>) => ({ status: 'completed', ...r }) as Run;
const api = (code: Partial<Run> | null, spec: Partial<Run> | null = null) => ({
  sensitive_state: 'analyzed' as const,
  sources: { code: code !== null, spec: spec !== null, log: false },
  sensitive_analysis: { ...(code ? { code: run(code) } : {}), ...(spec ? { spec: run(spec) } : {}) },
});

describe('whether classification looked at an API', () => {
  it('counts a finished run, and a partial one that processed every API', () => {
    expect(analysisCovered(api({ status: 'completed' }))).toBe(true);
    // 44 of 3,445 declarations elsewhere unreadable, all 160 APIs processed: an empty field here has no label.
    expect(analysisCovered(api({ status: 'partial', apis_processed: 160, apis_unprocessed: 0, unresolved_declarations: 44 }))).toBe(true);
  });

  it('does not count a partial run that left APIs out, or one not finished', () => {
    expect(analysisCovered(api({ status: 'partial', apis_unprocessed: 3 }))).toBe(false);
    expect(analysisCovered(api({ status: 'partial' }))).toBe(false); // older rows say nothing about unprocessed APIs
    expect(analysisCovered(api({ status: 'running' }))).toBe(false);
    expect(analysisCovered(api({ status: 'partial', apis_unprocessed: 0 }, { status: 'pending' }))).toBe(false);
  });
});
