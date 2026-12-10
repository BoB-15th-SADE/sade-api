// The fake API answers in the same shape as the real backend. The files in ./backend are real
// answers from the check backend (http://127.0.0.1:18000/api/v1, 2026-11-08): /status, /apis,
// /apis/{api_ref} for four APIs, /services. /flow failed there (500), so scenario-flow.json is the
// mapper's stored result_flow for the same run. /flow preserves its values through response models,
// which now serialize a missing optional client_origin as null for legacy nodes (api.md 3장).
// Same shape: wherever both answers have an object, it has the same keys; wherever both have a
// value, it has the same type (null aside, since one side may simply have no value there).
import { describe, expect, it } from 'vitest';
import { apiGet } from '../api/client';
import type { ApiListItem, FlowGraph, Page } from '../api/types';
import realDetails from './backend/api-details.json';
import realApis from './backend/apis.json';
import scenarioFlow from './backend/scenario-flow.json';
import realServices from './backend/services.json';
import realStatus from './backend/status.json';
import { LEGACY_PRIORITY } from './priority';
import { EMPTY_ANALYSIS_COUNTS } from '../api/analysis';

// Historical captured responses at today's additive API read boundary.
const expectedScope = { access_scope: 'unknown', access_scope_evidence: [], external_access_unconfirmed: true, auth_evidence: null };
const expectedDetails = realDetails.map(a => ({ ...a, ...expectedScope, state: { ...a.state, scope_status: 'unconfirmed' }, observation_reason: null, priority: LEGACY_PRIORITY, gateway_probe: false, response_evidence: [],
  code: a.code ? { owner_candidates: [], first_change: null, last_change: null, build_status: null,
    environments: null, library: null, privacy_taint: null, registration_chains: [], request_versions: [], ...a.code } : null,
  owner_assignment: { owners: [], source: 'none', version: 0, updated_at: null } }));
const expectedApis = { ...realApis, items: realApis.items.map(a => ({ ...a, ...expectedScope, state: { ...a.state, scope_status: 'unconfirmed' }, observation_reason: null, priority: LEGACY_PRIORITY, gateway_probe: false })) };
const expectedStatus = { ...realStatus, analysis: null, analysis_failure: null, run: realStatus.run ? { ...realStatus.run, priority_rule_version: null } : null,
  counts: { ...realStatus.counts, by_analysis: EMPTY_ANALYSIS_COUNTS, by_priority: { P1: 0, P2: 0, P3: 0, P4: 0, P5: 0, unassessed: realStatus.counts.apis },
    by_priority_status: { evaluated: 0, provisional: 0, unassessed: realStatus.counts.apis },
    hidden: { gateway_probe: 0, external_target: 0, observation: 0 } } };

type Kind = 'null' | 'string' | 'number' | 'boolean' | 'array' | 'object';
interface Shape {
  keys: Map<string, Set<string>>;
  kinds: Map<string, Set<Kind>>;
}

// Objects keyed by data (status codes), not by field name.
const MAPS = new Set(['usage.status_counts']);

const kindOf = (v: unknown): Kind => (v === null ? 'null' : Array.isArray(v) ? 'array' : (typeof v as Kind));

function shapeOf(values: readonly unknown[]): Shape {
  const shape: Shape = { keys: new Map(), kinds: new Map() };
  const add = <T>(map: Map<string, Set<T>>, path: string, item: T) => map.set(path, (map.get(path) ?? new Set()).add(item));
  const walk = (v: unknown, path: string) => {
    add(shape.kinds, path, kindOf(v));
    if (Array.isArray(v)) v.forEach(item => walk(item, `${path}[]`));
    else if (v !== null && typeof v === 'object') {
      const map = MAPS.has(path);
      for (const [k, child] of Object.entries(v)) {
        if (!map) add(shape.keys, path, k);
        walk(child, map ? `${path}.*` : path ? `${path}.${k}` : k);
      }
    }
  };
  values.forEach(v => walk(v, ''));
  return shape;
}

// Every difference, so a failure names the fields.
function differences(fake: readonly unknown[], real: readonly unknown[]): string[] {
  const a = shapeOf(fake);
  const b = shapeOf(real);
  const out: string[] = [];
  for (const [path, keys] of a.keys) {
    const other = b.keys.get(path);
    if (!other) continue;
    for (const k of keys) if (!other.has(k)) out.push(`${path || '(top)'}: "${k}" only in the fake`);
    for (const k of other) if (!keys.has(k)) out.push(`${path || '(top)'}: "${k}" missing from the fake`);
  }
  for (const [path, kinds] of a.kinds) {
    const fakeKinds = [...kinds].filter(k => k !== 'null').sort();
    const realKinds = [...(b.kinds.get(path) ?? [])].filter(k => k !== 'null').sort();
    if (fakeKinds.length && realKinds.length && fakeKinds.join() !== realKinds.join()) {
      out.push(`${path}: ${fakeKinds.join('|')} in the fake, ${realKinds.join('|')} in the real answer`);
    }
  }
  return out;
}

describe('the fake API has the real answers’ field names and types', () => {
  it('/status', async () => {
    expect(differences([await apiGet('/status')], [expectedStatus])).toEqual([]);
  });

  it('/apis', async () => {
    const page = await apiGet<Page<ApiListItem>>('/apis');
    expect(page.items.length).toBeGreaterThan(0);
    expect(differences([page], [expectedApis])).toEqual([]);
  });

  it('/apis/{api_ref}, for every fake API', async () => {
    const refs: string[] = [];
    for (let cursor: string | null = null; ; ) {
      const page: Page<ApiListItem> = await apiGet('/apis', cursor ? { cursor } : {});
      refs.push(...page.items.map(a => a.api_ref));
      if (!(cursor = page.next_cursor)) break;
    }
    const fake = await Promise.all(refs.map(ref => apiGet(`/apis/${ref}`)));
    expect(differences(fake, expectedDetails)).toEqual([]);
  });

  it('/services', async () => {
    expect(differences([await apiGet('/services')], [realServices])).toEqual([]);
  });

  it('/flow, against the stored result_flow', async () => {
    // Normalize only the API response boundary, preserving the original legacy stored fixture.
    const expectedApiFlow = { ...scenarioFlow, nodes: scenarioFlow.nodes.map(node => ({ client_origin: null, ...node })), truncated: false };
    expect(differences([await apiGet('/flow')], [expectedApiFlow])).toEqual([]);
  });

  it('/flow exposes all eight typed origin fields on new-format mock clients', async () => {
    const flow = await apiGet<FlowGraph>('/flow');
    expect(flow.nodes.find(node => node.type === 'clients')?.client_origin).toEqual({
      scope: 'public', partner_name: null, partner_cidrs: [], settings_version: 1,
      ip_count: 2, ips_truncated: false, complete: true, reasons: [],
    });
  });

  it('notices a renamed field and a changed type', () => {
    expect(differences([{ a: 1, b: [{ c: 'x' }] }], [{ a: '1', b: [{ d: 'x' }] }])).toEqual([
      'b[]: "c" only in the fake',
      'b[]: "d" missing from the fake',
      'a: number in the fake, string in the real answer',
    ]);
  });
});
