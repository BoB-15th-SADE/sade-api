import { MATRIX_PRIORITY_VERSION, LADDER_PRIORITY_VERSION, type ApiPriority } from '../api/types';

// Frozen legacy response example; mock fixtures do not calculate grades.
export const LEGACY_PRIORITY: ApiPriority = {
  "grade": null,
  "status": "unassessed",
  "provisional": false,
  "rule_version": null,
  "evidence_version": null,
  "matched_rules": [],
  "signals": {
    "S": null,
    "E": null,
    "H": null,
    "U": null,
    "M": null,
    "O": null,
    "D": null
  },
  "context": {
    "public_access": null,
    "anonymous_allowed": null,
    "W": null,
    "T": null,
    "F": null
  },
  "quality": {
    "status": "unknown",
    "code_spec_comparison": "unknown",
    "sources": {
      "code": "unknown",
      "spec": "unknown",
      "log": "unknown"
    },
    "input_refs": [],
    "settings_version": null,
    "log_window": {
      "from": null,
      "to": null
    },
    "classifier_versions": []
  },
  "reference": {
    "calls": null,
    "first_found_at": null,
    "last_called_at": null
  },
  "missing_inputs": [
    "legacy_priority_missing"
  ],
  "reasons": [
    {
      "code": "LEGACY_PRIORITY_MISSING",
      "signals": [],
      "evidence_ids": []
    }
  ],
  "evidence": []
};

// Stored sample results served alongside the historical snapshot in mock mode.
export const UNASSESSED_V4: ApiPriority = {
  ...LEGACY_PRIORITY, rule_version: MATRIX_PRIORITY_VERSION, evidence_version: 'priority-evidence-v1',
  missing_inputs: ['sensitive_field_coverage', 'external_access_unconfirmed'], reasons: [],
  assessment: {
    impact: 'unknown', reachability: 'unknown', matrix_rank: null, applied_rules: [],
    unknowns: ['sensitive_field_coverage', 'external_access_unconfirmed'], evidence: [], auth_conflict_direction: null,
    code_anonymous: null, spec_anonymous: null, sensitive_response: [],
    environment: null, deployment_version: null, management: { registration_gap: null, field_mismatch: null },
    sort: { db_write: null, calls: null, dependency_count: null, last_called_at: null },
  },
};

const orderKey = 'order-service:POST:/api/orders';
export const ORDER_PRIORITY_V4: ApiPriority = {
  ...UNASSESSED_V4, grade: 'P3', status: 'evaluated', matched_rules: ['V4_MATRIX', 'P3_MAINTENANCE'],
  missing_inputs: ['external_access_unconfirmed'], signals: { ...LEGACY_PRIORITY.signals, S: true, D: true },
  assessment: {
    ...UNASSESSED_V4.assessment!, impact: 'medium', matrix_rank: 'P3', applied_rules: ['V4_MATRIX', 'P3_MAINTENANCE'],
    code_anonymous: false, spec_anonymous: false, unknowns: ['external_access_unconfirmed'], evidence: ['ev-1','ev-2','ev-3'],
    management: { registration_gap: false, field_mismatch: true },
    sort: { db_write: true, calls: null, dependency_count: null, last_called_at: null },
  },
  reasons: [{ code: 'V4_MATRIX', signals: ['S'], evidence_ids: ['ev-1'] }, { code: 'P3_MAINTENANCE', signals: ['D'], evidence_ids: ['ev-3'] }],
  evidence: [
    { id: 'ev-1', source: 'code', kind: 'declaration', api_key: orderKey, signal: 'S', value: true, code: 'SENSITIVE_DECLARATION', type_id: 'name',
      location: 'body', pointer: 'receiver.name', input_ref: 'order-service', point: null, request: null, window: { from: null, to: null },
      value_present: null, context_confirmed: null, credential_kind: 'not_credential' },
    { id: 'ev-2', source: 'code', kind: 'declaration', api_key: orderKey, signal: 'W', value: true, code: 'API_LINKED_DB_MUTATION', type_id: null,
      location: null, pointer: 'src/main/java/com/acme/store/order/OrderService.java:41', input_ref: 'order-service', point: null,
      request: null, window: { from: null, to: null }, value_present: null, context_confirmed: null, credential_kind: null },
    { id: 'ev-3', source: 'mapping', kind: 'inference', api_key: orderKey, signal: 'D', value: true, code: 'OFFICIAL_FIELD_COMPARISON', type_id: null,
      location: null, pointer: 'fields', input_ref: 'orders-spec', point: null, request: null, window: { from: null, to: null },
      value_present: null, context_confirmed: null, credential_kind: null },
  ],
};

export function mockPriorityV4(key: string) {
  return key === orderKey ? ORDER_PRIORITY_V4 : UNASSESSED_V4;
}

type LadderAssessment = Extract<NonNullable<ApiPriority['assessment']>, { checks: unknown }>;

const checks: LadderAssessment['checks'] = [
  { code: 'data', status: 'unknown', reason: 'sensitive_field_coverage' },
  { code: 'write', status: 'unknown', reason: 'db_write_unconfirmed' },
  { code: 'reachability', status: 'unknown', reason: 'external_access_unconfirmed' },
  { code: 'authentication', status: 'unknown', reason: 'code_authentication' },
  { code: 'management_registration', status: 'not_applicable', reason: 'no_official_spec_in_run' },
  { code: 'management_fields', status: 'unknown', reason: 'field_comparison' },
  { code: 'authentication_comparison', status: 'not_applicable', reason: 'auth_comparison_unavailable' },
  { code: 'delivery', status: 'unknown', reason: 'operational_evidence_unavailable' },
  { code: 'external_http', status: 'unknown', reason: 'external_http_observation_unavailable' },
  { code: 'object_authorization', status: 'not_applicable', reason: 'outside_policy_scope' },
  { code: 'business_impact', status: 'not_applicable', reason: 'outside_policy_scope' },
];

const ladderBase: LadderAssessment = {
  ...UNASSESSED_V4.assessment!, matrix_rank: null, applied_rules: [], data_level: 'unknown', sensitive_write: null, checks,
  sort: { ...UNASSESSED_V4.assessment!.sort, evidence_basis: null, o_event_count: null, o_last_seen_at: null },
};

const emptyV5: ApiPriority = {
  ...UNASSESSED_V4, rule_version: LADDER_PRIORITY_VERSION, evidence_version: 'priority-evidence-v2', assessment: ladderBase,
};

// Static examples from a single demonstration run, with the decision and the supporting ledger stored together.
export function mockPriorityV5(key: string): ApiPriority {
  if (key === orderKey) {
    const old = ORDER_PRIORITY_V4.assessment!;
    const decided: LadderAssessment = {
      ...ladderBase, ...old, matrix_rank: null, applied_rules: ['P3_MAINTENANCE'], data_level: 'medium',
      checks: checks.map(c => {
        const confirmed: Record<string, string> = { data: 'medium_sensitive_type', write: 'linked_db_write', authentication: 'code_auth_declared',
          management_fields: 'official_fields_compared', management_registration: 'official_registration_compared', authentication_comparison: 'auth_declarations_compared' };
        return confirmed[c.code] ? { ...c, status: 'confirmed', reason: confirmed[c.code]! } : c;
      }),
      sort: { ...ladderBase.sort, ...old.sort, evidence_basis: 'inference' },
    };
    return { ...ORDER_PRIORITY_V4, rule_version: LADDER_PRIORITY_VERSION, evidence_version: 'priority-evidence-v2', assessment: decided,
      matched_rules: decided.applied_rules, reasons: ORDER_PRIORITY_V4.reasons.filter(r => r.code !== 'V4_MATRIX') };
  }
  if (key !== 'order-service:GET:/api/products') return emptyV5;
  const facts: [string, ApiPriority['evidence'][number]['signal'], boolean][] = [
    ['COMPLETED_SENSITIVE_CLASSIFICATION_NEGATIVE','S',false], ['API_DB_WRITE_ABSENT_IN_SCOPE','W',false],
    ['VERIFIED_API_ACCESS_SCOPE','E',true], ['CODE_AUTH_DECLARATION','anonymous_allowed',true],
    ['OFFICIAL_FIELD_COMPARISON','D',false], ['OFFICIAL_REGISTRATION_COMPARISON','D',false],
  ];
  const evidence = facts.map(([code, signal, value], i) => ({ ...ORDER_PRIORITY_V4.evidence[0]!, api_key: key, code, signal, value,
    id: 'ev-' + (i+1), input_ref: i >= 4 ? 'products-spec' : 'order-service', pointer: key, type_id: null, location: null,
    source: i >= 4 ? 'mapping' as const : 'code' as const, kind: i >= 4 ? 'inference' as const : 'declaration' as const }));
  const confirmed: Record<string, string> = { data: 'inspected_no_sensitive', write: 'no_write_in_analyzed_scope', reachability: 'verified_external_access',
    authentication: 'code_auth_declared', management_registration: 'official_registration_compared', management_fields: 'official_fields_compared',
    authentication_comparison: 'auth_declarations_compared' };
  const decided: LadderAssessment = {
    ...ladderBase, impact: 'low', data_level: 'none', reachability: 'public', code_anonymous: true, spec_anonymous: true,
    management: { registration_gap: false, field_mismatch: false }, applied_rules: ['P5_CHECKS_COMPLETE'],
    checks: checks.map(c => confirmed[c.code] ? { ...c, status: 'confirmed', reason: confirmed[c.code]! } : c),
    unknowns: ['operational_evidence_unavailable'], evidence: evidence.map(e => e.id),
    sort: { ...ladderBase.sort, db_write: false, dependency_count: 0, evidence_basis: 'declaration' },
  };
  return { ...emptyV5, grade: 'P5', status: 'evaluated', assessment: decided, missing_inputs: decided.unknowns,
    matched_rules: decided.applied_rules, evidence, signals: { ...emptyV5.signals, S: false, E: true, H: false, D: false },
    reasons: [{ code: 'P5_CHECKS_COMPLETE', signals: ['S','W','D'], evidence_ids: ['ev-1','ev-2','ev-5','ev-6'] }] };
}
