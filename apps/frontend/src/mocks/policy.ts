// Fake Policy tab endpoints in the shape of contract v0, until feat/policy-backend answers them.
import { delay } from 'msw';
import { http, HttpResponse } from 'msw/http';
import type {
  BuiltinRuleOverride, CheckItem, Checks, CustomRule, DataImpact, Finding, FindingSort, Findings, FindingStatus, Policy, PolicyPut, RuleTest, ScopeTest, SensitiveRules, SensitiveRulesPut,
  Settings, Severity, Timeline,
} from '../api/policy';
import { FINDING_STATUSES, POLICY_CATEGORIES, SEVERITIES } from '../api/policy';
import { decodeApiRef } from '../api/client';
import type { ApiDetail } from '../api/types';
import { API_DETAILS, ago } from './data';

const BASE = '/api/v1';
const LATENCY_MS = 120;

// The 19 built-in types of apps/backend/src/sade_backend/services/log_detection.py (TYPE_DEFS).
const TYPE_DEFS: [string, string, string, string][] = [
  ['name', 'NAME', 'personal', 'name full_name first_name last_name given_name family_name person_name customer_name cust_nm rcvr_nm'],
  ['email', 'EMAIL', 'personal', 'email e_mail email_address user_email customer_email contact_email eml_addr'],
  ['phone', 'PHONE', 'personal', 'phone phone_number telephone telephone_number mobile mobile_number mobile_no tel tel_no hp_no contact_no contact_number'],
  ['address', 'ADDRESS', 'personal', 'address addr home_address home_addr shipping_address delivery_address postal_address road_addr detail_addr'],
  ['rrn', 'RRN', 'personal', 'rrn jumin jumin_no resident_no resident_registration_number ihidnum'],
  ['foreign_id', 'FOREIGN_ID', 'personal', 'foreign_id frn foreigner_no alien_reg_no fgn_reg_no foreign_registration_number foreigner_registration_number alien_registration_number'],
  ['ci', 'CI', 'personal', 'ci user_ci conn_info connection_info connection_information connecting_info ci_val'],
  ['di', 'DI', 'personal', 'di user_di dup_info duplication_info duplication_information di_val'],
  ['driver_license', 'DRIVER_LICENSE', 'personal', 'driver_license driver_license_no driver_license_number driving_license_number'],
  ['passport', 'PASSPORT', 'personal', 'passport passport_no passport_number'],
  ['birth_date', 'BIRTH_DATE', 'personal', 'birth_date birthdate birthday date_of_birth dob brth_ymd'],
  ['account_number', 'ACCOUNT_NO', 'financial', 'account_number account_no acct_no acct_number bank_account bank_account_number from_account to_account deposit_account withdrawal_account'],
  ['card_number', 'CARD_NO', 'financial', 'card_number card_no credit_card_number credit_card_no pan primary_account_number'],
  ['password', 'PASSWORD', 'credential', 'password passwd pwd user_password'],
  ['access_token', 'ACCESS_TOKEN', 'credential', 'access_token bearer_token'],
  ['refresh_token', 'REFRESH_TOKEN', 'credential', 'refresh_token renewal_token'],
  ['api_key', 'API_KEY', 'credential', 'api_key apikey x_api_key x_apikey client_api_key'],
  ['session_cookie', 'SESSION_COOKIE', 'credential', 'session_cookie session_id sessionid jsessionid phpsessid connect_sid asp_net_sessionid'],
  ['secret', 'SECRET', 'credential', 'client_secret secret_key signing_secret secret signing_key private_key'],
];
// Only these types are also found by their value.
const VALUE_PATTERNS: Record<string, string> = {
  email: '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}',
  phone: '01[016789]-?\\d{3,4}-?\\d{4}',
  rrn: '\\d{6}-?[1-4]\\d{6}',
  foreign_id: '\\d{6}-?[5-8]\\d{6}',
  card_number: '\\d(?:[ -]?\\d){12,18}',
  access_token: 'eyJ[A-Za-z0-9_-]+\\.eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+',
};

const nameKey = (s: string) => s.replace(/[-_\s]/g, '').toLowerCase();

// A slice of the Akto-based catalog (policy_catalog.md), every category represented.
const policyYaml = (id: string, name: string, severity: Severity, category: string, rest: string) =>
  `id: ${id}\ninfo:\n  name: ${name}\n  severity: ${severity}\n  category: ${category}\n${rest}`;
type CatalogRow = [id: string, name: string, severity: Severity, category: string, owasp: string | null, akto: string | null, needs: string[], rest: string];
const HEADERS = ['response headers'];
// summary, impact and remediation of PolicyItem; every finding carries them too, as finding.policy.
const POLICY_TEXT: Record<string, [summary: string, impact: string, remediation: string]> = {
  'auth-public-no-auth': ['A public API declares no authentication.', 'Anyone on the internet can call it and read or change what it serves.', 'Require authentication on the API, or move it off the public network.'],
  'auth-credential-in-url': ['A token, key or session value travels in the query string.', 'Query strings end up in logs, browser history and Referer headers, so the credential leaks.', 'Send credentials in a header or the request body instead of the URL.'],
  'auth-unneeded-method': ['The API answers TRACE, TRACK, CONNECT or DEBUG.', 'These methods can echo headers back and help cross-site tracing or proxy abuse.', 'Turn off the unused methods on the server or the gateway.'],
  'auth-mutation-public-no-auth': ['A public PUT, PATCH or DELETE works without authentication.', 'Anyone can change or delete data through this API.', 'Require authentication and an access check before any change.'],
  'data-sensitive-over-public': ['A public API returns personal data.', 'Personal data reaches callers who may not be allowed to see it.', 'Remove the fields from the response or limit the API to trusted callers.'],
  'data-credential-in-response': ['A response carries a password, token or key field.', 'A caller who reads the response can take over the account or the service.', 'Stop returning secrets; return only what the client needs.'],
  'data-secret-pattern-in-body': ['A response body contains an API key or hash pattern.', 'Leaked keys let others call paid or private services in your name.', 'Remove the secret from the body and rotate the key.'],
  'inv-shadow-api': ['An API is called but is not in code or spec.', 'Nobody reviews an API that is not documented, so its risks go unnoticed.', 'Add the API to the spec and code review, or remove it.'],
  'inv-zombie-api': ['An API is in spec or code but never called.', 'Unused APIs stay reachable and unpatched while nobody watches them.', 'Remove the API or confirm it is still needed.'],
  'inv-undocumented-method': ['A method is called that the spec does not list.', 'The extra method may skip the checks the documented ones have.', 'Document the method or block it at the gateway.'],
  'exp-actuator-debug': ['An actuator or debug endpoint answers.', 'Debug endpoints can reveal settings, memory and secrets.', 'Turn the endpoint off in production or put it behind internal access.'],
  'exp-config-file': ['A config or secret file can be downloaded.', 'Config files often hold passwords and keys.', 'Remove the file from the served paths and rotate what it held.'],
  'exp-admin-console': ['An admin console or default login is reachable.', 'Attackers try default passwords on admin consoles first.', 'Limit the console to internal networks and change default accounts.'],
  'exp-api-docs': ['API docs or WSDL are exposed.', 'Docs show every operation and parameter, which helps an attacker plan.', 'Serve the docs only to internal users.'],
  'hdr-hsts': ['HSTS is missing or weak.', 'Browsers may fall back to plain HTTP, where traffic can be read or changed.', 'Send Strict-Transport-Security with a long max-age.'],
  'hdr-csp': ['Content-Security-Policy is missing or weak.', 'Injected scripts can run in the page.', 'Send a Content-Security-Policy that allows only your own sources.'],
  'hdr-cookie-flags': ['A cookie is set without Secure or HttpOnly.', 'Scripts or plain HTTP traffic can read the cookie.', 'Set Secure and HttpOnly on session cookies.'],
  'hdr-cors-all-origin': ['Access-Control-Allow-Origin is *.', 'Any site can read the responses from a browser.', 'Allow only the origins that need the API.'],
  'rate-burst-no-throttle': ['Bursts from one IP never get 429.', 'Without rate limits, brute force and scraping go unchecked.', 'Add rate limits per client at the gateway.'],
  'err-5xx-public': ['A public API often answers 5xx.', 'Server errors can expose stack traces and show the API is easy to break.', 'Fix the failing paths and return generic error bodies.'],
  'egress-sensitive-external': ['Sensitive data is sent to a host outside the allow list.', 'Personal or payment data leaves for a destination nobody approved.', 'Add the host to the allow list after review, or stop sending the data.'],
  'egress-direct-external': ['A service calls outside without the gateway.', 'Calls that skip the gateway skip its logging and checks.', 'Route outbound calls through the gateway.'],
};
const CATALOG: CatalogRow[] = [
  ['auth-public-no-auth', 'Public API without declared auth', 'high', 'auth', 'API2:2023', 'NoAuth', [], 'target: api\nscope:\n  external: public\nassert:\n  auth: none\n'],
  ['auth-credential-in-url', 'Token, key or session value in a query parameter', 'high', 'auth', 'API2:2023', 'RefererExposesSessionId', [], 'target: api\nassert:\n  request_sensitive_types: [access_token, api_key, session_cookie]\n'],
  ['auth-unneeded-method', 'TRACE, TRACK, CONNECT or DEBUG method seen', 'medium', 'auth', 'API8:2023', 'TraceMethodTest', [], 'target: api\nassert:\n  method: [TRACE, TRACK, CONNECT, DEBUG]\n'],
  ['auth-mutation-public-no-auth', 'Public PUT, PATCH or DELETE without auth', 'critical', 'auth', 'API5:2023', 'BFLAwithGETMethod', [], 'target: api\nscope:\n  external: public\nassert:\n  method: [PUT, PATCH, DELETE]\n  auth: none\n'],
  ['data-sensitive-over-public', 'Sensitive fields in a public API response', 'high', 'data', 'API3:2023', null, [], 'target: api\nscope:\n  external: public\nassert:\n  response_sensitive: true\n'],
  ['data-credential-in-response', 'Password, token or key field in a response', 'critical', 'data', 'API3:2023', 'HashDisclosure', [], 'target: api\nassert:\n  response_sensitive_types: [password, access_token, api_key, secret]\n'],
  ['data-secret-pattern-in-body', 'API key or hash pattern in a response body', 'high', 'data', 'API3:2023', 'GoogleApiKeyDisclosure', ['response body'], 'target: api\nassert:\n  response_sensitive: true\n'],
  ['inv-shadow-api', 'API seen only in logs (shadow)', 'medium', 'inventory', 'API9:2023', 'OldApiVersion', [], 'target: api\nassert:\n  status: shadow\n'],
  ['inv-zombie-api', 'API in spec or code but never called', 'low', 'inventory', 'API9:2023', null, [], 'target: api\nassert:\n  in_log: false\n'],
  ['inv-undocumented-method', 'Method seen that the spec does not list', 'medium', 'inventory', 'API9:2023', null, [], 'target: api\nassert:\n  in_spec: false\n  in_log: true\n'],
  ['exp-actuator-debug', 'Actuator or debug endpoint answers', 'critical', 'exposure', 'API8:2023', 'SpringBootEnvActuatorExposed', [], 'target: api\nassert:\n  exposure: debug\n'],
  ['exp-config-file', 'Config or secret file answers', 'critical', 'exposure', 'API8:2023', 'GitConfigExposed', [], 'target: api\nassert:\n  exposure: config\n'],
  ['exp-admin-console', 'Admin console or default login reachable', 'high', 'exposure', 'API8:2023', 'TomcatManagerExposed', [], 'target: api\nassert:\n  exposure: admin\n'],
  ['exp-api-docs', 'API docs or WSDL exposed', 'low', 'exposure', 'API9:2023', 'WSDLDetect', [], 'target: api\nassert:\n  exposure: docs\n'],
  ['hdr-hsts', 'HSTS missing or weak', 'medium', 'headers', 'API8:2023', 'MisconfiguredHSTSHeader', HEADERS, 'target: api\nassert:\n  header: strict-transport-security\n'],
  ['hdr-csp', 'CSP missing or weak', 'medium', 'headers', 'API8:2023', 'MisconfiguredCSPPolicy', HEADERS, 'target: api\nassert:\n  header: content-security-policy\n'],
  ['hdr-cookie-flags', 'Cookie without Secure or HttpOnly', 'medium', 'headers', 'API8:2023', 'ExpiresMaxAgeCheck', ['response headers', 'cookies'], 'target: api\nassert:\n  cookie_flags: missing\n'],
  ['hdr-cors-all-origin', 'Access-Control-Allow-Origin is *', 'high', 'headers', 'API8:2023', 'CORSMisconfigurationAllOrigin', HEADERS, 'target: api\nassert:\n  header: access-control-allow-origin\n'],
  ['rate-burst-no-throttle', 'Bursts from one IP never get 429', 'medium', 'availability', 'API4:2023', null, ['per-request client IP and time'], 'target: api\nassert:\n  throttled: false\n'],
  ['err-5xx-public', 'High 5xx rate on a public API', 'low', 'availability', 'API8:2023', null, [], 'target: api\nscope:\n  external: public\nassert:\n  error_rate: high\n'],
  ['egress-sensitive-external', 'Sensitive data sent outside the allow list', 'critical', 'egress', null, null, [], 'target: flow\nscope:\n  destination: external\nassert:\n  request_sensitive: true\n'],
  ['egress-direct-external', 'Service calls outside without the gateway', 'high', 'egress', null, null, [], 'target: flow\nassert:\n  kind: direct_external\n'],
];

// API targets point at fake APIs so /apis/{ref} opens; labels are "GET /path" as on the backend.
// Flow refs are edge ids and labels "source → destination"; flows have no response codes.
const apiTarget = (i: number): Finding['target'] => {
  const a = API_DETAILS[i]!;
  return { kind: 'api', ref: a.api_ref, label: `${a.method} ${a.path_template}`, method: a.method, path: a.path_template };
};
const flowTarget = (ref: string, label: string): Finding['target'] => ({ kind: 'flow', ref, label, method: null, path: null });
type SeedRow = [policy: string, target: Finding['target'], evidence: string, codes: number[], status: FindingStatus, extra?: Partial<Finding>];
const SEED: SeedRow[] = [
  ['data-credential-in-response', apiTarget(8), 'password field echoed in response.body', [200], 'open'],
  ['auth-mutation-public-no-auth', apiTarget(4), 'DELETE answered 204 to 57 calls from public IPs with no auth header', [204], 'open'],
  ['exp-actuator-debug', apiTarget(11), 'Debug endpoint answered 200 to 23 calls', [200], 'open'],
  ['egress-sensitive-external', flowTarget('edge-orders-pg', 'order-service → pg.example.com'), 'card_number sent to pg.example.com in 412 calls; the host is not on the allow list', [], 'open'],
  ['data-sensitive-over-public', apiTarget(8), 'Response body has email, phone; no auth header in 1,204 calls from public IPs', [200, 401], 'open'],
  ['auth-public-no-auth', apiTarget(6), 'No auth declared in spec or code; 3,880 calls from public IPs', [200, 404], 'open', { reopen_count: 2 }],
  ['auth-public-no-auth', apiTarget(19), 'No auth declared in spec or code; 96 calls from public IPs', [200, 403], 'acknowledged'],
  ['exp-admin-console', apiTarget(19), 'Admin path answered 200 to calls from public IPs', [200, 403], 'open'],
  ['data-sensitive-over-public', apiTarget(21), 'Response has name, email, phone in 14 calls from public IPs', [200], 'open'],
  ['auth-credential-in-url', apiTarget(15), 'access_token in the query string of 98 calls', [200, 401], 'open'],
  ['egress-direct-external', flowTarget('edge-payment-pg', 'payment-service → pg.example.com'), '41 calls reached pg.example.com without the gateway', [], 'open'],
  ['inv-shadow-api', apiTarget(13), '312 calls in 24 h; not in code or spec', [200], 'open'],
  ['inv-shadow-api', apiTarget(10), '77 calls in 24 h; not in code or spec', [200, 500], 'resolved', { resolution: 'target_removed' }],
  ['inv-undocumented-method', apiTarget(9), 'PATCH seen in 18 calls; the spec lists only GET', [200, 405], 'open'],
  ['inv-zombie-api', apiTarget(17), 'In code and spec; no calls in 30 days', [], 'open'],
  ['auth-unneeded-method', apiTarget(0), 'TRACE answered 200 in 4 calls', [200, 405], 'open'],
  ['err-5xx-public', apiTarget(5), '9.8% of 2,140 calls answered 5xx', [500, 502, 503], 'open'],
  ['data-credential-in-response', apiTarget(14), 'access_token in response.body of 98 calls', [200, 201], 'acknowledged'],
  ['auth-mutation-public-no-auth', apiTarget(9), 'PATCH answered 200 to 31 calls from public IPs with no auth header', [200], 'open'],
  ['data-sensitive-over-public', apiTarget(7), 'Response echoes name, phone, birth_date in 640 calls', [201, 400], 'resolved', { resolution: 'no_longer_detected' }],
  ['auth-public-no-auth', apiTarget(1), 'No auth declared in spec or code; 2,310 calls from public IPs', [200, 404], 'open'],
  ['data-sensitive-over-public', apiTarget(6), 'Response has name, phone, address in 3,880 calls from public IPs', [200], 'open'],
  ['exp-admin-console', apiTarget(20), 'Password reset for any user answered 200 to calls from public IPs', [200, 403], 'open'],
  ['exp-config-file', apiTarget(21), 'export.csv answered 200 with database credentials in 3 calls', [200], 'open'],
  ['auth-credential-in-url', apiTarget(18), 'api_key in the query string of 1,020 webhook calls', [200], 'open'],
  ['inv-shadow-api', apiTarget(12), '44 calls in 24 h; not in code or spec', [200, 401], 'open'],
  ['inv-zombie-api', apiTarget(16), 'In spec since v2.0; no calls in 30 days', [], 'acknowledged'],
  ['err-5xx-public', apiTarget(2), '6.1% of 5,400 calls answered 5xx', [500, 503], 'open'],
  ['auth-unneeded-method', apiTarget(3), 'TRACE answered 200 in 2 calls', [200], 'resolved', { resolution: 'manual' }],
  ['data-credential-in-response', apiTarget(20), 'Temporary password returned in response.body', [200], 'open'],
  ['egress-sensitive-external', flowTarget('edge-user-mail', 'user-service → mail.example.net'), 'email and phone sent to mail.example.net in 2,004 calls; the host is not on the allow list', [], 'open'],
  ['inv-undocumented-method', apiTarget(15), 'DELETE seen in 6 calls; the spec lists only GET', [204, 405], 'open'],
];

const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString();

interface PolicyState {
  rulesVersion: number;
  rulesSavedAt: number;
  disabledTypes: Set<string>;
  impacts: Record<string, DataImpact>;
  builtinOverrides: Record<string, BuiltinRuleOverride>;
  custom: (CustomRule & { id: string })[];
  settings: Settings;
  policies: Policy[];
  findings: Finding[];
  // When the last policy run finished. Every finding carries it as first_seen and last_seen, as on the backend.
  runAt: string;
}

// Ready policies that start off because the evidence is weak (default_enabled: false), with the reason.
const OFF_BY_DEFAULT: Record<string, string> = {
  'inv-zombie-api': 'No calls in the collected logs can also mean the logs miss that service; check the log sources first.',
  'exp-api-docs': 'API docs are often public on purpose; turn this on only if yours should not be.',
};

function createState(): PolicyState {
  const policies: Policy[] = CATALOG.map(([id, name, severity, category, owasp, akto, needs, rest]) => ({
    id, name, severity, category, enabled: !needs.length, builtin: true, yaml: policyYaml(id, name, severity, category, rest),
    availability: needs.length ? 'needs_data' : 'ready', data_needed: needs, akto_ref: akto, owasp,
    ...(OFF_BY_DEFAULT[id] ? { enabled: false, default_enabled: false, off_reason: OFF_BY_DEFAULT[id] } : { default_enabled: !needs.length, off_reason: null }),
    ...(POLICY_TEXT[id] && { summary: POLICY_TEXT[id][0], impact: POLICY_TEXT[id][1], remediation: POLICY_TEXT[id][2] }),
  }));
  const runAt = ago(5);
  const findings: Finding[] = SEED.map(([policyId, target, evidence, codes, status, extra], i) => {
    const p = policies.find(x => x.id === policyId)!;
    return {
      id: `finding-${i + 1}`, policy_id: p.id, policy_name: p.name, severity: p.severity, category: p.category, owasp: p.owasp ?? null,
      target, evidence, response_codes: codes, first_seen: runAt, last_seen: runAt, status, status_changed_at: status === 'open' ? null : ago(90),
      resolution: status === 'resolved' ? 'manual' : null, reopen_count: 0, ...extra,
      policy: p.summary && p.impact && p.remediation ? { summary: p.summary, impact: p.impact, remediation: p.remediation } : null,
    };
  });
  return {
    rulesVersion: 1,
    rulesSavedAt: 0,
    disabledTypes: new Set(),
    impacts: {},
    builtinOverrides: {},
    custom: [{ id: 'custom-1', type_id: 'email', mode: 'field', names: ['cust_eml', 'receiver_email'], pattern: null, enabled: true }],
    settings: {
      version: 3, updated_at: hoursAgo(30), zombie_min_observation_days: 0, address_services: [], context_paths: [], gateway_rules: [], service_aliases: [{ alias: 'orders', service: 'order-service' }],
      internal_networks: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'],
      partner_ips: [{ name: 'PG Partner', cidr: '203.0.113.0/24' }, { name: 'PG Partner', cidr: '198.51.100.10/32' }],
    },
    policies,
    findings,
    runAt,
  };
}

let state = createState();
export const resetPolicyMocks = () => { state = createState(); };

// Which rules version each engine runs. Streams pick up a new version a moment after a save.
function appliedView() {
  const current = `sha256:${(0xa1b2c3d4 + state.rulesVersion).toString(16)}${'0'.repeat(8)}`;
  const fresh = Date.now() - state.rulesSavedAt > 3000;
  return {
    rules_version: state.rulesVersion, current,
    engines: [
      { engine: 'csv_upload', state: 'synced', version: current },
      { engine: 'syslog', state: fresh ? 'synced' : 'pending', version: fresh ? current : null },
      { engine: 'kafka', state: 'not_written', version: null },
      { engine: 'code_scan', state: 'not_connected', version: null },
    ],
    skipped: state.custom.filter(r => r.mode === 'value').map(r => ({ rule: r.pattern ?? r.type_id, engines: ['code_scan'], reason: 'Code scans see declarations, not values.' })),
  };
}

// The backend's default (sade_common.sensitive.default_impacts): credentials and identity numbers high, the rest medium.
const defaultImpact = (id: string, category: string): DataImpact =>
  category === 'credential' || ['rrn', 'foreign_id', 'driver_license', 'passport'].includes(id) ? 'high' : 'medium';

function builtinRule(id: string, mode: 'field' | 'value', names: string[], pattern: string | null) {
  const rid = `builtin:${id}:${mode}`;
  const current = state.builtinOverrides[rid] ?? { names, pattern, enabled: true };
  return { id: rid, mode, builtin: true, default_names: names, default_pattern: pattern,
    modified: !!state.builtinOverrides[rid], exact: false, ...current };
}

function rulesView(): SensitiveRules {
  return {
    version: state.rulesVersion,
    read_only: false,
    applies_to: ['csv_upload', 'syslog', 'kafka'],
    not_applied_to: ['code_scan'],
    types: TYPE_DEFS.map(([id, label, category, names]) => ({
      id, label, category, enabled: !state.disabledTypes.has(id), builtin: true,
      impact: state.impacts[id] ?? defaultImpact(id, category), default_impact: defaultImpact(id, category),
      rules: [
        builtinRule(id, 'field', names.split(' '), null),
        ...(VALUE_PATTERNS[id] ? [builtinRule(id, 'value', [], VALUE_PATTERNS[id]!)] : []),
        ...state.custom.filter(r => r.type_id === id).map(({ type_id: _, ...r }) => ({ exact: false, ...r, builtin: false })),
      ],
    })),
  };
}

const problem = (status: number, title: string, detail: string) =>
  HttpResponse.json({ type: 'about:blank', title, status, detail }, { status, headers: { 'Content-Type': 'application/problem+json' } });

// Field names in a JSON sample, at any depth.
function fieldNames(value: unknown, out: string[] = []): string[] {
  if (Array.isArray(value)) value.forEach(v => fieldNames(v, out));
  else if (value && typeof value === 'object') for (const [k, v] of Object.entries(value)) { out.push(k); fieldNames(v, out); }
  return out;
}

function jsonValues(value: unknown, out: string[] = []): string[] {
  if (Array.isArray(value)) value.forEach(v => jsonValues(v, out));
  else if (value && typeof value === 'object') Object.values(value).forEach(v => jsonValues(v, out));
  else if (typeof value === 'string' || typeof value === 'number') out.push(String(value));
  return out;
}

function testRule(body: RuleTest) {
  if (body.mode === 'field') {
    let parsed: unknown;
    try { parsed = JSON.parse(body.sample); } catch { return problem(422, 'Invalid sample', 'The sample is not JSON.'); }
    const wanted = new Set((body.names ?? []).map(nameKey));
    const matches = [...new Set(fieldNames(parsed).filter(k => wanted.has(nameKey(k))))];
    return HttpResponse.json({ matched: matches.length > 0, matches });
  }
  let re: RegExp;
  // The whole value must match, as on the backend. A JSON sample is checked value by value.
  try { re = new RegExp(`^(?:${body.pattern ?? ''})$`); } catch { return problem(422, 'Invalid pattern', 'The pattern is not a valid regular expression.'); }
  let values = [body.sample];
  try { values = jsonValues(JSON.parse(body.sample)); } catch { /* plain text */ }
  const matches = [...new Set(values.filter(v => re.test(v)))];
  return HttpResponse.json({ matched: matches.length > 0, matches });
}

// IPv4 only, enough for the fake answer.
const ipNum = (ip: string) => {
  const parts = ip.split('.').map(Number);
  return parts.length === 4 && parts.every(n => Number.isInteger(n) && n >= 0 && n <= 255) ? parts.reduce((a, n) => a * 256 + n, 0) : null;
};
function inCidr(ip: string, cidr: string) {
  const [base, bits = '32'] = cidr.split('/');
  const a = ipNum(ip), b = ipNum(base ?? ''), n = Number(bits);
  if (a === null || b === null || !(n >= 0 && n <= 32)) return false;
  const size = 2 ** (32 - n);
  return Math.floor(a / size) === Math.floor(b / size);
}

function testScope(body: ScopeTest) {
  const ip = body.forwarded_for?.[0]?.trim() || body.client_ip.trim();
  if (ipNum(ip) === null) return problem(422, 'Invalid address', `${ip} is not an IPv4 address.`);
  const internal = state.settings.internal_networks.find(c => inCidr(ip, c));
  if (internal) return HttpResponse.json({ scope: 'internal', matched: internal, effective_ip: ip });
  const partner = state.settings.partner_ips.find(p => inCidr(ip, p.cidr));
  if (partner) return HttpResponse.json({ scope: 'partner', matched: `${partner.name} ${partner.cidr}`, effective_ip: ip });
  return HttpResponse.json({ scope: 'public', matched: null, effective_ip: ip });
}

function validate(yaml: string) {
  const errors: { line: number; msg: string }[] = [];
  const lines = yaml.split('\n');
  lines.forEach((line, i) => { if (line.includes('\t')) errors.push({ line: i + 1, msg: 'Tabs are not allowed; indent with spaces.' }); });
  for (const field of ['id', 'info', 'target']) {
    if (!lines.some(l => l.startsWith(`${field}:`))) errors.push({ line: 1, msg: `Missing required key "${field}".` });
  }
  const at = lines.findIndex(l => /^\s+severity:/.test(l));
  const sev = at >= 0 ? lines[at]!.split(':')[1]?.trim() : undefined;
  if (sev && !SEVERITIES.includes(sev as Severity)) errors.push({ line: at + 1, msg: `Unknown severity "${sev}".` });
  return { valid: errors.length === 0, errors };
}

function timeline(url: URL): Timeline {
  const to = url.searchParams.get('to') ? new Date(url.searchParams.get('to')!) : new Date();
  const from = url.searchParams.get('from') ? new Date(url.searchParams.get('from')!) : new Date(to.getTime() - 24 * 3_600_000);
  const bucket = 3600;
  const start = Math.floor(from.getTime() / 1000 / bucket) * bucket;
  const buckets = [];
  for (let t = start; t * 1000 < to.getTime(); t += bucket) {
    const hour = new Date(t * 1000).getHours();
    const calls = Math.round(120 + 380 * Math.max(0, Math.sin(((hour - 6) / 24) * Math.PI * 2)) + ((t / bucket) % 7) * 11);
    buckets.push({ t: new Date(t * 1000).toISOString(), calls, errors: Math.round(calls * (hour === 14 ? 0.12 : 0.02)) });
  }
  return { bucket_seconds: bucket, from: from.toISOString(), to: to.toISOString(), buckets };
}

const SEVERITY_RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, SEVERITIES.length - i])) as Record<Severity, number>;
const CATEGORY_ORDER = POLICY_CATEGORIES.map(([id]) => id);
const SORT_VALUE: Record<FindingSort, (f: Finding) => string | number> = {
  severity: f => SEVERITY_RANK[f.severity],
  first_seen: f => f.first_seen,
  last_seen: f => f.last_seen,
  category: f => CATEGORY_ORDER.indexOf(f.category),
};
const cmp = (a: string | number, b: string | number) => (a < b ? -1 : a > b ? 1 : 0);

// Filters (comma separated lists), search, sort and paging (offset or cursor) like GET /findings. total and counts follow every filter.
function listFindings(url: URL) {
  const get = (k: string) => url.searchParams.get(k) || null;
  const list = (k: string) => get(k)?.split(',').filter(Boolean) ?? [];
  const severity = list('severity'), policy = list('policy'), status = list('status'), category = list('category');
  const q = get('q')?.toLowerCase() ?? null;
  const sort = (get('sort') ?? 'severity') as FindingSort;
  if (!SORT_VALUE[sort]) return problem(422, 'Validation error', `sort must be one of ${Object.keys(SORT_VALUE).join(', ')}.`);
  const dir = get('order') === 'asc' ? 1 : -1;
  const limit = Number(get('limit') ?? 50);
  const has = (wanted: string[], v: string) => !wanted.length || wanted.includes(v);
  const rows = state.findings
    .filter(f => has(severity, f.severity) && has(policy, f.policy_id) && has(status, f.status) && has(category, f.category))
    .filter(f => !q || [f.policy_name, f.policy_id, f.target.label, f.evidence].some(v => v.toLowerCase().includes(q)))
    .sort((a, b) => dir * cmp(SORT_VALUE[sort](a), SORT_VALUE[sort](b))
      || SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || cmp(b.first_seen, a.first_seen) || cmp(a.id, b.id));
  let offset = 0;
  const cursor = get('cursor'), rawOffset = get('offset');
  if (cursor && rawOffset !== null) return problem(422, 'Validation error', 'Send either cursor or offset, not both.');
  if (rawOffset !== null) {
    offset = Number(rawOffset);
    if (!Number.isInteger(offset) || offset < 0) return problem(422, 'Validation error', 'offset must be 0 or more.');
  }
  if (cursor) {
    try { offset = (JSON.parse(atob(cursor)) as { offset: number }).offset; } catch { return problem(400, 'Invalid cursor', 'The cursor could not be read'); }
  }
  const next = offset + limit < rows.length ? btoa(JSON.stringify({ offset: offset + limit })) : null;
  const counts = Object.fromEntries(SEVERITIES.map(s => [s, rows.filter(f => f.severity === s).length])) as Findings['counts'];
  return HttpResponse.json({ items: rows.slice(offset, offset + limit), next_cursor: next, counts, total: rows.length } satisfies Findings);
}

// Which policies apply to an API. Flow and exposure policies only fail by a finding; scope and method rules narrow the rest.
const MUTATING = ['PUT', 'PATCH', 'DELETE'];
function applies(p: Policy, api: ApiDetail) {
  if (/^target: flow/m.test(p.yaml) || p.category === 'exposure') return false;
  if (/^\s+external: public/m.test(p.yaml) && api.external !== 'public') return false;
  if (p.id === 'auth-mutation-public-no-auth') return MUTATING.includes(api.method);
  return true;
}

// Every policy against one API: fail when a finding exists, needs_data when the policy cannot run yet.
function checksFor(api: ApiDetail): Checks {
  const items: CheckItem[] = state.policies.map(p => {
    const finding = state.findings.find(f => f.policy_id === p.id && f.target.kind === 'api' && f.target.ref === api.api_ref);
    // Policies that cannot run here (needs_data, unsupported) read as not checked.
    const off = p.availability === 'needs_data' || (p.availability as string | undefined) === 'unsupported';
    const status: CheckItem['status'] = off ? 'needs_data' : finding ? 'fail' : applies(p, api) ? 'pass' : 'not_applicable';
    return { policy_id: p.id, name: p.name, category: p.category, severity: p.severity, status, evidence: finding?.evidence ?? null, finding_id: finding?.id ?? null };
  });
  // Fail first, then severity, as the backend sorts them.
  items.sort((a, b) => Number(b.status === 'fail') - Number(a.status === 'fail') || SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  const passed = items.filter(i => i.status === 'pass').length;
  return {
    api: { ref: api.api_ref, method: api.method, path: api.path_template, label: `${api.method} ${api.path_template}` },
    passed, total: passed + items.filter(i => i.status === 'fail').length, items,
  };
}

// Endpoints the backend does not answer yet.
export const policyHandlers = [
  http.get(`${BASE}/rules/sensitive`, async () => { await delay(LATENCY_MS); return HttpResponse.json(rulesView()); }),
  http.get(`${BASE}/rules/sensitive/applied`, async () => { await delay(LATENCY_MS); return HttpResponse.json(appliedView()); }),
  http.put(`${BASE}/rules/sensitive`, async ({ request }) => {
    await delay(LATENCY_MS);
    const body = (await request.json()) as SensitiveRulesPut;
    if (body.base_version !== state.rulesVersion) return problem(409, 'Version conflict', 'The rules were changed by someone else. Reload and try again.');
    state.disabledTypes = new Set(TYPE_DEFS.map(([id]) => id).filter(id => !body.enabled_types.includes(id)));
    state.custom = body.custom_rules.map((r, i) => ({ ...r, id: `custom-${state.rulesVersion + 1}-${i + 1}` }));
    if (body.impacts != null) state.impacts = { ...body.impacts };
    if (body.builtin_overrides != null) state.builtinOverrides = structuredClone(body.builtin_overrides);
    state.rulesVersion += 1;
    state.rulesSavedAt = Date.now();
    return HttpResponse.json(rulesView());
  }),
  http.post(`${BASE}/rules/sensitive/test`, async ({ request }) => { await delay(LATENCY_MS); return testRule((await request.json()) as RuleTest); }),
  http.post(`${BASE}/settings/scope/test`, async ({ request }) => { await delay(LATENCY_MS); return testScope((await request.json()) as ScopeTest); }),
  http.get(`${BASE}/policies`, async () => { await delay(LATENCY_MS); return HttpResponse.json({ items: state.policies }); }),
  http.post(`${BASE}/policies/validate`, async ({ request }) => {
    await delay(LATENCY_MS);
    return HttpResponse.json(validate(((await request.json()) as { yaml: string }).yaml));
  }),
  http.post(`${BASE}/policies/run`, async () => {
    await delay(LATENCY_MS * 3);
    const on = state.policies.filter(p => p.enabled).map(p => p.id);
    state.runAt = new Date().toISOString();
    state.findings.forEach(f => { if (on.includes(f.policy_id)) f.first_seen = f.last_seen = state.runAt; });
    return HttpResponse.json({ run_at: state.runAt, policies: on.length, findings: state.findings.filter(f => on.includes(f.policy_id)).length });
  }),
  http.put(`${BASE}/policies/:id`, async ({ params, request }) => {
    await delay(LATENCY_MS);
    const policy = state.policies.find(p => p.id === params.id);
    if (!policy) return problem(404, 'Not found', `No policy ${String(params.id)}.`);
    const body = (await request.json()) as PolicyPut;
    if (body.yaml !== undefined) {
      const check = validate(body.yaml);
      if (!check.valid) return problem(422, 'Invalid policy', check.errors.map(e => `line ${e.line}: ${e.msg}`).join(' '));
      policy.yaml = body.yaml;
      const sev = body.yaml.match(/^\s+severity:\s*(\w+)/m)?.[1];
      if (sev) policy.severity = sev as Severity;
    }
    if (body.enabled !== undefined) policy.enabled = body.enabled;
    return HttpResponse.json(policy);
  }),
  http.get(`${BASE}/findings`, async ({ request }) => { await delay(LATENCY_MS); return listFindings(new URL(request.url)); }),
  http.patch(`${BASE}/findings/:id`, async ({ params, request }) => {
    await delay(LATENCY_MS);
    const finding = state.findings.find(f => f.id === params.id);
    if (!finding) return problem(404, 'Not found', `No finding ${String(params.id)}.`);
    const { status } = (await request.json()) as { status?: string };
    if (!FINDING_STATUSES.includes(status as FindingStatus)) return problem(422, 'Validation error', `status must be one of ${FINDING_STATUSES.join(', ')}.`);
    finding.status = status as FindingStatus;
    finding.status_changed_at = new Date().toISOString();
    return HttpResponse.json(finding);
  }),
  http.get(`${BASE}/policies/checks`, async ({ request }) => {
    await delay(LATENCY_MS);
    const ref = new URL(request.url).searchParams.get('api_ref');
    if (!ref || decodeApiRef(ref) === null) return problem(422, 'Validation error', 'api_ref is not a valid API reference.');
    const api = API_DETAILS.find(a => a.api_ref === ref);
    return api ? HttpResponse.json(checksFor(api)) : problem(404, 'Not found', `No API ${ref}.`);
  }),
  http.get(`${BASE}/calls/timeline`, async ({ request }) => { await delay(LATENCY_MS); return HttpResponse.json(timeline(new URL(request.url))); }),
];

// /settings already exists on the backend; the full fake API answers it here.
export const settingsHandlers = [
  http.get(`${BASE}/settings`, async () => { await delay(LATENCY_MS); return HttpResponse.json(state.settings); }),
  http.patch(`${BASE}/settings`, async ({ request }) => {
    await delay(LATENCY_MS);
    const body = (await request.json()) as Partial<Settings> & { base_version: number };
    if (body.base_version !== state.settings.version) return problem(409, 'Version conflict', 'Settings were changed by someone else. Reload and try again.');
    const { base_version: _, ...fields } = body;
    state.settings = { ...state.settings, ...fields, version: state.settings.version + 1, updated_at: new Date().toISOString() };
    return HttpResponse.json(state.settings);
  }),
];
