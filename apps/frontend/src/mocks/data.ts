// Fake results shaped like result_inventory.json after the api.md 1-1 rename.
// Three services chosen so every status, sensitive_state, usage.reason and auth value appears:
// Names match the fake Flow graph (mocks/flow.ts) so "APIs of this service" lands on real rows.
//   order-service    code + customer spec + logs
//   payment-service  code + customer spec, no logs at all   -> usage.reason no_logs_for_service
//   user-service     logs only                              -> status unknown, sensitive value_unavailable
import { encodeApiRef } from '../api/client';
import { LEGACY_PRIORITY } from './priority';
import type {
  ApiCode,
  ApiDetail,
  ApiField,
  ApiListItem,
  ApiMismatch,
  ApiStatus,
  Auth,
  AuthSummary,
  BaseUrl,
  ExposureSource,
  External,
  Exposure,
  ExternalPath,
  SensitiveState,
  ServiceItem,
  Sources,
  UsageReason,
} from '../api/types';

// Times are relative to page load so 'last seen' reads naturally on any day.
const NOW = Date.now();
export const ago = (minutes: number) => new Date(NOW - minutes * 60_000).toISOString();

const src = (s: string): Sources => ({ code: s.includes('c'), spec: s.includes('s'), log: s.includes('l') });

// hosts are server names without ports (api.md 3장 v1.2), the same servers as the fake Flow graph.
// Reach evidence is per service, as the mapper's service-level fallback gives it (mapping_rules.md 11장):
//   order-service   Clients reach the gateway, which routes to it         -> public
//   payment-service no logs, the gateway route to it is only a candidate  -> unknown
//   user-service    Clients call it directly, past the gateway            -> public, gateway_bypass
interface Reach {
  exposure: Exposure;
  reachable: boolean | null;
  gateway_bypass: boolean | null;
  exposure_from: ExposureSource[];
}
const SERVICES: Record<string, { sources: Sources; hosts: string[]; repo: string | null; reach: Reach; baseUrls: BaseUrl[]; gatewayPrefix: string | null }> = {
  'order-service': {
    sources: src('csl'),
    hosts: ['app-01'],
    repo: 'acme/storefront',
    reach: { exposure: 'public', reachable: true, gateway_bypass: false, exposure_from: ['log_service', 'code_route'] },
    baseUrls: [
      { url: 'https://shop.acme.com', from: 'settings', calls: null },
      { url: 'https://api.acme.com', from: 'log', calls: 31_402 },
      { url: 'https://m.acme.com', from: 'spec', calls: null },
    ],
    gatewayPrefix: '/shop',
  },
  'payment-service': {
    sources: src('cs'),
    hosts: ['app-01', 'app-02'],
    repo: 'acme/payment',
    reach: { exposure: 'unknown', reachable: null, gateway_bypass: null, exposure_from: ['code_route'] },
    // Host condition of the gateway route; the scheme is not known, so no https:// is guessed.
    baseUrls: [{ url: 'pay.acme.com', from: 'code_route', calls: null }],
    gatewayPrefix: '/pay',
  },
  'user-service': {
    sources: src('l'),
    hosts: [],
    repo: null,
    reach: { exposure: 'public', reachable: true, gateway_bypass: true, exposure_from: ['log_service', 'code_route'] },
    baseUrls: [],
    gatewayPrefix: null,
  },
};

// field_path follows the dotted name (items[].quantity -> ["items[]", "quantity"]).
const mismatch = (
  direction: ApiMismatch['direction'],
  part: string,
  name: string,
  kind: ApiMismatch['kind'],
  status_code: string | null = null,
  mime_type: string | null = null,
): ApiMismatch => ({ direction, part, name, field_path: name.split('.'), status_code, mime_type, kind });

const field = (
  direction: ApiField['direction'],
  part: ApiField['part'],
  name: string,
  type: ApiField['type'],
  inSources: string,
  labels: string[] = [],
  extra: Partial<ApiField> = {},
): ApiField => ({
  direction,
  part,
  field_path: name.split('.'),
  name,
  type,
  status_code: direction === 'response' ? '200' : null,
  mime_type: part === 'body' ? 'application/json' : null,
  sensitive: { labels, field_matched: labels.length > 0, value_matched: false },
  in: src(inSources),
  sensitive_from: labels.length ? src(inSources.replace('l', '')) : src(''),
  ...extra,
});

interface Row {
  service: keyof typeof SERVICES;
  method: string;
  path: string;
  summary?: string | null;
  sources: string;
  status: ApiStatus;
  deploymentState?: 'shadow' | 'zombie';
  accessScope?: ApiDetail['access_scope'];
  // [spec, code]; logs is always unknown (mapping_rules.md 7장)
  auth: [Auth, Auth];
  labels?: string[];
  state: SensitiveState;
  calls?: number;
  lastSeen?: string | null;
  reason: UsageReason;
  statusCounts?: Record<string, number>;
  fields?: ApiField[];
  // Omitted: [] when the API has both code and a customer spec, otherwise null (not compared).
  mismatch?: ApiMismatch[] | null;
  code?: Partial<ApiCode>;
  deprecated?: ApiDetail['deprecated'];
}

const ROWS: Row[] = [
  {
    service: 'order-service', method: 'GET', path: '/api/products', summary: 'List products', accessScope: 'public',
    sources: 'csl', status: 'documented', auth: ['not_declared', 'not_declared'], state: 'analyzed',
    calls: 48210, lastSeen: ago(19), reason: 'ok', statusCounts: { '200': 48022, '500': 188 },
    fields: [
      field('request', 'query', 'category', 'str', 'cs'),
      field('request', 'query', 'page', 'int', 'cs'),
      field('response', 'body', 'items', 'arr', 'cs'),
      field('response', 'body', 'items[].id', 'int', 'cs'),
      field('response', 'body', 'items[].price', 'num', 'cs'),
    ],
  },
  {
    service: 'order-service', method: 'GET', path: '/api/products/{productId}', summary: 'Get one product', accessScope: 'partner',
    sources: 'csl', status: 'documented', auth: ['not_declared', 'not_declared'], state: 'analyzed',
    calls: 91233, lastSeen: ago(16), reason: 'ok', statusCounts: { '200': 90011, '404': 1222 },
  },
  {
    service: 'order-service', method: 'POST', path: '/api/cart/items', summary: 'Add an item to the cart',
    sources: 'csl', status: 'documented', auth: ['declared', 'declared'], state: 'analyzed',
    calls: 12040, lastSeen: ago(20), reason: 'ok', statusCounts: { '201': 11870, '401': 170 },
  },
  {
    service: 'order-service', method: 'GET', path: '/api/cart', summary: 'Show the cart', accessScope: 'internal',
    sources: 'csl', status: 'documented', auth: ['declared', 'declared'], state: 'analyzed',
    calls: 30418, lastSeen: ago(17), reason: 'ok', statusCounts: { '200': 30418 },
  },
  {
    service: 'order-service', method: 'DELETE', path: '/api/cart/items/{itemId}', summary: null,
    sources: 'csl', status: 'documented', auth: ['declared', 'declared'], state: 'analyzed',
    calls: 2210, lastSeen: ago(650), reason: 'ok', statusCounts: { '204': 2210 }, deploymentState: 'zombie',
    // Replaced by PATCH /api/cart but still called (12-16): the callers have not moved yet, so Zombie.
    deprecated: [{ source: 'code', annotation: 'Deprecated', file: 'order-service/src/main/java/shop/order/CartController.java', line: 58 }],
  },
  {
    service: 'order-service', method: 'POST', path: '/api/orders', summary: 'Place an order',
    sources: 'csl', status: 'documented', auth: ['declared', 'declared'],
    labels: ['NAME', 'PHONE', 'ADDRESS'], state: 'analyzed',
    calls: 3021, lastSeen: ago(30), reason: 'ok', statusCounts: { '201': 2990, '400': 25, '401': 6 },
    fields: [
      field('request', 'header', 'authorization', 'str', 'cs'),
      field('request', 'body', 'receiver', 'obj', 'cs'),
      field('request', 'body', 'receiver.name', 'str', 'cs', ['NAME']),
      field('request', 'body', 'receiver.phone', 'str', 'cs', ['PHONE']),
      field('request', 'body', 'receiver.address', 'str', 'cs', ['ADDRESS']),
      field('request', 'body', 'items[].productId', 'int', 'cs'),
      field('request', 'body', 'items[].quantity', 'int', 'c', [], { type: 'int' }),
      field('response', 'body', 'orderId', 'str', 'cs', [], { status_code: '201' }),
      field('response', 'body', 'total', 'num', 'cs', [], { status_code: '201' }),
      field('response', 'body', 'internalNote', 'str', 'c', [], { status_code: '201' }),
    ],
    mismatch: [
      mismatch('request', 'body', 'items[].quantity', 'not_in_spec', null, 'application/json'),
      mismatch('response', 'body', 'internalNote', 'not_in_spec', '201', 'application/json'),
      // Same field name twice: the JSON and XML responses differ in different ways.
      mismatch('response', 'body', 'total', 'type_differs', '201', 'application/json'),
      mismatch('response', 'body', 'total', 'not_in_code', '201', 'application/xml'),
    ],
    code: {
      file: 'src/main/java/com/acme/store/order/OrderController.java', line: 58, handler: 'OrderController.placeOrder',
      url: 'https://git.acme.internal/acme/storefront/blob/9f2c1e4/src/main/java/com/acme/store/order/OrderController.java#L58',
      owner_candidates: [{ handle: '@acme/order-team', source_file: '.github/CODEOWNERS',
        pattern: '/src/main/java/com/acme/store/order/', line: 7 }],
      first_change: { author_login: 'alice', commit: 'a'.repeat(40), at: '2024-03-14T00:00:00Z' },
      last_change: { author_login: 'bob', commit: 'b'.repeat(40), at: '2024-11-10T00:00:00Z' },
      db_access: [
        {
          database: 'db:postgresql/orders-db:5432/store', system: 'postgresql', operation: 'write',
          tables: [{ name: 'orders', schema: 'public' }, { name: 'order_items', schema: 'public' }],
          entity_type: 'Order', repository_call: { type_name: 'OrderRepository', method_name: 'save' },
          resolution: 'resolved',
          evidence: [{ file: 'src/main/java/com/acme/store/order/OrderService.java', line: 41, handler: 'OrderService.place' }],
        },
        {
          database: 'db:redis/_:_/_', system: 'redis', operation: null, tables: null, entity_type: null,
          repository_call: null, resolution: 'candidate',
          evidence: [{ file: 'src/main/java/com/acme/store/cart/CartCache.java', line: null, handler: null }],
        },
        // The code touches a database here, but the scanner could not tell which one (11-06).
        {
          database: null, system: null, operation: 'read', tables: [{ name: 'coupons', schema: null }], entity_type: 'Coupon',
          repository_call: { type_name: 'CouponRepository', method_name: 'findActive' }, resolution: 'unresolved',
          evidence: [{ file: 'src/main/java/com/acme/store/order/CouponLookup.java', line: 27, handler: 'CouponLookup.find' }],
        },
      ],
    },
  },
  {
    service: 'order-service', method: 'GET', path: '/api/orders/{orderId}', summary: 'Get one order', accessScope: 'public',
    sources: 'csl', status: 'documented', auth: ['declared', 'declared'], labels: ['NAME', 'ADDRESS'], state: 'analyzed',
    calls: 8820, lastSeen: ago(47), reason: 'ok', statusCounts: { '200': 8700, '403': 120 },
  },
  {
    service: 'order-service', method: 'POST', path: '/api/members/signup', summary: 'Sign up',
    sources: 'cs', status: 'documented', auth: ['not_declared', 'not_declared'],
    labels: ['EMAIL', 'PHONE', 'NAME'], state: 'analyzed', reason: 'not_called', deploymentState: 'zombie',
    deprecated: [{ source: 'spec' }, { source: 'code', annotation: 'Operation', file: 'order-service/src/main/java/shop/order/MemberController.java', line: 41 }],
  },
  {
    service: 'order-service', method: 'GET', path: '/api/members/me',
    sources: 'cl', status: 'not_in_spec', auth: ['unknown', 'declared'], labels: ['EMAIL'], state: 'analyzed',
    calls: 15502, lastSeen: ago(15), reason: 'ok', statusCounts: { '200': 15100, '401': 402 },
  },
  {
    service: 'order-service', method: 'PATCH', path: '/api/members/me/address',
    sources: 'c', status: 'not_in_spec', auth: ['unknown', 'unknown'], state: 'not_analyzed', reason: 'not_called',
  },
  {
    service: 'order-service', method: 'GET', path: '/api/reports/2024', deploymentState: 'shadow',
    sources: 'cl', status: 'not_in_spec', auth: ['unknown', 'declared'], state: 'not_analyzed',
    calls: 41, lastSeen: ago(3240), reason: 'ok', statusCounts: { '200': 41 },
  },
  {
    service: 'order-service', method: 'GET', path: '/internal/debug/cache', deploymentState: 'shadow',
    sources: 'l', status: 'shadow', auth: ['unknown', 'unknown'], state: 'value_unavailable',
    calls: 37, lastSeen: ago(818), reason: 'ok', statusCounts: { '200': 37 },
  },
  {
    service: 'order-service', method: 'POST', path: '/internal/admin/flush',
    sources: 'l', status: 'shadow', auth: ['unknown', 'unknown'], state: 'value_unavailable',
    calls: 6, lastSeen: ago(4728), reason: 'ok', statusCounts: { '401': 4, '200': 2 },
  },
  {
    // Only 404 answers: someone probing a path that does not exist, so not raised to shadow (mapping_rules.md 8장)
    service: 'order-service', method: 'GET', path: '/api/v0/products',
    sources: 'l', status: 'unknown', auth: ['unknown', 'unknown'], state: 'value_unavailable',
    calls: 112, lastSeen: ago(465), reason: 'ok', statusCounts: { '404': 112 },
  },
  {
    service: 'payment-service', method: 'POST', path: '/payments', summary: 'Approve a payment',
    sources: 'cs', status: 'documented', auth: ['declared', 'declared'], labels: ['CARD_NO'], state: 'analyzed',
    reason: 'no_logs_for_service',
    fields: [
      field('request', 'body', 'orderId', 'str', 'cs'),
      field('request', 'body', 'card.number', 'str', 'cs', ['CARD_NO']),
      field('request', 'body', 'card.expiry', 'str', 'cs'),
      field('request', 'body', 'amount', 'int', 'cs'),
      field('response', 'body', 'paymentId', 'str', 'cs'),
      field('response', 'body', 'approvedAt', 'str', 's'),
      field('response', 'header', 'x-request-id', 'str', 'c'),
    ],
    mismatch: [
      mismatch('response', 'body', 'approvedAt', 'not_in_code', '200', 'application/json'),
      mismatch('response', 'header', 'x-request-id', 'not_in_spec', '200', null),
    ],
  },
  {
    service: 'payment-service', method: 'GET', path: '/payments/{paymentId}', summary: 'Get one payment',
    sources: 'cs', status: 'documented', auth: ['declared', 'declared'], labels: ['CARD_NO', 'ACCOUNT_NO'],
    state: 'analyzed', reason: 'no_logs_for_service',
  },
  {
    service: 'payment-service', method: 'POST', path: '/payments/{paymentId}/refund', summary: 'Refund a payment',
    sources: 'cs', status: 'documented', auth: ['declared', 'not_declared'], state: 'analyzed', reason: 'no_logs_for_service',
    // Partial scan: the mapper keeps the API but skips field comparison (mapping_rules.md 1장).
    mismatch: null,
  },
  {
    service: 'payment-service', method: 'GET', path: '/payments/health', summary: 'Health check',
    sources: 'cs', status: 'documented', auth: ['not_declared', 'not_declared'], state: 'analyzed', reason: 'no_logs_for_service',
  },
  {
    service: 'payment-service', method: 'POST', path: '/webhooks/pg',
    sources: 'c', status: 'not_in_spec', auth: ['unknown', 'not_declared'], state: 'not_analyzed', reason: 'no_logs_for_service',
  },
  {
    service: 'user-service', method: 'GET', path: '/admin/users',
    sources: 'l', status: 'unknown', auth: ['unknown', 'unknown'], state: 'value_unavailable',
    calls: 812, lastSeen: ago(61), reason: 'ok', statusCounts: { '200': 806, '500': 6 },
  },
  {
    service: 'user-service', method: 'POST', path: '/admin/users/{}/reset-password',
    sources: 'l', status: 'unknown', auth: ['unknown', 'unknown'], state: 'value_unavailable',
    calls: 14, lastSeen: ago(5620), reason: 'ok', statusCounts: { '200': 14 },
  },
  {
    service: 'user-service', method: 'GET', path: '/admin/export.csv',
    sources: 'l', status: 'unknown', auth: ['unknown', 'unknown'], state: 'value_unavailable',
    calls: 3, lastSeen: ago(7741), reason: 'ok', statusCounts: { '200': 3 },
  },
];

const pathKey = (path: string) => path.replace(/\{[^}]*\}/g, '{}');

// mapping_rules.md 7장 v1.6: code and spec only (logs are always unknown); first rule that fits.
export function authSummaryOf(spec: Auth, code: Auth): AuthSummary {
  const decided = [spec, code].filter(a => a !== 'unknown');
  if (decided.length === 2 && decided[0] !== decided[1]) return 'mismatch';
  if (decided.length && decided.every(a => a === 'declared')) return 'required';
  if (decided.length && decided.every(a => a === 'not_declared')) return 'none';
  return 'unknown';
}

// mapping_rules.md 11장 (v1.4): public if seen from outside or reachable; none only when seen
// internally and not reachable; otherwise unknown. /internal/* is not matched by any gateway route.
function reachOf(row: Row): Reach & { external: External } {
  const reach = SERVICES[row.service]!.reach;
  if (row.path.startsWith('/internal/')) {
    return { exposure: 'internal', reachable: false, gateway_bypass: false, exposure_from: reach.exposure_from, external: 'none' };
  }
  const external: External = reach.exposure === 'public' || reach.exposure === 'partner' || reach.reachable === true ? 'public' : 'unknown';
  return { ...reach, external };
}

// Gateway routes put a prefix in front of the service path (code_route); internal paths have none.
function externalPathsOf(row: Row): ExternalPath[] {
  const prefix = SERVICES[row.service]!.gatewayPrefix;
  if (!prefix || row.path.startsWith('/internal/')) return [];
  const paths: ExternalPath[] = [{ path: `${prefix}${row.path}`, from: 'code_route' }];
  // An old public path seen in logs before the gateway rewrite.
  if (row.path === '/api/orders') paths.push({ path: '/v1/orders', from: 'log' });
  return paths;
}

function codeFor(row: Row): ApiCode | null {
  if (!row.sources.includes('c')) return null;
  const repo = SERVICES[row.service]!.repo!;
  const [, codeAuth] = row.auth;
  const access =
    codeAuth === 'declared'
      ? [{ name: 'PreAuthorize', arguments: ["hasRole('USER')"], source: { file: row.code?.file ?? null, line: (row.code?.line ?? 10) - 1 } }]
      : codeAuth === 'not_declared'
        ? []
        : null;
  return {
    scan_id: 'scan-0007',
    repo,
    commit: '9f2c1e4',
    url: null,
    file: null,
    line: null,
    handler: null,
    owner_candidates: [],
    first_change: null,
    last_change: null,
    build_status: null,
    environments: null,
    access,
    db_access: [],
    request_versions: [],
    registration_chains: [],
    library: null,
    privacy_taint: null,
    ...row.code,
  };
}

function defaultFields(row: Row): ApiField[] {
  const inSources = row.sources.replace('l', '');
  if (!inSources) return [];
  const params = [...row.path.matchAll(/\{([^}]+)\}/g)].map(m => field('request', 'path', m[1]!, 'str', inSources));
  const labels = row.labels ?? [];
  return [
    ...params,
    field('response', 'body', 'id', 'str', inSources),
    ...labels.map(l => field('response', 'body', l.toLowerCase(), 'str', inSources, [l])),
  ];
}

function build(row: Row): ApiDetail {
  const api_key = `${row.service}:${row.method}:${pathKey(row.path)}`;
  const service = SERVICES[row.service]!;
  const code = codeFor(row);
  return {
    api_ref: encodeApiRef(api_key),
    api_key,
    service: row.service,
    method: row.method,
    path_template: row.path,
    path_key: pathKey(row.path),
    summary: row.summary ?? null,
    sources: src(row.sources),
    status: row.status,
    observation_reason: null,
    external_target: false,
    deprecated: row.deprecated ?? [],
    gateway_probe: false,
    hosts: service.hosts,
    access: {
      auth: { spec: row.auth[0], code: row.auth[1], log: 'unknown' },
      auth_summary: authSummaryOf(row.auth[0], row.auth[1]),
      scope: null,
    },
    ...reachOf(row),
    access_scope: row.accessScope ?? 'unknown',
    access_scope_evidence: [],
    external_access_unconfirmed: row.accessScope !== 'public' && row.accessScope !== 'partner',
    auth_evidence: null,
    response_evidence: [],
    base_urls: row.path.startsWith('/internal/') ? [] : service.baseUrls,
    external_paths: externalPathsOf(row),
    log_via: [],
    mismatch: row.mismatch !== undefined ? row.mismatch : row.sources.includes('c') && row.sources.includes('s') ? [] : null,
    sensitive_labels: row.labels ?? [],
    sensitive_state: row.state,
    sensitive_analysis: {},
    priority: structuredClone(LEGACY_PRIORITY),
    fields: row.fields ?? defaultFields(row),
    code,
    owner_assignment: { owners: code?.owner_candidates.length ? code.owner_candidates.map(candidate => candidate.handle)
      : code?.last_change?.author_login ? [`@${code.last_change.author_login}`] : [],
      source: code?.owner_candidates.length ? 'codeowners' : code?.last_change?.author_login ? 'last_editor' : 'none',
      version: code ? 1 : 0, updated_at: null },
    usage: {
      calls: row.calls ?? 0,
      first_seen: row.calls ? ago(30 * 24 * 60) : null,
      last_seen: row.lastSeen ?? null,
      status_counts: row.statusCounts ?? {},
      reason: row.reason,
    },
    history: {
      first_found_at: ago(60 * 24 * 60),
      last_found_at: ago(10),
      first_called_at: row.calls ? ago(30 * 24 * 60) : null,
      last_called_at: row.calls ? (row.lastSeen ?? null) : null,
      last_call: row.calls && row.lastSeen ? 'called' : row.reason === 'no_logs_for_service' ? 'unknown' : 'not_called',
    },
    state: {
      value: row.deploymentState ?? null,
      scope_status: row.deploymentState ? 'assessed' : 'unconfirmed',
      missing: [...(row.sources.includes('s') ? [] : ['spec' as const]), ...(row.sources.includes('c') ? [] : ['code' as const]),
        ...(row.reason === 'no_logs_for_service' ? ['log' as const] : [])],
      days: null,
      basis: true,
    },
  };
}

export function largeInventorySample(apis: readonly ApiDetail[]): ApiDetail[] {
  if (!apis.length) return [];
  return Array.from({ length: 1054 }, (_, i) => {
    if (i < apis.length) return apis[i]!;
    const original = apis[i % apis.length]!;
    const path_template = `/pagination-demo/${String(i + 1).padStart(4, '0')}${original.path_template}`;
    const api_key = `${original.service}:${original.method}:${pathKey(path_template)}`;
    return { ...structuredClone(original), path_template, api_key, api_ref: encodeApiRef(api_key), summary: 'Pagination demo API' };
  });
}

const sampleApis = ROWS.map(build);
// Opt-in browser-only sample; the normal demo and real backend keep their existing inventories.
export const API_DETAILS: ApiDetail[] = typeof window !== 'undefined' && new URLSearchParams(window.location.search).get('inventory') === 'large'
  ? largeInventorySample(sampleApis) : sampleApis;

// Rows the backend keeps but leaves out of the list and its counts unless ?kind= asks (mapping_rules.md 4장):
// a request the gateway answered itself for an API nothing declares, and a call to a host outside our services.
const probe = build({ service: 'order-service', method: 'POST', path: '/api/graphql', sources: 'l', status: 'shadow',
  auth: ['unknown', 'unknown'], state: 'value_unavailable', calls: 3, lastSeen: ago(900), reason: 'ok', statusCounts: { '503': 3 } });
const outside = build({ service: 'payment-service', method: 'POST', path: '/api/v1/filescan', sources: 'l', status: 'shadow',
  auth: ['unknown', 'unknown'], state: 'value_unavailable', calls: 2, lastSeen: ago(640), reason: 'ok', statusCounts: { '200': 2 } });
const OUTSIDE_KEY = 'files.example.net:POST:/api/v1/filescan';
export const HIDDEN_DETAILS: ApiDetail[] = [
  { ...probe, gateway_probe: true },
  { ...outside, service: 'files.example.net', api_key: OUTSIDE_KEY, api_ref: encodeApiRef(OUTSIDE_KEY), external_target: true },
];

export function toListItem(d: ApiDetail): ApiListItem {
  return {
    api_ref: d.api_ref,
    api_key: d.api_key,
    service: d.service,
    method: d.method,
    path_template: d.path_template,
    summary: d.summary,
    sources: d.sources,
    status: d.status,
    external_target: d.external_target,
    deprecated: d.deprecated,
    gateway_probe: d.gateway_probe,
    observation_reason: d.observation_reason,
    hosts: d.hosts,
    access: d.access,
    base_urls: d.base_urls,
    sensitive_labels: d.sensitive_labels,
    sensitive_state: d.sensitive_state,
    sensitive_analysis: d.sensitive_analysis,
    priority: d.priority,
    external: d.external,
    access_scope: d.access_scope,
    access_scope_evidence: d.access_scope_evidence,
    external_access_unconfirmed: d.external_access_unconfirmed,
    auth_evidence: d.auth_evidence,
    exposure: d.exposure,
    reachable: d.reachable,
    gateway_bypass: d.gateway_bypass,
    usage: { calls: d.usage.calls, last_seen: d.usage.last_seen, reason: d.usage.reason },
    history: d.history,
    state: d.state,
  };
}

export const SERVICE_ITEMS: ServiceItem[] = Object.entries(SERVICES).map(([name, s]) => {
  const apis = API_DETAILS.filter(a => a.service === name);
  return {
    service: name,
    sources: s.sources,
    hosts: s.hosts,
    counts: {
      apis: apis.length,
      sensitive_apis: apis.filter(a => a.sensitive_labels.length).length,
      shadow: apis.filter(a => a.status === 'shadow').length,
    },
  };
});
