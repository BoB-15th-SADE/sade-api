// Fake log collection API (/api/logs, /api/v1/inputs/log) for the Log Sources screens, shaped like the backend.
import { delay } from 'msw';
import { http, HttpResponse } from 'msw/http';
import type { CsvSent, CsvUpload, KafkaCheck, LinesSent, LogStatus, StreamState } from '../logs/api';
import { KAFKA_SECRETS, type LinesMapping, type LogField, type Mapping, type SavedProfile, type StreamMapping, type StreamSample } from '../logs/model';
import FIELDS from './log-fields.json';

const LATENCY_MS = 60;
const now = () => new Date().toISOString();
const chNow = () => now().replace('T', ' ').slice(0, 23);

const DEFAULT_STREAM_MAPPING: StreamMapping = {
  '@timestamp': { kind: 'alias', keys: ['@timestamp', 'timestamp', 'time', 'ts'] },
  'service.name': { kind: 'alias', keys: ['service.name', 'service', 'app'] },
  'http.request.method': { kind: 'alias', keys: ['http.request.method', 'method'] },
  'url.path': { kind: 'alias', keys: ['url.path', 'path', 'uri'] },
  'http.response.status_code': { kind: 'alias', keys: ['http.response.status_code', 'status'] },
  'http.request.id': { kind: 'alias', keys: ['http.request.id', 'request_id'] },
  'client.ip': { kind: 'alias', keys: ['client.ip', 'client_ip'] },
};

// Suggested keys of uploaded log lines: the stream ones and Caddy's JSON access log keys (backend DEFAULT_ALIASES).
const DEFAULT_LINES_MAPPING: StreamMapping = {
  ...DEFAULT_STREAM_MAPPING,
  'http.request.method': { kind: 'alias', keys: ['http.request.method', 'method', 'request.method'] },
  'url.path': { kind: 'alias', keys: ['url.path', 'path', 'uri', 'request.uri'] },
  'client.ip': { kind: 'alias', keys: ['client.ip', 'client_ip', 'request.client_ip', 'request.remote_ip'] },
  'host.name': { kind: 'alias', keys: ['host.name', 'hostname', 'request.host'] },
  'network.forwarded_ip': { kind: 'alias', keys: ['network.forwarded_ip', 'x_forwarded_for', 'request.headers.X-Forwarded-For'] },
};

const SAMPLES: StreamSample[] = [
  { received_at: Date.now() / 1000, format: 'json', envelope: { topic: 'app-logs', partition: 0, offset: 1 }, fields: { '@timestamp': '2026-11-08T01:00:00Z', service: 'order', method: 'GET', path: '/orders/1', status: 200, request_id: 'r1' } },
  { received_at: Date.now() / 1000, format: 'json', envelope: { topic: 'app-logs', partition: 0, offset: 0 }, fields: { '@timestamp': '2026-11-08T01:00:01Z', service: 'cart', method: 'POST', path: '/cart/items', status: 201 } },
  // a message none of the parsers reads: counted as not parsed, left out of the mapping
  { received_at: Date.now() / 1000, format: 'unparsed', envelope: { topic: 'app-logs', partition: 0, offset: 2 }, text: 'order GET /orders/2 token=<masked>' },
];

interface LogMockState {
  profiles: SavedProfile[];
  sent: Map<string, number>;
  rows: number;
  analysis: { job_id: string; created_at: string } | null;
  streams: Record<string, { state: 'preview' | 'live'; config: Record<string, unknown>; updated_at: string; mapping: StreamMapping | null }>;
  lines: LinesMapping | null;
}

const createState = (): LogMockState => ({ profiles: [], sent: new Map(), rows: 0, analysis: null, streams: {}, lines: null });
let state = createState();
// CSV uploads that can be cancelled (backend services/log_store.py).
let uploads: CsvUpload[] = [];
export function resetLogMocks() {
  state = createState();
  uploads = [];
}

const profileOf = (columns: string[]) => [...new Set(columns.map(c => c.trim().toLowerCase()))].sort().join('|');

function streamState(source: string): StreamState {
  const s = state.streams[source];
  return {
    connection: s ? { source: source as 'kafka', config: s.config, state: s.state, updated_at: s.updated_at } : null,
    samples: s ? SAMPLES : [],
    last_sample_at: s ? Date.now() / 1000 : null,
    mapping: s?.mapping ?? null,
    mapping_updated_at: s?.mapping ? s.updated_at : null,
    default_mapping: DEFAULT_STREAM_MAPPING,
    listen: source === 'syslog' ? { host: 'localhost', port: 6514, plain_bind: '127.0.0.1', plain_port: 1514 } : null,
    // what vector did with a live source's messages, and the last ones it did not store
    counts: s?.state === 'live' ? LIVE_COUNTS : null,
    dropped: s?.state === 'live' ? [{ reason: 'unparsed', text: 'kernel: eth0 link up', received_at: Date.now() / 1000 }] : [],
    default_timezone: 'Asia/Seoul',
  };
}
const LIVE_COUNTS = { received: 12, stored: 9, dropped: { unparsed: 2, not_http: 1, too_old: 0 } };

export const logHandlers = [
  http.get('/api/logs/fields', () => HttpResponse.json({ fields: FIELDS as LogField[] })),
  http.get('/api/logs/upload-limit', () => HttpResponse.json({ max_bytes: 200 * 1024 * 1024 })),

  http.get('/api/logs/status', async () => {
    await delay(LATENCY_MS);
    const body: LogStatus = {
      vector: true,
      clickhouse: { rows: state.rows, last_ingested_at: state.rows ? now() : null, sources: state.rows ? { csv: { rows: state.rows, last_ingested_at: now() } } : {} },
      mapping_updated_at: state.profiles[0]?.updated_at ?? null,
      analysis: state.analysis,
      streams: Object.fromEntries(
        Object.entries(state.streams).map(([k, s]) => [
          k,
          {
            state: s.state, updated_at: s.updated_at, last_sample_at: Date.now() / 1000,
            health: { status: s.state === 'live' ? 'ok' : 'waiting', reason: null, lag: s.state === 'live' && k === 'kafka' ? 0 : null, quiet_minutes: 0, error: null },
            counts: s.state === 'live' ? LIVE_COUNTS : null,
          },
        ]),
      ),
    };
    return HttpResponse.json(body);
  }),

  http.get('/api/logs/mapping', () =>
    HttpResponse.json({ mapping: state.profiles[0]?.mapping ?? null, updated_at: state.profiles[0]?.updated_at ?? null, profiles: state.profiles }),
  ),

  http.put('/api/logs/mapping', async ({ request }) => {
    const body = (await request.json()) as { mapping: Mapping; columns: string[]; file_name: string };
    const profile = profileOf(body.columns);
    const old = state.profiles.find(p => p.profile === profile);
    const changed = !old || JSON.stringify(old.mapping) !== JSON.stringify(body.mapping);
    state.profiles = [{ profile, columns: body.columns, mapping: body.mapping, file_name: body.file_name, updated_at: now() }, ...state.profiles.filter(p => p.profile !== profile)];
    return HttpResponse.json({ mapping: body.mapping, updated_at: now(), profile, changed });
  }),

  // One stored row per distinct line, like ClickHouse's content_hash: a repeated line counts as already sent.
  http.post('/api/logs/csv', async ({ request }) => {
    await delay(LATENCY_MS);
    const lines = (await request.text()).split(/\r?\n/).filter(l => l.trim());
    const rows = lines.slice(1);
    let sent = 0;
    for (const r of rows) {
      if (!state.sent.has(r)) {
        state.sent.set(r, 1);
        sent++;
      }
    }
    state.rows += sent;
    const body: CsvSent = {
      rows_in_file: rows.length, rows_stored: sent, rows_already_sent: rows.length - sent, rows_empty: 0, rows_sent: sent,
      columns: (lines[0] ?? '').split(','), since: chNow(),
      profile: 'p', older_than_retention: 0, retention_days: 30, encoding: 'utf-8', delimiter: ',',
      time_mapped: true, upload_id: uploads.length + 1,
    };
    const name = new URL(request.url).searchParams.get('name') ?? '';
    uploads.unshift({ id: uploads.length + 1, file_name: name, rows_in_file: rows.length, rows_stored: sent, time_mapped: true,
                      created_at: now(), deleted_at: null, deleted_rows: null });
    return HttpResponse.json(body);
  }),

  http.get('/api/logs/lines/mapping', () =>
    HttpResponse.json({ mapping: state.lines, updated_at: state.lines ? now() : null, default_mapping: DEFAULT_LINES_MAPPING }),
  ),
  http.put('/api/logs/lines/mapping', async ({ request }) => {
    state.lines = ((await request.json()) as { mapping: LinesMapping }).mapping;
    return HttpResponse.json({ mapping: state.lines, updated_at: now() });
  }),
  // Log lines: a JSON line is stored once (a repeated line counts as already sent); any other line is not read.
  http.post('/api/logs/lines', async ({ request }) => {
    await delay(LATENCY_MS);
    const lines = (await request.text()).split(/\r?\n/).filter(l => l.trim());
    const json = lines.filter(l => l.trim().startsWith('{'));
    let sent = 0;
    for (const l of json) {
      if (!state.sent.has(l)) {
        state.sent.set(l, 1);
        sent++;
      }
    }
    state.rows += sent;
    const unparsed = lines.length - json.length;
    const body: LinesSent = {
      rows_in_file: lines.length, rows_stored: sent, rows_already_sent: json.length - sent, rows_empty: unparsed, rows_unparsed: unparsed,
      rows_not_request: 0, rows_sent: json.length, since: chNow(), profile: 'lines', older_than_retention: 0, retention_days: 30,
      encoding: 'utf-8', console_lines: 0, time_mapped: !!state.lines?.['@timestamp'], upload_id: uploads.length + 1,
    };
    const name = new URL(request.url).searchParams.get('name') ?? '';
    uploads.unshift({ id: uploads.length + 1, file_name: name, rows_in_file: lines.length, rows_stored: sent, time_mapped: true,
                      created_at: now(), deleted_at: null, deleted_rows: null });
    return HttpResponse.json(body);
  }),

  http.get('/api/logs/csv/uploads', () => HttpResponse.json({ uploads })),
  http.delete('/api/logs/csv/uploads/:id', ({ params }) => {
    const u = uploads.find(x => x.id === Number(params.id));
    if (!u) return HttpResponse.json({ error: 'No such upload.' }, { status: 404 });
    u.deleted_at = now();
    u.deleted_rows = u.rows_stored;
    return HttpResponse.json({ upload_id: u.id, rows_deleted: u.rows_stored });
  }),
  http.delete('/api/logs/stored/:source', ({ params, request }) => {
    const source = String(params.source);
    if (new URL(request.url).searchParams.get('confirm') !== source)
      return HttpResponse.json({ error: 'Repeat the source name in confirm to delete its stored rows.' }, { status: 400 });
    const rows = source === 'csv' ? state.rows : 0;
    if (source === 'csv') state.rows = 0;
    return HttpResponse.json({ source, rows_deleted: rows });
  }),

  http.get('/api/logs/preview', () =>
    HttpResponse.json({
      rows: state.rows,
      sample: state.rows ? [{ '@timestamp': '2026-11-08T01:00:00.000Z', 'service.name': 'order', 'http.request.method': 'GET', 'url.path': '/orders/1' }] : [],
      filled: { 'service.name': state.rows, 'http.request.method': state.rows, 'url.path': state.rows },
    }),
  ),

  http.post('/api/logs/analyze', () => {
    const requested_at = now();
    state.analysis = { job_id: 'log-20261108-001', created_at: requested_at };
    return HttpResponse.json({ requested_at });
  }),

  http.get('/api/logs/stream/:source', ({ params }) => HttpResponse.json(streamState(String(params.source)))),

  http.post('/api/logs/stream/kafka/test', async ({ request }) => {
    const form = (await request.json()) as { bootstrap_servers: string; topics: string };
    const chosen = form.topics.split(',').map(s => s.trim()).filter(Boolean);
    const body: KafkaCheck = {
      ok: chosen.length > 0,
      brokers: form.bootstrap_servers.split(',').map(s => ({ server: s.trim(), ok: true })),
      kafka: { ok: true, brokers: 1, advertised: [{ server: 'kafka:9092', ok: true }] },
      available_topics: [{ name: 'app-logs', partitions: 1 }, { name: 'gw-logs', partitions: 3 }],
      topics: ['app-logs', 'gw-logs'].map(name => ({ name, partitions: 1, chosen: chosen.includes(name), messages: 10, ...(chosen.includes(name) ? { oldest: '2026-11-07T17:19:27Z' } : {}) })),
      problems: [],
      warnings: [],
    };
    return HttpResponse.json(body);
  }),

  http.put('/api/logs/stream/:source/connection', async ({ params, request }) => {
    const source = String(params.source);
    // Like backend: secret values are kept apart, the saved connection says only which ones are set.
    const body = (await request.json()) as Record<string, unknown>;
    const secrets = Object.fromEntries(KAFKA_SECRETS.filter(n => typeof body[n] === 'string' && body[n]).map(n => [n, true]));
    const config = Object.fromEntries(Object.entries(body).filter(([k]) => !(KAFKA_SECRETS as readonly string[]).includes(k) && k !== 'clear_secrets'));
    if (Object.keys(secrets).length) config.secrets = secrets;
    state.streams[source] = { state: 'preview', config, updated_at: now(), mapping: state.streams[source]?.mapping ?? null };
    return HttpResponse.json({ connection: streamState(source).connection });
  }),

  http.delete('/api/logs/stream/:source/connection', ({ params }) => {
    delete state.streams[String(params.source)];
    return HttpResponse.json({ ok: true });
  }),

  http.put('/api/logs/stream/:source/mapping', async ({ params, request }) => {
    const s = state.streams[String(params.source)];
    const { mapping } = (await request.json()) as { mapping: StreamMapping };
    if (s) Object.assign(s, { mapping, state: 'live' });
    state.rows += 2;
    return HttpResponse.json({ mapping, updated_at: now(), since: chNow() });
  }),

  http.get('/api/v1/inputs/log/inventory', () =>
    HttpResponse.json({
      id: '1', job_id: null, source_ref: null, created_at: state.analysis?.created_at ?? null,
      payload: state.analysis
        ? { 'sade.job_id': state.analysis.job_id, 'sade.window': { from: '', to: '' }, 'sade.apis': [{ 'sade.api_key': 'order:GET:/orders/{}', 'sade.service': 'order', 'http.request.method': 'GET', 'sade.path_template': '/orders/{id}', 'sade.kind': 'http', 'sade.calls': 2, 'sade.status_counts': { '200': 2 }, 'sade.first_seen': '', 'sade.last_seen': '' }] }
        : null,
    }),
  ),

  http.get('/api/v1/inputs/log/flow', () =>
    HttpResponse.json({
      id: '1', job_id: null, source_ref: null, created_at: state.analysis?.created_at ?? null,
      payload: state.analysis ? { 'sade.job_id': state.analysis.job_id, 'sade.services': [{ 'sade.service': 'order', hosts: ['pc2'] }], 'sade.calls': [], 'sade.clients': [] } : null,
    }),
  ),
];
