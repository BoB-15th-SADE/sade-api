// Log Sources: CSV upload and syslog / Kafka mapping rules.
// Kept free of React so the rules can be tested with plain values.
import { DASH } from '../lib/dash';

export interface LogField {
  name: string;
  description: string;
  group: 'required' | 'host' | 'flow' | 'class' | 'detail' | 'body';
  needs: string;
}

// One CSV mapping rule (backend log_mapping.KINDS).
export type Rule =
  | { kind: 'column'; column: string }
  | { kind: 'url_path'; column: string }
  | { kind: 'request_line'; column: string }
  | { kind: 'fixed'; value: string }
  | { kind: 'join'; column: string; column2: string }
  | { kind: 'path_prefix' };
export type Mapping = Record<string, Rule | null>;

// Mapping screen sections by purpose: what each result needs. The first three are asked for before sending, but
// sending is never blocked: the warning says which result loses what.
export const LOG_GROUPS: [LogField['group'], string, string][] = [
  ['required', 'Needed for the API list', 'Service, method and path; time of each call'],
  ['host', 'Needed to place services on hosts', 'Server or container that wrote the log'],
  ['flow', 'Needed for calls between services', 'client IP, and direction + destination or trace + span + parent'],
  ['class', 'Classification', 'Log and service type'],
  ['detail', 'Request details', 'Request ID and destination port'],
  ['body', 'Body', ''],
];
export const ASKED_GROUPS: readonly string[] = ['required', 'host', 'flow'];
// Short name of the result a missing field takes away (missing-fields warning).
export const GROUP_PURPOSE: Partial<Record<LogField['group'], string>> = { required: 'API list', host: 'Hosts', flow: 'Flow' };
export const BODY_FIELDS: ReadonlySet<string> = new Set(['http.request.body.content', 'http.response.body.content']);

// Column names seen in exports (SIEM, nginx, AWS ALB, gateways) and Korean names used in Korean companies' files.
// Compared in lower case; the first name the file has wins.
export const ALIASES: Record<string, string[]> = {
  '@timestamp': ['@timestamp', 'timestamp', '_time', 'time', 'time_local', 'time_iso8601', 'datetime', 'date_time', 'event_time', 'ts', 'log_time',
    '시각', '시간', '일시', '발생시각', '발생시간', '요청시각', '요청시간', '로그시간', '타임스탬프'],
  'service.name': ['service.name', 'service', 'service_name', 'svc', 'app', 'app_name', 'application', 'application_name', 'appname', 'servicename',
    '서비스', '서비스명', '서비스이름', '앱', '애플리케이션'],
  'http.request.method': ['http.request.method', 'method', 'http_method', 'request_method', 'verb', 'httpmethod', 'requestmethod', '메서드', '메소드', '요청메서드', 'http메서드'],
  'url.path': ['url.path', 'path', 'uri', 'url', 'request_uri', 'request_path', 'uri_path', 'request_url', 'requesturi', 'requestpath', 'requesturl', '경로', '요청경로', 'url경로'],
  'http.response.status_code': ['http.response.status_code', 'status', 'status_code', 'http_status', 'response_code', 'elb_status_code', 'statuscode', 'httpstatus', 'responsecode',
    'target_status_code', 'code', '상태', '상태코드', '응답코드', '응답상태', 'http상태'],
  'host.name': ['host.name', 'host', 'hostname', 'server', 'server_name', 'node', 'instance', 'podname', 'pod', '호스트', '호스트명', '서버', '서버명'],
  'client.ip': ['client.ip', 'client_ip', 'src_ip', 'source_ip', 'clientip', 'remote_addr', 'remote_ip', 'client', 'ip', 'remoteaddr', 'remoteip',
    '클라이언트ip', '접속ip', '요청ip', '출발지ip', 'ip주소'],
  'network.forwarded_ip': ['network.forwarded_ip', 'forwarded_ip', 'x_forwarded_for', 'http_x_forwarded_for', 'xff', 'forwarded_for', 'xforwardedfor', '원본ip'],
  'network.direction': ['network.direction', 'direction', 'flow_direction', '방향', '호출방향'],
  'destination.address': ['destination.address', 'destination', 'dest', 'dest_host', 'upstream', 'upstream_addr', 'upstream_host',
    'target', 'target_host', 'dst', '목적지', '대상', '대상서비스', '업스트림'],
  'trace.id': ['trace.id', 'trace_id', 'traceid', 'x_b3_traceid', '트레이스id'],
  'span.id': ['span.id', 'span_id', 'spanid'],
  'parent.id': ['parent.id', 'parent_id', 'parent_span_id', 'parentspanid'],
  'event.category': ['event.category', 'category', 'event_category', '분류'],
  'service.type': ['service.type', 'service_type', 'app_type', 'type', 'role', '서비스종류', '구분'],
  'http.request.id': ['http.request.id', 'request_id', 'req_id', 'requestid', 'x_request_id', 'http_x_request_id', 'xrequestid', '요청id', '요청아이디'],
  'destination.port': ['destination.port', 'dest_port', 'port', 'dst_port', 'target_port', 'upstream_port', '포트', '목적지포트'],
  'http.request.body.content': ['http.request.body.content', 'request_body', 'req_body', '요청본문'],
  'http.response.body.content': ['http.response.body.content', 'response_body', 'resp_body', '응답본문'],
};
// A column holding "GET /orders/1 HTTP/1.1" (nginx $request, AWS ALB "request") gives both the method and the path.
export const REQUEST_LINE: Record<string, number> = { 'http.request.method': 0, 'url.path': 1 };
export const REQUEST_LINE_ALIASES = ['request', 'request_line', 'http_request', 'req', '요청', '요청줄', '요청라인'];

export const CSV_SAMPLE_ROWS = 50;
export const CSV_MAX_FILES = 5;
export const CSV_MAX_BYTES = 200 * 1024 * 1024;
export const CSV_HEAD_BYTES = 256 * 1024;
const DELIMITERS = [',', '\t', ';', '|'];

// ---------- reading a file ----------

// The separator used most often in the header line outside quotes (same rule as backend vector_client.delimiter).
export function csvDelimiter(line: string): string {
  const n: Record<string, number> = Object.fromEntries(DELIMITERS.map(d => [d, 0]));
  let quoted = false;
  for (const c of line) {
    if (c === '"') quoted = !quoted;
    else if (!quoted && c in n) n[c] = (n[c] ?? 0) + 1;
  }
  const best = DELIMITERS.reduce((a, d) => ((n[d] ?? 0) > (n[a] ?? 0) ? d : a), ',');
  return n[best] ? best : ',';
}

// RFC 4180 rows from text. The last row is dropped when the text was cut in the middle of the file.
export function csvParse(text: string, cut = false, sep = ','): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let quoted = false;
  let i = text.charCodeAt(0) === 0xfeff ? 1 : 0;
  for (; i < text.length; i++) {
    const c = text[i]!;
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          cell += '"';
          i++;
        } else quoted = false;
      } else cell += c;
      continue;
    }
    if (c === '"') quoted = true;
    else if (c === sep) {
      row.push(cell);
      cell = '';
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(cell);
      rows.push(row);
      row = [];
      cell = '';
    } else cell += c;
  }
  if (!cut && (cell || row.length)) {
    row.push(cell);
    rows.push(row);
  }
  return rows.filter(r => r.some(v => v.trim()));
}

// UTF-8 first; files saved by Korean Excel are CP949 (EUC-KR in the browser). Same order as backend.
export function decodeHead(buf: ArrayBuffer): { text: string; encoding: 'UTF-8' | 'CP949' } {
  try {
    return { text: new TextDecoder('utf-8', { fatal: true }).decode(buf, { stream: true }), encoding: 'UTF-8' };
  } catch {
    return { text: new TextDecoder('euc-kr').decode(buf), encoding: 'CP949' };
  }
}

export interface CsvFile {
  file: File;
  name: string;
  size: number;
  encoding: 'UTF-8' | 'CP949';
  delimiter: string;
  columns: string[];
  sample: string[][];
  key: string;
}

// Files with the same column names (any order, any case) share one mapping, like backend log_mapping.profile_id.
export const csvKey = (columns: string[]) =>
  [...new Set(columns.map(c => c.trim().toLowerCase()).filter(Boolean))].sort().join('\x1f');

export function readCsvHead(file: File, text: string, encoding: 'UTF-8' | 'CP949'): CsvFile | string {
  const sep = csvDelimiter(text.split(/\r?\n/, 1)[0] ?? '');
  const rows = csvParse(text, file.size > CSV_HEAD_BYTES, sep);
  if (!rows.length || !rows[0]!.some(v => v.trim())) return 'the first line must be a header with column names.';
  const columns = rows[0]!.map(c => c.trim());
  return { file, name: file.name, size: file.size, encoding, delimiter: sep, columns, sample: rows.slice(1, 1 + CSV_SAMPLE_ROWS), key: csvKey(columns) };
}

// ---------- one mapping per header shape ----------

export interface CsvGroup {
  key: string;
  columns: string[];
  sample: string[][];
  mapping: Mapping;
  files: string[];
  // fields chosen by hand (not overwritten by another file's choice) and left empty by hand
  touched: Set<string>;
  cleared: Set<string>;
  highlight: string[];
  from: '' | 'saved' | 'shared';
}

export interface SavedProfile {
  profile: string;
  columns: string[];
  mapping: Mapping;
  file_name: string;
  updated_at: string;
}

export function groupFiles(files: CsvFile[]): CsvGroup[] {
  const groups: CsvGroup[] = [];
  for (const f of files) {
    let g = groups.find(x => x.key === f.key);
    if (!g) {
      g = { key: f.key, columns: f.columns, sample: [], mapping: {}, files: [], touched: new Set(), cleared: new Set(), highlight: [], from: '' };
      groups.push(g);
    }
    g.files.push(f.name);
    g.sample = g.sample.concat(f.sample).slice(0, CSV_SAMPLE_ROWS);
  }
  return groups;
}

// A rule that reads columns, rewritten for a file that has the same columns under the same names (any case).
// Fixed values and "first part of url.path" belong to their file and are not carried over.
export function adaptRule(rule: Rule | null | undefined, columns: string[]): Rule | null {
  if (!rule || !['column', 'url_path', 'request_line', 'join'].includes(rule.kind)) return null;
  const find = (c?: string) => (c ? columns.find(x => x.toLowerCase() === c.toLowerCase()) : undefined);
  const r = rule as Extract<Rule, { column: string }>;
  const column = find(r.column);
  if (!column) return null;
  if (rule.kind === 'join') {
    const column2 = find(rule.column2);
    return column2 ? { kind: 'join', column, column2 } : null;
  }
  return { ...r, column } as Rule;
}

export function requestLineColumn(columns: string[], sample: string[][]): string | undefined {
  return columns.find(
    (c, i) => REQUEST_LINE_ALIASES.includes(c.toLowerCase()) && sample.some(r => /^[A-Z]{3,7} \S/.test(String(r[i] ?? '').trim())),
  );
}

// A size column (http.request.bytes, response_size) is never a body, even when a saved mapping used it (issue #48).
const SIZE_COLUMN = /(^|[._-])(bytes?|size|length|len)$/i;

// Fill a group's mapping: the mapping saved for the same columns; otherwise, field by field, a rule another file
// of this upload or a saved mapping uses for columns this file also has; then known column names.
// keepSaved false uses the column names only.
export function suggestGroup(g: CsvGroup, fields: LogField[], others: Mapping[], profiles: SavedProfile[], keepSaved: boolean): CsvGroup {
  const exact = keepSaved ? profiles.find(p => csvKey(p.columns) === g.key) : undefined;
  const base = { ...g, touched: new Set<string>(), cleared: new Set<string>(), highlight: [] };
  if (exact) {
    return { ...base, mapping: Object.fromEntries(fields.map(f => [f.name, exact.mapping[f.name] ? { ...exact.mapping[f.name]! } : null])), from: 'saved' };
  }
  const sources = keepSaved ? [...others, ...profiles.map(p => p.mapping)] : [];
  const lower = g.columns.map(c => c.toLowerCase());
  const rl = requestLineColumn(g.columns, g.sample);
  let reused = false;
  const mapping: Mapping = Object.fromEntries(
    fields.map(f => {
      for (const m of sources) {
        const r = adaptRule(m[f.name], g.columns);
        if (r && !(BODY_FIELDS.has(f.name) && 'column' in r && SIZE_COLUMN.test(r.column))) {
          reused = true;
          return [f.name, r];
        }
      }
      const hit = (ALIASES[f.name] ?? [f.name]).map(a => lower.indexOf(a)).find(k => k >= 0);
      if (hit !== undefined) return [f.name, { kind: 'column', column: g.columns[hit]! }];
      if (f.name in REQUEST_LINE && rl) return [f.name, { kind: 'request_line', column: rl }];
      return [f.name, null];
    }),
  );
  return { ...base, mapping, from: reused ? 'shared' : '' };
}

// Other files a hand-made choice could be copied to: they have the same column, the field was not chosen by hand
// there, and the choice would change it. A column with the same name can mean something else in another log (the
// gateway's "peer" is the upstream, a service's "peer" the caller), so the screen asks before copying.
export function shareTargets(groups: CsvGroup[], active: number, field: string): number[] {
  const g = groups[active];
  if (!g) return [];
  return groups.flatMap((o, i) => {
    if (i === active || o.touched.has(field)) return [];
    const r = adaptRule(g.mapping[field], o.columns);
    return r && JSON.stringify(r) !== JSON.stringify(o.mapping[field] ?? null) ? [i] : [];
  });
}

// Copy a hand-made choice to the files the person agreed to (all shareTargets when `only` is not given).
export function shareRule(groups: CsvGroup[], active: number, field: string, only?: number[]): CsvGroup[] {
  const g = groups[active]!;
  const targets = new Set(only ?? shareTargets(groups, active, field));
  return groups.map((o, i) => {
    if (!targets.has(i)) return o;
    const r = adaptRule(g.mapping[field], o.columns);
    return r ? { ...o, mapping: { ...o.mapping, [field]: r } } : o;
  });
}

// The value this field gets from one CSV row, the way vector's csv_mapping builds it.
export function csvCell(mapping: Mapping, columns: string[], name: string, row: string[], depth = 0): string | null {
  const r = mapping[name];
  const col = (c: string) => {
    const k = columns.indexOf(c);
    const v = k < 0 ? '' : (row[k] ?? '').trim();
    return v || null;
  };
  if (!r || depth > 2) return null;
  switch (r.kind) {
    case 'column':
      return r.column ? col(r.column) : null;
    case 'fixed':
      return r.value.trim() || null;
    case 'join': {
      const a = r.column ? col(r.column) : null;
      const b = r.column2 ? col(r.column2) : null;
      return a || b ? [a, b].filter(Boolean).join(' ') : null;
    }
    case 'url_path': {
      const v = col(r.column);
      return v ? v.replace(/^[a-z]+:\/\/[^/]+/i, '').split(/[?#]/)[0] || '/' : null;
    }
    case 'request_line': {
      const p = (col(r.column) ?? '').split(' ');
      return p.length >= 2 ? p[REQUEST_LINE[name] ?? 0] || null : null;
    }
    case 'path_prefix': {
      const p = csvCell(mapping, columns, 'url.path', row, depth + 1);
      return p ? p.split('/').filter(Boolean)[0] ?? null : null;
    }
  }
}

export interface Resolved {
  first: string | null;
  hit: number;
  total: number;
  from?: string;
  note?: string;
  // total counts parsed messages only (syslog, Kafka): the screen says so.
  parsedOnly?: boolean;
}

export function csvResolve(g: Pick<CsvGroup, 'mapping' | 'columns' | 'sample'>, name: string): Resolved {
  let first: string | null = null;
  let hit = 0;
  for (const row of g.sample) {
    const v = csvCell(g.mapping, g.columns, name, row);
    if (v != null) {
      hit++;
      first ??= v;
    }
  }
  return { first, hit, total: g.sample.length };
}

// API list, host and flow fields that no sample has a value for. skip: fields with a fallback (the message time).
export const missingFields = (fields: LogField[], value: (name: string) => Resolved, skip: string[] = []) =>
  fields.filter(f => ASKED_GROUPS.includes(f.group) && !skip.includes(f.name) && !value(f.name).hit);

// Optional fields with no column found (bodies aside): not asked before sending, but named on the screen.
export const optionalNotFound = (fields: LogField[], g: CsvGroup) =>
  fields.filter(f => !ASKED_GROUPS.includes(f.group) && !BODY_FIELDS.has(f.name) && !g.mapping[f.name] && !g.cleared.has(f.name));

// The empty choice says why a field is empty: no column was found for it, or someone left it empty.
export const emptyLabel = (mapped: boolean, cleared: boolean) => (mapped ? 'Leave empty' : cleared ? 'Left empty' : 'No column found');

export const rulesOf = (m: Mapping): Record<string, Rule> =>
  Object.fromEntries(
    Object.entries(m).filter((e): e is [string, Rule] => {
      const r = e[1];
      return !!r && !(r.kind === 'column' && !r.column);
    }),
  );

// ---------- syslog and Kafka ----------

export type StreamSource = 'syslog' | 'kafka';
export interface StreamSample {
  received_at: number;
  format: string;
  envelope?: Record<string, string | number | null>;
  fields?: Record<string, unknown> | null;
  text?: string;
}
export type StreamChoice = Record<string, string[]>;
// topics (service.name, Kafka): the service of every message of a topic, winning over the keys.
export type StreamMapping = Record<string, { kind: 'alias'; keys: string[]; topics?: Record<string, string> }>;

export const STREAM_INFO: Record<StreamSource, { label: string; sub: string }> = {
  syslog: { label: 'Syslog', sub: 'Syslog over TLS via Vector' },
  kafka: { label: 'Kafka', sub: 'Kafka consumer via Vector' },
};
// When no key gives a value, vector falls back to the syslog header.
export const STREAM_FALLBACK: Partial<Record<StreamSource, Record<string, [string, string]>>> = {
  syslog: { 'host.name': ['hostname', 'from the syslog header'], 'service.name': ['appname', 'from the syslog header'] },
};
export const STREAM_ENVELOPE: Record<StreamSource, string[]> = { syslog: ['hostname', 'appname', 'severity'], kafka: ['topic', 'partition', 'offset'] };
// Note on @timestamp when some (or all) messages have no time key: vector keeps the message time.
export const STREAM_TIME: Record<StreamSource, { some: string; all: string }> = {
  syslog: { some: 'Others use the syslog header time', all: 'Uses the syslog header time' },
  kafka: { some: 'Others use the Kafka message time', all: 'Uses the Kafka message time' },
};
export const STREAM_BODY_KEYS: Record<string, string[]> = {
  'http.request.body.content': ['http.request.body.content', 'request_body', 'req_body'],
  'http.response.body.content': ['http.response.body.content', 'response_body', 'resp_body'],
};

export const parsed = (samples: StreamSample[]) => samples.filter((s): s is StreamSample & { fields: Record<string, unknown> } => !!s.fields);

// Keys of the received messages, most frequent first.
export function streamKeys(samples: StreamSample[]): string[] {
  const count = new Map<string, number>();
  for (const s of parsed(samples)) for (const k of Object.keys(s.fields)) count.set(k, (count.get(k) ?? 0) + 1);
  return [...count.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([k]) => k);
}

// One key per field, like a CSV column: the saved key when the received messages have it, otherwise the first
// known key name they have. A field no message has a known name for stays empty.
export function suggestStream(fields: LogField[], samples: StreamSample[], defaults: StreamMapping, saved: StreamMapping | null, keepSaved: boolean): StreamChoice {
  const lower = new Map(streamKeys(samples).map(k => [k.toLowerCase(), k]));
  const seen = new Set(lower.values());
  return Object.fromEntries(
    fields.map(f => {
      const fromSaved = (keepSaved ? (saved?.[f.name]?.keys ?? []) : []).find(k => seen.has(k));
      const hit = (defaults[f.name]?.keys ?? []).map(c => lower.get(c.toLowerCase())).find(Boolean);
      const key = fromSaved ?? hit;
      return [f.name, key ? [key] : []];
    }),
  );
}

const pick = (fields: Record<string, unknown>, keys: string[]) => {
  for (const k of keys) {
    const v = fields[k];
    if (v != null && v !== '') return v;
  }
  return null;
};

// Value and coverage as vector will resolve them: the chosen key, then the syslog header,
// then "request" split into method and path.
export function streamResolve(source: StreamSource, choice: StreamChoice, samples: StreamSample[], name: string): Resolved {
  const msgs = parsed(samples);
  const body = STREAM_BODY_KEYS[name];
  if (body) {
    const hit = msgs.filter(s => Object.keys(s.fields).some(k => body.some(b => k === b || k.startsWith(b + '.')))).length;
    return { first: hit ? 'masked' : null, hit, total: msgs.length };
  }
  const keys = choice[name] ?? [];
  const fb = STREAM_FALLBACK[source]?.[name];
  const viaRequest = name === 'url.path' || name === 'http.request.method';
  let first: string | null = null;
  let from = '';
  let hit = 0;
  for (const s of msgs) {
    let v: unknown = pick(s.fields, keys);
    let src = '';
    if (v == null && fb && s.envelope?.[fb[0]]) {
      v = s.envelope[fb[0]];
      src = fb[1];
    }
    if (v == null && viaRequest && pick(s.fields, choice['url.path'] ?? []) == null && typeof s.fields.request === 'string') {
      const p = s.fields.request.split(' ');
      if (p.length >= 2) {
        v = name === 'url.path' ? p[1] : p[0];
        src = 'from "request"';
      }
    }
    if (v == null && name === 'destination.port') {
      const m = /^[^:[\]/]+:(\d+)$/.exec(String(pick(s.fields, choice['destination.address'] ?? []) ?? ''));
      if (m) {
        v = m[1];
        src = 'from destination.address';
      }
    }
    if (v != null) {
      hit++;
      if (first == null) {
        first = typeof v === 'object' ? JSON.stringify(v) : String(v);
        from = src;
      }
    }
  }
  return { first, from, hit, total: msgs.length, parsedOnly: true };
}

export function streamMappingOf(choice: StreamChoice, topicNames: Record<string, string> = {}): StreamMapping {
  const out: StreamMapping = Object.fromEntries(
    Object.entries(choice).filter(([, k]) => k.length).map(([name, keys]) => [name, { kind: 'alias' as const, keys }]),
  );
  const topics = Object.fromEntries(Object.entries(topicNames).map(([k, v]) => [k, v.trim()]).filter(([, v]) => v));
  if (Object.keys(topics).length) out['service.name'] = { kind: 'alias', keys: out['service.name']?.keys ?? [], topics };
  return out;
}

// ---------- uploaded log lines (JSON lines such as Caddy's access log, nginx or Apache access logs) ----------

// A file of these extensions is read as log lines; a .txt file is when its first line is one.
export const LINE_EXTENSIONS = '.json,.jsonl,.ndjson,.log';
export const LINE_SAMPLES = 200;
// eslint-disable-next-line no-control-regex
const ANSI = /\u001b\[[0-9;]*m/g;
// Caddy `format console` (backend line_upload.CONSOLE): time, level, logger and message separated by tabs, then the
// other fields as one JSON object. The time is Caddy's wall clock, UTC unless time_local is set.
const CONSOLE = /^(\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\t(?:[^\t{]*\t){1,3}(\{.*\})$/;
// The start of an nginx or Apache combined (or common) line (backend log_mapping.ACCESS_LOG).
const ACCESS = /^(\S+) \S+ \S+ \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) \S+/;

export type LinesRule = { kind: 'alias'; keys: string[] } | { kind: 'fixed'; value: string };
// sade.lines_gateway: the environment a gateway's lines attest access in (backend log_mapping.LINES_GATEWAY).
export const LINES_GATEWAY = 'sade.lines_gateway';
export type LinesMapping = Record<string, LinesRule | { environment: string }>;
export const isRule = (r: LinesMapping[string] | undefined): r is LinesRule => !!r && 'kind' in r;

// Nested objects become dotted keys (request.method), as vector's flatten reads them; arrays stay values.
export function flattenJson(value: Record<string, unknown>, prefix = '', out: Record<string, unknown> = {}): Record<string, unknown> {
  for (const [k, v] of Object.entries(value)) {
    const name = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length) flattenJson(v as Record<string, unknown>, name, out);
    else out[name] = v;
  }
  return out;
}

const object = (text: string): Record<string, unknown> | null => {
  try {
    const v: unknown = JSON.parse(text);
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
};

// One line as backend and vector read it, or null when it is neither JSON nor an access log line.
export function readLine(raw: string): { format: 'json' | 'console' | 'access'; fields: Record<string, unknown> } | null {
  const line = raw.replace(ANSI, '').trim();
  const json = line.startsWith('{') ? object(line) : null;
  if (json) return { format: 'json', fields: flattenJson(json) };
  const c = CONSOLE.exec(line);
  const rest = c ? object(c[2]!) : null;
  if (c && rest) return { format: 'console', fields: flattenJson({ ts: c[1]!.replace(/\//g, '-').replace(' ', 'T') + 'Z', ...rest }) };
  const a = ACCESS.exec(line);
  if (a) return { format: 'access', fields: { '@timestamp': a[2], request: a[3], 'http.response.status_code': a[4], 'client.ip': a[1] } };
  return null;
}

export function isLinesFile(name: string, head: string): boolean {
  if (matchesAny(name, LINE_EXTENSIONS)) return true;
  if (matchesAny(name, '.csv,.tsv')) return false;
  const first = head.replace(/^﻿/, '').split(/\r?\n/).find(l => l.trim()) ?? '';
  return readLine(first) !== null;
}
const matchesAny = (name: string, list: string) => list.split(',').some(e => name.toLowerCase().endsWith(e));

export interface LinesFile {
  file: File;
  name: string;
  size: number;
  // lines read from the start of the file, and how many of them neither parser reads
  lines: number;
  unread: number;
  samples: StreamSample[];
}

export function readLinesHead(file: File, text: string): LinesFile {
  const all = text.split(/\r?\n/);
  if (file.size > CSV_HEAD_BYTES) all.pop(); // cut in the middle of a line
  const samples: StreamSample[] = [];
  let lines = 0;
  let unread = 0;
  for (const raw of all) {
    if (!raw.trim()) continue;
    lines++;
    const r = readLine(raw);
    if (!r) unread++;
    else if (samples.length < LINE_SAMPLES) samples.push({ received_at: 0, format: r.format, fields: r.fields });
  }
  return { file, name: file.name, size: file.size, lines, unread, samples };
}

// What is saved: the key picked for a field first, then the suggested keys, so other formats in the same file
// (an nginx line, a Traefik line) are read too. service: a name typed on the screen wins over a key.
// gateway: the lines are a gateway's; every line is service.type gateway and, when typed, goes to `upstream`
// (destination.address), so log analysis gives the APIs to the service behind it.
// A field no key was found for keeps the suggested keys (lines further in the file may have them, an X-Forwarded-For
// header for one); a field someone left empty (`cleared`) gets none.
export function linesMappingOf(choice: StreamChoice, defaults: StreamMapping, service: string,
                               gateway: { on: boolean; upstream: string; environment?: string } = { on: false, upstream: '' },
                               cleared: ReadonlySet<string> = new Set()): LinesMapping {
  const out: LinesMapping = {};
  for (const name of new Set([...Object.keys(defaults), ...Object.keys(choice)])) {
    if (cleared.has(name)) continue;
    const keys = [...new Set([...(choice[name] ?? []), ...(defaults[name]?.keys ?? [])])];
    if (keys.length) out[name] = { kind: 'alias', keys };
  }
  if (service.trim()) out['service.name'] = { kind: 'fixed', value: service.trim() };
  if (gateway.on) {
    out['service.type'] = { kind: 'fixed', value: 'gateway' };
    if (gateway.upstream.trim()) out['destination.address'] = { kind: 'fixed', value: gateway.upstream.trim() };
    const environment = (gateway.environment ?? '').trim();
    if (environment) out[LINES_GATEWAY] = { environment };
  }
  return out;
}

// ---------- Kafka connection form ----------

export type KafkaProtocol = 'PLAINTEXT' | 'SSL' | 'SASL_PLAINTEXT' | 'SASL_SSL';
export const KAFKA_PROTOCOLS: [KafkaProtocol, string][] = [
  ['PLAINTEXT', 'Plaintext (no TLS, no SASL)'],
  ['SSL', 'TLS'],
  ['SASL_PLAINTEXT', 'SASL (no TLS)'],
  ['SASL_SSL', 'SASL over TLS'],
];
export const SASL_MECHANISMS = ['SCRAM-SHA-512', 'SCRAM-SHA-256', 'PLAIN'] as const;
// Secret values (backend kafka_security.SECRETS). They go to backend only when typed or chosen; the saved connection
// says only which ones are set.
export const KAFKA_SECRETS = ['sasl_password', 'ssl_ca_pem', 'ssl_cert_pem', 'ssl_key_pem', 'ssl_key_password'] as const;
export type KafkaSecret = (typeof KAFKA_SECRETS)[number];
export const usesSasl = (p: KafkaProtocol) => p.startsWith('SASL_');
export const usesTls = (p: KafkaProtocol) => p === 'SSL' || p === 'SASL_SSL';
export const secretUsed = (p: KafkaProtocol, name: KafkaSecret) => (name === 'sasl_password' ? usesSasl(p) : usesTls(p));

export interface KafkaForm {
  bootstrap_servers: string;
  topics: string;
  group_id: string;
  auto_offset_reset: 'earliest' | 'latest';
  period_from: string;
  period_until: string;
  security_protocol: KafkaProtocol;
  sasl_mechanism: string;
  sasl_username: string;
  ssl_verify_hostname: boolean;
  // new values only; '' keeps what is saved
  secrets: Partial<Record<KafkaSecret, string>>;
  // saved secrets to remove
  clear_secrets: KafkaSecret[];
  // zone of log times without one ('' = SADE_LOG_TIMEZONE), and per topic
  timezone: string;
  topic_timezones: Record<string, string>;
}

// What backend gets: settings, the secrets the protocol uses, and the ones to remove.
export function kafkaBody(f: KafkaForm): Record<string, unknown> {
  const p = f.security_protocol;
  const { secrets, clear_secrets, ...rest } = f;
  const body: Record<string, unknown> = { ...rest };
  for (const name of KAFKA_SECRETS) if (secretUsed(p, name) && secrets[name]) body[name] = secrets[name];
  body.clear_secrets = clear_secrets.filter(n => secretUsed(p, n));
  return body;
}

export const splitList = (s: string) =>
  s
    .split(',')
    .map(t => t.trim())
    .filter(Boolean);

// The check must pass for these exact settings before Connect (a secret typed again counts as a change).
export const kafkaFormKey = (f: KafkaForm) =>
  JSON.stringify([
    splitList(f.bootstrap_servers).join(','), f.group_id.trim(), f.auto_offset_reset, f.period_from, f.period_until, splitList(f.topics).join(','),
    f.security_protocol, f.sasl_mechanism, f.sasl_username.trim(), f.ssl_verify_hostname,
    KAFKA_SECRETS.map(n => f.secrets[n] ?? ''), [...f.clear_secrets].sort(),
  ]);

// A period side as a datetime-local input shows it. A date saved before minutes existed covers the whole day: the start
// at 00:00, the end through 23:59 (the end minute is included). The form keeps the saved text until it is edited.
export const periodInput = (v: string, side: 'from' | 'until') =>
  /^\d{4}-\d{2}-\d{2}$/.test(v) ? `${v}T${side === 'from' ? '00:00' : '23:59'}` : v.replace(' ', 'T').slice(0, 16);

export const kstTime = (v: string | null | undefined) =>
  v ? new Date(v).toLocaleString('sv-SE', { timeZone: 'Asia/Seoul' }).slice(0, 16) : DASH;

// Same name as backend stream_source.live_group: "2026-11-07T10:30" becomes "20261107T1030" (groups cannot hold ":").
const periodPart = (v: string | undefined, open: string) => (v || open).replace(/[-:]/g, '');
export const liveGroup = (c: { group_id: string; period_from?: string; period_until?: string }) =>
  c.period_from || c.period_until
    ? `${c.group_id}-period-${periodPart(c.period_from, 'start')}-${periodPart(c.period_until, 'open')}`
    : c.group_id;
