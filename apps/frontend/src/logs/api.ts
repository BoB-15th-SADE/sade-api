import { publicDemo } from '@/lib/public-demo';
import { dashboardFetch } from '@/lib/dashboard-fetch';
// Calls of the Log Sources screens. Collection lives under /api/logs (not /api/v1), and its errors are {"error": "..."}.
import { apiGet } from '../api/client';
import { kafkaBody, splitList, type KafkaForm, type LinesMapping, type LogField, type Mapping, type Rule, type SavedProfile, type StreamMapping, type StreamSample, type StreamSource } from './model';

export const LOGS_BASE = '/api/logs';

export class LogsError extends Error {}

// fetch rejects with "Failed to fetch" when the server cannot be reached; nginx answers some errors with HTML.
export async function logsFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  let res: Response;
  try {
    res = await dashboardFetch(LOGS_BASE + path, init);
  } catch {
    throw new LogsError('Could not reach the SADE server. Check that the containers are running, then try again.');
  }
  let value: Record<string, unknown> = {};
  try {
    value = (await res.json()) as Record<string, unknown>;
  } catch {
    value = {};
  }
  if (!res.ok) {
    const message = typeof value.error === 'string' ? value.error : res.status === 413 ? 'The file is larger than the server accepts.' : `The server answered HTTP ${res.status}.`;
    throw new LogsError(message);
  }
  return value as T;
}

const json = (method: string, body: unknown): RequestInit => ({ method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

export interface LogStatus {
  vector: boolean;
  clickhouse: {
    rows: number;
    last_ingested_at: string | null;
    sources: Record<string, { rows: number; last_ingested_at: string | null }>;
  } | null;
  mapping_updated_at: string | null;
  analysis: { job_id: string; created_at: string } | null;
  freshness?: LogFreshness;
  streams?: Record<string, { state: 'preview' | 'live'; updated_at: string; last_sample_at: number | null; health?: StreamHealth; counts?: StreamCounts | null }>;
}

// What vector did with a live source's messages since it loaded the mapping (backend logs.stream_counts).
export interface StreamCounts {
  received: number;
  stored: number;
  // reason → messages: unparsed, not_http, too_old, period, already_read, not_allowed
  dropped: Record<string, number>;
}
// A message that was not stored, masked inside vector.
export interface DroppedSample {
  reason: string;
  text: string;
  received_at: number;
}

// Stored logs against the newest log analysis (backend services/log_store.py). ClickHouse counts are null when it
// does not answer. out_of_date: rows were stored or deleted after the analysis.
export interface LogFreshness {
  last_analysis_at: string | null;
  rows_since_analysis: number | null;
  deletions_since_analysis: number;
  rows_deleted_since_analysis: number;
  unknown_service_rows: number | null;
  // rows stored now; 0 after a deletion produces an empty log analysis
  stored_rows: number | null;
  out_of_date: boolean;
}

export interface UnnamedServiceSummary {
  total: number;
  groups: { source: string; host: string; source_network: string; request_address: string; rows: number; example_paths: string[] }[];
  truncated: boolean;
}

export interface ServiceNameRule {
  kind: 'host' | 'ip_range' | 'path_prefix';
  pattern: string;
  service: string;
}

// One CSV upload; cancelling it deletes the rows it stored.
// Uploads not cancelled, all of them (the list shows the newest 20).
export interface CsvUploadSummary {
  files: number;
  rows_stored: number;
}

export interface CsvUpload {
  id: number;
  file_name: string;
  rows_in_file: number;
  rows_stored: number;
  time_mapped: boolean;
  created_at: string;
  deleted_at: string | null;
  deleted_rows: number | null;
  // 11-27: rows equal to a line already stored, rows with no mapped value, rows too old. null: uploaded before
  // these were kept.
  rows_already_sent?: number | null;
  rows_empty?: number | null;
  older_than_retention?: number | null;
}

export type StoredSource = 'csv' | 'syslog' | 'kafka';

// Whether a live source really collects (backend logs.stream_health). `reason` codes are worded on the screen.
export interface StreamHealth {
  status: 'waiting' | 'ok' | 'check';
  reason: 'vector_down' | 'kafka_error' | 'kafka_stuck' | 'syslog_quiet' | null;
  lag: number | null;
  quiet_minutes: number | null;
  error: string | null;
}

export interface MappingResponse {
  mapping: Record<string, Rule> | null;
  updated_at: string | null;
  profiles: SavedProfile[];
}

// Every row of a file is stored, already stored, too old (log retention) or empty (no value in a mapped column).
export interface CsvSent {
  rows_in_file: number;
  rows_stored: number;
  rows_already_sent: number;
  rows_empty: number;
  rows_sent: number;
  columns: string[];
  since: string;
  profile: string;
  older_than_retention: number;
  retention_days: number;
  encoding: string;
  delimiter: string;
  // false: no @timestamp is mapped, so sending this file again stores its rows again (the storage time is their time)
  time_mapped?: boolean;
  upload_id?: number | null;
}

// A log line file (backend POST /api/logs/lines). rows_empty is rows_unparsed + rows_not_request.
export interface LinesSent {
  rows_in_file: number;
  rows_stored: number;
  rows_already_sent: number;
  rows_empty: number;
  // neither JSON nor an access log line; a line with no request in it (no method, path, destination or trace)
  rows_unparsed: number;
  rows_not_request: number;
  rows_sent: number;
  since: string;
  profile: string;
  older_than_retention: number;
  retention_days: number;
  encoding: string;
  // Caddy `format console` lines read as JSON
  console_lines: number;
  time_mapped?: boolean;
  upload_id?: number | null;
}

export interface LinesMappingResponse {
  mapping: LinesMapping | null;
  updated_at: string | null;
  default_mapping: StreamMapping;
}

export interface Preview {
  rows: number;
  sample: Record<string, string | number | null>[];
  // Rows of this upload with a value in each field an API needs (service.name, http.request.method, url.path).
  filled?: Record<string, number>;
}

export interface StreamState {
  connection: { source: StreamSource; config: Record<string, unknown>; state: 'preview' | 'live'; updated_at: string } | null;
  samples: StreamSample[];
  last_sample_at: number | null;
  mapping: StreamMapping | null;
  mapping_updated_at: string | null;
  default_mapping: StreamMapping;
  // plain_bind / plain_port: where compose publishes the plaintext syslog ports
  listen?: { host: string; port: number; plain_bind?: string; plain_port?: number } | null;
  counts?: StreamCounts | null;
  dropped?: DroppedSample[];
  // zone of log times without one when the source sets none (SADE_LOG_TIMEZONE)
  default_timezone?: string;
}

export interface KafkaCheck {
  ok: boolean;
  brokers: { server: string; ok: boolean; error?: string }[];
  // advertised: broker addresses Kafka hands back, checked from the SADE server
  kafka: { ok: boolean; brokers: number; advertised?: { server: string; ok: boolean }[] } | null;
  available_topics: { name: string; partitions: number }[];
  topics: { name: string; partitions: number; chosen: boolean; messages?: number; from_start?: number; oldest?: string }[];
  problems: string[];
  warnings: string[];
}

export interface LogInventory {
  'sade.job_id': string;
  'sade.apis': {
    'sade.api_key': string;
    'sade.service': string;
    'http.request.method': string;
    'sade.path_template': string;
    'sade.calls': number;
    'sade.status_counts': Record<string, number>;
  }[];
}
export interface LogFlow {
  'sade.services': { 'sade.service': string; hosts: string[] }[];
  'sade.calls': { from: string; to: string; to_type: string; count: number }[];
}
export interface InputsLatest<T> {
  created_at: string | null;
  payload: T | null;
}

export const logsApi = {
  status: () => logsFetch<LogStatus>('/status'),
  unnamedServices: () => logsFetch<UnnamedServiceSummary>('/unknown-services'),
  serviceNameRules: () => logsFetch<{ rules: ServiceNameRule[] }>('/service-name-rules'),
  saveServiceNameRules: (rules: ServiceNameRule[]) =>
    logsFetch<{ rules: ServiceNameRule[] }>('/service-name-rules', json('PUT', { rules })),
  fields: () => logsFetch<{ fields: LogField[] }>('/fields').then(r => r.fields),
  mapping: () => logsFetch<MappingResponse>('/mapping'),
  saveMapping: (mapping: Record<string, Rule>, columns: string[], fileName: string) =>
    logsFetch<{ mapping: Mapping; updated_at: string; profile: string; changed: boolean }>('/mapping', json('PUT', { mapping, columns, file_name: fileName })),
  sendCsv: (file: File, access?: { environment: string; role: 'gateway' | 'app'; sourceIpColumn: string;
                                    targetService?: string; upstreamStatusColumn?: string; verifiedForwarded?: boolean }) => {
    const query = new URLSearchParams({ name: file.name });
    if (access) {
      query.set('access_environment', access.environment);
      query.set('access_role', access.role);
      query.set('access_source_ip_column', access.sourceIpColumn);
      if (access.targetService) query.set('access_target_service', access.targetService);
      if (access.upstreamStatusColumn) query.set('access_upstream_status_column', access.upstreamStatusColumn);
      if (access.verifiedForwarded) query.set('access_verified_forwarded', 'true');
    }
    return logsFetch<CsvSent>(`/csv?${query}`, { method: 'POST', headers: { 'Content-Type': 'text/csv' }, body: file });
  },
  linesMapping: () => logsFetch<LinesMappingResponse>('/lines/mapping'),
  saveLinesMapping: (mapping: LinesMapping) => logsFetch<{ mapping: LinesMapping; updated_at: string }>('/lines/mapping', json('PUT', { mapping })),
  sendLines: (file: File) =>
    logsFetch<LinesSent>(`/lines?name=${encodeURIComponent(file.name)}`, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: file }),
  preview: (since: string, source: 'csv' | StreamSource) =>
    logsFetch<Preview>(`/preview?source=${source}&since=${encodeURIComponent(since)}`),
  analyze: () => logsFetch<{ requested_at: string }>('/analyze', json('POST', {})),
  uploads: () => logsFetch<{ uploads: CsvUpload[]; summary?: CsvUploadSummary }>('/csv/uploads')
    .then(r => ({ uploads: r.uploads, summary: r.summary ?? null })),
  cancelUpload: (id: number) => logsFetch<{ upload_id: number; rows_deleted: number }>(`/csv/uploads/${id}`, { method: 'DELETE' }),
  // confirm repeats the source: the server deletes nothing without it.
  deleteStored: (source: StoredSource) =>
    logsFetch<{ source: StoredSource; rows_deleted: number }>(`/stored/${source}?confirm=${source}`, { method: 'DELETE' }),
  stream: (source: StreamSource) => logsFetch<StreamState>(`/stream/${source}`),
  testKafka: async (form: KafkaForm): Promise<KafkaCheck> => {
    if (!publicDemo) return logsFetch<KafkaCheck>('/stream/kafka/test', json('POST', kafkaBody(form)));
    const available = ['gateway.requests', 'partner.requests'].map(name => ({ name, partitions: 1 }));
    const selected = splitList(form.topics);
    const configured = Boolean(form.bootstrap_servers.trim() && form.group_id.trim());
    return {
      ok: configured && available.some(topic => selected.includes(topic.name)),
      brokers: [], kafka: configured ? { ok: true, brokers: 1 } : null,
      available_topics: configured ? available : [],
      topics: configured ? available.map(topic => ({ ...topic, chosen: selected.includes(topic.name) })) : [],
      problems: configured ? [] : ['Enter the bootstrap servers and consumer group.'],
      warnings: ['Topic preview. Your brokers have not been contacted.'],
    };
  },
  // form: Kafka; syslog sends its time zone and plaintext settings (syslogBody).
  connect: (source: StreamSource, form?: KafkaForm, body?: Record<string, unknown>) =>
    logsFetch<{ connection: StreamState['connection']; check?: KafkaCheck }>(`/stream/${source}/connection`, json('PUT', form ? kafkaBody(form) : (body ?? {}))),
  disconnect: (source: StreamSource) => logsFetch<unknown>(`/stream/${source}/connection`, { method: 'DELETE' }),
  saveStreamMapping: (source: StreamSource, mapping: StreamMapping) =>
    logsFetch<{ mapping: StreamMapping; updated_at: string; since: string }>(`/stream/${source}/mapping`, json('PUT', { mapping })),
  inventory: () => apiGet<InputsLatest<LogInventory>>('/inputs/log/inventory'),
  flow: () => apiGet<InputsLatest<LogFlow>>('/inputs/log/flow'),
};

// Waits between polls. Tests set pace.scale to 0 so a flow runs without real seconds of waiting.
export const pace = { scale: 1 };
export const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms * pace.scale));

// Run the log analysis again and wait until it has finished (up to 2 minutes). For the "Analyze again" buttons.
export async function reanalyze(): Promise<void> {
  const { requested_at } = await logsApi.analyze();
  for (let k = 0; k < 120; k++) {
    await sleep(1000);
    const st = await logsApi.status();
    if (st.analysis && new Date(st.analysis.created_at) >= new Date(requested_at)) return;
  }
  throw new LogsError('Analysis did not finish in 2 minutes. Check the analysis-worker container.');
}

// Run the log analysis and wait for its result (up to 2 minutes).
export async function applyAnalysis(): Promise<{ inventory: InputsLatest<LogInventory>; flow: InputsLatest<LogFlow> }> {
  const { requested_at } = await logsApi.analyze();
  for (let k = 0; k < 120; k++) {
    await sleep(1000);
    const st = await logsApi.status();
    if (st.analysis && new Date(st.analysis.created_at) >= new Date(requested_at)) {
      const [inventory, flow] = await Promise.all([logsApi.inventory(), logsApi.flow()]);
      return { inventory, flow };
    }
  }
  throw new LogsError('Analysis did not finish in 2 minutes. Check the analysis-worker container.');
}
