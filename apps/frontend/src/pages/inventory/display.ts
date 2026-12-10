// How each Inventory value reads (api.md 3장 "v1.6 화면 표기", v1.6.1 words). One look per value:
// - public: an orange badge; Sensitive labels are red badges, methods coloured text, so shape tells them apart
// - danger: the worst values to watch (Shadow, No Auth Declared), a red badge
// - caution: the other values to watch (Undocumented, Mismatch), a yellow filled badge
// - quiet: everything else, grey
// Not knowing shows as an em dash, with the reason on hover. Pure, so tests read the same rules.
// The list writes every value (11-11, issue #148: no blank cells). A normal value (Internal, Access Rule Found,
// Documented) reads as quiet grey text, the values to watch as badges, and not knowing as the dash.
import type { AccessScope, ApiListItem, ApiStatus, AuthSummary, BaseUrl, External, ExposureSource, ExternalPath, SensitiveState } from '../../api/types';
import { DASH } from '@/lib/dash';
import { analysisState, type AnalysisState } from '../../api/analysis';

// note: a side remark next to other values, coloured text with no box (sensitive analysis partial or failed).
export type Tone = 'public' | 'partner' | 'danger' | 'caution' | 'note' | 'quiet';
export interface Look {
  text: string;
  tone: Tone;
  // Why, shown on hover. Always set for the em dash.
  hint?: string;
  // Normal: nothing to watch (quiet grey text).
  normal?: true;
}

export { DASH };

export const ACCESS_SCOPE: Record<External, Look> = {
  public: { text: 'Public', tone: 'public', hint: 'External access classification from source IPs or gateway routes. May include Partner access; runtime reachability is not verified.' },
  none: { text: 'Internal', tone: 'quiet', normal: true, hint: 'Seen only from inside, and the evaluated gateway routes do not reach it.' },
  unknown: { text: DASH, tone: 'quiet', hint: 'Not enough evidence to tell whether it can be reached from outside.' },
};

const RESULT_SCOPE: Record<AccessScope, Look> = {
  public: { text: 'Public', tone: 'public', hint: 'Public access is supported by the recorded evidence.' },
  partner: { text: 'Partner', tone: 'partner', hint: 'Partner access is supported by the recorded evidence.' },
  internal: { text: 'Internal', tone: 'quiet', normal: true, hint: 'Internal scope is supported by the recorded evidence.' },
  unknown: ACCESS_SCOPE.unknown,
};

export const accessScopeLook = (scope: ApiListItem['access_scope']) => RESULT_SCOPE[scope ?? 'unknown'] ?? RESULT_SCOPE.unknown;

export const AUTH: Record<AuthSummary, Look> = {
  required: { text: 'Access Rule Found', tone: 'quiet', normal: true, hint: 'Available code or spec contains an access declaration. Runtime enforcement is not verified.' },
  none: { text: 'No Auth Declared', tone: 'danger', hint: 'Available declarations specify no authentication requirement. Runtime access is not verified.' },
  mismatch: { text: 'Mismatch', tone: 'caution', hint: 'Code and spec disagree: one declares auth and the other does not.' },
  unknown: { text: DASH, tone: 'quiet', hint: 'Authentication requirements could not be determined from the available declarations.' },
};

export const STATUS: Record<ApiStatus, Look> = {
  documented: { text: 'Documented', tone: 'quiet', normal: true, hint: 'In the uploaded spec.' },
  not_in_spec: { text: 'Undocumented', tone: 'caution', hint: 'The service has a spec, but this API is only in code or logs.' },
  shadow: { text: 'Log only', tone: 'quiet', hint: 'Found only in collected logs, although this service has code or a spec. This comparison does not confirm a vulnerability.' },
  unknown: { text: DASH, tone: 'quiet', hint: 'Not compared: the service has no code or spec, or the API appears only in logs and no request got a 2xx response, so whether the service has it is unknown.' },
};

// Sensitive: two labels and +N. No labels: blank when analyzed, the dash when not analyzed or not
// analyzable.
export const SENSITIVE_EMPTY: Record<SensitiveState, Look> = {
  analyzed: { text: DASH, tone: 'quiet', normal: true, hint: 'No sensitive labels were recorded in the analyzed declarations. Runtime values are not verified.' },
  not_analyzed: { text: DASH, tone: 'quiet', hint: 'Code or spec exists, but sensitive data analysis has not run yet.' },
  value_unavailable: { text: DASH, tone: 'quiet', hint: 'Seen only in logs, and log values are not analyzed for sensitive data.' },
};
export const SENSITIVE_SHOWN = 2;

// What a list cell shows: the look itself. Only "analyzed, nothing found" (a normal dash) stays empty, so a
// dash in the list always means not knowing.
export const listLook = (look: Look): Look | null => (look.normal && look.text === DASH ? null : look);

export interface Clipped<T> {
  shown: T[];
  // How many more, written +N.
  more: number;
  all: T[];
}
export const clip = <T>(all: readonly T[], keep: number): Clipped<T> => ({ shown: all.slice(0, keep), more: Math.max(0, all.length - keep), all: [...all] });

export const ANALYSIS_LOOK: Record<AnalysisState, Look> = {
  pending: { text: 'Analysis pending', tone: 'quiet' },
  running: { text: 'Analysis running', tone: 'quiet' },
  completed: { text: 'Analysis completed', tone: 'quiet' },
  partial: { text: 'Analysis partial', tone: 'note', hint: 'Some declarations remain unresolved. Empty labels are not a negative verdict.' },
  failed: { text: 'Analysis failed', tone: 'note', hint: 'Classification failed. Empty labels are not a negative verdict.' },
  unknown: { text: 'Analysis completeness unknown', tone: 'quiet' },
  not_analyzed: { text: 'Not analyzed', tone: 'quiet' },
};

export function sensitiveLook(a: Pick<ApiListItem, 'sensitive_labels' | 'sensitive_state'> & Partial<Pick<ApiListItem, 'sensitive_analysis' | 'sources'>>): { labels: Clipped<string> } | { empty: Look } {
  if (a.sensitive_labels.length) return { labels: clip(a.sensitive_labels, SENSITIVE_SHOWN) };
  const state = analysisState(a);
  if (state === 'completed') return { empty: SENSITIVE_EMPTY.analyzed };
  if (state === 'not_analyzed') return { empty: SENSITIVE_EMPTY.not_analyzed };
  return { empty: ANALYSIS_LOOK[state] };
}

// Base URL: the first one and +N; none reads as the dash.
export const BASE_URL_EMPTY: Look = { text: DASH, tone: 'quiet', hint: 'No address for this API in settings, logs, gateway routes or specs.' };
export function baseUrlLook(urls: readonly BaseUrl[]): { urls: Clipped<string> } | { empty: Look } {
  return urls.length ? { urls: clip(urls.map(u => u.url), 1) } : { empty: BASE_URL_EMPTY };
}

export const BASE_URL_FROM: Record<BaseUrl['from'], string> = {
  settings: 'Settings',
  log: 'Logs',
  code_route: 'Gateway route',
  spec: 'Spec servers',
};

// Calls: the count, by the API (11-11): no call in the logs reads 0, also when the service sent no logs. The
// hover still says which of the two it is.
export function callsLook(usage: ApiListItem['usage']): Look {
  const hint =
    usage.reason === 'route_not_found' ? 'Listed in the specification. Only 404 or 405 responses were observed.'
    : usage.reason === 'gateway_not_called' ? 'No calls in the verified gateway observation window.'
    : usage.reason === 'gateway_scope_incomplete' ? 'Gateway traffic was observed. Coverage for this route is incomplete.'
    : usage.reason === 'no_logs_for_service' ? 'No logs for this service, so calls cannot be counted.'
    : usage.reason === 'not_called' ? 'This service has logs, but no call to this API.'
    : usage.reason === 'undetermined' ? 'Several repositories declare this API under the service name the logs carry, so which one was called is unknown.'
    : usage.undetermined === 'language_analysis_failed' ? 'A code analysis of this repository failed, so whether the code declares this API is unknown.'
    : undefined;
  return { text: usage.reason === 'gateway_scope_incomplete' ? DASH : usage.calls.toLocaleString('en-US'), tone: 'quiet', hint };
}

// Method colours from Swagger UI (GET blue, POST green, PUT orange, PATCH teal, DELETE red), as the
// darker shades the app already uses so they read on white. Text only, no background.
export const METHOD_CLASS: Record<string, string> = {
  GET: 'text-get',
  POST: 'text-post',
  PUT: 'text-put',
  PATCH: 'text-patch',
  DELETE: 'text-delete',
};

// A path splits into pieces that each end after a '/', so a line can break only there and a
// parameter like {paymentId} is never cut.
export const pathPieces = (path: string): string[] => path.split(/(?<=\/)/);

// Every value is a badge of one shape on one line (11-11): orange Public, red for the worst, yellow to check,
// grey for a normal value. The dash stays plain text.
const badge = 'inline-block rounded-sm px-1.5 py-px text-[12px] font-semibold whitespace-nowrap';
export const toneClass: Record<Tone, string> = {
  public: `${badge} bg-[#FFF0DC] text-[#A85400] dark:bg-[#3a2814] dark:text-[#f2b072]`,
  partner: `${badge} bg-[#efe7fa] text-[#66368b] dark:bg-[#392943] dark:text-[#dfb7f2]`,
  danger: `${badge} bg-danger-bg text-danger`,
  caution: `${badge} bg-[#FDECB5] text-amber dark:bg-amber-bg`,
  note: 'text-[12px] text-[#B7791F] dark:text-[#e3b25a]',
  quiet: 'text-muted-foreground',
};
// A value that is good news (API details: authentication required): the same badge in green.
export const okClass = `${badge} bg-ok-bg text-ok`;
// A normal value (Internal, Documented, Access Rule Found): the same badge in grey.
export const normalClass = `${badge} bg-[#EEF1F5] text-muted-foreground dark:bg-sunk`;
// Source tags: the same badge, one calm colour per source, apart from the risk colours above.
export const SOURCE_CLASS: Record<'code' | 'spec' | 'log', string> = {
  code: `${badge} font-medium bg-[#EEEBFB] text-[#5B4BC4] dark:bg-[#26223f] dark:text-[#b3a8f2]`,
  spec: `${badge} font-medium bg-[#E1F3EE] text-[#0F6E56] dark:bg-[#133029] dark:text-[#74d3b8]`,
  log: `${badge} font-medium bg-[#E6F1FB] text-[#185FA5] dark:bg-[#15304a] dark:text-[#8fc5f2]`,
};
// The class a look reads in: grey badge for a normal value, its tone otherwise.
export const lookClass = (look: Look): string => (look.normal && look.text !== DASH ? normalClass : toneClass[look.tone]);

// Stored gateway classification; it can reflect service-level inference rather than request evidence.
export const GATEWAY: Record<'via' | 'bypass', Look> = {
  via: { text: 'Gateway route classification', tone: 'quiet', normal: true, hint: 'Classified as using a gateway. Per-request routing is not verified.' },
  bypass: { text: 'Gateway bypass classification', tone: 'danger', hint: 'Stored gateway classification may reflect service-level inference. Direct request bypass is not verified.' },
};

// API details: what each piece of Access Scope evidence was (mapping_rules.md 11장).
export const EXPOSURE_FROM: Record<ExposureSource, string> = {
  log_ip: 'source IPs of this API in logs',
  log_service: 'source IPs of the service in logs',
  code_route: 'gateway routes in code',
  settings_gateway: 'gateway rules in settings',
  spec_servers: 'server addresses in the spec',
  spec_x_internal: 'x-internal in the spec',
};

// The same evidence as short tags, for the Inventory panel.
export const EXPOSURE_TAG: Record<ExposureSource, string> = {
  log_ip: 'API source IPs',
  log_service: 'Service source IPs',
  code_route: 'Gateway route',
  settings_gateway: 'Gateway setting',
  spec_servers: 'Spec servers',
  spec_x_internal: 'x-internal',
};

export const EXTERNAL_PATH_FROM: Record<ExternalPath['from'], string> = {
  log: 'Seen in logs before the gateway',
  code_route: 'Gateway route in code',
  settings_gateway: 'Gateway rule in settings',
};

// Inventory and the API panel centre every table cell, header included (11-11).
export const CENTERED_TABLE = '[&_th]:text-center [&_td]:text-center';
// Except cells of source badges, field names and addresses, which line up on the left; column names stay
// centred (11-11).
export const LEFT_CELL = '!text-left';
