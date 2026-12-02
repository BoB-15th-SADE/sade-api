import { publicDemo } from '@/lib/public-demo';
import type { Problem } from './types';

export const API_BASE = '/api/v1';

// Every failed request becomes an ApiError, so screens handle one shape.
//   problem           backend answered with application/problem+json (the contract)
//   http              another error response (proxy page, framework default body)
//   network           no response at all
//   invalid_response  2xx that is not JSON (for example index.html from a misrouted path)
export type ApiErrorKind = 'problem' | 'http' | 'network' | 'invalid_response';

export class ApiError extends Error {
  readonly kind: ApiErrorKind;
  readonly problem: Problem;

  constructor(kind: ApiErrorKind, problem: Problem) {
    super(problem.detail || problem.title);
    this.name = 'ApiError';
    this.kind = kind;
    this.problem = problem;
  }

  get status(): number {
    return this.problem.status;
  }
}

export const isClientError = (e: unknown): boolean =>
  e instanceof ApiError && e.status >= 400 && e.status < 500;

type QueryValue = string | number | boolean | readonly string[] | null | undefined;
export type Query = Record<string, QueryValue>;

// Empty values are left out; lists are joined with commas (api.md 1장 목록).
export function buildUrl(path: string, query: Query = {}): string {
  const url = new URL(API_BASE + path, window.location.origin);
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === '') continue;
    if (Array.isArray(value)) {
      if (value.length) url.searchParams.set(key, value.join(','));
    } else {
      url.searchParams.set(key, String(value));
    }
  }
  return url.href;
}

interface RequestOptions {
  query?: Query;
  body?: unknown;
  signal?: AbortSignal;
  bearerToken?: string;
}

export interface ApiResponse<T> {
  status: number;
  data: T;
  headers: Headers;
}

export async function request<T>(method: string, path: string, opts: RequestOptions = {}): Promise<ApiResponse<T>> {
  if (publicDemo && !['GET', 'HEAD'].includes(method) && !(method === 'POST' && path === '/demo/chat')) {
    throw new ApiError('http', { type: 'about:blank', title: 'Read-only demo', status: 403 });
  }
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (opts.bearerToken) headers.Authorization = 'Bearer ' + opts.bearerToken;
  const multipart = opts.body instanceof FormData;
  if (opts.body !== undefined && !multipart) headers['Content-Type'] = 'application/json';
  let res: Response;
  try {
    res = await fetch(buildUrl(path, opts.query), {
      method,
      headers,
      signal: opts.signal,
      ...(opts.bearerToken ? { cache: 'no-store', redirect: 'error' } as const : {}),
      body: opts.body === undefined ? undefined : multipart ? opts.body as FormData : JSON.stringify(opts.body),
    });
  } catch (e) {
    if (opts.signal?.aborted) throw e;
    throw new ApiError('network', {
      type: 'about:blank',
      title: 'Network error',
      status: 0,
      detail: e instanceof Error ? e.message : String(e),
    });
  }
  if (!res.ok) throw await toApiError(res);
  if (res.status === 204) return { status: res.status, data: undefined as T, headers: res.headers };
  const contentType = res.headers.get('content-type') ?? '';
  if (!contentType.includes('json')) {
    throw new ApiError('invalid_response', {
      type: 'about:blank',
      title: 'Unexpected response',
      status: res.status,
      detail: `Expected JSON from ${path}, got ${contentType || 'no content type'}`,
    });
  }
  return { status: res.status, data: (await res.json()) as T, headers: res.headers };
}

export async function apiGet<T>(path: string, query?: Query, signal?: AbortSignal): Promise<T> {
  return (await request<T>('GET', path, { query, signal })).data;
}

async function toApiError(res: Response): Promise<ApiError> {
  const contentType = res.headers.get('content-type') ?? '';
  const problem: Problem = {
    type: 'about:blank',
    title: res.statusText || `HTTP ${res.status}`,
    status: res.status,
  };
  const body: unknown = contentType.includes('json') ? await res.json().catch(() => null) : null;
  if (contentType.includes('application/problem+json') && body && typeof body === 'object') {
    return new ApiError('problem', { ...problem, ...(body as Partial<Problem>), status: res.status });
  }
  // Until the shared problem handler lands, FastAPI answers {"detail": "..."}.
  const detail = body && typeof body === 'object' ? (body as { detail?: unknown }).detail : undefined;
  if (typeof detail === 'string') problem.detail = detail;
  return new ApiError('http', problem);
}

// api_ref = base64url(UTF-8 api_key) without '=' padding (api.md 3장).
export function encodeApiRef(apiKey: string): string {
  const bytes = new TextEncoder().encode(apiKey);
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function decodeApiRef(ref: string): string | null {
  if (!/^[A-Za-z0-9_-]*$/.test(ref)) return null;
  try {
    const binary = atob(ref.replace(/-/g, '+').replace(/_/g, '/'));
    return new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(binary, c => c.charCodeAt(0)));
  } catch {
    return null;
  }
}
