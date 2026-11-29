import { http, HttpResponse } from 'msw/http';
import { describe, expect, it, vi } from 'vitest';
import { server } from '../test/setup';
import { ApiError, apiGet, buildUrl, decodeApiRef, encodeApiRef, request } from './client';

it('sends the original File in multipart form data', async () => {
  const raw = '{ "openapi": "3.1.0" }\n';
  const file = new File([raw], 'api.json', { type: 'application/json' });
  const fetch = vi.spyOn(globalThis, 'fetch').mockImplementation(async (_url, init) => {
    expect(new Headers(init?.headers).has('Content-Type')).toBe(false);
    const sent = init?.body as FormData;
    expect(sent.get('service')).toBe('payment-service');
    expect(sent.get('file')).toBe(file);
    return HttpResponse.json({ job_id: 'job' }, { status: 202 });
  });
  const form = new FormData();
  form.set('service', 'payment-service');
  form.set('file', file);
  await request('POST', '/specs/files', { body: form });
  expect(fetch).toHaveBeenCalledOnce();
});

async function failure(path: string): Promise<ApiError> {
  try {
    await apiGet(path);
  } catch (e) {
    expect(e).toBeInstanceOf(ApiError);
    return e as ApiError;
  }
  throw new Error(`expected ${path} to fail`);
}

describe('request errors become one ApiError', () => {
  it('reads problem+json fields, including field errors', async () => {
    server.use(
      http.get('/api/v1/boom', () =>
        HttpResponse.json(
          { type: 'https-free/validation', title: 'Validation error', status: 422, detail: 'limit too big', errors: [{ loc: ['query', 'limit'], msg: 'max 500' }] },
          { status: 422, headers: { 'Content-Type': 'application/problem+json' } },
        ),
      ),
    );
    const e = await failure('/boom');
    expect(e.kind).toBe('problem');
    expect(e.status).toBe(422);
    expect(e.problem.title).toBe('Validation error');
    expect(e.message).toBe('limit too big');
    expect(e.problem.errors).toEqual([{ loc: ['query', 'limit'], msg: 'max 500' }]);
  });

  it('keeps the HTTP status of a framework JSON error', async () => {
    server.use(http.get('/api/v1/boom', () => HttpResponse.json({ detail: 'Not Found' }, { status: 404 })));
    const e = await failure('/boom');
    expect(e).toMatchObject({ kind: 'http', status: 404 });
    expect(e.problem.detail).toBe('Not Found');
  });

  it('handles a non-JSON error page from the proxy', async () => {
    server.use(http.get('/api/v1/boom', () => new HttpResponse('<html>Bad Gateway</html>', { status: 502, headers: { 'Content-Type': 'text/html' } })));
    expect(await failure('/boom')).toMatchObject({ kind: 'http', status: 502 });
  });

  it('turns a failed connection into a network error', async () => {
    server.use(http.get('/api/v1/boom', () => HttpResponse.error()));
    expect(await failure('/boom')).toMatchObject({ kind: 'network', status: 0 });
  });

  it('rejects a 200 that is not JSON (index.html from a wrong route)', async () => {
    server.use(http.get('/api/v1/boom', () => HttpResponse.html('<!doctype html><title>SADE</title>')));
    expect(await failure('/boom')).toMatchObject({ kind: 'invalid_response', status: 200 });
  });
});

describe('buildUrl', () => {
  it('prefixes /api/v1, joins lists with commas and drops empty values', () => {
    const url = new URL(buildUrl('/apis', { method: ['GET', 'POST'], status: [], q: '', sensitive: true, cursor: null, sort: undefined }));
    expect(url.pathname).toBe('/api/v1/apis');
    expect([...url.searchParams]).toEqual([
      ['method', 'GET,POST'],
      ['sensitive', 'true'],
    ]);
  });
});

describe('api_ref', () => {
  it('is base64url of the UTF-8 api_key without padding, and decodes back', () => {
    const key = 'storefront:GET:/api/상품/{}';
    const ref = encodeApiRef(key);
    expect(ref).not.toMatch(/[=+/]/);
    expect(decodeApiRef(ref)).toBe(key);
    expect(encodeApiRef('a')).toBe('YQ');
  });

  it('refuses refs that are not base64url', () => {
    expect(decodeApiRef('not base64!')).toBeNull();
  });
});
