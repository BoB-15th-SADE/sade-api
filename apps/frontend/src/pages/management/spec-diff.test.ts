import { describe, expect, it } from 'vitest';
import { diffSpecs } from './spec-diff';

const json = (schema: unknown) => ({ content: { 'application/json': { schema } } });

const spec = {
  openapi: '3.0.3', servers: [{ url: '/api' }],
  components: { schemas: { Order: { type: 'object', properties: { id: { type: 'integer' }, price: { type: 'number' }, coupon: { type: 'string' } } } } },
  paths: {
    '/orders/{id}': {
      get: { parameters: [{ name: 'id', in: 'path', required: true }, { name: 'expand', in: 'query' }], responses: { 200: json({ $ref: '#/components/schemas/Order' }) } },
    },
    '/orders': {
      post: { requestBody: json({ type: 'object', properties: { item: { type: 'string' }, coupon: { type: 'string' } } }), responses: { 201: json({ $ref: '#/components/schemas/Order' }) } },
    },
    '/orders/{id}/history': { get: { responses: { 200: { description: '' } } } },
  },
};

const code = {
  openapi: '3.1.0', servers: [{ url: '/' }],
  paths: {
    '/api/orders/{orderId}': {
      get: { parameters: [{ name: 'orderId', in: 'path', required: true }, { name: 'expand', in: 'query' }], responses: { 200: json({ type: 'object', properties: { id: { type: 'integer' }, price: { type: 'number' }, coupon: { type: 'string' } } }) } },
    },
    '/api/orders': {
      post: { requestBody: json({ type: 'object', properties: { item: { type: 'string' }, giftWrap: { type: 'boolean' } } }), responses: { 201: json({ type: 'object', properties: { id: { type: 'integer' }, price: { type: 'string' }, coupon: { 'x-sade-unknown': 'generic' } } }) } },
    },
    '/api/internal/reindex': { post: { responses: { 200: { description: '' } } } },
  },
};

describe('diffSpecs', () => {
  it('pairs operations across server paths and variable names, and lists field differences', () => {
    const d = diffSpecs(spec, code);
    expect(d.servers).toEqual({ spec: '/api', code: '', joined: true });
    expect(d.matched.map(o => `${o.method} ${o.path}`)).toEqual(['GET /orders/{id}']);
    expect(d.specOnly.map(o => `${o.method} ${o.path}`)).toEqual(['GET /orders/{id}/history']);
    expect(d.codeOnly.map(o => `${o.method} ${o.path}`)).toEqual(['POST /api/internal/reindex']);
    const post = d.changed.find(o => o.method === 'POST')!;
    expect(post.diffs).toEqual([
      { part: 'request', name: 'coupon', kind: 'spec-only', spec: 'string' },
      { part: 'request', name: 'giftWrap', kind: 'code-only', code: 'boolean' },
      { part: 'response.201', name: 'price', kind: 'changed', spec: 'number', code: 'string' },
    ]);
    expect(post.unchecked).toEqual(['response.201 coupon']);
  });

  it('treats a response the scanner could not determine as unchecked, not as a difference', () => {
    const d = diffSpecs(
      { openapi: '3.0.0', paths: { '/a': { get: { responses: { 200: json({ type: 'object', properties: { x: { type: 'string' } } }) } } } } },
      { openapi: '3.1.0', paths: { '/a': { get: { responses: { 200: json({ 'x-sade-unknown': 'empty-schema' }) } } } } },
    );
    expect(d.matched).toHaveLength(1);
    expect(d.matched[0]!.unchecked).toEqual(['response.200']);
  });

  it('reports parameter and status code differences', () => {
    const d = diffSpecs(
      { openapi: '3.0.0', paths: { '/a': { get: { parameters: [{ name: 'q', in: 'query', required: true }, { name: 'X-Trace', in: 'header' }], responses: { 200: { description: '' } } } } } },
      { openapi: '3.1.0', paths: { '/a': { get: { parameters: [{ name: 'q', in: 'query' }, { name: 'x-trace', in: 'header' }, { name: 'page', in: 'query' }], responses: { 201: { description: '' } } } } } },
    );
    expect(d.changed[0]!.diffs).toEqual([
      { part: 'parameter.query', name: 'q', kind: 'changed', spec: 'required', code: 'optional' },
      { part: 'parameter.query', name: 'page', kind: 'code-only', code: 'optional' },
      { part: 'status', name: '2xx', kind: 'changed', spec: '200', code: '201' },
    ]);
  });
});
