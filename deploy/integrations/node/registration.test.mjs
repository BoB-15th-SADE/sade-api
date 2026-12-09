import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { captureRoutes } from './registration.mjs';
import { captureExpress, captureNextBuild, observeNextHandler } from './frameworks.mjs';

function expressReceipt(t, route) {
  const dir = mkdtempSync(join(tmpdir(), 'sade-express-'));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  const handlers = new WeakMap(route.stack.map(({handle}) => [handle, handle.name]));
  const c = captureRoutes({repo: 'demo/app', commit: 'a'.repeat(40), service: 'web', buildId: '1',
    environment: 'qa', deploymentVersion: '1', implementation: {handlers, receipt: {package: {name: 'lib'}}}});
  captureExpress({stack: [{route}]}, c).ready();
  const file = join(dir, 'observations.json');
  c.save(file, {complete: true});
  return JSON.parse(readFileSync(file));
}

test('Express GET registers implicit HEAD with the GET implementation', t => {
  const receipt = expressReceipt(t, {path: '/items/:id', methods: {get: true}, stack: [
    {method: 'get', handle: function getItem() {}},
  ]});
  assert.equal(receipt.state, 'complete');
  assert.deepEqual(receipt.registrations, ['GET', 'HEAD'].map(method => ({method, path: '/items/{id}', symbol: 'getItem'})));
});

test('Express explicit HEAD takes precedence over the GET fallback', t => {
  const receipt = expressReceipt(t, {path: '/items', methods: {head: true, get: true}, stack: [
    {method: 'head', handle: function headItems() {}},
    {method: 'get', handle: function getItems() {}},
  ]});
  assert.deepEqual(receipt.registrations, [
    {method: 'HEAD', path: '/items', symbol: 'headItems'},
    {method: 'GET', path: '/items', symbol: 'getItems'},
  ]);
  assert.equal(receipt.state, 'complete');
});

test('Express Route.all captures supported methods and respects universal layer order', t => {
  const receipt = expressReceipt(t, {path: '/items', methods: {post: true, _all: true, get: true}, stack: [
    {method: 'post', handle: function beforeAll() {}},
    {handle: function anyItem() {}},
    {method: 'get', handle: function getItems() {}},
  ]});
  assert.equal(receipt.state, 'partial');
  assert.deepEqual(receipt.routes.map(r => r.method).sort(), ['DELETE', 'GET', 'HEAD', 'OPTIONS', 'PATCH', 'POST', 'PUT', 'TRACE']);
  assert.deepEqual(Object.fromEntries(receipt.registrations.map(r => [r.method, r.symbol])), {
    DELETE: 'anyItem', GET: 'getItems', HEAD: 'getItems', OPTIONS: 'anyItem', PATCH: 'anyItem',
    POST: 'anyItem', PUT: 'anyItem', TRACE: 'anyItem',
  });
});

test('Express enumerated unsupported verbs and unsupported paths each mark the receipt partial', t => {
  const receipt = expressReceipt(t, {path: '/items', methods: {post: true, connect: true}, stack: [
    {method: 'post', handle: function postItem() {}}, {method: 'connect', handle: function connect() {}},
  ]});
  assert.deepEqual(receipt.routes, [{method: 'POST', path: '/items'}]);
  assert.equal(receipt.state, 'partial');
  const patterns = expressReceipt(t, {path: /^\/items$/, methods: {get: true}, stack: []});
  assert.deepEqual(patterns.routes, []);
  assert.equal(patterns.state, 'partial');
});

test('Next manifest paths alone do not register methods; catch-all entry does not identify an inner handler', t => {
  const dir = mkdtempSync(join(tmpdir(), 'sade-next-'));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  mkdirSync(join(dir, 'server'));
  writeFileSync(join(dir, 'routes-manifest.json'), JSON.stringify({basePath: '/shop'}));
  writeFileSync(join(dir, 'server/pages-manifest.json'), JSON.stringify({'/api/build': 'module', '/index': 'ui'}));
  writeFileSync(join(dir, 'server/app-paths-manifest.json'), JSON.stringify({'/(group)/auth/[[...parts]]/route': 'module'}));
  const c = captureRoutes({repo: 'demo/app', commit: 'a'.repeat(40), service: 'web', buildId: '1',
    environment: 'qa', deploymentVersion: '1'});
  captureNextBuild(dir, c);
  const observe = observeNextHandler(c, 'GET', '/shop/auth/[[...parts]]', () => 1);
  observe({method: 'POST', url: '/shop/auth/a'});
  observe({method: 'GET', url: '/shop/auth'});
  observe({method: 'GET', url: '/shop/auth/a/b'});
  const file = join(dir, 'observations.json');
  c.save(file, {complete: true});
  const data = JSON.parse(readFileSync(file));
  assert.deepEqual(data.routes, [{method:'GET', path:'/shop/auth'}, {method:'GET', path:'/shop/auth/{parts}'}]);
  assert.deepEqual(data.build_paths, ['/shop/api/build', '/shop/auth/[[...parts]]']);
  assert.equal(data.state, 'partial');
  assert.equal(data.registrations, undefined);
});
