import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { captureRoutes } from './registration.mjs';
import { captureNextBuild, observeNextHandler } from './frameworks.mjs';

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
