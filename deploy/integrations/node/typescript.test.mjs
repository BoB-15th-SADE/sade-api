import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { compilerEvidence } from './typescript.mjs';

test('project compiler records the selected overload, implementation, declaration-only calls and byte locations', t => {
  const root = mkdtempSync(join(tmpdir(), 'sade-typechecker-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const projectRequire = createRequire(new URL('../../../apps/frontend/package.json', import.meta.url));
  const installed = process.env.SADE_TEST_TYPESCRIPT || dirname(projectRequire.resolve('typescript/package.json'));
  const write = (file, content) => {
    mkdirSync(dirname(join(root, file)), { recursive: true });
    writeFileSync(join(root, file), content);
  };
  cpSync(installed, join(root, 'node_modules/typescript'), { recursive: true });
  // Native TypeScript resolves its platform binary from the project's optional dependencies.
  const binaries = join(dirname(installed), '@typescript');
  if (existsSync(binaries)) cpSync(binaries, join(root, 'node_modules/@typescript'), { recursive: true });
  write('apps/server/package.json', '{"name":"server","version":"1.0.0"}');
  write('packages/domain/package.json', '{"name":"domain","version":"2.1.0"}');
  write('packages/domain/index.ts', 'export {store as save} from "./store";');
  write('packages/domain/store.ts', [
    'export function store(arg: string): number;',
    'export function store(arg: number): string;',
    'export function store(arg: string | number) { return typeof arg === "number" ? String(arg) : arg.length; }'
  ].join('\n'));
  write('node_modules/adapter/package.json', '{"name":"adapter","version":"1.5.0","types":"index.d.ts"}');
  write('node_modules/adapter/index.d.ts', 'export function lookup(): boolean;');
  write('apps/server/tsconfig.json', JSON.stringify({ compilerOptions: { target: 'ES2020', module: 'Node16',
    moduleResolution: 'Node16', allowJs: true, checkJs: false, paths: { '@domain': ['../../packages/domain'] } },
    include: ['index.ts','other.js'] }));
  const text = '\uFEFF' + [
    'import * as D from "@domain";',
    'import { save as alias } from "@domain";',
    'import { lookup } from "adapter";',
    'interface User { check(): void }',
    'declare const user: User;',
    'const cb = (arg: number) => arg;',
    'const same = cb;',
    '/*한글😀*/ D.save("value"); alias(123); lookup(); user.check(); same(1);',
    'alias(false);'
  ].join('\r\n');
  write('apps/server/index.ts', text);
  write('apps/server/other.js', '\uFEFFconst fromJs = () => 2; fromJs();\nfunction changeable() { return 1 }\nchangeable = () => 2; changeable();');
  const report = compilerEvidence({ root, workspace: 'apps/server', project: 'apps/server/tsconfig.json',
    repo: 'fixture/mono', commit: 'a'.repeat(40) });
  assert.equal(report.version, 1);
  assert.equal(report.typescript_version, JSON.parse(readFileSync(join(installed, 'package.json'))).version);
  assert.equal(report.truncated, false);
  assert.equal(report.calls.length, 7);
  assert.equal(report.tsconfig.file, 'apps/server/tsconfig.json');
  const sha = bytes => createHash('sha256').update(bytes).digest('hex');
  assert.equal(report.tsconfig.sha256, sha(readFileSync(join(root, report.tsconfig.file))));
  const byExpression = new Map();
  for (const item of report.calls) {
    const raw = readFileSync(join(root, item.file));
    const range = raw.subarray(item.start_byte, item.end_byte);
    assert.equal(item.sha256, sha(raw));
    assert.equal(item.call_sha256, sha(range));
    byExpression.set(range.toString(), item);
  }
  const first = byExpression.get('D.save("value")'), second = byExpression.get('alias(123)');
  assert.equal(first.line, 8);
  assert.equal(first.column_utf16, '/*한글😀*/ '.length);
  assert.equal(first.kind, 'implementation');
  assert.equal(first.declaration.line, 1);
  assert.equal(second.declaration.line, 2);
  assert.match(first.signature, /string.*number/);
  assert.equal(first.implementation.line, 3);
  assert.deepEqual(second.implementation, first.implementation);
  const body = readFileSync(join(root, first.implementation.file));
  assert.equal(first.implementation.sha256, sha(body));
  assert.equal(first.implementation.workspace, 'packages/domain');
  assert.deepEqual(first.implementation.package, { name: 'domain', version: '2.1.0' });
  assert.match(body.subarray(first.implementation.start_byte, first.implementation.end_byte).toString(),
    /^function store\(arg: string \| number\)/);
  assert.equal(byExpression.get('same(1)').implementation.name, 'cb');
  assert.equal(byExpression.get('fromJs()').kind, 'implementation');
  assert.equal(byExpression.get('fromJs()').column_utf16, '\uFEFFconst fromJs = () => 2; '.length);
  assert.equal(byExpression.get('changeable()').kind, 'candidate');
  assert.equal(byExpression.get('lookup()').kind, 'declaration');
  assert.deepEqual(byExpression.get('lookup()').declaration.package, { name: 'adapter', version: '1.5.0' });
  assert.equal(byExpression.get('user.check()').implementation, undefined);
  assert.equal(byExpression.has('alias(false)'), false);
  assert.equal(existsSync(join(root, 'apps/server/index.js')), false);
  assert.equal(readdirSync(join(root, 'apps/server')).some(name => name.endsWith('.tsbuildinfo')), false);

  // These interface calls have a declaration in the checkout but no unique implementation.
  // An implementation near the end of traversal must survive either receipt limit.
  for (const [count, method] of [[1000, 'run'], [900, '작업'.repeat(125)]]) {
    write('apps/server/index.ts', [
      `interface Adapter { ${method}(): void }`, 'declare const adapter: Adapter;',
      `adapter.${method}();\n`.repeat(count),
      'function lastHandler() { return 7; }', 'lastHandler();',
    ].join('\n'));
    write('apps/server/other.js', '');
    const crowded = compilerEvidence({root, workspace: 'apps/server', project: 'apps/server/tsconfig.json',
      repo: 'fixture/mono', commit: 'a'.repeat(40)});
    assert.ok(crowded.truncated);
    if (count === 1000) assert.equal(crowded.calls.length, 1000);
    else assert.ok(crowded.calls.length < count);
    assert.ok(Buffer.byteLength(JSON.stringify(crowded)) <= 1_000_000);
    assert.equal(crowded.calls.filter(row => row.implementation?.name === 'lastHandler').length, 1);
  }
});
