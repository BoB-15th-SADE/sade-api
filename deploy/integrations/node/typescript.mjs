// Run in the same checkout as the application's dependency installation.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const slash = value => value.split(sep).join('/');
const inside = (root, file) => {
  const rel = relative(root, file);
  return !isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + sep);
};

function repoPath(root, value) {
  if (typeof value !== 'string' || !value || isAbsolute(value) || value.split(/[\\/]/).includes('..')) {
    throw Error('Expected a checkout-relative path');
  }
  const result = realpathSync(join(root, value));
  if (!inside(root, result)) throw Error('Path escapes the source checkout');
  return result;
}

// TS offsets count UTF-16 code units. The scanner parses the original UTF-8 bytes,
// including an optional BOM which the compiler host strips before parsing.
function offsets(text, bom) {
  const bytes = new Uint32Array(text.length + 1);
  let pos = 0, byte = bom;
  for (const char of text) {
    bytes[pos] = byte;
    pos += char.length;
    byte += Buffer.byteLength(char);
  }
  bytes[pos] = byte;
  return bytes;
}

function makeFiles(root, program) {
  const files = new Map(), owners = new Map();
  function owner(dir) {
    if (owners.has(dir)) return owners.get(dir);
    const manifest = join(dir, 'package.json');
    let result;
    if (existsSync(manifest)) {
      const pkg = JSON.parse(readFileSync(manifest, 'utf8'));
      result = { workspace: slash(relative(root, dir)) || '.' };
      if (typeof pkg.name === 'string' && typeof pkg.version === 'string') {
        result.package = { name: pkg.name, version: pkg.version };
      }
    } else {
      result = dir === root ? { workspace: '.' } : owner(dirname(dir));
    }
    owners.set(dir, result);
    return result;
  }
  return source => {
    if (files.has(source)) return files.get(source);
    if (program.isSourceFileDefaultLibrary(source) || !existsSync(source.fileName)) return undefined;
    const path = realpathSync(source.fileName);
    let file;
    if (inside(root, path) && statSync(path).size <= 2_000_000) {
      const raw = readFileSync(path);
      const bom = source.text.charCodeAt(0) !== 0xfeff && raw.subarray(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf])) ? 3 : 0;
      if (raw.subarray(bom).equals(Buffer.from(source.text, 'utf8'))) {
        file = { file: slash(relative(root, path)), sha256: hash(raw), ...owner(dirname(path)),
          raw, bom, bytes: offsets(source.text, bom) };
      }
    }
    files.set(source, file);
    return file;
  };
}

function nodeName(ts, node) {
  if (node.name && ts.isIdentifier(node.name)) return node.name.text;
  if (ts.isVariableDeclaration(node.parent) && ts.isIdentifier(node.parent.name)) return node.parent.name.text;
  return '<anonymous>';
}

function anchor(ts, node, getFile) {
  const source = node.getSourceFile();
  const file = getFile(source);
  if (!file) return undefined;
  // export/default wrap the function in the scanner grammar; keep async as part of the function.
  let start = node.getStart(source);
  if (ts.isFunctionDeclaration(node)) {
    for (const modifier of node.modifiers || []) {
      if (modifier.kind === ts.SyntaxKind.ExportKeyword || modifier.kind === ts.SyntaxKind.DefaultKeyword)
        start = ts.skipTrivia(source.text, modifier.end);
    }
  }
  const { file: path, sha256, workspace, package: pkg } = file;
  return { file: path, sha256, workspace, ...(pkg && { package: pkg }), name: nodeName(ts, node),
    start_byte: file.bytes[start], end_byte: file.bytes[node.end],
    line: source.getLineAndCharacterOfPosition(start).line + 1 };
}

// Native TypeScript returns handles into the project snapshot; the JS checker returns AST nodes.
function resolveNode(node) {
  return node?.resolve ? node.resolve() : node;
}

function reassignedSymbols(ts, checker, file, cache) {
  if (cache.has(file)) return cache.get(file);
  const symbols = new Set();
  function visit(node) {
    if (ts.isBinaryExpression(node) && ts.isIdentifier(node.left) &&
        node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && node.operatorToken.kind <= ts.SyntaxKind.LastAssignment)
      symbols.add(checker.getSymbolAtLocation(node.left));
    node.forEachChild(visit);
  }
  visit(file);
  cache.set(file, symbols);
  return symbols;
}

function directFunction(ts, checker, expression, writes, seen = new Set()) {
  if (ts.isParenthesizedExpression(expression)) return directFunction(ts, checker, expression.expression, writes, seen);
  if (ts.isPropertyAccessExpression(expression)) {
    const owner = checker.getSymbolAtLocation(expression.expression);
    if (!owner?.declarations?.some(d => ts.isNamespaceImport(d))) return undefined;
  } else if (!ts.isIdentifier(expression)) return undefined;
  let symbol = checker.getSymbolAtLocation(expression);
  if (symbol && symbol.flags & ts.SymbolFlags.Alias) symbol = checker.getAliasedSymbol(symbol);
  if (!symbol || seen.has(symbol) || seen.size >= 32) return undefined;
  seen.add(symbol);
  const decl = resolveNode(symbol.valueDeclaration);
  if (!decl || decl.getSourceFile().isDeclarationFile) return undefined;
  if (ts.isFunctionDeclaration(decl)) {
    const bodies = symbol.declarations.map(resolveNode).filter(d => d && ts.isFunctionDeclaration(d) && d.body);
    if (bodies.length === 1 && !reassignedSymbols(ts, checker, decl.getSourceFile(), writes).has(symbol)) return bodies[0];
  }
  if (ts.isVariableDeclaration(decl) && (decl.parent.flags & ts.NodeFlags.Const) && decl.initializer) {
    const value = decl.initializer;
    if (ts.isArrowFunction(value) || ts.isFunctionExpression(value)) return value;
    return directFunction(ts, checker, value, writes, seen);
  }
  return undefined;
}

function openProject(root, config) {
  const projectRequire = createRequire(config);
  const manifest = realpathSync(projectRequire.resolve('typescript/package.json'));
  if (!inside(root, manifest)) {
    // Permit a workspace-owned installation symlink, but never a global or parent checkout fallback.
    let dir = dirname(config);
    for (;;) {
      const local = join(dir, 'node_modules/typescript/package.json');
      if (existsSync(local) && realpathSync(local) === manifest) break;
      if (dir === root) throw Error('TypeScript is not installed in this checkout');
      dir = dirname(dir);
    }
  }
  const ts = projectRequire('typescript');
  if (!ts.createProgram) {
    // TypeScript 7 hosts the checker in the installed native compiler.
    const native = projectRequire('typescript/unstable/sync');
    const ast = projectRequire('typescript/unstable/ast');
    const api = new native.API({ cwd: dirname(config) });
    try {
      const snapshot = api.updateSnapshot({ openProjects: [config] });
      const { program, checker } = snapshot.getProject(config);
      const errors = program.getConfigFileParsingDiagnostics();
      if (errors.length) throw Error('Invalid TypeScript config: TS' + errors[0].code);
      function* files(workDir) {
        for (const path of program.getSourceFileNames()) {
          if (!inside(workDir, path) || /\.d\.[cm]?ts$/i.test(path) || slash(path).split('/').includes('node_modules')) continue;
          const source = program.getSourceFile(path);
          if (source) yield source;
        }
      }
      return { ts: { ...ast, SymbolFlags: native.SymbolFlags }, version: ts.version,
        checker, program, files, diagnostics: source => [
          ...program.getSyntacticDiagnostics(source.fileName), ...program.getSemanticDiagnostics(source.fileName),
        ].filter(d => d.category === native.DiagnosticCategory.Error).map(d => [d.pos, d.end]),
        signatureText: (signature, node) => {
          const describe = type => type ? checker.typeToString(type, node) : '?';
          const args = signature.getParameters().map((arg, i) =>
            arg.name + ': ' + describe(checker.getParameterType(signature, i)));
          return '(' + args.join(', ') + '): ' + describe(checker.getReturnTypeOfSignature(signature));
        },
        close: () => { try { snapshot.dispose(); } finally { api.close(); } } };
    } catch (error) {
      api.close();
      throw error;
    }
  }
  const parsed = ts.getParsedCommandLineOfConfigFile(config, { noEmit: true },
    { ...ts.sys, onUnRecoverableConfigFileDiagnostic: d => { throw Error('Invalid TypeScript config: TS' + d.code); } });
  if (!parsed || parsed.errors.length) throw Error('Invalid TypeScript config: TS' + parsed?.errors[0]?.code);
  const program = ts.createProgram({ rootNames: parsed.fileNames, options: parsed.options,
    projectReferences: parsed.projectReferences });
  const checker = program.getTypeChecker();
  return { ts, version: ts.version, program, checker, files: () => program.getSourceFiles(),
    diagnostics: source => [...program.getSyntacticDiagnostics(source), ...program.getSemanticDiagnostics(source)]
      .filter(d => d.category === ts.DiagnosticCategory.Error && d.start !== undefined)
      .map(d => [d.start, d.start + (d.length || 1)]),
    signatureText: (signature, node) => checker.signatureToString(signature, node), close() {} };
}

export function compilerEvidence({ root: checkout, workspace, project, repo, commit }) {
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo) || !/^[a-f\d]{40}$/.test(commit)) throw Error('Invalid source identity');
  const root = realpathSync(checkout), workDir = repoPath(root, workspace), config = repoPath(root, project);
  if (!inside(workDir, config)) throw Error('TypeScript project is outside the selected workspace');
  const session = openProject(root, config);
  try {
    return collect(session, root, workDir, config, repo, commit);
  } finally {
    session.close();
  }
}

function collect(session, root, workDir, config, repo, commit) {
  const { ts, program, checker } = session, getFile = makeFiles(root, program);
  const writes = new Map();
  const report = { version: 1, repo, commit, workspace: slash(relative(root, workDir)) || '.',
    typescript_version: session.version, tsconfig: { file: slash(relative(root, config)), sha256: hash(readFileSync(config)) },
    calls: [], truncated: false };
  let size = Buffer.byteLength(JSON.stringify(report));
  // Keep declaration evidence in spare space. A later implementation can reclaim it.
  const supplementary = [];
  let implementationsFull = false;
  const fits = bytes => report.calls.length + supplementary.length < 1000 && size + bytes <= 1_000_000;
  for (const source of session.files(workDir)) {
    if (implementationsFull) break;
    if (source.isDeclarationFile || !inside(workDir, source.fileName) || program.isSourceFileFromExternalLibrary(source)) continue;
    const file = getFile(source);
    if (!file || file.workspace !== report.workspace) continue;
    const errors = session.diagnostics(source);
    function visit(node) {
      if (implementationsFull) return;
      if (ts.isCallExpression(node)) record(node);
      node.forEachChild(visit);
    }
    function record(node) {
      const start = node.getStart(source);
      const signature = checker.getResolvedSignature(node);
      const declaration = resolveNode(signature?.declaration);
      if (!declaration || errors.some(([from, to]) => from < node.end && to > start)) return;
      const declared = anchor(ts, declaration, getFile);
      if (!declared) return;
      const body = directFunction(ts, checker, node.expression, writes);
      const implementation = body && anchor(ts, body, getFile);
      const kind = implementation ? 'implementation' :
        (declaration.getSourceFile().isDeclarationFile ? 'declaration' : 'candidate');
      const { line, character } = source.getLineAndCharacterOfPosition(start);
      const startByte = file.bytes[start], endByte = file.bytes[node.end];
      const item = { file: file.file, sha256: file.sha256, start_byte: startByte, end_byte: endByte,
        call_sha256: hash(file.raw.subarray(startByte, endByte)), line: line + 1,
        column_utf16: character + (file.bom && line === 0 ? 1 : 0),
        signature: session.signatureText(signature, node).slice(0, 512), kind, declaration: declared,
        ...(implementation && { implementation }) };
      const bytes = Buffer.byteLength(JSON.stringify(item)) + 1;
      if (implementation) {
        while (!fits(bytes) && supplementary.length) {
          size -= supplementary.pop().bytes;
          report.truncated = true;
        }
      }
      if (!fits(bytes)) {
        report.truncated = true;
        implementationsFull = Boolean(implementation);
        return;
      }
      size += bytes;
      if (implementation) report.calls.push(item);
      else supplementary.push({item, bytes});
    }
    visit(source);
  }
  report.calls.push(...supplementary.map(row => row.item));
  return report;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const { values } = parseArgs({ options: Object.fromEntries(
      ['root', 'workspace', 'project', 'repo', 'commit', 'output'].map(name => [name, { type: 'string' }])) });
    const report = compilerEvidence(values);
    writeFileSync(values.output, JSON.stringify(report));
  } catch (error) {
    console.error('TypeScript evidence extraction failed:', error.message);
    process.exitCode = 1;
  }
}
