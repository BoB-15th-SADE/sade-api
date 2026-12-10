"""Node.js (JavaScript / TypeScript) source index: files, packages, tsconfig paths, imports / exports and scopes.

Syntax only (tree-sitter-javascript, tree-sitter-typescript). Nothing is executed, installed, bundled or transpiled.
A name that cannot be resolved from source stays unresolved; callers report it instead of guessing.
"""
from dataclasses import dataclass, field
from pathlib import Path
import hashlib
import json
import posixpath
import re

import tree_sitter as ts
import tree_sitter_javascript as tsjs
import tree_sitter_typescript as tsts
from sade_code_worker.node_sources import launch_targets
from .source_io import read_bytes, to_utf8

LANGUAGES = {'js': ts.Language(tsjs.language()), 'ts': ts.Language(tsts.language_typescript()),
             'tsx': ts.Language(tsts.language_tsx())}
PRISMA_CONFIG_EXTENSIONS = ('ts', 'js', 'mts', 'cts', 'mjs', 'cjs')
SOURCE_EXT = {'.js': 'js', '.mjs': 'js', '.cjs': 'js', '.jsx': 'js', '.ts': 'ts', '.mts': 'ts', '.cts': 'ts', '.tsx': 'tsx'}
RESOLVE_EXT = ('.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts', '.d.ts')
EXCLUDED_DIRS = {'node_modules', 'dist', 'build', 'coverage', 'out', '.next', '.nuxt', '.output', '.svelte-kit',
                 'bower_components', 'jspm_packages', '.turbo', '.cache', '.yarn', '.pnpm-store', 'tmp', 'temp',
                 '.serverless', '.aws-sam', 'cdk.out', 'storybook-static', 'vendor'}
PACKAGE_STATIC_DIRS = {'public', 'static', 'assets'}
TEST_DIRS = {'test', 'tests', '__tests__', '__mocks__', 'e2e', 'spec', 'specs', 'cypress', 'playwright', 'test-utils',
             '__fixtures__', 'testing'}
# Test harness folders kept next to a package.json (nestjs/nest integration/): only at a package root, where they
# are not a source module (src/integration/ stays source).
PACKAGE_TEST_DIRS = {'integration', 'integration-tests', 'integration_tests'}
TEST_FILE = re.compile(r'\.(test|spec|e2e-spec|e2e|stories|story|bench)\.[cm]?[jt]sx?$', re.I)
CONFIG_FILE = re.compile(r'^(jest|vitest|webpack|rollup|vite|babel|eslint|prettier|tailwind|postcss|karma|gulpfile|gruntfile|'
                         r'commitlint|lint-staged|nodemon|ecosystem|knexfile|playwright|cypress|next|nuxt|svelte|astro)'
                         r'([.-][\w.-]*)?\.[cm]?[jt]sx?$', re.I)
MAX_BYTES = 1_500_000
FUNCTION_TYPES = {'function_declaration', 'function_expression', 'function', 'arrow_function', 'method_definition',
                  'generator_function_declaration', 'generator_function'}
CLASS_TYPES = {'class_declaration', 'abstract_class_declaration', 'class'}
DECL_TYPES = {'function_declaration', 'generator_function_declaration', 'class_declaration', 'abstract_class_declaration',
              'interface_declaration', 'type_alias_declaration', 'enum_declaration', 'module', 'internal_module'}


def text(node, src):
    return src[node.start_byte:node.end_byte].decode('utf-8', 'replace') if node is not None else ''


def line_of(node):
    return node.start_point[0] + 1


ESCAPES = {'n': '\n', 't': '\t', 'r': '\r', 'b': '\b', 'f': '\f', 'v': '\v', '0': '\0'}


def unescape(raw):
    out, i = [], 0
    while i < len(raw):
        c = raw[i]
        if c == '\\' and i + 1 < len(raw):
            n = raw[i + 1]
            if n == 'u' and raw[i + 2:i + 3] == '{':
                end = raw.find('}', i)
                try: out.append(chr(int(raw[i + 3:end], 16)))
                except ValueError: pass
                i = end + 1; continue
            if n == 'u':
                try: out.append(chr(int(raw[i + 2:i + 6], 16)))
                except ValueError: pass
                i += 6; continue
            if n == 'x':
                try: out.append(chr(int(raw[i + 2:i + 4], 16)))
                except ValueError: pass
                i += 4; continue
            out.append(ESCAPES.get(n, n)); i += 2; continue
        out.append(c); i += 1
    return ''.join(out)


def string_value(node, src):
    """Literal string value of a string node or a template without substitutions; None otherwise."""
    if node is None: return None
    if node.type == 'string':
        return ''.join(unescape(text(c, src)) if c.type == 'escape_sequence' else text(c, src)
                       for c in node.named_children if c.type in ('string_fragment', 'escape_sequence'))
    if node.type == 'template_string':
        if any(c.type == 'template_substitution' for c in node.named_children): return None
        return ''.join(unescape(text(c, src)) if c.type == 'escape_sequence' else text(c, src)
                       for c in node.named_children if c.type in ('string_fragment', 'escape_sequence'))
    return None


def module_export_name(node, src):
    return string_value(node, src) if node is not None and node.type == 'string' else text(node, src)


def strip_json_comments(raw):
    """JSONC (tsconfig / nest-cli) -> JSON: drop comments outside strings and trailing commas."""
    out, i, n, in_str = [], 0, len(raw), False
    while i < n:
        c = raw[i]
        if in_str:
            out.append(c)
            if c == '\\' and i + 1 < n: out.append(raw[i + 1]); i += 2; continue
            if c == '"': in_str = False
            i += 1; continue
        if c == '"': in_str = True; out.append(c); i += 1; continue
        if raw.startswith('//', i):
            j = raw.find('\n', i); i = n if j < 0 else j; continue
        if raw.startswith('/*', i):
            j = raw.find('*/', i + 2); i = n if j < 0 else j + 2; continue
        out.append(c); i += 1
    return re.sub(r',(\s*[}\]])', r'\1', ''.join(out))


def load_jsonc(path):
    try:
        return json.loads(strip_json_comments(path.read_text(encoding='utf-8', errors='replace')))
    except (OSError, ValueError):
        return None


def jsdoc_text(raw):
    body = re.sub(r'^/\*\*?|\*/$', '', raw.strip())
    return '\n'.join(re.sub(r'^\s*\* ?', '', l) for l in body.splitlines()).strip()


@dataclass
class Binding:
    kind: str                  # var | decl | import | param | loop | catch
    node: object               # declarator / declaration / import statement / function / loop
    file: 'NodeFile'
    path: tuple = ()           # destructuring path inside the bound value
    index: int = 0             # parameter index
    spec: str = ''             # import source
    imported: str = ''         # import name ('default', '*', 'cjs', or a name)
    default: object = None     # destructuring default value node


@dataclass
class NodeFile:
    rel: str
    path: Path
    src: bytes
    lang: str
    tree: object = None
    service: str = ''
    package: str = '.'
    imports: dict = field(default_factory=dict)       # local -> Binding(import)
    es_exports: dict = field(default_factory=dict)    # name -> ('local', name) | ('node', node) | ('reexport', spec, name)
    star_exports: list = field(default_factory=list)  # specs
    cjs_whole: object = None                          # node assigned to module.exports
    cjs_props: dict = field(default_factory=dict)     # name -> node assigned to exports.name / module.exports.name
    cjs_reassigned: set = field(default_factory=set)

    @property
    def root(self):
        return self.tree.root_node

    def evidence(self, node, rule):
        return {'file': self.rel, 'line': line_of(node) if node is not None else 1, 'rule': rule}

    def text(self, node):
        return text(node, self.src)


def first_error_line(root):
    """1-based line of the first ERROR / missing node of a tree with syntax errors."""
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type == 'ERROR' or n.is_missing: return n.start_point[0] + 1
        if n.has_error: stack.extend(reversed(n.children))
    return 1


def param_patterns(func):
    """[(index, pattern node, type node or None, default node or None, decorators)] of a function-like node."""
    params = func.child_by_field_name('parameters')
    single = func.child_by_field_name('parameter')
    if params is None and single is not None:
        return [(0, single, None, None, [])]
    out = []
    if params is None: return out
    i = 0
    for p in params.named_children:
        if p.type in ('comment',): continue
        decorators = [c for c in p.children if c.type == 'decorator']
        if p.type in ('required_parameter', 'optional_parameter'):
            pattern = p.child_by_field_name('pattern')
            ann = p.child_by_field_name('type')
            default = p.child_by_field_name('value')
            if pattern is not None and pattern.type == 'this': continue
            out.append((i, pattern, ann.named_children[0] if ann is not None and ann.named_children else None, default, decorators))
        elif p.type == 'assignment_pattern':
            out.append((i, p.child_by_field_name('left'), None, p.child_by_field_name('right'), decorators))
        else:
            out.append((i, p, None, None, decorators))
        i += 1
    return out


def pattern_names(pattern, src, path=()):
    """Names bound by a binding pattern: [(name, path, default node, name node)]."""
    if pattern is None: return []
    t = pattern.type
    if t in ('identifier', 'shorthand_property_identifier_pattern'):
        return [(text(pattern, src), path, None, pattern)]
    if t == 'assignment_pattern':
        left = pattern.child_by_field_name('left')
        inner = pattern_names(left, src, path)
        if left is not None and left.type in ('object_pattern', 'array_pattern'):
            return inner             # `{ id, attrs = {} } = {}`: the `= {}` default is the whole object's, not id's
        return [(n, p, pattern.child_by_field_name('right') if d is None else d, nn) for n, p, d, nn in inner]
    if t == 'object_pattern':
        out = []
        for c in pattern.named_children:
            if c.type == 'shorthand_property_identifier_pattern':
                out.append((text(c, src), path + (text(c, src),), None, c))
            elif c.type == 'object_assignment_pattern':
                left = c.child_by_field_name('left')
                name = text(left, src)
                out.append((name, path + (name,), c.child_by_field_name('right'), left))
            elif c.type == 'pair_pattern':
                key = c.child_by_field_name('key')
                kname = string_value(key, src) if key.type == 'string' else text(key, src)
                out += pattern_names(c.child_by_field_name('value'), src, path + (kname,))
            elif c.type == 'rest_pattern':
                inner = c.named_children[0] if c.named_children else None
                if inner is not None: out.append((text(inner, src), path + ('...',), None, inner))
        return out
    if t == 'array_pattern':
        out = []
        for i, c in enumerate(c for c in pattern.named_children):
            out += pattern_names(c, src, path + (i,))
        return out
    if t == 'rest_pattern':
        inner = pattern.named_children[0] if pattern.named_children else None
        return [(text(inner, src), path + ('...',), None, inner)] if inner is not None else []
    return []


class NodeIndex:
    def __init__(self, root, exclude_dirs=None, include_tests=False, source_encoding=None, entry_files=(), next_app_roots=()):
        self.root = Path(root).resolve()
        self.next_app_roots = set(next_app_roots)
        self.route_dirs = {self.root / pkg / part for pkg in next_app_roots
                           for part in ("app", "src/app", "pages/api", "src/pages/api")}
        self.include_tests = include_tests
        self.source_encoding = source_encoding    # --source-encoding: forced decoding of JS/TS sources
        self.entry_files = set(entry_files)
        self.excluded = set(EXCLUDED_DIRS) | set(exclude_dirs or [])
        self.files = {}               # rel -> NodeFile
        self.manifest = {}
        self.diagnostics = []
        self.packages = {}            # dir rel ('.' for root) -> package.json dict
        self.tsconfigs = {}           # dir rel -> {'baseUrl': dir rel, 'paths': {...}}
        self.nest_projects = {}       # root rel -> {'name', 'type', 'sourceRoot'}
        self.nest_cli = {}
        self.other_files = {}         # rel -> bytes (schema.prisma, serverless.yml, ...)
        self._scope_cache = {}
        self._parsers = {k: ts.Parser(v) for k, v in LANGUAGES.items()}
        self._discover()

    # ---------- discovery ----------
    def _skip_dir(self, name, path=None):
        # Inside a file-system router these names can be URL segments.
        if path and name not in ('node_modules', '.next', '.git') and any(parent in self.route_dirs for parent in path.parents):
            return False
        if name.startswith('.') and name not in ('.',): return True
        if name in self.excluded: return True
        if name in PACKAGE_STATIC_DIRS and path is not None:
            return ((path.parent == self.root or (path.parent / 'package.json').is_file())
                    and not (path / 'package.json').is_file())
        if not self.include_tests and name in TEST_DIRS:
            # code-worker: a folder with its own package.json is a workspace package (libs/spec), not a test folder
            return not (path is not None and (path / 'package.json').is_file())
        if not self.include_tests and name in PACKAGE_TEST_DIRS and path is not None:
            return (path.parent / 'package.json').is_file() and not (path / 'package.json').is_file()
        return False

    def _read(self, path):
        """(rel, bytes); bytes is None for a file that could not be read (FILE_UNREADABLE recorded)."""
        rel = path.relative_to(self.root).as_posix()
        data = read_bytes(path, rel, self.diagnostics)
        if data is not None: self.manifest[rel] = hashlib.sha256(data).hexdigest()
        return rel, data

    def _discover(self):
        sources = []
        stack = [self.root]
        while stack:
            d = stack.pop()
            try:
                entries = sorted(d.iterdir(), key=lambda p: p.name)
            except OSError:
                continue
            for p in entries:
                if p.is_symlink(): continue
                if p.is_dir():
                    if not self._skip_dir(p.name, p):
                        stack.append(p)
                    elif p.name == '.config' and (d / 'package.json').is_file():
                        # Index only Prisma's supported config files in this hidden folder.
                        for ext in PRISMA_CONFIG_EXTENSIONS:
                            config = p / ('prisma.' + ext)
                            if not config.is_symlink() and config.is_file():
                                sources.append(config)
                    continue
                name = p.name
                if name == 'package.json':
                    rel, data = self._read(p)
                    if data is None: continue
                    try: self.packages[str(Path(rel).parent.as_posix())] = json.loads(data.decode('utf-8', 'replace'))
                    except ValueError: self.packages[str(Path(rel).parent.as_posix())] = {}
                elif name in ('tsconfig.json', 'jsconfig.json') or re.fullmatch(r'tsconfig\.[\w.-]+\.json', name):
                    rel, data = self._read(p)
                elif name == 'nest-cli.json':
                    rel, data = self._read(p)
                    if data is None: continue
                    cfg = load_jsonc(p) or {}
                    base = Path(rel).parent.as_posix()
                    self.nest_cli[base] = cfg
                    for pname, proj in (cfg.get('projects') or {}).items():
                        if isinstance(proj, dict) and proj.get('root'):
                            root_rel = (Path(base) / proj['root']).as_posix().lstrip('./') if base != '.' else proj['root'].strip('./')
                            self.nest_projects[root_rel.rstrip('/')] = {'name': pname, 'type': proj.get('type', 'application'),
                                                                       'sourceRoot': proj.get('sourceRoot'),
                                                                       'entryFile': proj.get('entryFile'),
                                                                       'compilerOptions': proj.get('compilerOptions')}
                elif name == 'project.json':
                    # Nx workspace project: an application root is a deployable service
                    rel, data = self._read(p)
                    if data is None: continue
                    try:
                        cfg = json.loads(data.decode('utf-8', 'replace'))
                    except ValueError:
                        cfg = {}
                    base = Path(rel).parent.as_posix()
                    if isinstance(cfg, dict) and cfg.get('projectType') in ('application', 'library'):
                        targets = cfg.get('targets')
                        build = targets.get('build') if isinstance(targets, dict) else None
                        options = build.get('options') if isinstance(build, dict) else None
                        self.nest_projects.setdefault(base, {'name': cfg.get('name') or base.rsplit('/', 1)[-1],
                                                             'type': cfg['projectType'], 'sourceRoot': cfg.get('sourceRoot'),
                                                             'entryFile': options.get('main') if isinstance(options, dict) else None,
                                                             'entryAtPackageRoot': True})
                elif name.endswith('.prisma') or name in ('serverless.yml', 'serverless.yaml', 'template.yaml', 'template.yml'):
                    rel, data = self._read(p)
                    if data is not None: self.other_files[rel] = data
                elif p.suffix in SOURCE_EXT or p.relative_to(self.root).as_posix() in self.entry_files:
                    if not self.include_tests and TEST_FILE.search(name): continue
                    if CONFIG_FILE.match(name): continue
                    sources.append(p)
        for p in sorted(sources):
            try:
                size = p.stat().st_size
            except OSError:
                continue
            rel = p.relative_to(self.root).as_posix()
            if size > MAX_BYTES:
                self.diagnostics.append({'code': 'FILE_SKIPPED_SIZE', 'file': rel, 'message': 'Source file larger than 1.5 MB (bundle?) was not parsed.'})
                continue
            rel, data = self._read(p)          # manifest hash is taken from the original bytes
            if data is None: continue
            # CP949 / UTF-16 / forced encodings -> UTF-8 so names, paths and comments are not garbled (SOURCE_ENCODING_*)
            data = to_utf8(data, rel, self.diagnostics, forced=self.source_encoding)
            if len(data) > 40_000 and data.count(b'\n') < len(data) / 600:
                self.diagnostics.append({'code': 'FILE_SKIPPED_MINIFIED', 'file': rel, 'message': 'Minified source was not parsed.'})
                continue
            lang = SOURCE_EXT.get(p.suffix, 'js')
            tree = self._parsers[lang].parse(data)
            f = NodeFile(rel, p, data, lang, tree)
            if tree.root_node.has_error and lang == 'js':
                # JavaScript files may carry Flow / TypeScript syntax; retry with the TS grammar.
                alt = self._parsers['tsx'].parse(data)
                if not alt.root_node.has_error: f.tree, f.lang = alt, 'tsx'
            if f.tree.root_node.has_error:
                self.diagnostics.append({'code': 'NODE_PARSE_ERROR', 'file': rel, 'line': first_error_line(f.tree.root_node),
                                         'message': 'Syntax errors in this file; affected declarations may be missing.'})
            self._index_file(f)
            self.files[rel] = f
        for d in sorted(self.packages):
            pass
        self._load_tsconfigs()

    # ---------- file-level index ----------
    def parse_config(self, rel, source):
        """Index config exports without treating the config as application code."""
        path = self.root / rel
        language = SOURCE_EXT[path.suffix]
        tree = self._parsers[language].parse(source)
        if tree.root_node.has_error:
            return None
        file = NodeFile(rel, path, source, language, tree)
        self._index_file(file)
        return file

    def _index_file(self, f):
        src = f.src
        cjs = []
        for stmt in f.root.named_children:
            t = stmt.type
            if t == 'import_statement':
                source = stmt.child_by_field_name('source')
                spec = string_value(source, src) if source is not None else None
                for c in stmt.named_children:
                    if c.type == 'import_clause':
                        for x in c.named_children:
                            if x.type == 'identifier':
                                f.imports[text(x, src)] = Binding('import', stmt, f, spec=spec, imported='default')
                            elif x.type == 'namespace_import':
                                ident = x.named_children[-1] if x.named_children else None
                                if ident is not None: f.imports[text(ident, src)] = Binding('import', stmt, f, spec=spec, imported='*')
                            elif x.type == 'named_imports':
                                for s in x.named_children:
                                    if s.type != 'import_specifier': continue
                                    name = s.child_by_field_name('name'); alias = s.child_by_field_name('alias')
                                    nm = module_export_name(name, src)
                                    f.imports[text(alias or name, src)] = Binding('import', stmt, f, spec=spec, imported=nm)
                    elif c.type == 'import_require_clause':
                        ident = c.named_children[0] if c.named_children else None
                        src_node = c.child_by_field_name('source')
                        if ident is not None:
                            f.imports[text(ident, src)] = Binding('import', stmt, f, spec=string_value(src_node, src), imported='cjs')
            elif t == 'export_statement':
                self._index_export(f, stmt)
            elif t == 'expression_statement':
                cjs.append(stmt)
        if b'exports' in src:
            pending = [f.root]
            while pending:
                node = pending.pop()
                pending.extend(node.named_children)
                if node.type in ('assignment_expression', 'augmented_assignment_expression', 'update_expression'):
                    target = node.child_by_field_name('left') or node.child_by_field_name('argument')
                    if target is not None and target.type == 'identifier' and text(target, src) in ('module', 'exports'):
                        if self.lookup(f, target, text(target, src)) is None:
                            f.cjs_reassigned.add(text(target, src))
        for stmt in cjs:
            self._index_cjs(f, stmt)

    def _index_export(self, f, stmt):
        src = f.src
        source = stmt.child_by_field_name('source')
        spec = string_value(source, src) if source is not None else None
        decl = stmt.child_by_field_name('declaration')
        value = stmt.child_by_field_name('value')
        is_default = any(c.type == 'default' for c in stmt.children)
        if decl is not None:
            if decl.type in ('lexical_declaration', 'variable_declaration'):
                for d in decl.named_children:
                    if d.type == 'variable_declarator':
                        for name, _, _, _ in pattern_names(d.child_by_field_name('name'), src):
                            f.es_exports[name] = ('local', name)
            else:
                name_node = decl.child_by_field_name('name')
                if name_node is not None:
                    f.es_exports['default' if is_default else text(name_node, src)] = ('local', text(name_node, src))
                elif is_default:
                    f.es_exports['default'] = ('node', decl)
            return
        if value is not None:
            f.es_exports['default'] = ('node', value)
            return
        for c in stmt.named_children:
            if c.type == 'export_clause':
                for s in c.named_children:
                    if s.type != 'export_specifier': continue
                    name = s.child_by_field_name('name'); alias = s.child_by_field_name('alias')
                    nm = module_export_name(name, src)
                    out = module_export_name(alias, src) if alias is not None else nm
                    f.es_exports[out] = ('reexport', spec, nm) if spec else ('local', nm)
            elif c.type == 'namespace_export':
                ident = c.named_children[-1] if c.named_children else None
                if ident is not None and spec: f.es_exports[text(ident, src)] = ('reexport', spec, '*')
            elif c.type in DECL_TYPES and is_default:
                f.es_exports['default'] = ('node', c)
        if spec and not any(c.type in ('export_clause', 'namespace_export') for c in stmt.named_children):
            f.star_exports.append(spec)
        # TypeScript `export = expr`
        if not f.es_exports and any(c.type == '=' for c in stmt.children):
            expr = next((c for c in stmt.named_children if c.type not in ('comment',)), None)
            if expr is not None: f.cjs_whole = expr

    def _index_cjs(self, f, stmt, expr=None):
        src = f.src
        expr = expr if expr is not None else stmt.named_children[0] if stmt.named_children else None
        if expr is not None and expr.type in ('sequence_expression', 'parenthesized_expression'):
            for child in expr.named_children:
                self._index_cjs(f, stmt, child)
            return
        while expr is not None and expr.type == 'assignment_expression':
            left, right = expr.child_by_field_name('left'), expr.child_by_field_name('right')
            lt = text(left, src).replace(' ', '')
            root = 'module' if lt.startswith('module.') else 'exports'
            available = root not in f.cjs_reassigned and self.lookup(f, left, root) is None
            if lt == 'module.exports' and available:
                f.cjs_props.clear()
                f.cjs_whole = right
            else:
                m = re.fullmatch(r'(?:module\.)?exports\.([A-Za-z_$][\w$]*)', lt)
                # `exports` retains the original wrapper object after module.exports is replaced.
                if m and available and not (root == 'exports' and f.cjs_whole is not None):
                    f.cjs_props[m.group(1)] = right
            if right is not None and right.type == 'assignment_expression':
                expr = right
            else:
                break

    # ---------- packages / services ----------
    def package_of(self, rel):
        parts = Path(rel).parent.parts
        for i in range(len(parts), -1, -1):
            d = '/'.join(parts[:i]) or '.'
            if d in self.packages: return d
        return '.'

    def nest_project_of(self, rel):
        best = None
        for root, info in self.nest_projects.items():
            if rel == root or rel.startswith(root + '/'):
                if best is None or len(root) > len(best[0]): best = (root, info)
        return best

    def dependencies(self, pkg_dir):
        out = set()
        for d in {pkg_dir, '.'}:
            pkg = self.packages.get(d) or {}
            for key in ('dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'):
                deps = pkg.get(key)
                if isinstance(deps, dict): out |= set(deps)
        return out

    def workspace_packages(self):
        """package name -> dir rel for every package.json with a name (monorepo-local imports)."""
        out = {}
        for d, pkg in self.packages.items():
            name = pkg.get('name') if isinstance(pkg, dict) else None
            if isinstance(name, str) and name: out.setdefault(name, d)
        return out

    # ---------- tsconfig ----------
    def _load_tsconfigs(self):
        for rel in sorted(self.manifest):
            name = Path(rel).name
            if name not in ('tsconfig.json', 'jsconfig.json'): continue
            d = Path(rel).parent.as_posix()
            cfg = self._tsconfig_chain(self.root / rel, set())
            if set(cfg) - {'configDir'}: self.tsconfigs.setdefault(d, cfg)
        self._workspace = self.workspace_packages()

    def _tsconfig_chain(self, path, seen):
        if path in seen or not path.is_file(): return {}
        seen.add(path)
        data = load_jsonc(path) or {}
        out = {}
        ext = data.get('extends')
        for e in (ext if isinstance(ext, list) else [ext] if isinstance(ext, str) else []):
            if e.startswith('.'):
                target = (path.parent / e)
                if target.suffix != '.json': target = target.with_name(target.name + '.json') if not target.is_file() else target
                try: target = target.resolve()
                except OSError: continue
                if self.root in target.parents:
                    if target not in self.manifest_paths():
                        try: self._read(target)
                        except OSError: pass
                    out.update(self._tsconfig_chain(target, seen))
        opts = data.get('compilerOptions') or {}
        if 'baseUrl' in opts and isinstance(opts['baseUrl'], str):
            out['baseUrl'] = (path.parent / opts['baseUrl']).resolve()
        out['configDir'] = path.parent.resolve()
        if isinstance(opts.get('paths'), dict):
            out['paths'] = opts['paths']
            out['pathsBase'] = out.get('baseUrl') or path.parent.resolve()
        for option in ('rootDir', 'outDir'):
            if isinstance(opts.get(option), str):
                out[option] = (path.parent / opts[option]).resolve()
        if 'outDir' in out and 'rootDir' not in out and not opts.get('composite') and 'files' not in data:
            include = data.get('include')
            # Infer the compiler's common source directory only for a single complete source tree.
            if isinstance(include, list) and len(include) == 1 and isinstance(include[0], str):
                match = re.fullmatch(r'([\w./ -]+)/\*\*/\*', include[0])
                if match:
                    tree = (path.parent / match[1]).resolve()
                    sources = [(self.root / rel).parent for rel in self.files
                               if self.package_of(rel) == self.package_of(path.relative_to(self.root).as_posix())
                               and rel.endswith(('.ts', '.tsx', '.cts', '.mts')) and not rel.endswith('.d.ts')]
                    if sources and all(directory.is_relative_to(tree) for directory in sources) and tree in sources:
                        out['rootDir'] = tree
        return out

    def dependencies(self, rel):
        data = self.packages.get(self.package_of(rel)) or {}
        return {name for key in ('dependencies', 'devDependencies', 'peerDependencies')
                if isinstance(data.get(key), dict) for name in data[key]}

    def manifest_paths(self):
        return {(self.root / r).resolve() for r in self.manifest}

    def tsconfig_for(self, rel):
        parts = Path(rel).parent.parts
        for i in range(len(parts), -1, -1):
            d = '/'.join(parts[:i]) or '.'
            if d in self.tsconfigs: return self.tsconfigs[d]
        return {}

    # ---------- module resolution ----------
    def source_entry(self, directory, target, config=None):
        if not isinstance(target, str) or not target or target.startswith(('-', '/', '~')) or '$' in target:
            return None
        base = self.root / directory / target
        found = self._try_file(base)
        if found:
            return found
        cfg = config if config is not None else self.tsconfig_for(posixpath.join(directory, 'package.json'))
        if 'outDir' in cfg:
            try:
                within = base.resolve().relative_to(cfg['outDir'])
            except ValueError:
                return None
            return self._try_file(cfg.get('rootDir', self.root / directory) / within)
        # The standard Nest CLI build (without a project-specific rootDir/outDir).
        if '@nestjs/core' in self.dependencies(directory):
            rel = target.removeprefix('./')
            if rel.startswith('dist/'):
                src = (self.nest_cli.get(directory) or {}).get('sourceRoot', 'src')
                if isinstance(src, str):
                    return self._try_file(self.root / directory / src / rel.removeprefix('dist/'))
        return None

    def startup_entries(self):
        """Return resolved executable entries and package entry modules for the supported Node frameworks."""
        entries = {}
        for directory, package in self.packages.items():
            if not isinstance(package, dict):
                continue
            deps = self.dependencies(posixpath.join(directory, 'package.json'))
            if not deps.intersection({'express', 'routing-controllers', '@nestjs/core'}):
                continue
            direct = {entry for target in launch_targets(package)
                      if (entry := self.source_entry(directory, target))}
            found = set(direct)
            projects = [info for root, info in self.nest_projects.items()
                        if self.package_of(posixpath.join(root, 'package.json')) == directory
                        and info.get('type') == 'application']
            if not projects and '@nestjs/core' in deps:
                projects = [self.nest_cli.get(directory) or {}]
            for project in projects:
                src = project.get('sourceRoot') or 'src'
                target = project.get('entryFile') or 'main'
                if isinstance(src, str) and isinstance(target, str) and not project.get('entryAtPackageRoot'):
                    target = posixpath.join(src, target)
                entry = self.source_entry(directory, target)
                if entry:
                    found.add(entry)
            if not found:
                exported = package.get('exports')
                target = self._package_target(exported, '.', 'import') if exported is not None else package.get('main')
                entry = self.source_entry(directory, target)
                if entry:
                    entries[entry] = (True, None)         # package export without a known command working directory
            entries.update({entry: (False, directory if entry in direct else None) for entry in found})
        return entries

    @staticmethod
    def _package_target(mapping, key, mode):
        if isinstance(mapping, dict) and any(k.startswith(('.', '#')) for k in mapping):
            if key in mapping:
                return NodeIndex._package_target(mapping[key], '.', mode)
            matches = []
            for pattern, value in mapping.items():
                before, star, after = pattern.partition('*')
                if star and key.startswith(before) and key.endswith(after) and len(key) >= len(before) + len(after):
                    matches.append((len(before), len(pattern), pattern, value, key[len(before):len(key)-len(after) if after else None]))
            if not matches:
                return None
            _, _, _, value, wildcard = max(matches, key=lambda match: match[:3])
            result = NodeIndex._package_target(value, '.', mode)
            return result.replace('*', wildcard) if isinstance(result, str) else None
        if key != '.':
            return None
        if isinstance(mapping, str):
            return mapping
        if isinstance(mapping, dict):
            for condition, value in mapping.items():
                if condition in {'node', mode, 'default'}:
                    return NodeIndex._package_target(value, '.', mode)
        return None

    def resolve_module(self, from_rel, spec, mode='import', _visited=()):
        """Import specifier -> rel path of a scanned source file, or None (external / unresolved)."""
        if not spec or spec.startswith(('node:', 'http:', 'https:')): return None
        if spec in _visited or len(_visited) >= 20:
            return None
        key = (from_rel, spec, mode)
        cache = self.__dict__.setdefault('_resolve_cache', {})
        if key in cache: return cache[key]
        out = None
        if spec.startswith('.') or spec.startswith('/'):
            base = (self.root / from_rel).parent / spec if spec.startswith('.') else self.root / spec.lstrip('/')
            out = self._try_file(base)
            if out is None and spec.startswith('.'):
                cfg = self.tsconfig_for(from_rel)
                if 'rootDir' in cfg and 'outDir' in cfg and base.resolve().is_relative_to(cfg['outDir']):
                    out = self._try_file(cfg['rootDir'] / base.resolve().relative_to(cfg['outDir']))
        elif spec.startswith('#'):
            directory = self.package_of(from_rel)
            data = self.packages.get(directory) or {}
            target = self._package_target(data.get('imports'), spec, mode)
            if isinstance(target, str):
                out = (self.source_entry(directory, target) if target.startswith('./')
                       else self.resolve_module(from_rel, target, mode, (*_visited, spec)))
        else:
            cfg = self.tsconfig_for(from_rel)
            for pattern, targets in (cfg.get('paths') or {}).items():
                if not isinstance(targets, list): continue
                if '*' in pattern:
                    pre, _, post = pattern.partition('*')
                    if spec.startswith(pre) and spec.endswith(post) and len(spec) >= len(pre) + len(post):
                        star = spec[len(pre):len(spec) - len(post)] if post else spec[len(pre):]
                        for t in targets:
                            out = self._try_file(cfg['pathsBase'] / t.replace('*', star))
                            if out: break
                elif spec == pattern:
                    for t in targets:
                        out = self._try_file(cfg['pathsBase'] / t)
                        if out: break
                if out: break
            if out is None and cfg.get('baseUrl'):
                out = self._try_file(cfg['baseUrl'] / spec)
            if out is None and 'baseUrl' not in cfg and 'configDir' in cfg and not spec.startswith('@') and (
                    self.package_of(from_rel) in self.next_app_roots and spec.split('/')[0] not in self.dependencies(from_rel)):
                # Next.js (through 14) adds the jsconfig/tsconfig directory to webpack's resolve.modules as an implicit
                # baseUrl, after node_modules: `import 'helpers/api'` is the project's helpers/api when no package has that name.
                out = self._try_file(cfg['configDir'] / spec)
            if out is None:
                ws = getattr(self, '_workspace', {})
                for name, d in sorted(ws.items(), key=lambda kv: -len(kv[0])):
                    if spec == name or spec.startswith(name + '/'):
                        base = self.root / d
                        sub = spec[len(name):].lstrip('/')
                        pkg = self.packages.get(d) or {}
                        if 'exports' in pkg:
                            target = self._package_target(pkg['exports'], './' + sub if sub else '.', mode)
                            if isinstance(target, str) and target.startswith('./'):
                                out = self.source_entry(d, target)
                        elif sub:
                            out = self._try_file(base / sub) or self._try_file(base / 'src' / sub)
                        else:
                            for entry in (pkg.get('types'), pkg.get('main'), pkg.get('module'), 'src/index', 'index'):
                                if isinstance(entry, str):
                                    out = self._try_file(base / entry)
                                    if out is None and re.search(r'(dist|build|lib)/', entry):
                                        out = self._try_file(base / re.sub(r'^\.?/?(dist|build|lib)/', 'src/', entry))
                                    if out: break
                        break
        cache[key] = out
        return out

    def repository_data(self, from_rel, spec):
        """Read only a data file inside the materialized Git snapshot."""
        if not spec or not spec.endswith(('.json', '.yaml', '.yml')) or not spec.startswith(('.', '/')):
            return None
        cache = self.__dict__.setdefault('_data_cache', {})
        try:
            base = self.root if spec.startswith('/') else (self.root / from_rel).parent
            path = (base / spec.lstrip('/')).resolve()
            rel = path.relative_to(self.root).as_posix()
        except (ValueError, OSError):
            return None
        if rel not in cache:
            raw = None
            if path.is_file() and path.stat().st_size <= MAX_BYTES and not any(p in self.excluded for p in Path(rel).parts[:-1]):
                raw = read_bytes(path, rel, self.diagnostics)
            if raw is not None:
                self.manifest[rel] = hashlib.sha256(raw).hexdigest()
            cache[rel] = (rel, raw.decode('utf-8', 'replace')) if raw is not None else None
        return cache[rel]

    def json_module(self, from_rel, spec):
        data = self.repository_data(from_rel, spec) if spec and spec.endswith('.json') else None
        if data is not None:
            try:
                return data[0], json.loads(data[1])
            except (ValueError, RecursionError):
                return None
        return None

    def _try_file(self, base):
        try:
            base = Path(base)
        except TypeError:
            return None
        cands = [base] if not base.suffix else []
        s = str(base)
        if base.suffix in SOURCE_EXT:
            cands.append(base)
            if base.suffix in ('.js', '.jsx', '.mjs', '.cjs'):
                stem = s[:-len(base.suffix)]
                cands += [Path(stem + e) for e in ('.ts', '.tsx', '.mts', '.cts')]
        cands += [Path(s + e) for e in RESOLVE_EXT]
        cands += [base / ('index' + e) for e in RESOLVE_EXT]
        for c in cands:
            try:
                rel = c.resolve().relative_to(self.root).as_posix()
            except (ValueError, OSError):
                continue
            if rel in self.files: return rel
        return None

    # ---------- scopes ----------
    def scope_names(self, f, scope):
        key = (f.rel, scope.id)
        cached = self._scope_cache.get(key)
        if cached is not None: return cached
        src = f.src
        names = {}
        t = scope.type
        if t in FUNCTION_TYPES:
            for i, pattern, _, default, _ in param_patterns(scope):
                for name, path, d, _ in pattern_names(pattern, src):
                    names[name] = Binding('param', scope, f, path=path, index=i, default=d if d is not None else (default if not path else None))
            fname = scope.child_by_field_name('name')
            if t in ('function_expression', 'function', 'generator_function') and fname is not None:
                names.setdefault(text(fname, src), Binding('decl', scope, f))
        elif t == 'for_in_statement':
            left = scope.child_by_field_name('left')
            for name, path, d, _ in pattern_names(left, src):
                names[name] = Binding('loop', scope, f, path=path)
        elif t == 'for_statement':
            init = scope.child_by_field_name('initializer')
            if init is not None and init.type in ('lexical_declaration', 'variable_declaration'):
                self._declarators(init, f, names)
        elif t == 'catch_clause':
            p = scope.child_by_field_name('parameter')
            for name, path, d, _ in pattern_names(p, src):
                names[name] = Binding('catch', scope, f, path=path)
        elif t in CLASS_TYPES:
            pass
        else:
            for stmt in scope.named_children:
                self._statement_names(stmt, f, names)
            if t == 'program':
                for local, b in f.imports.items(): names.setdefault(local, b)
        self._scope_cache[key] = names
        return names

    def _declarators(self, decl, f, names):
        for d in decl.named_children:
            if d.type != 'variable_declarator': continue
            for name, path, default, _ in pattern_names(d.child_by_field_name('name'), f.src):
                names[name] = Binding('var', d, f, path=path, default=default)

    def _statement_names(self, stmt, f, names):
        t = stmt.type
        if t in ('lexical_declaration', 'variable_declaration'):
            self._declarators(stmt, f, names)
        elif t in DECL_TYPES:
            n = stmt.child_by_field_name('name')
            if n is not None: names.setdefault(text(n, f.src), Binding('decl', stmt, f))
        elif t == 'export_statement':
            d = stmt.child_by_field_name('declaration')
            if d is not None: self._statement_names(d, f, names)
            else:
                for c in stmt.named_children:
                    if c.type in DECL_TYPES: self._statement_names(c, f, names)
        elif t == 'ambient_declaration':
            for c in stmt.named_children: self._statement_names(c, f, names)

    def lookup(self, f, node, name):
        """Binding of `name` visible at `node` (lexical scopes, then module imports), or None for globals."""
        cur = node.parent
        prev = node
        while cur is not None:
            t = cur.type
            if t in FUNCTION_TYPES or t in ('statement_block', 'program', 'for_in_statement', 'for_statement', 'catch_clause',
                                            'switch_body', 'class_static_block'):
                # parameters are visible in the body, not in default values of earlier params (ignored)
                b = self.scope_names(f, cur).get(name)
                if b is not None:
                    return b
            prev = cur
            cur = cur.parent
        return None

    # ---------- declarations ----------
    def top_decl(self, f, name):
        b = self.scope_names(f, f.root).get(name)
        return b

    def doc_comment(self, f, node):
        """JSDoc block or consecutive // comments immediately above node (or its enclosing statement)."""
        target = node
        while target.parent is not None and target.parent.type in ('export_statement', 'lexical_declaration', 'variable_declaration',
                                                                    'expression_statement', 'variable_declarator', 'pair', 'public_field_definition',
                                                                    'field_definition', 'assignment_expression'):
            if target.parent.type == 'pair' and target.parent.child_by_field_name('value') != target: break
            target = target.parent
        prev = target.prev_sibling
        anchor = target
        while prev is not None and prev.type == 'decorator':
            anchor = prev
            prev = prev.prev_sibling
        decs = [c for c in target.children if c.type == 'decorator']
        if decs: anchor = decs[0] if anchor is target else anchor
        if prev is None or prev.type != 'comment': return None, None
        if line_of(anchor) - prev.end_point[0] - 1 > 1: return None, None
        raw = text(prev, f.src)
        if raw.startswith('/**'):
            return jsdoc_text(raw), 'jsdoc'
        if raw.startswith('//'):
            lines = []
            cur = prev
            while cur is not None and cur.type == 'comment' and text(cur, f.src).startswith('//'):
                lines.insert(0, text(cur, f.src)[2:].strip())
                nxt = cur.prev_sibling
                if nxt is None or nxt.type != 'comment' or cur.start_point[0] - nxt.end_point[0] > 1: break
                cur = nxt
            return '\n'.join(lines).strip(), 'comment'
        return None, None
