"""Node.js adapter (JavaScript + TypeScript): Express / Router-compatible apps and NestJS controllers -> SADE report.

Static only: sources are parsed with tree-sitter and evaluated symbolically (node_eval); nothing is executed, installed
or transpiled. Services follow package.json packages (monorepo workspaces, Nest monorepo nest-cli.json projects) unless
config service_roots overrides them. Next.js API routes (pages/api, app/**/route.ts) are read as file-based routes.
"""
import copy
import hashlib
import re
import sys
import time
from pathlib import Path

import yaml

from .node_index import NodeIndex, text, line_of, string_value, param_patterns, pattern_names
from .node_eval import Evaluator, Ctx, Const, ObjV, ArrV, FuncV, CallV, ExtV, package_name
from .node_schema import NodeSchemas, unknown, sanitize
from .node_handler import HandlerAnalyzer, HandlerFacts
from .node_express import ExpressBuilder, parse_doc, name_words, words_name
from .node_nest import NestBuilder
from .budget import DEFAULT_TIMEOUT_SECONDS
from .source_io import read_bytes, to_utf8

NEXT_METHODS = ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS')
def framework_of(spec):
    """HTTP framework a module belongs to (sub-paths and plugin packages included), or None."""
    pkg = package_name(spec or '')
    if pkg in OTHER_FRAMEWORKS: return OTHER_FRAMEWORKS[pkg]
    if pkg.startswith('@fastify/') or pkg.startswith('fastify-'): return 'Fastify'
    if pkg.startswith('@hono/'): return 'Hono'
    if pkg.startswith('@koa/') or pkg.startswith('koa-'): return 'Koa'
    return None


OTHER_FRAMEWORKS = {'koa': 'Koa', '@koa/router': 'Koa', 'koa-router': 'Koa', 'fastify': 'Fastify', '@hapi/hapi': 'hapi', 'hapi': 'hapi',
                    'restify': 'restify', 'routing-controllers': 'routing-controllers', 'tsoa': 'tsoa', 'inversify-express-utils': 'inversify-express-utils',
                    '@feathersjs/feathers': 'Feathers', 'loopback': 'LoopBack', '@loopback/rest': 'LoopBack', 'sails': 'Sails', 'h3': 'h3',
                    'hono': 'Hono', 'elysia': 'Elysia', '@adonisjs/core': 'AdonisJS', 'polka': 'Polka', 'micro': 'micro'}

DOC_SCHEMA_KEYS = ('type', 'format', 'enum', 'default', 'minimum', 'maximum', 'minLength', 'maxLength', 'pattern')
# diagnostics meaning that APIs the source serves are missing from the inventory
INCOMPLETE_CODES = {'FRAMEWORK_NOT_MODELLED', 'ROUTE_RECEIVER_FRAMEWORK_UNKNOWN', 'DECORATOR_ROUTES_NOT_MODELLED', 'DYNAMIC_ROUTE_LOADING'}

FRAMEWORK_NOTES = {'routing-controllers': ' No createExpressServer / useExpressServer registration was resolved for this package.',
                   'tsoa': ' tsoa controllers (@Route) are served through generated RegisterRoutes(app); they are not listed.'}


def next_matcher_regex(pattern):
    """Next.js middleware matcher (path-to-regexp: /api/:path*, /about/:slug, /dashboard) -> regex over route paths whose
    parameters are written as 'x'. An unnamed group `(...)` is a regular expression, as path-to-regexp reads it (the
    usual '/((?!api|_next/static|favicon.ico).*)' leaves those paths out); None for what is not read (braces, a named
    parameter with its own pattern, a group that is not a valid regular expression)."""
    if not pattern.startswith('/'): return None
    out, i = ['^'], 0
    while i < len(pattern):
        m = re.match(r'/:([A-Za-z_]\w*)([*+?]?)', pattern[i:])
        if m:
            if pattern[i + len(m.group(0)):i + len(m.group(0)) + 1] == '(': return None
            out.append({'*': '(?:/[^/]+)*', '+': '(?:/[^/]+)+', '?': '(?:/[^/]+)?', '': '/[^/]+'}[m.group(2)])
            i += len(m.group(0))
            continue
        if pattern[i] == '(':
            depth, j = 0, i
            while j < len(pattern):
                if pattern[j] == '\\': j += 2; continue
                depth += {'(': 1, ')': -1}.get(pattern[j], 0)
                if depth == 0: break
                j += 1
            if depth: return None
            out.append('(?:' + pattern[i + 1:j] + ')')
            i = j + 1
            if i < len(pattern) and pattern[i] in '*+?':
                out.append(pattern[i])
                i += 1
            continue
        if pattern[i] in '*+?:)[]{}|^$\\': return None
        out.append(re.escape(pattern[i]))
        i += 1
    out.append('/?$')
    try:
        return re.compile(''.join(out))
    except re.error:
        return None


class NodeAdapter:
    language = 'node'

    def __init__(self, root, config=None):
        self.config = config or {}
        self.root = Path(root).resolve()
        self.ix = NodeIndex(self.root, self.config.get('exclude_dirs'), include_tests=self.config.get('include_tests', False),
                            source_encoding=self.config.get('source_encoding'), entry_files=self.config.get('entry_files', ()))
        timeout = self.config.get('analysis_timeout_seconds', DEFAULT_TIMEOUT_SECONDS)   # same default as the other languages
        self.ev = Evaluator(self.ix, time.monotonic() + float(timeout) * 0.7 if timeout else None)
        self.schemas = NodeSchemas(self.ix, self.ev)
        self._service_cache = {}
        self.handler_funcs = {}       # code-worker: operation id -> handler FuncV (not part of the report)
        self.hook_funcs = {}          # code-worker: operation id -> route hook functions (onRequest, preHandler …)
        self.wrapper_funcs = {}       # code-worker: operation id -> the route wrapper's own handler around it (Fastify)
        self.middleware_descs = {}    # code-worker: operation id -> (Express middleware descriptors, error handlers)
        self.unseen_paths = {}        # code-worker: operation id -> code on the request path the privacy trace cannot follow
        self.next_middleware_funcs = {}   # code-worker: Next.js operation id -> (middleware file, its function or None) it runs through
        self._swagger_docs = None

    # ---------- services ----------
    def service_of(self, rel):
        if rel in self._service_cache: return self._service_cache[rel]
        name = self._service_of(rel)
        self._service_cache[rel] = name
        return name

    def _service_of(self, rel):
        roots = self.config.get('service_roots') or {}
        for prefix, name in sorted(roots.items(), key=lambda kv: -len(kv[0])):
            p = prefix.strip('/').strip()
            if p in ('', '.') or rel == p or rel.startswith(p + '/'): return name
        proj = self.ix.nest_project_of(rel)
        if proj is not None and proj[1].get('type', 'application') == 'application':
            return proj[1]['name']
        pkg = self.ix.package_of(rel)
        data = self.ix.packages.get(pkg) or {}
        name = data.get('name') if isinstance(data, dict) else None
        if isinstance(name, str) and name.strip():
            return name.strip()
        if pkg != '.': return pkg.rsplit('/', 1)[-1]
        return self.config.get('default_service') or self.root.name

    # ---------- scan ----------
    def scan(self):
        limit = sys.getrecursionlimit()
        sys.setrecursionlimit(max(limit, 8000))   # nested JS expressions are evaluated recursively
        try:
            return self._scan()
        finally:
            sys.setrecursionlimit(limit)

    def _scan(self):
        self.ev.run(source_startup=self.config.get('source_startup', False))
        self.applications = None
        if self.ev.source_startup:
            from sade_code_worker.scan.node.nest_modules import ModuleGraph
            self.ev.begin_unit()
            self.applications = ModuleGraph(self).applications()
        express = ExpressBuilder(self)
        self._express = express
        nest = NestBuilder(self)
        operations = []
        self.ev.begin_unit()
        for label, builder in (('Express', express), ('NestJS', nest)):
            try:
                operations += builder.build()
            except Exception as exc:       # last resort: never abort the scan; what was built so far is lost
                self.ix.diagnostics.append({'code': 'ANALYSIS_ERROR', 'message': label + ' route collection failed: ' +
                                            type(exc).__name__ + (': ' + str(exc)[:160] if str(exc) else '')})
        try:
            if self.config.get('nextjs', True):   # code-worker: Next.js file routes are out of scope (reported, not listed)
                operations += self.nextjs_operations()
        except Exception as exc:
            self.ix.diagnostics.append({'code': 'ANALYSIS_ERROR', 'message': 'Next.js route analysis failed: ' + type(exc).__name__ + ': ' + str(exc)[:160]})
        unresolved = express.unresolved + nest.unresolved + getattr(self, '_next_unresolved', [])
        diagnostics = list(self.ix.diagnostics) + list(self.ev.diagnostics) + express.diagnostics + nest.diagnostics + \
                      getattr(self, '_next_diagnostics', [])
        try:
            diagnostics += self.blind_spots(operations)
        except Exception as exc:
            diagnostics.append({'code': 'ANALYSIS_ERROR', 'message': 'Blind-spot detection failed: ' + type(exc).__name__})
        for d in self.ev.dynamic_requires[:50]:
            diagnostics.append({'code': 'DYNAMIC_MODULE_LOADING', 'file': d['file'], 'line': d['line'],
                                'message': 'require() with a computed module path (' + d['expression'] + '); modules loaded this way '
                                           '(e.g. route auto-loading) are not followed.'})
        seen = {}
        for op in sorted(operations, key=lambda o: (o['service'], o['path'], o['method'], o['id'])):
            base = op['operation_name']
            n = seen.get((op['service'], base), 0)
            seen[(op['service'], base)] = n + 1
            if n: op['operation_name'] = f'{base}_{n + 1}'
        # identical registrations reached twice (same router mounted once, analysed via two call sites)
        uniq, keys = [], set()
        for op in operations:
            k = (op['id'], op['source']['file'], op['source']['line'])
            if k in keys: continue
            keys.add(k); uniq.append(op)
        operations = uniq
        services = sorted({o['service'] for o in operations})
        schemes = {}
        for b in (express, nest):
            for s, entries in b.schemes.items():
                for k, v in entries.items(): schemes.setdefault(s, {}).setdefault(k, v)
        components = sanitize({k: v for k, v in self.schemas.components.items()})
        for op in operations:
            sanitize(op.get('request_bodies')); sanitize(op.get('parameters')); sanitize(op.get('responses'))
            if op.get('request_schema') is not None: sanitize(op['request_schema'])
        report = {'schema_version': '0.7', 'language': 'node', 'module': self.root.name,
                  'operations': sorted(operations, key=lambda o: (o['service'], o['path'], o['method'], o['id'])),
                  'unbound_http_contracts': [], 'unmodeled_handler_bindings': [],
                  'unresolved_routes': unresolved,
                  # An imported framework the scanner does not model (Fastify, Koa, Hono ...) may serve APIs that are not listed.
                  'coverage': {'status': 'incomplete' if unresolved or any(d.get('code') in INCOMPLETE_CODES for d in diagnostics)
                               else 'not-runtime-verified', 'unresolved_routes': len(unresolved)},
                  'diagnostics': diagnostics + [{'code': 'DYNAMIC_ROUTE', 'message': u['reason'], **u} for u in unresolved],
                  'input_manifest': dict(sorted(self.ix.manifest.items())),
                  'components': components,
                  'servers': {s: [] for s in services},
                  'security_schemes': {s: schemes.get(s, {}) for s in services},
                  'outbound_clients': [],
                  'services': {s: {'packages': sorted({self.ix.package_of(o['source']['file']) for o in operations if o['service'] == s})} for s in services},
                  'analysis': {'target_executed': False, 'network_used': False, 'mode': 'node-source-syntax-and-static-evaluation',
                               'parser': 'tree-sitter-javascript + tree-sitter-typescript',
                               'limits': ['Source-declared inventory, not proof of deployment or runtime reachability.',
                                          'Router objects are tracked by static evaluation of module code; routes registered from computed '
                                          'values, runtime configuration or dynamically required modules are reported, not listed.',
                                          'JavaScript values without TypeScript types, validators or ORM models keep x-sade-unknown shapes.',
                                          'Middleware and guards are classified by name and the headers they read; enforcement is not verified.',
                                          'Response bodies inferred from ORM model calls carry x-sade-confidence; serializers, toJSON transforms '
                                          'and interceptors are not applied.',
                                          'Error responses from error-handling middleware and framework exception filters are possible responses.']}}
        return report

    # ---------- swagger-jsdoc comment blocks (documentation only) ----------
    def swagger_docs(self):
        if self._swagger_docs is not None: return self._swagger_docs
        docs = []
        for rel in sorted(self.ix.files):
            f = self.ix.files[rel]
            if b'@swagger' not in f.src and b'@openapi' not in f.src: continue
            stack = [f.root]
            while stack:
                n = stack.pop()
                stack.extend(n.named_children)
                if n.type != 'comment': continue
                raw = text(n, f.src)
                m = re.search(r'@(swagger|openapi)\b', raw)
                if not m: continue
                body = raw[m.end():]
                body = re.sub(r'\*/\s*$', '', body)
                lines = [re.sub(r'^\s*\* ?', '', l) for l in body.splitlines()]
                try:
                    data = yaml.safe_load('\n'.join(lines))
                except yaml.YAMLError:
                    continue
                if not isinstance(data, dict): continue
                paths = data.get('paths') if isinstance(data.get('paths'), dict) else data
                for p, item in paths.items():
                    if not isinstance(p, str) or not p.startswith('/') or not isinstance(item, dict): continue
                    for meth, spec in item.items():
                        if not isinstance(spec, dict) or str(meth).lower() not in ('get', 'post', 'put', 'patch', 'delete', 'head', 'options'): continue
                        entry = {'summary': spec.get('summary') if isinstance(spec.get('summary'), str) else None,
                                 'description': spec.get('description') if isinstance(spec.get('description'), str) else None,
                                 'tags': [t for t in spec.get('tags') or [] if isinstance(t, str)],
                                 'parameters': {}, 'responses': {}, 'file': rel, 'line': line_of(n)}
                        entry['param_specs'] = []
                        for prm in spec.get('parameters') or []:
                            if isinstance(prm, dict) and isinstance(prm.get('name'), str) and isinstance(prm.get('description'), str):
                                entry['parameters'][(prm.get('in', 'query'), prm['name'])] = prm['description']
                            if isinstance(prm, dict) and isinstance(prm.get('name'), str) and prm.get('in') in ('query', 'path', 'header', 'cookie'):
                                sch = prm.get('schema') if isinstance(prm.get('schema'), dict) else {}
                                sch = {k: v for k, v in sch.items() if k in DOC_SCHEMA_KEYS and isinstance(v, (str, int, float, bool, list))}
                                if 'enum' in sch and not (isinstance(sch['enum'], list) and all(isinstance(x, (str, int, float)) for x in sch['enum'])):
                                    sch.pop('enum')
                                if not isinstance(sch.get('type'), str) or sch['type'] not in ('string', 'integer', 'number', 'boolean'): sch.pop('type', None)
                                entry['param_specs'].append({'in': prm['in'], 'name': prm['name'].lower() if prm['in'] == 'header' else prm['name'],
                                                             'required': prm.get('required') is True, 'schema': sch})
                        for code, r in (spec.get('responses') or {}).items():
                            if isinstance(r, dict) and isinstance(r.get('description'), str): entry['responses'][str(code)] = r['description']
                        docs.append((str(meth).upper(), re.sub(r'\{[^}]+\}', '{}', p.rstrip('/') or '/'), self.service_of(rel), entry))
        self._swagger_docs = docs
        return docs

    def swagger_doc(self, op):
        docs = self.swagger_docs()
        if not docs: return None
        norm = re.sub(r'\{[^}]+\}', '{}', op['path'].rstrip('/') or '/')
        exact = [e for m, p, s, e in docs if m == op['method'] and p == norm and s == op['service']]
        if exact: return exact[0]
        suffix = [e for m, p, s, e in docs if m == op['method'] and s == op['service'] and p != '/' and norm.endswith(p)]
        return suffix[0] if len(suffix) == 1 else None

    # ---------- Next.js file routes ----------
    def nextjs_operations(self):
        ops, self._next_unresolved, self._next_diagnostics = [], [], []
        has_next = {d for d, pkg in self.ix.packages.items() if isinstance(pkg, dict) and
                    any('next' in (pkg.get(k) or {}) for k in ('dependencies', 'devDependencies'))}
        if not has_next: return ops
        base_paths = {d: self.next_base_path(d) for d in sorted(has_next)}
        exts = {d: self.next_page_extensions(d) for d in sorted(has_next)}
        ha = HandlerAnalyzer(self.ix, self.ev, self.schemas)
        ha.mongoose_projection = True          # query projections and hidden paths shape Next.js responses
        middleware = {}
        for rel in sorted(self.ix.files):
            pkg = self.ix.package_of(rel)
            if pkg not in has_next: continue
            sub = rel[len(pkg) + 1:] if pkg != '.' else rel
            ext = exts.get(pkg) or r'[cm]?[jt]sx?'
            m_pages = re.match(r'(?:src/)?pages/(api/.*)\.(?:' + ext + ')$', sub)
            m_app = re.match(r'(?:src/)?app/(.*/)?route\.(?:' + ext + ')$', sub)
            if re.fullmatch(r'(?:src/)?(middleware|proxy)\.[cm]?[jt]s', sub): middleware.setdefault(pkg, rel)
            f = self.ix.files[rel]
            found = []
            if m_pages:
                route = m_pages.group(1)
                if route.endswith('.d') or re.search(r'(^|/)_middleware$', route): continue   # Next.js 12 middleware, not a route
                route = re.sub(r'/index$', '', route)
                found = self.next_pages_ops(f, '/' + route, ha)
                if re.search(r'(^|/)_[^/]*$', route):
                    for op in found:
                        op['diagnostics'].append({'code': 'NEXT_UNDERSCORE_FILE', 'message': 'File name starts with "_" (often a helper module); '
                                                  'the pages router still serves it as an API route, so it is listed.'})
            elif m_app:
                segs = [s for s in (m_app.group(1) or '').strip('/').split('/') if s]
                if any(s.startswith('_') for s in segs): continue        # private folder
                segs = [s for s in segs if not (s.startswith('(') and s.endswith(')')) and not s.startswith('@')]
                found = self.next_app_ops(f, '/' + '/'.join(segs), ha)
            for op in found: op['_next_pkg'] = pkg
            ops += found
        for pkg, rel in sorted(middleware.items()):
            try:
                self.next_middleware(self.ix.files[rel], [op for op in ops if op['_next_pkg'] == pkg], ha)
            except Exception as exc:
                self._next_diagnostics.append({'code': 'ANALYSIS_ERROR', 'file': rel, 'message': 'Next.js middleware analysis failed: ' + type(exc).__name__})
        for op in ops:
            base = base_paths.get(op.pop('_next_pkg'))
            if base: self.apply_base_path(op, base)
        return ops

    def next_config_src(self, pkg):
        """(rel, source without comments) of next.config.{js,mjs,cjs,ts}, or None."""
        cache = self.__dict__.setdefault('_next_config', {})
        if pkg in cache: return cache[pkg]
        cache[pkg] = None
        for name in ('next.config.js', 'next.config.mjs', 'next.config.cjs', 'next.config.ts'):
            rel = name if pkg == '.' else pkg + '/' + name
            path = self.root / rel
            if not path.is_file() or path.is_symlink(): continue
            data = read_bytes(path, rel, self.ix.diagnostics)
            if data is None: return None
            self.ix.manifest[rel] = hashlib.sha256(data).hexdigest()
            src = to_utf8(data, rel, self.ix.diagnostics, forced=self.config.get('source_encoding')).decode('utf-8', 'replace')
            src = re.sub(r'/\*.*?\*/', '', src, flags=re.S)
            src = re.sub(r'(?m)^\s*//.*$', '', src)
            cache[pkg] = (rel, src)
            break
        return cache[pkg]

    def next_page_extensions(self, pkg):
        """next.config `pageExtensions: ['page.tsx', 'api.ts']` -> regex alternation of route file extensions; None: Next.js default."""
        cfg = self.next_config_src(pkg)
        if cfg is None: return None
        rel, src = cfg
        m = re.search(r'\bpageExtensions\s*:\s*(\[[^\]]*\]|[^,}\n]+)', src)
        if m is None: return None
        line = src[:m.start()].count('\n') + 1
        items = re.findall(r"""(['"`])([^'"`$]*)\1""", m.group(1)) if m.group(1).startswith('[') else []
        rest = re.sub(r"""(['"`])([^'"`$]*)\1|[\s,\[\]]""", '', m.group(1)) if m.group(1).startswith('[') else m.group(1)
        if not items or rest:
            self._next_diagnostics.append({'code': 'NEXT_PAGE_EXTENSIONS_DYNAMIC', 'file': rel, 'line': line,
                                           'message': 'next.config pageExtensions is not a static list (' + m.group(1).strip()[:80] + '); '
                                                      'route files are matched with the Next.js default extensions.'})
            return None
        return '|'.join(re.escape(x.strip('.')) for _, x in sorted(items, key=lambda i: -len(i[1])))

    def next_base_path(self, pkg):
        """`basePath` of next.config.{js,mjs,cjs,ts}: every route of the app is served under it (an empty result: none)."""
        cfg = self.next_config_src(pkg)
        if cfg is not None:
            rel, src = cfg
            m = re.search(r'''\bbasePath\s*:\s*(['"`])([^'"`$]*)\1''', src)
            if m:
                value = m.group(2).strip()
                return {'value': value, 'file': rel, 'line': src[:m.start()].count('\n') + 1} if value not in ('', '/') else None
            m = re.search(r'''\bbasePath\s*:\s*([^,}\n]+)''', src) or re.search(r'''\bbasePath\s*[,}]''', src)
            if m is None: return None
            line = src[:m.start()].count('\n') + 1
            expr = m.group(1).strip() if m.groups() else 'basePath'
            d = re.search(r'''(?:\|\||\?\?)\s*(['"`])([^'"`$]*)\1''', expr)
            if d is None and re.fullmatch(r'[A-Za-z_$][\w$]*', expr):
                c = re.search(r'''\b(?:const|let|var)\s+''' + re.escape(expr) + r'''\s*=\s*(['"`])([^'"`$]*)\1''', src)
                if c: return {'value': c.group(2).strip(), 'file': rel, 'line': line} if c.group(2).strip() not in ('', '/') else None
            if d is not None:
                self._next_diagnostics.append({'code': 'NEXT_BASE_PATH_FROM_ENV_DEFAULT', 'file': rel, 'line': line,
                                               'message': 'next.config basePath depends on the environment (' + expr[:80] + '); the source default '
                                                          + d.group(2) + ' is used for every Next.js route.'})
                return {'value': d.group(2), 'file': rel, 'line': line} if d.group(2) not in ('', '/') else None
            self._next_diagnostics.append({'code': 'NEXT_BASE_PATH_DYNAMIC', 'file': rel, 'line': line,
                                           'message': 'next.config basePath is not a static string (' + expr[:80] + '); Next.js routes are listed '
                                                      'without it, so their real paths carry an unknown prefix.'})
            return None
        return None

    def apply_base_path(self, op, base):
        op['raw_path'] = base['value'].rstrip('/') + (op.get('raw_path') or op['path'])
        op['path'] = (base['value'].rstrip('/') + op['path']).rstrip('/') if op['path'] != '/' else base['value'].rstrip('/') or '/'
        op['next_base_path'] = {'value': base['value'], 'evidence': {'file': base['file'], 'line': base['line'], 'rule': 'next-config-basePath'}}

    def next_path(self, route):
        wildcard, optional = None, []
        def seg(s):
            nonlocal wildcard
            m = re.fullmatch(r'\[\[\.\.\.([^\[\]/]+)\]\]', s)
            if m: wildcard = {'parameter': m.group(1), 'syntax': '[[...' + m.group(1) + ']]'}; optional.append(m.group(1)); return '{' + m.group(1) + '}'
            m = re.fullmatch(r'\[\.\.\.([^\[\]/]+)\]', s)
            if m: wildcard = {'parameter': m.group(1), 'syntax': '[...' + m.group(1) + ']'}; return '{' + m.group(1) + '}'
            m = re.fullmatch(r'\[([^\[\]/.]+)\]', s)          # [id], [user-id]: any segment name Next.js accepts
            if m: return '{' + m.group(1) + '}'
            return s
        path = '/' + '/'.join(seg(s) for s in route.strip('/').split('/') if s)
        return path, wildcard, optional

    def next_op(self, f, method, path, raw, wildcard, optional, fnode, name, facts):
        service = self.service_of(f.rel)
        handler = re.sub(r'\.[cm]?[jt]sx?$', '', f.rel) + '.' + name
        op = {'id': hashlib.sha256(f'{service}|{method}|{path}|{handler}'.encode()).hexdigest()[:20], 'service': service, 'method': method,
              'path': path, 'raw_path': raw, 'source': f.evidence(fnode, 'nextjs-file-route'), 'handler': handler,
              'operation_name': name if name not in ('handler', 'default') + NEXT_METHODS else words_name(method.lower() if method != '*' else 'any', path),
              'framework': 'nextjs', 'tags': [path.strip('/').split('/')[1] if path.count('/') > 1 else 'api'], 'tag_origin': 'route-file',
              'parameters': [], 'request_bodies': {}, 'request_schema': None, 'responses': {}, 'diagnostics': [],
              'scope': 'source-declared-not-runtime-verified'}
        if wildcard: op['wildcard'] = wildcard
        if optional: op['optional_segments'] = optional
        names = re.findall(r'\{([^{}]+)\}', path)
        for n in names:
            op['parameters'].append({'name': n, 'in': 'path', 'required': True, 'schema': {'type': 'string'}, 'x-sade-evidence': [op['source']],
                                     'x-sade-binding': 'file-route-segment'})
        for (where, n), p in sorted(facts.params.items()):
            if where == 'path': continue
            if where == 'query' and n in names: continue      # Next.js merges dynamic segments into req.query: same value as the path parameter
            op['parameters'].append(p)
        body = None
        if facts.body_schemas: body = facts.body_schemas[0][0]
        elif facts.body_fields:
            body = {'type': 'object', 'properties': {k: (s or unknown('untyped-request-field')) for k, (s, r, e) in facts.body_fields.items()}}
        elif facts.body_whole: body = unknown('request-body-shape-not-declared', 'Handler reads the request body without a declared shape.')
        media = facts.__dict__.get('body_media') or 'application/json'
        if facts.files or facts.__dict__.get('multipart'):
            props = {k: dict(s, **{'x-sade-evidence': [ev]}) for k, (s, ev) in facts.files.items() if not k.startswith('[')}
            mp = {'type': 'object', 'properties': props} if props else \
                {'type': 'object', 'x-sade-unknown': 'form-field-names', 'description': 'Form field names are not read statically.'}
            op['request_bodies']['multipart/form-data'] = mp
            op['request_schema'] = mp
        elif body is not None:
            if media == 'text/plain' and body.get('x-sade-unknown'): body = {'type': 'string'}
            op['request_bodies'][media] = body
            op['request_schema'] = body
        for r in facts.responses:
            item = {'media_type': r['media_type'], 'schema': r['schema'], 'evidence': r['evidence'], 'origin': r['origin']}
            if r.get('reachability'): item['reachability'] = r['reachability']
            op['responses'].setdefault(r['status'], []).append(item)
        op['diagnostics'] += facts.diagnostics
        doc, origin = self.ix.doc_comment(f, fnode)
        parsed = parse_doc(doc) if doc else None
        op['documentation'] = {'summary': parsed['summary'], 'description': parsed.get('description'), 'x-sade-origin': 'jsdoc' if origin == 'jsdoc' else 'comment'} \
            if parsed else {'summary': name_words(op['operation_name']), 'description': None, 'x-sade-origin': 'name-derived'}
        op['access'] = {'authentication_declared': False, 'authorization_declared': False, 'rate_limited': False, 'requirements': [], 'wrappers': [],
                        'basis': 'Next.js route handlers: middleware.ts matchers are not evaluated.'}
        return op

    def pages_dispatch(self, v):
        """Method dispatch in a pages/api handler -> (methods, {method: own branch nodes}, all branch nodes, notes).

        `if (req.method === 'POST') {...} else if ... else {...}`, `switch (req.method) { case 'GET': ... }`, `const { method } = req`,
        and guards `if (req.method !== 'GET') return 405` / `if (!['GET','HEAD'].includes(req.method))`. Request and response facts
        are then read per method from its own branch plus the shared code outside the dispatch."""
        src = v.file.src
        body = v.node.child_by_field_name('body')
        params = param_patterns(v.node)
        req = text(params[0][1], src) if params and params[0][1] is not None and params[0][1].type == 'identifier' else 'req'
        mvars = {re.escape(req) + r'\s*\.\s*method'}
        stack = [body] if body is not None else []
        while stack:                  # const { method } = req / const { query: { id }, method: m } = req
            n = stack.pop()
            stack.extend(n.named_children)
            if n.type != 'variable_declarator': continue
            val, pat = n.child_by_field_name('value'), n.child_by_field_name('name')
            if val is None or pat is None or pat.type != 'object_pattern' or text(val, src).strip() != req: continue
            for name, path, _, _ in pattern_names(pat, src):
                if path == ('method',): mvars.add(re.escape(name))
        mv = '(?:' + '|'.join(sorted(mvars)) + r')!?'
        lit = r'''['"]([A-Za-z]+)['"]'''
        def cond_methods(ctext):
            pos = set(re.findall(mv + r'\s*===?\s*' + lit, ctext)) | set(re.findall(lit + r'\s*===?\s*' + mv + r'\b', ctext))
            neg = set(re.findall(mv + r'\s*!==?\s*' + lit, ctext)) | set(re.findall(lit + r'\s*!==?\s*' + mv + r'\b', ctext))
            for arr, bang in [(m.group(2), m.group(1)) for m in re.finditer(r'(!?)\s*\[([^\]]*)\]\s*\.\s*includes\(\s*' + mv + r'\s*\)', ctext)]:
                (neg if bang else pos).update(re.findall(lit, arr))
            pos = {x.upper() for x in pos if x.upper() in NEXT_METHODS}
            neg = {x.upper() for x in neg if x.upper() in NEXT_METHODS}
            return pos, neg
        methods, own, branches, notes, else_nodes = [], {}, [], [], []
        def add(ms, node):
            for m in ms:
                if m not in methods: methods.append(m)
                own.setdefault(m, []).append(node)
            branches.append(node)
        def if_chain(n):
            cond = n.child_by_field_name('condition')
            pos, neg = cond_methods(text(cond, src))
            cons = n.child_by_field_name('consequence')
            alt = n.child_by_field_name('alternative')
            if neg and not pos:
                for m in sorted(neg):
                    if m not in methods: methods.append(m)
                return
            if not pos: return False
            add(sorted(pos), cons)
            if alt is None:
                last = cons
                if last is not None and last.type == 'statement_block':
                    kids = [k for k in last.named_children if k.type != 'comment']
                    last = kids[-1] if kids else None
                return 'returns' if last is not None and last.type in ('return_statement', 'throw_statement') else None
            if alt is not None:
                inner = next((c for c in alt.named_children if c.type != 'comment'), None)
                if inner is not None and inner.type == 'if_statement' and if_chain(inner) is not False:
                    pass                        # else-if chain: its branches were recorded by the inner call
                else:
                    branches.append(alt)
                    else_nodes.append([alt])
        def walk(n, depth=0):
            returned, tail = False, []        # code after `if (method === 'POST') { ...; return }` serves the other methods
            for c in n.named_children:
                if c.type in ('arrow_function', 'function_expression', 'function_declaration', 'function', 'comment'): continue
                if c.type == 'if_statement':
                    r = if_chain(c)
                    if r == 'returns': returned = True
                    elif r is False:
                        if returned: tail.append(c)
                        else: walk(c, depth + 1)
                elif returned:
                    tail.append(c)
                elif c.type == 'switch_statement' and re.fullmatch(mv, text(c.child_by_field_name('value'), src).strip('() ')):
                    pending = []
                    for case in (c.child_by_field_name('body').named_children if c.child_by_field_name('body') is not None else []):
                        if case.type == 'switch_case':
                            val = case.child_by_field_name('value')
                            mm = re.fullmatch(lit, text(val, src)) if val is not None else None
                            if mm and mm.group(1).upper() in NEXT_METHODS: pending.append(mm.group(1).upper())
                            if any(x.type != 'comment' and x != val for x in case.named_children):
                                add(pending, case); pending = []
                        elif case.type == 'switch_default':
                            branches.append(case); else_nodes.append([case])
                elif c.type in ('statement_block', 'try_statement', 'expression_statement') and depth < 3:
                    walk(c, depth + 1)
            if tail and methods:
                branches.extend(tail); else_nodes.append(tail)
        if body is not None: walk(body)
        served_else = []
        for group in else_nodes:
            etext = ' '.join(text(e, src) for e in group)
            if re.search(r'\b405\b|METHOD_NOT_ALLOWED|MethodNotAllowed|[\'"]Allow[\'"]', etext): continue
            served_else += group
        if served_else:
            if 'GET' not in methods:
                methods.append('GET')
                own.setdefault('GET', []).extend(served_else)
                notes.append({'code': 'METHOD_FROM_ELSE_BRANCH', 'message': 'The else/default branch of the req.method check serves every method other than ' +
                              ', '.join(m for m in methods if m != 'GET') + '; it is listed as GET.'})
            else:
                notes.append({'code': 'ELSE_BRANCH_METHODS_NOT_LISTED', 'message': 'The else/default branch of the req.method check serves other methods, '
                              'which are not determinable from source and are not listed.'})
        return methods, own, branches, notes

    def next_pages_ops(self, f, route, ha):
        v = self.ev.export_value(f.rel, 'default')
        v = self.ev.deref(v)
        path, wildcard, optional = self.next_path(route)
        wrappers, wrapper = [], None
        allowed = self.wrapper_methods(f)
        if isinstance(v, CallV):
            for a in self.ev.args_of(v.node):
                av = self.ev.deref(self.ev.ev(a, Ctx(f, {})))
                if isinstance(av, FuncV):
                    wrappers.append(text(v.node.child_by_field_name('function') or v.node, v.file.src)[:60])
                    v = av
                    break
        if isinstance(v, FuncV):
            target = self.closure_target(v)
            if target is not None:            # export default withSession(handler): the closure calls handler, which dispatches
                wrapper, v = v, target
                wrappers.append((self.export_call_name(f, 'default') or wrapper.name or 'wrapper') + ' (wrapper closure)')
        if not isinstance(v, FuncV):
            if 'default' not in f.es_exports and f.cjs_whole is None and 'default' not in f.cjs_props:
                self._next_unresolved.append({'service': self.service_of(f.rel), 'file': f.rel, 'line': 1,
                                              'reason': 'Next.js API route file without a default-export handler'})
                return []
            routed = self.next_connect_ops(f, path, route, wildcard, optional, ha)
            if routed: return routed
            # export default NextAuth({...}) / a library handler: the route exists (file route), its methods and body do not
            # come from source. Listed as an any-method route, request and response unknown.
            op = self.next_opaque_op(f, '*', path, route, wildcard, optional, v, 'default')
            op['diagnostics'].append({'code': 'METHODLESS_FILE_ROUTE', 'message': 'Methods served by the library handler are not determinable from source.'})
            return [op]
        try:
            methods, own, branches, notes = self.pages_dispatch(v)
        except Exception as exc:          # dispatch reading is best effort: fall back to one methodless operation
            methods, own, branches, notes = [], {}, [], [{'code': 'ANALYSIS_ERROR', 'message': 'Method dispatch analysis failed: ' + type(exc).__name__}]
        if not methods and allowed:
            methods = list(dict.fromkeys(allowed))
            notes.append({'code': 'METHODS_FROM_WRAPPER_ARGUMENT', 'message': 'Methods are the list passed to the route wrapper ' +
                          (wrappers[0] if wrappers else '') + '; the handler itself does not check req.method.'})
        out = []
        for m in methods or ['*']:
            facts = HandlerFacts()
            skip = {b.id for b in branches} - {b.id for b in own.get(m, [])}
            wf = HandlerFacts()
            try:
                self.ev.begin_unit()
                ha.analyze(v, facts, skip=skip)
                if wrapper is not None: ha.analyze(wrapper, wf)
            except Exception as exc:
                facts.diagnostics.append({'code': 'ANALYSIS_ERROR', 'message': 'Handler analysis failed: ' + type(exc).__name__})
            if wrapper is not None: self.merge_wrapper_facts(facts, wrapper, wf)
            op = self.next_op(f, m, path, route, wildcard, optional, v.node if v.file is f else self.export_node(f, 'default'),
                              v.name or 'handler', facts)
            if wrappers: self.wrapper_access(op, wrappers, wrapper)
            self.handler_funcs[op['id']] = v          # code-worker: the handler, where flows and privacy start
            if wrapper is not None: self.wrapper_funcs[op['id']] = wrapper
            op['diagnostics'] += [dict(n) for n in notes if n['code'] != 'METHOD_FROM_ELSE_BRANCH' or m == 'GET']
            if len(methods) > 1 and not own.get(m):
                op['diagnostics'].append({'code': 'SHARED_HANDLER_BODY', 'message': 'One handler serves several methods; request/response facts are not split by method.'})
            if not methods: op['diagnostics'].append({'code': 'METHODLESS_FILE_ROUTE', 'message': 'Next.js API route without a req.method check accepts every method.'})
            out.append(op)
        return out

    def closure_target(self, fv):
        return ExpressBuilder.closure_target(self, fv)

    def next_app_ops(self, f, route, ha):
        path, wildcard, optional = self.next_path(route)
        out = []
        for m in NEXT_METHODS:
            if m not in f.es_exports: continue
            try:
                raw = self.ev.export_value(f.rel, m)
            except Exception:
                raw = None
            v = self.ev.deref(raw) if raw is not None else None
            facts = HandlerFacts()
            wrapper, fnode, wrappers = None, None, []
            if isinstance(v, CallV):
                # export const POST = auth(async (req) => ...) / withAuth(handler): the function argument is the handler
                inner = None
                for a in self.ev.args_of(v.node):
                    av = self.ev.deref(self.ev.ev(a, v.ctx))
                    if isinstance(av, FuncV): inner = av; break
                if inner is not None:
                    wrappers.append(text(v.node.child_by_field_name('function') or v.node, v.file.src)[:60])
                    factory = self.ev.deref(v.callee)
                    if isinstance(factory, FuncV) and factory.node is not None:
                        # the closure the wrapper factory returns runs around the handler: read it as the wrapper
                        made = [r for r in ha.return_exprs(factory.node) if r.type in ('arrow_function', 'function_expression')]
                        if made:
                            wrapper = FuncV(made[0], factory.file, factory.env or {}, None, factory.name)
                            wrappers[-1] += ' (wrapper closure)'
                    v = inner
            if isinstance(v, FuncV):
                target = self.closure_target(v) or self.export_call_handler(f, m, v)
                if target is not None:           # withAuth(fn) returns a closure that calls fn: fn is the handler
                    wrapper, v = v, target
                    wrappers.append((self.export_call_name(f, m) or wrapper.name or 'wrapper') + ' (wrapper closure)')
            if not isinstance(v, FuncV):
                out.append(self.next_opaque_op(f, m, path, route, wildcard, optional, raw))
                continue
            self.ev.begin_unit()
            try:
                self.app_route_facts(v, ha.frame_for(v), facts, ha)
                if wrapper is not None:
                    wf = HandlerFacts()
                    self.app_route_facts(wrapper, ha.frame_for(wrapper), wf, ha)
                    self.merge_wrapper_facts(facts, wrapper, wf)
                    self.wrapper_serialized_return(wrapper, v, facts, ha)
                self.wrapper_body_schema(f, m, facts, ha)
                self.helper_request_reads(v, facts, ha)
            except Exception as exc:
                facts.diagnostics.append({'code': 'ANALYSIS_ERROR', 'message': 'Handler analysis failed: ' + type(exc).__name__})
            op = self.next_op(f, m, path, route, wildcard, optional, v.node if v.file is f else self.export_node(f, m), m, facts)
            if wrappers: self.wrapper_access(op, wrappers, wrapper)
            self.handler_funcs[op['id']] = v          # code-worker: the handler, where flows and privacy start
            if wrapper is not None: self.wrapper_funcs[op['id']] = wrapper
            out.append(op)
        return out

    def merge_wrapper_facts(self, facts, wrapper, wf):
        """Facts of a wrapper closure (withAuth / withSession) that come from its own body: request reads (headers, cookies) and
        early non-2xx answers (401). What it reaches by calling the wrapped handler is the handler's and is not repeated."""
        lo, hi = wrapper.node.start_point[0] + 1, wrapper.node.end_point[0] + 1

        def own(evs):
            return bool(evs) and all(e.get('file') == wrapper.file.rel and lo <= (e.get('line') or 0) <= hi for e in evs)
        name = wrapper.name or 'wrapper'
        for r in wf.responses:
            if r['status'].startswith('2') or r['status'] == 'default' or not own(r['evidence']): continue
            facts.responses.append(dict(r, origin='wrapper ' + name + ': ' + r['origin'], reachability='possible'))
        for key, p in wf.params.items():
            if key[0] == 'path' or key in facts.params or not own(p.get('x-sade-evidence')): continue
            facts.params[key] = dict(p, **{'x-sade-binding': p['x-sade-binding'] + ' (wrapper ' + name + ')'})

    def wrapper_access(self, op, wrappers, wrapper):
        """Access of a wrapped Next.js handler: the wrapper is authentication when its name says so or its body reads credentials;
        a credential read in its body (Authorization header, a named cookie) becomes the operation's security requirement."""
        op['handler_wrappers'] = wrappers
        for w in wrappers:
            d = {'name': w, 'kind': 'authentication' if re.search(r'auth|session|protect|guard', w, re.I) else 'other', 'values': [], 'scope': 'route'}
            if wrapper is not None and w.endswith('(wrapper closure)'):
                self.apply_credential(op, wrapper, d, wrapper.file.evidence(wrapper.node, 'next-handler-wrapper'))
            op['access']['wrappers'].append(d)
        if any(d['kind'] == 'authentication' for d in op['access']['wrappers']): op['access']['authentication_declared'] = True

    def apply_credential(self, op, fv, d, ev):
        """Security scheme of the credential `fv` reads -> registered for the service and required by `op` (the credential is then
        described by the scheme, not repeated as a parameter)."""
        scheme = self.next_scheme(fv, d)
        if not scheme: return None
        d['kind'] = 'authentication'
        name = self._express.register_scheme(op['service'], dict(d, scheme=scheme, evidence=ev))
        if not name: return None
        d['scheme'] = name
        op['security_requirements'] = sorted(set(op.get('security_requirements') or []) | {name})
        op['access']['authentication_declared'] = True
        op['parameters'] = [p for p in op['parameters'] if not (p['in'] == 'header' and p['name'] == 'authorization') and
                            not (scheme == 'cookieAuth' and p['in'] == 'cookie' and p['name'] == d.get('cookie_name'))]
        return name

    def next_scheme(self, fv, d):
        """Credential a Next.js wrapper / middleware reads: Authorization header -> bearerAuth, a named cookie -> cookieAuth."""
        body = fv.node.child_by_field_name('body')
        btext = text(body, fv.file.src) if body is not None else ''
        if re.search(r'''headers(\(\))?\s*\.\s*get\(\s*['"`]authorization['"`]|headers\s*(\.\s*authorization|\[\s*['"`]authorization['"`]\s*\])''', btext, re.I) or \
                re.search(r'Bearer\s|jwt\.verify|jwtVerify', btext):
            return 'bearerAuth'
        m = re.search(r'''cookies(?:\(\))?\s*(?:\.\s*get\(\s*['"`]([\w.-]+)['"`]|\??\.\s*([A-Za-z_$][\w$]*)\b(?!\s*\())''', btext)
        if m:
            d['cookie_name'] = m.group(1) or m.group(2)
            return 'cookieAuth'
        return None

    def next_middleware(self, f, ops, ha):
        """middleware.ts (proxy.ts): requests matching `config.matcher` pass through it first. When it can answer an error status
        (401 / 403 ...) the matched routes get that possible response, the request values it reads and the credential's security
        scheme. Matchers that are not static path patterns are reported, not guessed."""
        fn = None
        for name in ('middleware', 'proxy', 'default'):
            if name in f.es_exports or name in f.cjs_props:
                fn = self.ev.deref(self.ev.export_value(f.rel, name))
                break
        if fn is None: return
        matchers, dynamic = None, None
        cfg = self.ev.deref(self.ev.export_value(f.rel, 'config')) if 'config' in f.es_exports else None
        if isinstance(cfg, ObjV) and 'matcher' in cfg.props:
            mv = self.ev.deref(self.ev.obj_get(cfg, 'matcher'))
            matchers = []
            for x in (mv.items if isinstance(mv, ArrV) else [mv]):
                x = self.ev.deref(x)
                if isinstance(x, ObjV) and 'source' in x.props:
                    if set(x.props) - {'source'}: dynamic = 'matcher with has / missing conditions'
                    x = self.ev.deref(self.ev.obj_get(x, 'source'))
                rx = next_matcher_regex(x.value) if isinstance(x, Const) and isinstance(x.value, str) else None
                if rx is None: dynamic = dynamic or 'matcher ' + (str(x.value)[:80] if isinstance(x, Const) else 'not a static value')
                else: matchers.append(rx)
            if isinstance(mv, ArrV) and not mv.complete: dynamic = dynamic or 'matcher list not static'
        elif cfg is not None and not (isinstance(cfg, ObjV) and cfg.complete and not cfg.spreads):
            dynamic = 'config not static'
        if dynamic:
            for op in ops: self.next_middleware_funcs[op['id']] = (f, None)   # may guard any route: its effect is unknown
            self._next_diagnostics.append({'code': 'NEXT_MIDDLEWARE_MATCHER_DYNAMIC', 'file': f.rel, 'line': 1,
                                           'message': 'Next.js middleware matcher is not a static path pattern (' + dynamic + '); the routes it '
                                                      'guards are not determined, so its responses and credentials are not applied.'})
            return
        hit = [op for op in ops if matchers is None or any(rx.match(re.sub(r'\{[^{}]+\}', 'x', op['path'])) for rx in matchers)]
        for op in hit: self.next_middleware_funcs[op['id']] = (f, fn)    # code-worker: auth evidence and flows
        if not hit: return
        if not isinstance(fn, FuncV):
            for op in hit:
                op['diagnostics'].append({'code': 'NEXT_MIDDLEWARE_NOT_EVALUATED', 'message': 'Next.js middleware ' + f.rel + ' matches this route, '
                                          'but its handler is not readable from source; its access checks are not reflected.'})
            return
        wf = HandlerFacts()
        self.ev.begin_unit()
        self.app_route_facts(fn, ha.frame_for(fn), wf, ha)
        errors = [r for r in wf.responses if re.fullmatch(r'[45]\d\d', r['status'])]
        if not errors: return        # a middleware that never rejects (i18n, headers) does not change the routes' contract
        label = 'middleware ' + f.rel
        guards = any(r['status'] in ('401', '403') for r in errors)
        for op in hit:
            for r in errors:
                op['responses'].setdefault(r['status'], []).append({'media_type': r['media_type'], 'schema': copy.deepcopy(r['schema']),
                                                                    'evidence': list(r['evidence']), 'origin': label + ': ' + r['origin'],
                                                                    'reachability': 'possible'})
            have = {(p['in'], p['name']) for p in op['parameters']}
            for key, p in sorted(wf.params.items()):
                if key[0] == 'path' or key in have: continue
                op['parameters'].append(dict(p, **{'x-sade-binding': p['x-sade-binding'] + ' (' + label + ')'}))
            d = {'name': label, 'kind': 'other', 'values': [], 'scope': 'middleware', 'evidence': fn.file.evidence(fn.node, 'next-middleware')}
            if guards: self.apply_credential(op, fn, d, d['evidence'])
            op['access']['wrappers'].append(d)
            op['access']['basis'] = 'Next.js route handler wrappers and middleware.ts matchers read from source; not runtime enforcement proof.'

    def export_call_name(self, f, name):
        """`export const GET = withAuth(...)` -> 'withAuth'"""
        node = self.export_node(f, name)
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type == 'variable_declarator' and text(n.child_by_field_name('name'), f.src) == name:
                val = n.child_by_field_name('value')
                if val is not None and val.type == 'call_expression': return text(val.child_by_field_name('function'), f.src)[:60]
                return None
            stack.extend(n.named_children)
        return None

    def helper_request_reads(self, handler, facts, ha, depth=0, requests=None, seen=None):
        """Headers and cookies the project helpers a route calls read (getCurrentUser() -> cookies().get(name),
        checkOrigin(req) -> req.headers.get('origin')), up to three calls deep. next/headers' headers() / cookies() are
        the current request's anywhere; a helper's own parameter is the request when the caller passed it the request."""
        seen = set() if seen is None else seen
        key = (handler.file.rel, handler.node.id)
        if depth > 3 or key in seen: return
        seen.add(key)
        src, f = handler.file.src, handler.file
        params = [text(p, src) if p is not None and p.type == 'identifier' else None for _, p, *_ in param_patterns(handler.node)]
        requests = set(requests if requests is not None else [p for p in params[:1] if p])
        body = handler.node.child_by_field_name('body')
        stack = [body] if body is not None else []
        ctx = Ctx(f, handler.env or {}, handler.this)
        while stack:
            n = stack.pop()
            stack.extend(n.named_children)
            if n.type != 'call_expression': continue
            fn = n.child_by_field_name('function')
            args = self.ev.args_of(n)
            if depth and fn is not None and fn.type == 'member_expression' and text(fn.child_by_field_name('property'), src) == 'get' and args:
                obj = re.sub(r'\s+', '', text(fn.child_by_field_name('object'), src))
                where = None
                if re.fullmatch(r'\(?(?:await)?(headers|cookies)\(\)\)?', obj): where = re.search(r'headers|cookies', obj).group(0)
                elif any(obj in (r + '.headers', r + '.cookies') for r in requests): where = obj.rsplit('.', 1)[1]
                if where:
                    value = self.ev.deref(self.ev.ev(args[0], ctx))
                    name = value.value if isinstance(value, Const) and isinstance(value.value, str) else string_value(args[0], src)
                    if name:
                        loc = 'header' if where == 'headers' else 'cookie'
                        if (loc, name.lower() if loc == 'header' else name) not in facts.params:
                            ha.add_param(facts, loc, name.lower() if loc == 'header' else name, {'type': 'string'},
                                         f.evidence(n, 'helper-' + where + '.get'), 'helper ' + where + '.get')
                continue
            try:
                target = self.ev.deref(self.ev.ev(fn, ctx)) if fn is not None else None
            except Exception:
                target = None
            if isinstance(target, FuncV) and target.node is not None and 'node_modules' not in target.file.rel:
                inner = [text(p, target.file.src) if p is not None and p.type == 'identifier' else None for _, p, *_ in param_patterns(target.node)]
                passed = {inner[i] for i, a in enumerate(args) if i < len(inner) and inner[i] and text(a, src) in requests}
                self.helper_request_reads(target, facts, ha, depth + 1, passed, seen)

    def wrapper_serialized_return(self, wrapper, handler, facts, ha):
        """A wrapper that answers `NextResponse.json(await handler(req, ...args))` (apiHandler boilerplates): the
        handler's return value is the response body, as for a Nest or Fastify handler."""
        if any(r['status'].startswith('2') for r in facts.responses): return
        factory = wrapper.node.parent
        while factory is not None and factory.type not in ('function_declaration', 'function_expression', 'arrow_function', 'method_definition'):
            factory = factory.parent
        params = param_patterns(factory) if factory is not None else []
        given = text(params[0][1], wrapper.file.src) if params and params[0][1] is not None and params[0][1].type == 'identifier' else None
        if not given: return
        src = wrapper.file.src
        body = text(wrapper.node, src)
        names = {given} | set(re.findall(r'(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*await\s+' + re.escape(given) + r'\s*\(', body))
        m = re.search(r'\b(?:NextResponse|Response)\s*\.\s*json\(\s*(?:await\s+)?(' + '|'.join(map(re.escape, sorted(names))) + r')\b', body)
        if m is None: return
        frame = ha.frame_for(handler)
        returned = [ha.infer(r, frame) for r in ha.return_exprs(handler.node)]
        schema = ha.union([s for s in returned if s])
        if not schema: return
        line = wrapper.node.start_point[0] + 1 + body.count('\n', 0, m.start())
        ha.add_response(facts, 200, 'application/json', schema, {'file': wrapper.file.rel, 'line': line, 'rule': 'next-wrapper-serializes-return'},
                        'wrapper serializes the handler return value', {})

    def wrapper_body_schema(self, f, name, facts, ha):
        """`export const POST = apiHandler(fn, { schema: joi.object({...}) })`: a validation schema handed to the wrapper
        as an option is the body the route accepts (a name heuristic on the option: schema / bodySchema / validate)."""
        if facts.body_schemas or not facts.body_whole: return
        call = self.export_call(f, name)
        for a in self.ev.args_of(call) if call is not None else ():
            if a.type != 'object': continue
            for pair in a.named_children:
                key = pair.child_by_field_name('key') if pair.type == 'pair' else None
                if key is None or text(key, f.src) not in ('schema', 'bodySchema', 'validate', 'validation'): continue
                sv = self.ev.ev(pair.child_by_field_name('value'), Ctx(f, {}))
                if isinstance(sv, CallV) and self.schemas.library_of(sv) in ('zod', 'joi', 'yup'):
                    s = self.schemas.strip_required_markers(self.schemas.chain_schema(sv.node, sv.ctx))
                    ha.body_schema(s, facts, f.evidence(pair, 'wrapper-schema-option'), 'wrapper-schema-option')
                    return

    def export_call_handler(self, f, name, closure):
        """`export const POST = withAuth(async (req) => …)` whose wrapper closure is not followed to the function it calls
        (several call sites, spread arguments): the function written in the export is the handler."""
        call = self.export_call(f, name)
        for a in self.ev.args_of(call) if call is not None else ():
            av = self.ev.deref(self.ev.ev(a, Ctx(f, {})))
            if isinstance(av, FuncV) and av.node is not None and av.node is not closure.node: return av
        return None

    def export_call(self, f, name):
        """The call an export is made of: `export const POST = apiHandler(...)`, or `const login = apiHandler(...);
        export const POST = login` in the same file; None for anything else."""
        stack = [self.export_node(f, name)]
        while stack:
            n = stack.pop()
            if n.type == 'variable_declarator' and text(n.child_by_field_name('name'), f.src) == name:
                val = n.child_by_field_name('value')
                if val is not None and val.type == 'identifier':
                    b = self.ix.lookup(f, val, text(val, f.src))
                    val = b.node.child_by_field_name('value') if b is not None and b.kind == 'var' and b.file is f else None
                while val is not None and val.type in ('as_expression', 'satisfies_expression', 'parenthesized_expression') and val.named_children:
                    val = val.named_children[0]
                return val if val is not None and val.type == 'call_expression' else None
            stack.extend(n.named_children)
        return None

    def wrapper_methods(self, f):
        """`export default withMethods(['PUT', 'PATCH'], handler)`: the method list a pages/api route wrapper is given."""
        node = self.export_node(f, 'default')
        stack = [node] if node is not f.root else []
        while stack:
            n = stack.pop()
            if n.type == 'call_expression':
                for a in self.ev.args_of(n):
                    items = [c for c in a.named_children if c.type != 'comment'] if a.type == 'array' else []
                    values = [string_value(c, f.src) for c in items]
                    if items and all(x and x.upper() in NEXT_METHODS for x in values):
                        return [x.upper() for x in values]
                continue
            stack.extend(n.named_children)
        return []

    def export_node(self, f, name):
        """Statement in the route file that exports `name` (evidence for re-exported / wrapped handlers)."""
        for stmt in f.root.named_children:
            if stmt.type == 'export_statement' and re.search(r'\b' + re.escape(name) + r'\b', text(stmt, f.src)): return stmt
        if name == 'default':
            for stmt in f.root.named_children:
                if stmt.type == 'export_statement' and any(c.type == 'default' for c in stmt.children): return stmt
                if stmt.type == 'expression_statement' and re.match(r'\s*(module\.)?exports(\.default)?\s*=', text(stmt, f.src)): return stmt
        return f.root

    def next_connect_ops(self, f, path, route, wildcard, optional, ha):
        """pages/api with next-connect: `const router = createRouter(); router.get(h); router.post(h); export default router.handler()`."""
        if not any((b.spec or '') == 'next-connect' for b in f.imports.values()) and b"require('next-connect')" not in f.src and \
                b'require("next-connect")' not in f.src:
            return []
        out = []
        for stmt in f.root.named_children:
            call = stmt.named_children[0] if stmt.type == 'expression_statement' and stmt.named_children else None
            while call is not None and call.type == 'call_expression':
                fn = call.child_by_field_name('function')
                if fn is None or fn.type != 'member_expression': break
                verb = text(fn.child_by_field_name('property'), f.src)
                if verb.upper() in NEXT_METHODS or verb == 'all':
                    args = self.ev.args_of(call)
                    hv = self.ev.deref(self.ev.ev(args[-1], Ctx(f, {}))) if args else None
                    facts = HandlerFacts()
                    if isinstance(hv, FuncV):
                        try:
                            self.ev.begin_unit()
                            ha.analyze(hv, facts)
                        except Exception as exc:
                            facts.diagnostics.append({'code': 'ANALYSIS_ERROR', 'message': 'Handler analysis failed: ' + type(exc).__name__})
                    m = '*' if verb == 'all' else verb.upper()
                    op = self.next_op(f, m, path, route, wildcard, optional, call, (hv.name if isinstance(hv, FuncV) and hv.name else 'handler'), facts)
                    op['source'] = f.evidence(call, 'next-connect-route')
                    if not isinstance(hv, FuncV):
                        op['diagnostics'].append({'code': 'HANDLER_UNRESOLVED', 'message': 'next-connect handler is not resolvable from source.'})
                    out.append(op)
                call = fn.child_by_field_name('object')
        return out

    def next_opaque_op(self, f, m, path, route, wildcard, optional, raw, export=None):
        """The file exports `m`, so Next.js serves that method, but the handler is created by a library or value not
        readable from source (NextAuth(...), `export const { GET, POST } = handlers`): listed, request and response unknown."""
        node = self.export_node(f, export or m)
        op = self.next_op(f, m, path, route, wildcard, optional, node, export or m, HandlerFacts())
        what = '`' + re.sub(r'\s+', ' ', text(node, f.src))[:80] + '`'
        lib = raw.callee if isinstance(raw, CallV) else raw
        if isinstance(lib, ExtV) and lib.module != 'global': what += ' (library ' + lib.module + ')'
        op['diagnostics'].append({'code': 'NEXT_HANDLER_OPAQUE', 'message': 'Route file exports ' + (export or m) + ', but the handler comes from ' + what +
                                  ', which is not readable from source; request and response are unknown.'})
        op['handler_resolved'] = False
        return op

    def app_route_facts(self, v, frame, facts, ha):
        f = v.file
        src = f.src
        body = v.node.child_by_field_name('body')
        if body is None: return
        req = next(iter(frame.req), None)
        if req is None:        # `async (...args) => { const [req, { params }] = args; … }`
            rest = re.match(r'\(\s*\.\.\.\s*([A-Za-z_$][\w$]*)', text(v.node.child_by_field_name('parameters') or v.node, src))
            first = rest and re.search(r'(?:const|let|var)\s*\[\s*([A-Za-z_$][\w$]*)[^\]]*\]\s*=\s*' + re.escape(rest.group(1)) + r'\b',
                                       text(body, src))
            req = first.group(1) if first else None
        body_vars, form_vars = set(), set()
        aliases = {}            # `const h = await headers()` / `const sp = req.nextUrl.searchParams` -> 'headers' | 'cookies' | 'searchParams'

        def reader_of(n):
            """'headers' | 'cookies' | 'searchParams' when `n` is that request reader (next/headers or the request's own)."""
            t = re.sub(r'\s+', '', text(unwrap(n), src)) if unwrap(n) is not None else ''
            for kind in ('headers', 'cookies', 'searchParams'):
                if t in (kind + '()', kind) or (t.endswith('.' + kind) and req is not None and t.startswith(req + '.')):
                    return kind
            return aliases.get(t)

        def unwrap(n):
            while n is not None and n.type in ('await_expression', 'parenthesized_expression', 'as_expression', 'non_null_expression', 'satisfies_expression'):
                n = n.named_children[0] if n.named_children else None
            return n

        def req_call(n):
            """`req.json()` / `req.formData()` / `req.text()` -> 'json' | 'formData' | 'text' | None"""
            n = unwrap(n)
            if n is None or n.type != 'call_expression' or req is None: return None
            fn = n.child_by_field_name('function')
            if fn is not None and fn.type == 'member_expression' and text(fn.child_by_field_name('property'), src) == 'catch':
                n = unwrap(fn.child_by_field_name('object'))        # await req.json().catch(() => ({}))
                if n is None or n.type != 'call_expression': return None
            ft = text(unwrap(n.child_by_field_name('function')), src).replace(' ', '')   # `await req.json<T>()` parses as (await req.json)<T>()
            for kind in ('json', 'formData', 'text', 'arrayBuffer', 'blob'):
                if ft == req + '.' + kind: return kind
            return None

        stack = [body]
        while stack:
            n = stack.pop()
            stack.extend(reversed(n.named_children))         # source order: declarations before their uses
            if n.type == 'variable_declarator':
                kind = req_call(n.child_by_field_name('value'))
                pattern = n.child_by_field_name('name')
                if kind == 'json' and pattern is not None:
                    if pattern.type == 'identifier': body_vars.add(text(pattern, src))
                    else:
                        ev = f.evidence(n, 'request-json-destructuring')
                        for name, path, default, _ in pattern_names(pattern, src):
                            if len(path) == 1 and path[0] != '...': ha.body_field(facts, name, {}, False, ev)
                    ta = n.child_by_field_name('type')
                    cast = n.child_by_field_name('value')
                    while cast is not None and cast.type in ('await_expression', 'parenthesized_expression') and cast.named_children:
                        cast = cast.named_children[0]
                    if ta is None and cast is not None and cast.type in ('as_expression', 'satisfies_expression') and len(cast.named_children) > 1:
                        ta = cast.named_children[-1]          # `(await req.json()) as CreateNote`
                    call = unwrap(n.child_by_field_name('value'))
                    targs = call.child_by_field_name('type_arguments') if ta is None and call is not None and call.type == 'call_expression' else None
                    if targs is not None and targs.named_children:
                        ta = targs.named_children[0]          # `await req.json<CreateNote>()`
                    if ta is not None and text(ta, src).lstrip(':').strip() not in ('any', 'unknown'):
                        ha.body_schema(self.schemas.ts(ta, f), facts, f.evidence(n, 'ts-annotated-variable'), 'ts-annotated-variable')
                elif kind is None and pattern is not None and pattern.type == 'object_pattern' and \
                        text(unwrap(n.child_by_field_name('value')) or n, src) in body_vars:
                    ev = f.evidence(n, 'request-json-destructuring')         # const body = await req.json(); const { a } = body
                    for name, path, default, _ in pattern_names(pattern, src):
                        if len(path) == 1 and path[0] != '...': ha.body_field(facts, name, {}, False, ev)
                elif kind is None and pattern is not None and pattern.type == 'identifier' and reader_of(n.child_by_field_name('value')):
                    aliases[text(pattern, src)] = reader_of(n.child_by_field_name('value'))
                elif kind == 'formData' and pattern is not None and pattern.type == 'identifier':
                    form_vars.add(text(pattern, src))
                    facts.__dict__['multipart'] = True
            if n.type == 'member_expression' and text(n.child_by_field_name('object'), src) in body_vars and \
                    n.child_by_field_name('property') is not None and n.child_by_field_name('property').type == 'property_identifier' and \
                    not (n.parent is not None and n.parent.type == 'call_expression' and n.parent.child_by_field_name('function') == n):
                ha.body_field(facts, text(n.child_by_field_name('property'), src), {}, False, f.evidence(n, 'request-json-member'))
            if n.type == 'call_expression':
                fn = n.child_by_field_name('function')
                ft = text(fn, src)
                if fn is not None and fn.type == 'member_expression' and text(fn.child_by_field_name('property'), src) in ('get', 'getAll'):
                    kind_of = reader_of(fn.child_by_field_name('object'))      # (await headers()).get / cookieStore.get / sp.get
                    if kind_of: ft = kind_of + ('()' if kind_of != 'searchParams' else '') + '.' + text(fn.child_by_field_name('property'), src)
                args = self.ev.args_of(n)
                kind = req_call(n)
                if re.search(r'searchParams\.(get|getAll)$', ft) and args:
                    q = string_value(args[0], src)
                    if q: ha.add_param(facts, 'query', q, {'type': 'string'} if ft.endswith('get') else {'type': 'array', 'items': {'type': 'string'}},
                                       f.evidence(n, 'searchParams.get'), 'searchParams')
                elif re.search(r'headers(\(\))?\.get$', ft) and args:
                    h = string_value(args[0], src)
                    if h: ha.add_param(facts, 'header', h.lower(), {'type': 'string'}, f.evidence(n, 'headers.get'), 'headers.get')
                elif re.search(r'cookies(\(\))?\.get$', ft) and args:
                    c = string_value(args[0], src)
                    if c: ha.add_param(facts, 'cookie', c, {'type': 'string'}, f.evidence(n, 'cookies.get'), 'cookies.get')
                elif kind is not None:
                    facts.body_whole.append(f.evidence(n, 'request-body'))
                    if kind == 'formData': facts.__dict__['multipart'] = True
                    elif kind == 'text': facts.__dict__['body_media'] = 'text/plain'
                    elif kind in ('arrayBuffer', 'blob'): facts.__dict__['body_media'] = 'application/octet-stream'
                elif fn is not None and fn.type == 'member_expression' and text(fn.child_by_field_name('object'), src) in form_vars and \
                        text(fn.child_by_field_name('property'), src) in ('get', 'getAll') and args:
                    k = string_value(args[0], src)
                    if k:
                        p = n.parent
                        while p is not None and p.type in ('parenthesized_expression', 'non_null_expression'): p = p.parent
                        cast = text(p.named_children[-1], src) if p is not None and p.type == 'as_expression' else ''
                        s = {'type': 'string', 'format': 'binary'} if re.search(r'\b(File|Blob)\b', cast) else {'type': 'string'}
                        if text(fn.child_by_field_name('property'), src) == 'getAll': s = {'type': 'array', 'items': s}
                        facts.files.setdefault(k, (s, f.evidence(n, 'formData.get')))
                elif re.search(r'(NextResponse|Response)\.json$', ft) and args:
                    status = 200
                    if len(args) > 1:
                        o = self.ev.deref(self.ev.ev(args[1], frame.ctx))
                        if isinstance(o, ObjV) and 'status' in o.props:
                            st = ha.status_value(o.props['status'], frame) if hasattr(o.props['status'], 'type') else None
                            status = st or 'default'
                    ha.add_response(facts, status, 'application/json', ha.infer(args[0], frame), f.evidence(n, 'next-response-json'), ft, {})
                elif re.search(r'\.(parse|safeParse|parseAsync|safeParseAsync|validate|validateAsync)$', ft) and args and \
                        (re.search(r'\.json\(\)', text(args[0], src)) or text(unwrap(args[0]), src) in body_vars):
                    obj = fn.child_by_field_name('object')
                    val = self.ev.ev(obj, frame.ctx)
                    if isinstance(val, CallV) and self.schemas.library_of(val) in ('zod', 'joi', 'yup'):
                        s = self.schemas.strip_required_markers(self.schemas.chain_schema(val.node, val.ctx))
                        ha.body_schema(s, facts, f.evidence(n, 'validation'), 'validation')
            elif n.type == 'new_expression':
                ct = text(n.child_by_field_name('constructor'), src)
                if ct in ('Response', 'NextResponse'):
                    args = self.ev.args_of(n)
                    status = 200
                    hdr_media = None
                    if len(args) > 1:
                        o = self.ev.deref(self.ev.ev(args[1], frame.ctx))
                        if isinstance(o, ObjV) and 'status' in o.props and hasattr(o.props['status'], 'type'):
                            status = ha.status_value(o.props['status'], frame) or 'default'
                        m = re.search(r'''['"]content-type['"]\s*:\s*['"]([^'"]+)['"]''', text(args[1], src), re.I)
                        if m: hdr_media = m.group(1)
                    media = 'text/plain' if args and args[0].type in ('string', 'template_string') else ('application/octet-stream' if args and text(args[0], src) != 'null' else None)
                    if media and hdr_media: media = hdr_media
                    ha.add_response(facts, status, media, {'type': 'string'} if media else None, f.evidence(n, 'next-response'), 'new ' + ct, {})
            elif n.type == 'throw_statement' and n.named_children:
                ha.error_response(n.named_children[0], frame, facts, 'throw')

    # ---------- blind spots ----------
    def package_deps(self, d):
        pkg = self.ix.packages.get(d)
        deps = set()
        for key in ('dependencies', 'devDependencies', 'peerDependencies'):
            if isinstance(pkg, dict) and isinstance(pkg.get(key), dict): deps |= set(pkg[key])
        return deps

    def creates_fastify(self, f):
        """The file builds a standalone Fastify server (`Fastify()` / `fastify()` from 'fastify'), not only the NestJS adapter's types."""
        for local, b in f.imports.items():
            if b.spec == 'fastify' and b.imported in ('default', '*', 'cjs', 'fastify') and \
                    re.search(rb'(?<![\w$.])' + re.escape(local.encode()) + rb'\s*\(', f.src):
                return True
        return bool(re.search(rb"""require\(\s*['"]fastify['"]\s*\)\s*\(""", f.src))

    def blind_spots(self, operations):
        out = []
        frameworks = {}
        nest_fastify = {d for d, pkg in self.ix.packages.items() if '@nestjs/platform-fastify' in self.package_deps(d)}
        for rel in sorted(self.ix.files):
            f = self.ix.files[rel]
            mods = {b.spec for b in f.imports.values() if b.spec} | \
                set(re.findall(r"""(?:require|import)\(\s*['"]([^'"]+)['"]\s*\)""", f.src.decode('utf-8', 'replace')))
            if any(m == '@nestjs/platform-fastify' for m in mods): nest_fastify.add(self.ix.package_of(rel))
            for mod in sorted(mods):
                name = framework_of(mod)
                if name is None: continue
                if name == 'routing-controllers' and self.ix.package_of(rel) in self.ev.routing_controller_factories: continue
                if name == 'Fastify' and self.ix.package_of(rel) in nest_fastify and not self.creates_fastify(f): continue
                if rel not in frameworks.setdefault(name, []): frameworks[name].append(rel)
            s = f.src
            if re.search(rb'@WebSocketGateway|socket\.io|from [\'"]ws[\'"]|require\([\'"]ws[\'"]\)|new WebSocketServer', s):
                out.append({'code': 'WEBSOCKET_ENDPOINT', 'file': rel, 'message': 'WebSocket / Socket.IO handlers are declared here; they are not HTTP operations.'})
            if re.search(rb'@Resolver\(|GraphQLModule|ApolloServer|apollo-server|graphqlHTTP|createYoga|typeDefs', s):
                out.append({'code': 'GRAPHQL_ENDPOINT', 'file': rel, 'message': 'GraphQL schema / server: one HTTP endpoint carries these operations (not listed as REST operations).'})
            if re.search(rb'@MessagePattern|@EventPattern|createMicroservice|connectMicroservice', s):
                out.append({'code': 'MESSAGE_HANDLERS', 'file': rel, 'message': 'NestJS microservice message/event handlers (transport, not HTTP).'})
            if re.search(rb'SwaggerModule\.setup\(', s):
                m = re.search(rb'SwaggerModule\.setup\(\s*[\'"`]([^\'"`]+)', s)
                out.append({'code': 'DOCUMENTATION_ENDPOINTS', 'file': rel, 'message': '@nestjs/swagger serves generated docs at /' + (m.group(1).decode() if m else '?') + ' at runtime.'})
            if re.search(rb'(exports\.handler\s*=|export\s+(const|async\s+function|function)\s+handler\b)', s) and re.search(rb'\b(event|APIGatewayProxy|context)\b', s):
                out.append({'code': 'SERVERLESS_HANDLER', 'file': rel, 'message': 'Serverless function handler; HTTP routes come from deployment configuration (serverless.yml / template).'})
            if re.search(rb'readdirSync|readdir\(|glob\.sync|globSync', s) and re.search(rb'require\(|import\(', s) and re.search(rb'\.use\(|router|routes', s, re.I):
                listed = [x for x in self.ev.listings if x['file'] == rel]
                if listed and not any(x['file'] == rel for x in self.ev.dynamic_requires) and \
                        len(re.findall(rb'readdirSync|readdir\(|glob\.sync|globSync', s)) == len({x['line'] for x in listed}):
                    out.append({'code': 'ROUTE_AUTOLOAD_RESOLVED', 'file': rel, 'line': listed[0]['line'],
                                'message': 'Route modules are loaded from folder ' + ', '.join(sorted({x['dir'] for x in listed})) + ' at runtime; the folder '
                                           'holds plain JavaScript sources, so its file list and the mount paths derived from the file names '
                                           'were read statically.'})
                else:
                    out.append({'code': 'DYNAMIC_ROUTE_LOADING', 'file': rel, 'message': 'Route modules appear to be loaded from the file system at '
                                'runtime; modules not reached statically are not listed, so the inventory may be incomplete.'})
            if re.search(rb'\b(app|router)\s*\[\s*[\w.]+\s*\]\s*\(', s):
                out.append({'code': 'COMPUTED_ROUTE_METHOD', 'file': rel, 'message': 'Route registered with a computed method name (app[method](...)); resolved only when the method value is static.'})
        for name, files in sorted(frameworks.items()):
            out.append({'code': 'FRAMEWORK_NOT_MODELLED', 'framework': name, 'file': files[0], 'files': files[:20],
                        'message': name + ' is imported (' + str(len(files)) + ' file(s)); its routes are not converted to operations, '
                                   'so APIs declared with it are missing from this inventory.' + FRAMEWORK_NOTES.get(name, '')})
        # declared as a runtime dependency of a scanned package but never imported (fastify-cli `fastify start app.js` loads
        # plugin files that import nothing): the framework still serves that package's routes
        source_pkgs = {self.ix.package_of(rel) for rel in self.ix.files}
        for d in sorted(source_pkgs):
            pkg = self.ix.packages.get(d)
            deps = pkg.get('dependencies') if isinstance(pkg, dict) else None
            if not isinstance(deps, dict): continue
            for dep in sorted(deps):
                name = framework_of(dep)
                if name == 'routing-controllers' and d in self.ev.routing_controller_factories: continue
                if name is None or name in frameworks or (name == 'Fastify' and d in nest_fastify): continue
                frameworks[name] = []
                manifest = 'package.json' if d == '.' else d + '/package.json'
                out.append({'code': 'FRAMEWORK_NOT_MODELLED', 'framework': name, 'file': manifest, 'files': [manifest],
                            'message': name + ' is a dependency of ' + manifest + ' (' + dep + '); its routes are not converted to operations, '
                                       'so APIs declared with it are missing from this inventory.' + FRAMEWORK_NOTES.get(name, '')})
        for rel, data in sorted(self.ix.other_files.items()):
            if re.search(r'serverless\.ya?ml$|template\.ya?ml$', rel):
                events = re.findall(rb'^\s*-\s*(http|httpApi)\s*:', data, re.M)
                if events:
                    out.append({'code': 'SERVERLESS_HTTP_EVENTS', 'file': rel, 'message': str(len(events)) + ' serverless http event(s) declared in deployment configuration; not listed as operations.'})
        if not operations:
            out.append({'code': 'NO_NODE_ROUTES', 'message': 'No Express, NestJS or Next.js routes were found in the scanned JavaScript/TypeScript source.'})
        return out
