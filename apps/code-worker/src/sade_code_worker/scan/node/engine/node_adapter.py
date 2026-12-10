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

from .node_index import NodeIndex, text, line_of, string_value, module_export_name, param_patterns, pattern_names
from .node_eval import Evaluator, Ctx, Const, EnvDefault, ObjV, ArrV, FuncV, CallV, ExtV, BudgetExceeded, package_name
from .node_schema import NodeSchemas, unknown, sanitize
from .node_handler import HandlerAnalyzer, HandlerFacts
from .next_auth import auth_evidence, pages_nextauth_methods, rejection
from .node_express import ExpressBuilder, parse_doc, name_words, words_name
from .node_nest import NestBuilder
from .budget import DEFAULT_TIMEOUT_SECONDS
from .source_io import read_bytes, to_utf8
from .next_rewrites import attach_next_rewrites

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
    parameters are written as 'x'; None for patterns with regular-expression groups (not evaluated)."""
    if not pattern.startswith('/') or re.search(r'[()\[\]{}|^$\\]', pattern): return None
    out, i = ['^'], 0
    while i < len(pattern):
        m = re.match(r'/:([A-Za-z_]\w*)([*+?]?)', pattern[i:])
        if m:
            out.append({'*': '(?:/[^/]+)*', '+': '(?:/[^/]+)+', '?': '(?:/[^/]+)?', '': '/[^/]+'}[m.group(2)])
            i += len(m.group(0))
            continue
        if pattern[i] in '*+?:': return None
        out.append(re.escape(pattern[i]))
        i += 1
    out.append('/?$')
    return re.compile(''.join(out))


class NodeAdapter:
    language = 'node'

    def __init__(self, root, config=None):
        self.config = config or {}
        self.root = Path(root).resolve()
        self.ix = NodeIndex(self.root, self.config.get('exclude_dirs'), include_tests=self.config.get('include_tests', False),
                            source_encoding=self.config.get('source_encoding'), entry_files=self.config.get('entry_files', ()),
                            next_app_roots=self.config.get('next_app_roots', ()))
        timeout = self.config.get('analysis_timeout_seconds', DEFAULT_TIMEOUT_SECONDS)   # same default as the other languages
        self.ev = Evaluator(self.ix, time.monotonic() + float(timeout) * 0.7 if timeout else None)
        self.schemas = NodeSchemas(self.ix, self.ev)
        self._service_cache = {}
        self.handler_funcs = {}       # code-worker: operation id -> handler FuncV (not part of the report)
        self.pages_flow_scopes = {}
        self.hook_funcs = {}          # code-worker: operation id -> route hook functions (onRequest, preHandler …)
        self.wrapper_funcs = {}       # code-worker: operation id -> the route wrapper's own handler around it (Fastify)
        self.middleware_descs = {}    # code-worker: operation id -> (Express middleware descriptors, error handlers)
        self.unseen_paths = {}        # code-worker: operation id -> code on the request path the privacy trace cannot follow
        self.nest_components = {}     # code-worker: operation id -> [(UseGuards / ..., argument node, file)] the trace reads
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
            if self.config.get('nextjs', True):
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
        app_roots = self.config.get('next_app_roots')
        if app_roots is not None:
            has_next = set(app_roots)
        if not has_next: return ops
        # Next resolves <pkg>/app before <pkg>/src/app per project.
        app_dirs = {pkg: ('app' if (self.root / pkg / 'app').is_dir() else 'src/app') for pkg in has_next}
        pages_dirs = {pkg: ('pages' if (self.root / pkg / 'pages').is_dir() else 'src/pages') for pkg in has_next}
        base_paths = {d: self.next_base_path(d) for d in sorted(has_next)}
        exts = {d: self.next_page_extensions(d) for d in sorted(has_next)}
        ha = HandlerAnalyzer(self.ix, self.ev, self.schemas)
        middleware, custom_server = {}, set()
        for rel in sorted(self.ix.files):
            pkg = self.ix.package_of(rel)
            if pkg not in has_next: continue
            if b'getRequestHandler' in self.ix.files[rel].src: custom_server.add(pkg)   # a custom server can guard requests first
            sub = rel[len(pkg) + 1:] if pkg != '.' else rel
            ext = exts.get(pkg) or r'[jt]sx?'
            m_pages = re.fullmatch(re.escape(pages_dirs[pkg]) + r'/(api/.*?)\.(?:' + ext + ')', sub)
            m_app = re.match(r'(?:src/)?app/(.*/)?route\.(?:' + ext + ')$', sub)
            if re.fullmatch(r'(?:src/)?(middleware|proxy)\.[cm]?[jt]s', sub): middleware.setdefault(pkg, rel)
            f = self.ix.files[rel]
            found = []
            if m_pages:
                route = m_pages.group(1)
                if route.endswith('.d') or re.search(r'(^|/)_middleware$', route): continue   # Next.js 12 middleware, not a route
                route = re.sub(r'/index$', '', route)
                found = self.next_pages_ops(f, '/' + route, ha)
                for op in found:
                    op['next_route'] = {'router': 'pages', 'method_resolved': op['method'] != '*' or op.pop('_explicit_all', False),
                                        'automatic_methods': [], 'handler_resolved': op['id'] in self.handler_funcs}
                    if op.get('wildcard'):
                        op['next_route']['catch_all'] = 'optional' if op.get('optional_segments') else 'required'
                if re.search(r'(^|/)_[^/]*$', route):
                    for op in found:
                        op['diagnostics'].append({'code': 'NEXT_UNDERSCORE_FILE', 'message': 'File name starts with "_" (often a helper module); '
                                                  'the pages router still serves it as an API route, so it is listed.'})
            elif m_app and sub.startswith(app_dirs[pkg] + '/'):
                segs = [s for s in (m_app.group(1) or '').strip('/').split('/') if s]
                if any(s.startswith('_') for s in segs): continue        # private folder
                segs = [s.replace('%5F', '_') for s in segs if not (s.startswith('(') and s.endswith(')')) and not s.startswith('@')]
                found = self.next_app_ops(f, '/' + '/'.join(segs), ha)
                methods = {op['method'] for op in found}
                automatic = (['HEAD'] if 'GET' in methods and 'HEAD' not in methods else [])
                if 'OPTIONS' not in methods:
                    automatic.append('OPTIONS')
                for op in found:
                    op['next_route'] = {'automatic_methods': automatic, 'handler_resolved': op['id'] in self.handler_funcs}
                    if op.get('wildcard'):
                        op['next_route']['catch_all'] = 'optional' if op.get('optional_segments') else 'required'
            for op in found: op['_next_pkg'] = pkg
            ops += found
        for op in ops:
            if op['_next_pkg'] in custom_server: op['_next_auth_unread'] = True
        for pkg, rel in sorted(middleware.items()):
            try:
                self.next_middleware(self.ix.files[rel], [op for op in ops if op['_next_pkg'] == pkg], ha)
            except Exception as exc:
                for op in ops:
                    if op['_next_pkg'] == pkg: op['_next_auth_unread'] = True
                self._next_diagnostics.append({'code': 'ANALYSIS_ERROR', 'file': rel, 'message': 'Next.js middleware analysis failed: ' + type(exc).__name__})
        package_operations = {}
        for op in ops:
            handler = self.handler_funcs.get(op['id'])
            scope = self.pages_flow_scopes.get((handler.file.rel, handler.node.id, op['method'])) if handler else None
            functions = [(handler, scope[1] if scope else set()), (self.wrapper_funcs.get(op['id']), set()),
                         (op.pop('_next_auth_middleware', None), set())]
            wrapped_by = op.pop('_next_wrapped_by', None)
            # "Anyone may call it" also needs every wrapper and middleware on the route's path read from source.
            open_path = not op.pop('_next_auth_unread', False) and wrapped_by is None and not any(
                d['code'].startswith('NEXT_MIDDLEWARE') or d['code'] == 'ANALYSIS_ERROR' for d in op['diagnostics'])
            self.ev.begin_unit()
            try:
                op['auth_evidence'], authorization = auth_evidence(self, ha, functions, wrapped_by, open_path, (op['method'], op['path']))
                if authorization:
                    op['access']['wrappers'].extend(authorization)
            except Exception as exc:  # An incomplete evidence pass must not discard previously identified routes.
                op['auth_evidence'] = {'mode': 'unknown', 'checks': [], 'conditions': [], 'declarations': []}
                op['diagnostics'].append({'code': 'ANALYSIS_ERROR', 'message': 'Next.js authentication analysis: ' + type(exc).__name__})
            if declaration := op.pop('_next_session_middleware', None):
                evidence = op['auth_evidence']
                evidence['mode'] = 'required'
                evidence['conditions'] = sorted(set(evidence['conditions']) | {'request_ends_without_credential'})
                evidence['declarations'].append(declaration)
                evidence['checks'] = sorted(evidence['checks'] + [dict(declaration['source'], kind='credential_check')],
                                            key=lambda c: (c['file'], c['line'], c['kind']))
            pkg = op.pop('_next_pkg')
            base = base_paths[pkg]
            if base: self.apply_base_path(op, base)
            package_operations.setdefault(pkg, []).append(op)
        for pkg, operations in package_operations.items():
            attach_next_rewrites(self, pkg, operations, base_paths[pkg])
        return ops

    def next_config_src(self, pkg):
        """(rel, source text for legacy patterns, UTF-8 source) of the selected Next.js config."""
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
            source = to_utf8(data, rel, self.ix.diagnostics, forced=self.config.get('source_encoding'))
            src = source.decode('utf-8', 'replace')
            src = re.sub(r'/\*.*?\*/', '', src, flags=re.S)
            src = re.sub(r'(?m)^\s*//.*$', '', src)
            cache[pkg] = (rel, src, source)
            break
        return cache[pkg]

    def next_config_object(self, rel, source):
        """The actual exported config, if its property layout can be resolved safely."""
        cache = self.__dict__.setdefault('_next_config_objects', {})
        if rel not in cache:
            cache[rel] = None
            file = self.ix.parse_config(rel, source)
            if file is not None:
                try:
                    self.ev.begin_unit()
                    entry = file.es_exports.get('default')
                    exported = self.ev.export_entry(file, entry, {(rel, 'default')}) if entry else self.ev.module_value(file)
                    value = self.ev.deref(exported)
                    if (isinstance(value, ObjV) and value.node is not None and value.node.type == 'object'
                            and value.complete and not value.spreads):
                        cache[rel] = value
                except (BudgetExceeded, RecursionError):
                    pass
        return cache[rel]

    def next_config_value(self, obj, name):
        self.ev.begin_unit()
        try:
            return self.ev.deref(self.ev.obj_get(obj, name))
        except (BudgetExceeded, RecursionError):
            return None

    def next_page_extensions(self, pkg):
        """next.config `pageExtensions: ['page.tsx', 'api.ts']` -> regex alternation of route file extensions; None: Next.js default."""
        cfg = self.next_config_src(pkg)
        if cfg is None: return None
        rel, src, source = cfg
        obj = self.next_config_object(rel, source)
        if obj is not None:
            node = obj.props.get('pageExtensions')
            if node is None: return None
            value = self.next_config_value(obj, 'pageExtensions')
            if isinstance(value, ArrV) and value.complete and value.items and all(
                    type(item) is Const and isinstance(item.value, str) and item.value.strip('.') for item in value.items):
                suffixes = sorted((item.value for item in value.items), key=len, reverse=True)
                return '|'.join(re.escape(suffix.strip('.')) for suffix in suffixes)
            self._next_diagnostics.append({
                'code': 'NEXT_PAGE_EXTENSIONS_DYNAMIC', 'file': obj.file.rel, 'line': line_of(node),
                'message': 'next.config pageExtensions is not a static list; route files are matched with the Next.js default extensions.'})
            return None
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
            rel, src, source = cfg
            obj = self.next_config_object(rel, source)
            if obj is not None:
                node = obj.props.get('basePath')
                if node is None: return None
                if not hasattr(node, 'type'): return None
                origin = node.parent if node.parent is not None and node.parent.type == 'pair' else node
                rel, line = obj.file.rel, line_of(origin)
                value = self.next_config_value(obj, 'basePath')
                if type(value) is Const and isinstance(value.value, str):
                    prefix = value.value.strip()
                    return {'value': prefix, 'file': rel, 'line': line} if prefix not in ('', '/') else None
                expr = text(node, obj.file.src).strip()[:80]
                if isinstance(value, EnvDefault) and isinstance(value.value, str) and 'next_app_roots' not in self.config:
                    self._next_diagnostics.append({
                        'code': 'NEXT_BASE_PATH_FROM_ENV_DEFAULT', 'file': rel, 'line': line,
                        'message': 'next.config basePath depends on the environment (' + expr + '); the source default '
                                   + value.value + ' is used for every Next.js route.'})
                    return {'value': value.value, 'file': rel, 'line': line} if value.value not in ('', '/') else None
                self._next_diagnostics.append({
                    'code': 'NEXT_BASE_PATH_DYNAMIC', 'file': rel, 'line': line,
                    'message': 'next.config basePath is not a static string (' + expr + '); Next.js routes are listed '
                               'without it, so their real paths carry an unknown prefix.'})
                return None
            m = re.search(r'''\bbasePath\s*:\s*(['"`])([^'"`$]*)\1\s*(?=[,}])''', src)
            if m:
                value = m.group(2).strip()
                return {'value': value, 'file': rel, 'line': src[:m.start()].count('\n') + 1} if value not in ('', '/') else None
            m = re.search(r'''\bbasePath\s*:\s*([^,}\n]+)''', src) or re.search(r'''\bbasePath\s*[,}]''', src)
            if m is None: return None
            line = src[:m.start()].count('\n') + 1
            expr = m.group(1).strip() if m.groups() else 'basePath'
            d = re.search(r'''(?:\|\||\?\?)\s*(['"`])([^'"`$]*)\1''', expr)
            if d is None and re.fullmatch(r'[A-Za-z_$][\w$]*', expr):
                c = re.search(r'''\bconst\s+''' + re.escape(expr) + r'''\s*=\s*(['"`])([^'"`$]*)\1[ \t]*(?=;|\n|$)''', src)
                if c: return {'value': c.group(2).strip(), 'file': rel, 'line': line} if c.group(2).strip() not in ('', '/') else None
            if d is not None and 'next_app_roots' not in self.config:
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
            schema = {'type': 'array', 'items': {'type': 'string'}} if wildcard and n == wildcard['parameter'] else {'type': 'string'}
            op['parameters'].append({'name': n, 'in': 'path', 'required': True, 'schema': schema, 'x-sade-evidence': [op['source']],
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
        if params and params[0][1] is not None and params[0][1].type == 'object_pattern':
            mvars.update(re.escape(name) for name, path, _, _ in pattern_names(params[0][1], src) if path == ('method',))
        stack = [body] if body is not None else []
        while stack:                  # const { method } = req / const { query: { id }, method: m } = req
            n = stack.pop()
            stack.extend(n.named_children)
            if n.type != 'variable_declarator': continue
            val, pat = n.child_by_field_name('value'), n.child_by_field_name('name')
            if val is None or pat is None: continue
            if pat.type == 'identifier' and re.fullmatch(re.escape(req) + r'\s*\.\s*method', text(val, src).strip()):
                mvars.add(re.escape(text(pat, src)))
            if pat.type != 'object_pattern' or text(val, src).strip() != req: continue
            for name, path, _, _ in pattern_names(pat, src):
                if path == ('method',): mvars.add(re.escape(name))
        mv = r'(?<![\w$.])(?:' + '|'.join(sorted(mvars)) + r')!?'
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
            # A returned middleware closure can capture the caller's method list.
            condition = text(cond, src).strip().removeprefix('(').removesuffix(')').strip()
            captured = re.fullmatch(r'!\s*([\w$]+)\.includes\(\s*' + mv + r'\s*\)', condition)
            if captured:
                name = captured.group(1)
                binding = self.ix.lookup(v.file, cond, name)
                value = v.env.get((v.file.rel, binding.node.id, name)) if binding else None
                if isinstance(value, ArrV) and value.complete and all(
                        isinstance(item, Const) and item.value in NEXT_METHODS for item in value.items):
                    neg.update(item.value for item in value.items)
            cons = n.child_by_field_name('consequence')
            alt = n.child_by_field_name('alternative')
            if neg and not pos:
                if '||' in condition or '&&' in condition and not all(
                        re.fullmatch(mv + r'\s*!==?\s*' + lit, part.strip()) for part in condition.split('&&')):
                    return False
                last = cons
                if cons is not None and cons.type == 'statement_block':
                    statements = [child for child in cons.named_children if child.type != 'comment']
                    last = statements[-1] if statements else None
                if last is None or last.type not in ('return_statement', 'throw_statement'):
                    return False
                rejection = text(cons, src)
                bad_method = re.fullmatch(mv + r'\s*!==?\s*' + lit, condition) and re.search(
                    r'\.\s*status\s*\(\s*400\s*\)', text(last, src))
                if 'next_app_roots' in self.config and not bad_method and not re.search(r'\b405\b|METHOD_NOT_ALLOWED|MethodNotAllowed', rejection):
                    return False
                branches.append(cons)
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
        if served_else and 'next_app_roots' in self.config:
            notes.append({'code': 'ELSE_BRANCH_METHODS_NOT_LISTED', 'message': 'Fallback branch has no explicit HTTP method.'})
        elif served_else:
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
        wrappers, wrapper, wrapped_by = [], None, None
        if isinstance(v, CallV):
            for a in self.ev.args_of(v.node):
                av = self.ev.deref(self.ev.ev(a, v.ctx))
                if isinstance(av, FuncV):
                    wrappers.append(text(v.node.child_by_field_name('function') or v.node, v.file.src)[:60])
                    wrapped_by, v = v.callee, av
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
                return [self.next_opaque_op(f, '*', path, route, wildcard, optional, v, 'default', site=f.root)]
            routed = self.next_connect_ops(f, path, route, wildcard, optional, ha)
            if routed: return routed
            if wildcard and wildcard["parameter"] == "nextauth":
                methods = pages_nextauth_methods(v, self.ix, self.config.get("nextauth_versions", {}))
                if methods:
                    return [self.next_opaque_op(f, method, path, route, wildcard, optional, v, 'default')
                            for method in methods]
            # Keep other library handlers listed with unresolved methods.
            op = self.next_opaque_op(f, '*', path, route, wildcard, optional, v, 'default')
            op['diagnostics'].append({'code': 'METHODLESS_FILE_ROUTE', 'message': 'Methods served by the library handler are not determinable from source.'})
            return [op]
        try:
            methods, own, branches, notes = self.pages_dispatch(v)
            if wrapper is not None:
                allowed, _, _, _ = self.pages_dispatch(wrapper)
                allowed = allowed or self.method_map(wrapper, ha)
                if allowed:
                    methods = [m for m in methods if m in allowed] if methods else allowed
        except Exception as exc:          # dispatch reading is best effort: fall back to one methodless operation
            methods, own, branches, notes = [], {}, [], [{'code': 'ANALYSIS_ERROR', 'message': 'Method dispatch analysis failed: ' + type(exc).__name__}]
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
            self.handler_funcs[op['id']] = v
            if branches:
                self.pages_flow_scopes[(v.file.rel, v.node.id, m)] = (
                    own.get(m, []), skip, len(methods) > 1 and bool(own))
            if wrapper is not None:
                self.wrapper_funcs[op['id']] = wrapper
            if wrapped_by is not None:
                op['_next_wrapped_by'] = wrapped_by
            if wrappers: self.wrapper_access(op, wrappers, wrapper)
            op['diagnostics'] += [dict(n) for n in notes if n['code'] != 'METHOD_FROM_ELSE_BRANCH' or m == 'GET']
            if len(methods) > 1 and not own.get(m):
                op['diagnostics'].append({'code': 'SHARED_HANDLER_BODY', 'message': 'One handler serves several methods; request/response facts are not split by method.'})
            if not methods: op['diagnostics'].append({'code': 'METHODLESS_FILE_ROUTE', 'message': 'No explicit HTTP method was resolved from this Pages handler.'})
            out.append(op)
        return out

    def method_map(self, wrapper, ha):
        """Methods of a wrapper closure that captured a `{GET: ..., POST: ...}` argument and answers 405 when the entry for
        `req.method` is missing, itself or through a project function it passes the map and the request to."""
        params = param_patterns(wrapper.node)
        if not params or params[0][1] is None or params[0][1].type != 'identifier': return []
        req = text(params[0][1], wrapper.file.src)
        for key, value in wrapper.env.items():
            if len(key) != 3 or not isinstance(key[2], str): continue
            value = self.ev.deref(value)
            if isinstance(value, ObjV) and value.complete and not value.spreads and value.props and \
                    set(value.props) <= set(NEXT_METHODS) and self.rejects_method(wrapper, key[2], req, ha, 0):
                return list(value.props)
        return []

    def rejects_method(self, fv, table, req, ha, depth):
        """`fv` returns on `if (!table[req.method])` with a 405 answer, or binds a call that does to a value it returns on."""
        src, ctx = fv.file.src, ha.frame_for(fv).ctx
        body = fv.node.child_by_field_name('body')
        lookups, results = set(), set()
        stack = [body] if body is not None else []
        nodes = []
        while stack:
            n = stack.pop()
            if n.type in ('arrow_function', 'function_expression', 'function_declaration'): continue
            nodes.append(n)
            stack.extend(n.named_children)
        for n in nodes:
            value = n.child_by_field_name('value') if n.type == 'variable_declarator' else None
            name = n.child_by_field_name('name') if value is not None else None
            if value is None or name is None or name.type != 'identifier': continue
            index = value.child_by_field_name('index') if value.type == 'subscript_expression' else None
            if index is not None and index.type == 'as_expression': index = index.named_children[0]
            if index is not None and text(value.child_by_field_name('object'), src) == table and text(index, src) == req + '.method':
                lookups.add(text(name, src))
            if value.type == 'call_expression' and depth < 2:
                args = [text(a, src) for a in self.ev.args_of(value)]
                target = self.ev.deref(self.ev.ev(value.child_by_field_name('function'), ctx))
                if table in args and req in args and isinstance(target, FuncV):
                    names = {i: text(p, target.file.src) for i, p, *_ in param_patterns(target.node) if p is not None and p.type == 'identifier'}
                    if args.index(table) in names and args.index(req) in names and self.rejects_method(
                            target, names[args.index(table)], names[args.index(req)], ha, depth + 1):
                        results.add(text(name, src))
        for n in nodes:
            if n.type != 'if_statement': continue
            condition = text(n.child_by_field_name('condition'), src).strip('() ')
            consequence = n.child_by_field_name('consequence')
            last = consequence
            if last is not None and last.type == 'statement_block':
                statements = [c for c in last.named_children if c.type != 'comment']
                last = statements[-1] if statements else None
            if last is None or last.type != 'return_statement': continue
            if any(re.fullmatch(r'!\s*' + re.escape(v), condition) for v in lookups) and re.search(r'\b405\b', text(consequence, src)):
                return True
            if any(re.fullmatch(re.escape(v) + r'(?:\s*!==?\s*(?:null|undefined))?', condition) for v in results):
                return True
        return False

    def closure_target(self, fv):
        forwarded = ExpressBuilder.closure_target(self, fv)
        if forwarded is not None:
            return forwarded
        # Larger middleware closures can still forward the request to one captured
        # function. Keep the wrapper for its checks and the callback for its flows.
        params = param_patterns(fv.node)
        if params and params[0][1] is not None:
            req = text(params[0][1], fv.file.src)
            targets = {}
            stack = list(fv.node.child_by_field_name('body').named_children)
            while stack:
                node = stack.pop()
                if node.type in ('arrow_function', 'function_expression', 'function_declaration'):
                    continue
                stack.extend(node.named_children)
                if node.type != 'call_expression':
                    continue
                fn = node.child_by_field_name('function')
                args = self.ev.args_of(node)
                if fn is None or fn.type != 'identifier' or not args or text(args[0], fv.file.src) != req:
                    continue
                name = text(fn, fv.file.src)
                binding = self.ix.lookup(fv.file, fn, name)
                if binding and binding.kind == 'param' and binding.node != fv.node:
                    target = fv.env.get((binding.file.rel, binding.node.id, name))
                    if isinstance(target, FuncV):
                        targets[(target.file.rel, target.node.id)] = target
            if len(targets) == 1:
                return next(iter(targets.values()))
        # A handler with no request arguments can directly delegate to a captured callback.
        body = fv.node.child_by_field_name('body')
        if body is not None and body.type == 'call_expression' and not self.ev.args_of(body):
            fn = body.child_by_field_name('function')
            if fn is not None and fn.type == 'identifier':
                name = text(fn, fv.file.src)
                binding = self.ix.lookup(fv.file, fn, name)
                if binding is not None and binding.kind == 'param' and binding.node != fv.node:
                    target = fv.env.get((binding.file.rel, binding.node.id, name))
                    if isinstance(target, FuncV) and target.node != fv.node:
                        return target
        return None

    def app_method_sites(self, f, seen=frozenset()):
        """Value exports only. A local star re-export must identify a unique provider."""
        if f.rel in seen:
            return {}
        direct, stars = {}, {}
        for stmt in f.root.named_children:
            if stmt.type != 'export_statement' or any(c.type in ('type', 'default') for c in stmt.children):
                continue
            decl = stmt.child_by_field_name('declaration')
            names = []
            if decl is not None:
                if decl.type in ('lexical_declaration', 'variable_declaration'):
                    for item in decl.named_children:
                        if item.type == 'variable_declarator':
                            names += [key for key, *_ in pattern_names(item.child_by_field_name('name'), f.src)]
                elif decl.type in ('function_declaration', 'generator_function_declaration'):
                    names.append(text(decl.child_by_field_name('name'), f.src))
            else:
                clause = next((c for c in stmt.named_children if c.type == 'export_clause'), None)
                if clause is not None:
                    for spec in clause.named_children:
                        if spec.type == 'export_specifier' and not any(c.type == 'type' for c in spec.children):
                            exported = spec.child_by_field_name('alias') or spec.child_by_field_name('name')
                            names.append(module_export_name(exported, f.src))
                elif any(c.type == '*' for c in stmt.children):
                    module = stmt.child_by_field_name('source')
                    target = self.ix.resolve_module(f.rel, string_value(module, f.src)) if module else None
                    if target in self.ix.files:
                        for name in self.app_method_sites(self.ix.files[target], seen | {f.rel}):
                            stars.setdefault(name, []).append(stmt)
                    else:
                        self._next_diagnostics.append({'code': 'NEXT_HANDLER_OPAQUE', 'file': f.rel,
                                                       'line': line_of(stmt), 'message': 'Star export target unavailable'})
            direct.update((name, stmt) for name in names if name in NEXT_METHODS)
        return {**{name: sites[0] for name, sites in stars.items() if len(sites) == 1}, **direct}

    def next_app_ops(self, f, route, ha):
        path, wildcard, optional = self.next_path(route)
        out = []
        sites = self.app_method_sites(f)
        for m in NEXT_METHODS:
            if m not in sites: continue
            try:
                raw = self.ev.export_value(f.rel, m)
            except Exception:
                raw = None
            v = self.ev.deref(raw) if raw is not None else None
            facts = HandlerFacts()
            wrapper, wrappers, wrapped_by = None, [], None
            if isinstance(v, CallV):
                # export const POST = auth(async (req) => ...) / withAuth(handler): the function argument is the handler
                callbacks = []
                for a in self.ev.args_of(v.node):
                    av = self.ev.deref(self.ev.ev(a, v.ctx))
                    if isinstance(av, FuncV): callbacks.append(av)
                if len(callbacks) == 1:
                    wrappers.append(text(v.node.child_by_field_name('function') or v.node, v.file.src)[:60])
                    wrapped_by, v = v.callee, callbacks[0]
            if isinstance(v, FuncV):
                target = self.closure_target(v)
                if target is not None:           # withAuth(fn) returns a closure that calls fn: fn is the handler
                    wrapper, v = v, target
                    wrappers.append((self.export_call_name(f, m) or wrapper.name or 'wrapper') + ' (wrapper closure)')
            if not isinstance(v, FuncV):
                out.append(self.next_opaque_op(f, m, path, route, wildcard, optional, raw, site=sites[m]))
                continue
            self.ev.begin_unit()
            try:
                self.app_route_facts(v, ha.frame_for(v), facts, ha)
                if wrapper is not None:
                    wf = HandlerFacts()
                    self.app_route_facts(wrapper, ha.frame_for(wrapper), wf, ha)
                    self.merge_wrapper_facts(facts, wrapper, wf)
                    facts.body_schemas.extend(wf.body_schemas)
                    for key, param in wf.params.items():
                        facts.params.setdefault(key, param)
                    for response in wf.responses:
                        if response['status'].startswith('2') and response not in facts.responses:
                            facts.responses.append(response)
            except Exception as exc:
                facts.diagnostics.append({'code': 'ANALYSIS_ERROR', 'message': 'Handler analysis failed: ' + type(exc).__name__})
            op = self.next_op(f, m, path, route, wildcard, optional, sites[m], m, facts)
            self.handler_funcs[op['id']] = v
            if wrapper is not None:
                self.wrapper_funcs[op['id']] = wrapper
            if wrapped_by is not None:
                op['_next_wrapped_by'] = wrapped_by
            if wrappers: self.wrapper_access(op, wrappers, wrapper)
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
        matchers, dynamic, patterns = None, None, []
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
                else: matchers.append(rx); patterns.append(x.value)
            if isinstance(mv, ArrV) and not mv.complete: dynamic = dynamic or 'matcher list not static'
        elif cfg is not None and not (isinstance(cfg, ObjV) and cfg.complete and not cfg.spreads):
            dynamic = 'config not static'
        if dynamic:
            for op in ops: op['_next_auth_unread'] = True
            self._next_diagnostics.append({'code': 'NEXT_MIDDLEWARE_MATCHER_DYNAMIC', 'file': f.rel, 'line': 1,
                                           'message': 'Next.js middleware matcher is not a static path pattern (' + dynamic + '); the routes it '
                                                      'guards are not determined, so its responses and credentials are not applied.'})
            return
        hit = [op for op in ops if matchers is None or any(rx.match(re.sub(r'\{[^{}]+\}', 'x', op['path'])) for rx in matchers)]
        if not hit: return
        # Matching a single example value for a dynamic parameter does not establish
        # that middleware guards every concrete URL of the operation.
        covered = [op for op in hit if matchers is None or '{' not in op['path'] or any(
            rx.fullmatch(op['path']) and rx.fullmatch(re.sub(r'\{[^{}]+\}', 'another-value', op['path'])) for rx in matchers)]
        for op in hit:
            if all(op is not c for c in covered): op['_next_auth_unread'] = True
        if self.next_auth_session_middleware(fn):
            # next-auth's middleware lets a request through only with a session token and redirects the rest to sign-in.
            declaration = {'name': 'next-auth/middleware', 'values': patterns,
                           'source': {'file': f.rel, 'line': line_of(self.export_node(f, name))}}
            for op in covered:
                op['_next_session_middleware'] = declaration
            return
        if not isinstance(fn, FuncV):
            for op in hit:
                op['diagnostics'].append({'code': 'NEXT_MIDDLEWARE_NOT_EVALUATED', 'message': 'Next.js middleware ' + f.rel + ' matches this route, '
                                          'but its handler is not readable from source; its access checks are not reflected.'})
            return
        wf = HandlerFacts()
        self.ev.begin_unit()
        self.app_route_facts(fn, ha.frame_for(fn), wf, ha)
        for op in covered:
            op['_next_auth_middleware'] = fn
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

    def next_auth_session_middleware(self, fn):
        """`export { default } from 'next-auth/middleware'` or `withAuth(...)` from it without a custom `authorized` callback:
        the default callback admits a request only when it carries a session token."""
        def library(v):
            return isinstance(v, ExtV) and v.module == 'next-auth/middleware' and v.path in ((), ('default',), ('withAuth',))
        if library(fn):
            return fn.path != ('withAuth',)
        if not isinstance(fn, CallV) or not library(fn.callee):
            return False
        for arg in fn.args:
            value = self.ev.deref(self.ev.ev(arg, fn.ctx))
            if isinstance(value, FuncV): continue
            if not isinstance(value, ObjV) or not value.complete or value.spreads: return False
            if 'callbacks' in value.props:
                callbacks = self.ev.deref(self.ev.obj_get(value, 'callbacks'))
                if not isinstance(callbacks, ObjV) or not callbacks.complete or callbacks.spreads or 'authorized' in callbacks.props:
                    return False
        return True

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
        exported = self.export_node(f, 'default')
        receiver = re.search(r'(?:export\s+default\s+|module\.exports\s*=\s*)([\w$]+)(?:\.handler\s*\(|\s*[;\n]?$)', text(exported, f.src))
        if not receiver:
            return []
        out = []
        for stmt in f.root.named_children:
            call = stmt.named_children[0] if stmt.type == 'expression_statement' and stmt.named_children else None
            if call is None or not re.match(re.escape(receiver.group(1)) + r'\s*\.', text(call, f.src)):
                continue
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
                    op['_next_auth_unread'] = True      # .use() middleware and earlier route arguments are not read
                    if verb == 'all':
                        op['_explicit_all'] = True
                    if isinstance(hv, FuncV):
                        self.handler_funcs[op['id']] = hv
                    if not isinstance(hv, FuncV):
                        op['diagnostics'].append({'code': 'HANDLER_UNRESOLVED', 'message': 'next-connect handler is not resolvable from source.'})
                    out.append(op)
                call = fn.child_by_field_name('object')
        return out

    def next_opaque_op(self, f, m, path, route, wildcard, optional, raw, export=None, site=None):
        """The file exports `m`, so Next.js serves that method, but the handler is created by a library or value not
        readable from source (NextAuth(...), `export const { GET, POST } = handlers`): listed, request and response unknown."""
        node = site if site is not None else self.export_node(f, export or m)
        op = self.next_op(f, m, path, route, wildcard, optional, node, export or m, HandlerFacts())
        what = '`' + re.sub(r'\s+', ' ', text(node, f.src))[:80] + '`'
        lib = raw.callee if isinstance(raw, CallV) else raw
        if isinstance(lib, ExtV) and lib.module != 'global': what += ' (library ' + lib.module + ')'
        op['diagnostics'].append({'code': 'NEXT_HANDLER_OPAQUE', 'message': 'Route file exports ' + (export or m) + ', but the handler comes from ' + what +
                                  ', which is not readable from source; request and response are unknown.'})
        op['handler_resolved'] = False
        return op

    def app_route_facts(self, v, frame, facts, ha, seen=None):
        f = v.file
        src = f.src
        body = v.node.child_by_field_name('body')
        if body is None: return
        seen = set() if seen is None else seen
        key = (f.rel, v.node.id, tuple(sorted(frame.req)), tuple(
            (arg_frame.file.rel, arg.start_byte) for arg, arg_frame in frame.subst.values()))
        if key in seen or len(seen) >= 32 or frame.depth > 4: return
        seen.add(key)
        req = next(iter(frame.req), None)
        body_vars, form_vars = set(), set()

        def binding_id(n):
            if n is None or n.type != 'identifier': return None
            binding = self.ix.lookup(f, n, text(n, src))
            return binding.node.id if binding else None

        def unwrap(n, *, keep_await=False):
            while n is not None and n.type in ('await_expression', 'parenthesized_expression', 'as_expression', 'non_null_expression', 'satisfies_expression'):
                if keep_await and n.type == 'await_expression': break
                n = n.named_children[0] if n.named_children else None
            return n

        request_binding = self.ix.lookup(f, body, req) if req else None

        def req_call(n):
            """`req.json()` / `req.formData()` / `req.text()` -> 'json' | 'formData' | 'text' | None"""
            n = unwrap(n)
            if n is None or n.type != 'call_expression' or req is None: return None
            fn = n.child_by_field_name('function')
            if fn is None or fn.type != 'member_expression': return None
            receiver = fn.child_by_field_name('object')
            if text(receiver, src) != req or (request_binding and binding_id(receiver) != request_binding.node.id):
                return None
            kind = text(fn.child_by_field_name('property'), src)
            return kind if kind in ('json', 'formData', 'text', 'arrayBuffer', 'blob') else None

        def is_body_value(n):
            n = unwrap(n, keep_await=True)
            return binding_id(n) in body_vars or (n is not None and n.type == 'await_expression' and req_call(n) == 'json')

        def json_field(n):
            if n is None or n.type not in ('member_expression', 'subscript_expression'):
                return None
            if not is_body_value(n.child_by_field_name('object')):
                return None
            prop = n.child_by_field_name('property')
            return text(prop, src) if prop is not None else string_value(n.child_by_field_name('index'), src)

        # A leading validation guard establishes the accepted input type only if every
        # mismatched value is rejected. A conditional check or an earlier return cannot do that.
        def read_input_guard(statement):
            if (statement.type != 'if_statement'
                    or rejection(statement.child_by_field_name('consequence'), frame) not in ('400', '422')):
                return
            terms = [statement.child_by_field_name('condition')]
            while terms:
                term = unwrap(terms.pop())
                if term is None or term.type != 'binary_expression': continue
                left, right = term.child_by_field_name('left'), term.child_by_field_name('right')
                operator = text(term.child_by_field_name('operator'), src)
                if operator == '||':
                    terms.extend((left, right))
                    continue
                expected = string_value(right, src)
                if (operator != '!==' or expected not in ('string', 'number', 'boolean') or left is None
                        or left.type != 'unary_expression' or left.children[0].type != 'typeof'):
                    continue
                value = left.child_by_field_name('argument')
                if value is not None and value.type == 'identifier':
                    binding = self.ix.lookup(f, value, text(value, src))
                    if (not binding or binding.kind != 'var' or binding.node.parent.children[0].type != 'const'
                            or binding.node.child_by_field_name('name').type != 'identifier'):
                        continue
                    value = binding.node.child_by_field_name('value')
                field = json_field(unwrap(value))
                if field:
                    ha.body_field(facts, field, {'type': expected}, False, f.evidence(term, 'request-json-type-guard'))

        def form_read(n):
            if n is None or n.type != 'call_expression': return None
            fn = n.child_by_field_name('function')
            if fn is None or fn.type != 'member_expression': return None
            if binding_id(fn.child_by_field_name('object')) not in form_vars: return None
            method = text(fn.child_by_field_name('property'), src)
            args = self.ev.args_of(n)
            field = string_value(args[0], src) if args and method in ('get', 'getAll') else None
            return (field, method) if field else None

        def invalid_file_array(test):
            # A true OR term suffices to reject the request. An AND term may allow non-file values.
            test = unwrap(test)
            if test is None: return None
            if test.type == 'binary_expression' and text(test.child_by_field_name('operator'), src) == '||':
                return invalid_file_array(test.child_by_field_name('left')) or invalid_file_array(test.child_by_field_name('right'))
            if test.type != 'call_expression': return None
            fn = test.child_by_field_name('function')
            args = self.ev.args_of(test)
            if fn is None or fn.type != 'member_expression' or text(fn.child_by_field_name('property'), src) != 'some' or len(args) != 1:
                return None
            callback = args[0]
            if callback.type not in ('arrow_function', 'function_expression'): return None
            params = param_patterns(callback)
            if not params or params[0][1] is None or params[0][1].type != 'identifier': return None
            check = callback.child_by_field_name('body')
            if check is not None and check.type == 'statement_block':
                statements = [child for child in check.named_children if child.type != 'comment']
                check = statements[0].named_children[0] if len(statements) == 1 and statements[0].type == 'return_statement' and statements[0].named_children else None
            check = unwrap(check)
            if check is None or check.type != 'unary_expression' or check.children[0].type != '!': return None
            check = unwrap(check.child_by_field_name('argument'))
            if check is None or check.type != 'binary_expression' or text(check.child_by_field_name('operator'), src) != 'instanceof':
                return None
            left, right = check.child_by_field_name('left'), check.child_by_field_name('right')
            if (text(left, src) == text(params[0][1], src) and right is not None and text(right, src) == 'File'
                    and self.ix.lookup(f, right, 'File') is None):
                return binding_id(fn.child_by_field_name('object'))
            return None

        def record_file_guard(n):
            # Restrict the proof to an immediate validation after reading the array.
            if n.parent != body or rejection(n.child_by_field_name('consequence'), frame) not in ('400', '422'):
                return
            previous = n.prev_named_sibling
            while previous is not None and previous.type == 'comment':
                previous = previous.prev_named_sibling
            if previous is None or previous.type != 'lexical_declaration' or previous.children[0].type != 'const':
                return
            array = invalid_file_array(n.child_by_field_name('condition'))
            for declaration in previous.named_children:
                if declaration.id != array: continue
                read = form_read(unwrap(declaration.child_by_field_name('value')))
                if read and read[1] == 'getAll':
                    facts.files[read[0]] = ({'type': 'array', 'items': {'type': 'string', 'format': 'binary'}},
                                           f.evidence(n, 'formData.file-validation'))

        stack = [body]
        while stack:
            n = stack.pop()
            if n.type in ('arrow_function', 'function_expression', 'function_declaration'):
                continue
            stack.extend(reversed(n.named_children))         # source order: declarations before their uses
            if n.type == 'variable_declarator':
                value = unwrap(n.child_by_field_name('value'))
                kind = req_call(value)
                if binding_id(value) in body_vars:
                    kind = 'json'
                pattern = n.child_by_field_name('name')
                if kind == 'json' and pattern is not None:
                    if pattern.type == 'identifier': body_vars.add(n.id)
                    else:
                        ev = f.evidence(n, 'request-json-destructuring')
                        for name, path, default, _ in pattern_names(pattern, src):
                            if path and path[0] != '...': ha.body_field(facts, path[0], {}, False, ev)
                    ta = n.child_by_field_name('type')
                    if ta is not None: ha.body_schema(self.schemas.ts(ta, f), facts, f.evidence(n, 'ts-annotated-variable'), 'ts-annotated-variable')
                elif kind == 'formData' and pattern is not None and pattern.type == 'identifier':
                    form_vars.add(n.id)
                    facts.__dict__['multipart'] = True
            field = json_field(n)
            if field:
                ha.body_field(facts, field, {}, False, f.evidence(n, 'request-json-field'))
            if n.type == 'call_expression':
                fn = n.child_by_field_name('function')
                ft = text(fn, src)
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
                elif read := form_read(n):
                    k, method = read
                    p = n.parent
                    while p is not None and p.type in ('parenthesized_expression', 'non_null_expression'): p = p.parent
                    cast = text(p.named_children[-1], src) if p is not None and p.type == 'as_expression' else ''
                    s = {'type': 'string', 'format': 'binary'} if re.search(r'\b(File|Blob)\b', cast) else {'type': 'string'}
                    if method == 'getAll': s = {'type': 'array', 'items': s}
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
                        (req_call(args[0]) == 'json' or binding_id(unwrap(args[0])) in body_vars):
                    obj = fn.child_by_field_name('object')
                    val = self.ev.deref(self.ev.ev(obj, frame.ctx))
                    if isinstance(val, CallV) and self.schemas.library_of(val) in ('zod', 'joi', 'yup'):
                        s = self.schemas.strip_required_markers(self.schemas.chain_schema(val.node, val.ctx))
                        ha.body_schema(s, facts, f.evidence(n, 'validation'), 'validation')
                elif fn is not None:
                    forwarded = [i for i, arg in enumerate(args) if text(arg, src) in frame.req]
                    parent = n.parent
                    while parent is not None and parent.type in ('parenthesized_expression', 'await_expression', 'as_expression'):
                        parent = parent.parent
                    returned = (parent is not None and parent.type == 'return_statement') or n == body
                    if (forwarded or returned) and frame.depth < 4:
                        target = self.ev.deref(self.ev.ev(fn, frame.ctx))
                        if isinstance(target, FuncV):
                            sub = ha.frame_for(target)
                            sub.req = {text(p, target.file.src) for i, p, *_ in param_patterns(target.node)
                                       if p is not None and i in forwarded and p.type == 'identifier'}
                            sub.depth = frame.depth + 1
                            sub.parent = frame
                            for i, p, *_ in param_patterns(target.node):
                                if p is not None and p.type == 'identifier' and i < len(args):
                                    sub.subst[text(p, target.file.src)] = (args[i], frame)
                                    sub.ctx.env[(target.file.rel, target.node.id, text(p, target.file.src))] = self.ev.ev(args[i], frame.ctx)
                            nested = HandlerFacts()
                            self.app_route_facts(target, sub, nested, ha, seen)
                            if forwarded:
                                facts.params.update(nested.params)
                                facts.body_fields.update(nested.body_fields)
                                facts.body_schemas.extend(nested.body_schemas)
                            if returned: facts.responses.extend(nested.responses)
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
            elif n.type == 'if_statement':
                record_file_guard(n)

        if body.type == 'statement_block' and frame.depth == 0:
            declarations = ('comment', 'lexical_declaration', 'variable_declaration')
            first = next((stmt for stmt in body.named_children if stmt.type not in declarations), None)
            if first is not None:
                read_input_guard(first)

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
