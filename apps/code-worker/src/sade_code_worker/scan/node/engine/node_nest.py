"""NestJS controllers: decorators, modules, global prefix, URI versioning, RouterModule, DTOs, guards and swagger docs.

Read from TypeScript source only. @nestjs/swagger decorators are used as documentation (origin openapi-annotation) and
never as the only source of an operation.
"""
import copy
import hashlib
import re

from .node_index import text, line_of, string_value, param_patterns, pattern_names, CLASS_TYPES, FUNCTION_TYPES
from .node_eval import (Ctx, Const, Unknown, ObjV, ArrV, FuncV, ExtV, ClassV, InstV, MemberV, CallV, BudgetExceeded, activate)
from .node_schema import unknown, merge_object, decorators_of, decorator_parts
from .node_handler import HandlerAnalyzer, HandlerFacts, Frame
from .node_express import express_path, join_path, parse_doc, name_words, AUTH_READ

HTTP_DECORATORS = {'Get': 'GET', 'Post': 'POST', 'Put': 'PUT', 'Patch': 'PATCH', 'Delete': 'DELETE', 'Options': 'OPTIONS',
                   'Head': 'HEAD', 'All': '*', 'Sse': 'GET'}
REQUEST_METHODS = ('GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'ALL', 'OPTIONS', 'HEAD', 'SEARCH')     # @nestjs/common RequestMethod order
NEUTRAL_VERSION = object()
UNKNOWN_VERSION = object()
# code-worker: Nest classes whose behaviour is fixed and that do not log or send request values (upload
# interceptors, the serializer, passport / throttler guards, the built-in pipes). Other interceptors, guards, pipes
# and filters on a route run code the privacy trace does not follow.
NEST_QUIET = {
    'UseInterceptors': {'FileInterceptor', 'FilesInterceptor', 'FileFieldsInterceptor', 'AnyFilesInterceptor',
                        'NoFilesInterceptor', 'ClassSerializerInterceptor'},
    'UseGuards': {'AuthGuard', 'ThrottlerGuard'},
    'UsePipes': {'ValidationPipe', 'ParseIntPipe', 'ParseFloatPipe', 'ParseBoolPipe', 'ParseArrayPipe', 'ParseUUIDPipe',
                 'ParseEnumPipe', 'DefaultValuePipe', 'ParseFilePipe', 'ParseDatePipe', 'StandardSchemaValidationPipe'},
    'UseFilters': set(),
}
NEST_NOT_TRACED = {'UseInterceptors': 'interceptor_not_traced', 'UseGuards': 'guard_not_traced',
                   'UsePipes': 'pipe_not_traced', 'UseFilters': 'exception_filter_not_traced'}
IGNORED_PARAM_DECORATORS = {'Req', 'Request', 'Res', 'Response', 'Next', 'Session', 'Ip', 'HostParam'}
PIPES = {'ParseIntPipe': {'type': 'integer'}, 'ParseFloatPipe': {'type': 'number'}, 'ParseBoolPipe': {'type': 'boolean'},
         'ParseUUIDPipe': {'type': 'string', 'format': 'uuid'}, 'ParseArrayPipe': {'type': 'array', 'items': {'type': 'string'}},
         'ParseDatePipe': {'type': 'string', 'format': 'date-time'}}
API_RESPONSES = {'ApiOkResponse': 200, 'ApiCreatedResponse': 201, 'ApiAcceptedResponse': 202, 'ApiNoContentResponse': 204,
                 'ApiMovedPermanentlyResponse': 301, 'ApiFoundResponse': 302, 'ApiBadRequestResponse': 400,
                 'ApiUnauthorizedResponse': 401, 'ApiForbiddenResponse': 403, 'ApiNotFoundResponse': 404,
                 'ApiMethodNotAllowedResponse': 405, 'ApiNotAcceptableResponse': 406, 'ApiRequestTimeoutResponse': 408,
                 'ApiConflictResponse': 409, 'ApiGoneResponse': 410, 'ApiPayloadTooLargeResponse': 413,
                 'ApiUnsupportedMediaTypeResponse': 415, 'ApiUnprocessableEntityResponse': 422, 'ApiTooManyRequestsResponse': 429,
                 'ApiInternalServerErrorResponse': 500, 'ApiNotImplementedResponse': 501, 'ApiBadGatewayResponse': 502,
                 'ApiServiceUnavailableResponse': 503, 'ApiGatewayTimeoutResponse': 504, 'ApiDefaultResponse': 'default'}
PUBLIC_DECORATORS = {'Public', 'SkipAuth', 'AllowAnonymous', 'IsPublic', 'NoAuth', 'PublicRoute', 'Anonymous', 'SkipJwt'}
PUBLIC_KEY = re.compile(r'public|anonym|skip_?(?:auth|jwt|guard)|no_?auth|allow_?(?:anonym|public|unauth)', re.I)
PUBLIC_OPTION = re.compile(r'\b(?:public|isPublic|anonymous|allowAnonymous|skipAuth)\s*:\s*true\b')
# a guard / middleware rejects a request without credentials: 401, or a missing request user
REJECTS = re.compile(r'UnauthorizedException|HttpStatus\.UNAUTHORIZED|StatusCodes\.UNAUTHORIZED|\b401\b|isAuthenticated\s*\(')
# passport strategies of an OAuth / OIDC / SAML sign-in (package -> its default strategy name): AuthGuard('google') sends
# a request without a credential to the provider's sign-in page and takes it back on the callback; it demands no
# credential of its own, as Spring's oauth2Login endpoints (security_rules._filter_authentication)
LOGIN_REDIRECT_STRATEGIES = {
    'passport-google-oauth20': 'google', 'passport-google-oauth2': 'google', 'passport-google-oauth': 'google',
    'passport-github': 'github', 'passport-github2': 'github', 'passport-gitlab2': 'gitlab', 'passport-facebook': 'facebook',
    'passport-twitter': 'twitter', 'passport-apple': 'apple', 'passport-discord': 'discord', 'passport-microsoft': 'microsoft',
    'passport-linkedin-oauth2': 'linkedin', 'passport-kakao': 'kakao', 'passport-naver': 'naver', 'passport-naver-v2': 'naver',
    'passport-auth0': 'auth0', 'passport-oauth2': 'oauth2', 'passport-openidconnect': 'openidconnect', 'openid-client': 'oidc',
    'passport-saml': 'saml', '@node-saml/passport-saml': 'saml'}


def route_matches(pattern, tail):
    """A Nest route pattern of setGlobalPrefix({exclude}) / consumer.forRoutes() (path-to-regexp of Nest 8-10 and 11:
    ':id', '*', '(.*)', '*name', '{*name}', '{/*name}', '{optional}') matches the route path `tail`, which is written
    the same way (':id' in a route matches ':id' or any segment in the pattern)."""
    out, i, p = '', 0, '/' + pattern.strip().strip('/')
    while i < len(p):
        if p.startswith('(.*)', i):
            out, i = out + '.*', i + 4
        elif p[i] == '*':
            m = re.match(r'\*\w*', p[i:]); out, i = out + '.*', i + len(m.group())
        elif p[i] == ':':
            m = re.match(r':\w+\??', p[i:]); out, i = out + '[^/]+', i + len(m.group())
        elif p[i] in '{}':
            out, i = out + ('(?:' if p[i] == '{' else ')?'), i + 1
        else:
            out, i = out + re.escape(p[i]), i + 1
    return re.fullmatch(out.rstrip('/') + '/?', '/' + tail.strip('/')) is not None

ROLE_DECORATORS = re.compile(r'^(Roles?|HasRoles?|Permissions?|RequirePermissions?|RequireRoles?|Scopes?|Policies|CheckPolicies|'
                             r'Authorize|Auth|Allow|AllowRoles|Rbac)$')
NEST_EXCEPTION_BODY = {'type': 'object', 'x-sade-origin': 'well-known-type NestJS HttpException response body',
                       'properties': {'statusCode': {'type': 'integer'}, 'message': {'anyOf': [{'type': 'string'}, {'type': 'array', 'items': {'type': 'string'}}]},
                                      'error': {'type': 'string'}}}


class NestBuilder:
    def __init__(self, adapter):
        self.a = adapter
        self.ix = adapter.ix
        self.ev = adapter.ev
        self.sc = adapter.schemas
        self.ha = HandlerAnalyzer(self.ix, self.ev, self.sc)
        self.unresolved = []
        self.diagnostics = []
        self.schemes = {}
        self._service_cfg = {}
        self._module_prefix = None
        self._controller_module = None
        self._public = None
        self.ir = None               # shared-IR shadow mode: facts recorder, only when the adapter has a ledger
        if getattr(adapter, 'ir', None) is not None:
            from sade_code_worker.scan.node.ir_facts import nest_recorder
            self.ir = nest_recorder(self, adapter.ir)

    def ctx(self, f):
        return Ctx(f, {})

    def val(self, node, f):
        return self.ev.deref(self.ev.ev(node, self.ctx(f)))

    def py(self, node, f):
        return self.sc.py(self.ev.ev(node, self.ctx(f)))

    # ---------- discovery ----------
    def controllers(self):
        out = []
        for rel in sorted(self.ix.files):
            f = self.ix.files[rel]
            if b'Controller' not in f.src or b'@' not in f.src: continue
            stack = [f.root]
            while stack:
                n = stack.pop()
                if n.type in CLASS_TYPES:
                    decs = [(decorator_parts(d, f.src), d) for d in decorators_of(n)]
                    ctrl = next((d for p, d in decs if p[0] == 'Controller'), None)
                    if ctrl is not None and self.nest_decorator(f, ctrl):
                        out.append((f, n, decs))
                    elif ctrl is not None and re.search(rb'@(' + '|'.join(HTTP_DECORATORS).encode() + rb')\b', f.src[n.start_byte:n.end_byte]) and \
                            self.local_decorator(f, ctrl):
                        self.diagnostics.append({'code': 'DECORATOR_ROUTES_NOT_MODELLED', 'file': f.rel, 'line': line_of(n),
                                                 'message': 'Class uses a home-grown @Controller / route decorators (not NestJS); routes registered from '
                                                            'its metadata at runtime are listed only where the registration code is static.'})
                stack.extend(reversed(n.named_children))
        return out

    def decorator_binding(self, f, dec):
        """(identifier node, binding) of the function a decorator calls; (None, None) when it is not a plain name."""
        inner = dec.named_children[0] if dec.named_children else None
        fn = inner.child_by_field_name('function') if inner is not None and inner.type == 'call_expression' else inner
        while fn is not None and fn.type == 'member_expression': fn = fn.child_by_field_name('object')
        if fn is None or fn.type != 'identifier': return None, None
        return fn, self.ix.lookup(f, fn, text(fn, f.src))

    def local_decorator(self, f, dec):
        _, b = self.decorator_binding(f, dec)
        return b is not None and b.kind == 'import' and bool(b.spec) and self.ix.resolve_module(f.rel, b.spec) is not None

    def nest_decorator(self, f, dec):
        """@Controller imported from another framework (routing-controllers, tsoa, inversify-express-utils, ...) is not a
        NestJS controller: those frameworks are reported as FRAMEWORK_NOT_MODELLED, never read with NestJS semantics."""
        fn, b = self.decorator_binding(f, dec)
        if fn is None: return True
        if b is None or b.kind != 'import' or not b.spec: return True
        if b.spec.startswith('@nestjs/'): return True
        if self.ix.resolve_module(f.rel, b.spec) is None: return False
        # a local module: a re-export of the Nest decorator (or a wrapper calling Nest decorators) is NestJS; a home-grown decorator
        # (reflect-metadata registry read by the application's own router) is not
        key = (f.rel, b.spec, b.imported)
        cache = self.__dict__.setdefault('_local_decorators', {})
        if key not in cache:
            try:
                v = self.ev.deref(self.ev.import_value(f, b))
            except Exception:
                v = Unknown('decorator')
            if isinstance(v, ExtV): cache[key] = v.module.startswith('@nestjs/')
            elif isinstance(v, FuncV):
                nest_names = [n for n, ib in v.file.imports.items() if (ib.spec or '').startswith('@nestjs/')]
                body = text(v.node, v.file.src)
                cache[key] = any(re.search(r'(?<![\w$.])' + re.escape(n) + r'\b', body) for n in nest_names)
            else:
                cache[key] = any('@nestjs/' in d for d in self.ev.package_deps(f.rel))
        return cache[key]

    def build(self):
        ops = []
        for f, cls, decs in self.controllers():
            try:
                if self.a.applications is None:
                    found = self.controller_ops(f, cls, decs)
                    if self.ir is not None:
                        for op in found: self.ir.record(op, None)
                    ops += found
                    continue
                key = (f.rel, text(cls.child_by_field_name('name'), f.src))
                reached = [app for app in self.a.applications if key in app.controllers]
                # a controller no application reaches while some module graph was not fully read: the unread part may
                # register it, so it is listed under that application with its composition uncertain, never dropped
                uncertain = [] if reached else [app for app in self.a.applications if not app.complete]
                for app in self.a.applications:
                    if key in app.controllers or app in uncertain:
                        service = self.a.service_of(app.instance.site)
                        cfg = self.service_config(service, app)
                        for op in self.controller_ops(f, cls, decs, service, cfg):
                            op['application_conditions'] = app.controllers[key] if key in app.controllers else [
                                'module composition uncertain: ' + '; '.join(app.problems[:3])]
                            op['registration_sites'] = [
                                {'file': app.root_file, 'line': app.root_line, 'rule': 'application'},
                                f.evidence(cls, 'controller'),
                            ]
                            ops.append(op)
                            if self.ir is not None: self.ir.record(op, app)
            except RecursionError:
                self.diagnostics.append({'code': 'ANALYSIS_RECURSION_LIMIT', 'file': f.rel, 'line': line_of(cls), 'message': 'Controller analysis recursion limit reached.'})
            except Exception as exc:
                self.diagnostics.append({'code': 'ANALYSIS_ERROR', 'file': f.rel, 'line': line_of(cls),
                                         'message': 'Controller analysis failed: ' + type(exc).__name__ + ': ' + str(exc)[:160]})
        return ops

    # ---------- application configuration ----------
    def configuration_calls(self, service, app):
        if app is not None:
            for prop, node, ctx, values in app.instance.configuration:
                inherited = app.instance.ctx.conditions
                conditions = ctx.conditions[len(inherited):] if ctx.conditions[:len(inherited)] == inherited else ctx.conditions
                yield prop, node, ctx.file, values, conditions
            return
        for rel, f in sorted(self.ix.files.items()):
            if self.a.service_of(rel) != service:
                continue
            if not re.search(rb'setGlobalPrefix|enableVersioning|useGlobalGuards|useGlobalPipes|useGlobalInterceptors', f.src):
                continue
            stack = [f.root]
            while stack:
                node = stack.pop()
                stack.extend(node.named_children)
                if node.type != 'call_expression':
                    continue
                fn = node.child_by_field_name('function')
                if fn is None or fn.type != 'member_expression':
                    continue
                prop = text(fn.child_by_field_name('property'), f.src)
                values = ([self.val(arg, f) for arg in self.ev.args_of(node)]
                          if prop in {'setGlobalPrefix', 'enableVersioning'} else [])
                yield prop, node, f, values, ()

    def service_config(self, service, app=None):
        key = (service, id(app)) if app is not None else service
        if key in self._service_cfg:
            return self._service_cfg[key]
        cfg = {'prefix': None, 'exclude': [], 'versioning': None, 'default_version': None, 'version_prefix': 'v',
               'global_guards': [], 'middlewares': [], 'validation_pipe': False, 'whitelist': False, 'evidence': {}, 'response_wraps': []}
        for prop, n, f, values, conditions in self.configuration_calls(service, app):
            args = self.ev.args_of(n)
            if prop == 'setGlobalPrefix' and args:
                v = values[0]
                if isinstance(v, Const) and isinstance(v.value, str) and not conditions:
                    cfg.pop('prefix_unknown', None)
                    cfg['prefix'] = v.value
                    cfg['exclude'] = []
                    cfg['evidence']['prefix'] = f.evidence(n, 'nest-global-prefix')
                    if getattr(v, 'env', None):
                        self.diagnostics.append({'code': 'PREFIX_FROM_ENV_DEFAULT', 'file': f.rel, 'line': line_of(n),
                                                 'message': 'Global prefix uses the source default of an environment variable: ' + v.value})
                else:
                    cfg['prefix'] = None
                    cfg['prefix_unknown'] = f.evidence(n, 'nest-global-prefix')
                    self.diagnostics.append({'code': 'DYNAMIC_GLOBAL_PREFIX', 'file': f.rel, 'line': line_of(n),
                                             'message': 'setGlobalPrefix argument or its activation is not static.'})
                if len(args) > 1:
                    o = values[1]
                    if isinstance(o, ObjV) and 'exclude' in o.props:
                        ex = self.ev.deref(self.ev.obj_get(o, 'exclude'))
                        for item in (ex.items if isinstance(ex, ArrV) else []):
                            item = self.ev.deref(item)
                            if isinstance(item, Const) and isinstance(item.value, str): cfg['exclude'].append((item.value, None))
                            elif isinstance(item, ObjV) and 'path' in item.props:
                                p = self.ev.obj_get(item, 'path')
                                m = text(item.props.get('method'), f.src) if hasattr(item.props.get('method'), 'type') else ''
                                meth = m.rsplit('.', 1)[-1] if m else None
                                if isinstance(p, Const): cfg['exclude'].append((p.value, None if meth in (None, 'ALL') else meth))
            elif prop == 'enableVersioning':
                if conditions:
                    cfg['prefix_unknown'] = f.evidence(n, 'nest-enable-versioning')
                    continue
                o = values[0] if values else None
                vtype = 'URI'
                cfg['default_version'] = cfg['version_selector'] = None
                if isinstance(o, ObjV):
                    if 'type' in o.props:
                        kind = self.ev.deref(self.ev.obj_get(o, 'type'))
                        vtype = kind.path[-1] if (isinstance(kind, ExtV) and kind.module == '@nestjs/common'
                                                  and kind.path[:-1] == ('VersioningType',)) else 'UNKNOWN'
                    selector = {'HEADER': 'header', 'MEDIA_TYPE': 'key'}.get(vtype)
                    if selector and selector in o.props:
                        value = self.ev.deref(self.ev.obj_get(o, selector))
                        if isinstance(value, Const) and isinstance(value.value, str) and value.value:
                            cfg['version_selector'] = value.value
                    if 'defaultVersion' in o.props:
                        dv = self.ev.deref(self.ev.obj_get(o, 'defaultVersion'))
                        cfg['default_version'] = self.version_values(dv, o.props['defaultVersion'], f)
                    if 'prefix' in o.props:
                        pv = self.ev.obj_get(o, 'prefix')
                        if isinstance(pv, Const): cfg['version_prefix'] = pv.value if pv.value not in (False, None) else ''
                cfg['versioning'] = vtype
                cfg['evidence']['versioning'] = f.evidence(n, 'nest-enable-versioning')
            elif prop == 'useGlobalGuards':
                for a in args: cfg['global_guards'].append((a, f, f.evidence(n, 'nest-global-guard')))
            elif prop == 'useGlobalPipes':
                if 'ValidationPipe' in text(n, f.src): cfg['validation_pipe'] = True
                if any(self.pipe_whitelist(a, f) for a in args): cfg['whitelist'] = True
            elif prop == 'useGlobalInterceptors' and args:
                unknown_ones = []
                for a in args:
                    wrap = self.interceptor_wrap(a, f)
                    if wrap is not None: cfg['response_wraps'].append(wrap)
                    elif not re.match(r'\s*new\s+ClassSerializerInterceptor\b', text(a, f.src)):
                        unknown_ones.append(re.sub(r'\s+', ' ', text(a, f.src))[:80])
                if unknown_ones:
                    self.diagnostics.append({'code': 'RESPONSE_INTERCEPTOR', 'file': f.rel, 'line': line_of(n), 'service': service,
                                             'interceptors': unknown_ones,
                                             'message': 'Global interceptor(s) ' + ', '.join(unknown_ones) + ' may wrap or transform response '
                                                        'bodies; response schemas show handler return values.'})
        files = app.module_files if app is not None else {
            rel for rel in self.ix.files if self.a.service_of(rel) == service
        }
        for rel in sorted(files):
            f = self.ix.files[rel]
            # APP_GUARD / APP_PIPE providers
            for m in re.finditer(rb'provide\s*:\s*APP_GUARD\s*,\s*(useClass|useExisting)\s*:\s*([A-Za-z_$][\w$]*)', f.src):
                name = m.group(2).decode()
                line = f.src[:m.start()].count(b'\n') + 1
                cfg['global_guards'].append((name, f, {'file': f.rel, 'line': line, 'rule': 'nest-app-guard'}))
            for m in re.finditer(rb'provide\s*:\s*APP_PIPE\s*,\s*useClass\s*:\s*ValidationPipe|provide\s*:\s*APP_PIPE[^}]*ValidationPipe', f.src):
                cfg['validation_pipe'] = True
                # `{ provide: APP_PIPE, useValue: new ValidationPipe({ whitelist: true }) }` (or useFactory returning it)
                ident = f.root.descendant_for_byte_range(m.end() - len(b'ValidationPipe'), m.end())
                if ident is not None and self.pipe_whitelist(ident.parent, f): cfg['whitelist'] = True
            cfg['middlewares'] += self.consumer_routes(f)
        self._service_cfg[key] = cfg
        return cfg

    def consumer_routes(self, f):
        """configure(consumer) { consumer.apply(A, B).exclude(...).forRoutes(...) } ->
        [(middleware nodes, targets, excludes, evidence, file)]; a target is ('path', pattern, method | None),
        ('controller', class key) or ('unknown',)."""
        out = []
        if b'forRoutes' not in f.src: return out
        stack = [f.root]
        while stack:
            n = stack.pop()
            stack.extend(n.named_children)
            fn = n.child_by_field_name('function') if n.type == 'call_expression' else None
            if fn is None or fn.type != 'member_expression' or text(fn.child_by_field_name('property'), f.src) != 'forRoutes':
                continue
            excludes, chain, prop = [], fn.child_by_field_name('object'), None
            while chain is not None and chain.type == 'call_expression':
                cfn = chain.child_by_field_name('function')
                prop = text(cfn.child_by_field_name('property'), f.src) if cfn is not None and cfn.type == 'member_expression' else None
                if prop == 'exclude':
                    excludes += self.route_infos(self.ev.args_of(chain), f); chain = cfn.child_by_field_name('object')
                else:
                    break
            if chain is None or chain.type != 'call_expression' or prop != 'apply':
                continue
            out.append((self.ev.args_of(chain), self.route_infos(self.ev.args_of(n), f), excludes,
                        f.evidence(n, 'nest-middleware-for-routes'), f))
        return out

    def route_infos(self, args, f):
        out = []
        for a in args:
            v = self.ev.deref(self.val(a, f))
            if isinstance(v, Const) and isinstance(v.value, str):
                out.append(('path', v.value, None))
            elif isinstance(v, ObjV) and 'path' in v.props:
                p = self.ev.deref(self.ev.obj_get(v, 'path'))
                m = text(v.props.get('method'), f.src) if hasattr(v.props.get('method'), 'type') else ''
                meth = m.rsplit('.', 1)[-1] if m else None
                out.append(('path', p.value, None if meth in (None, 'ALL') else meth) if isinstance(p, Const) and isinstance(p.value, str)
                           else ('unknown',))
            elif isinstance(v, ClassV):
                out.append(('controller', (v.file.rel, v.node.start_byte)))
            else:
                out.append(('unknown',))
        return out

    def route_middlewares(self, cfg, tail, verb, controller):
        """Middleware wrappers of the consumer.forRoutes() bindings that cover this route. A middleware is
        authentication when its own code reads the credential (AUTH_READ) and refuses the request without it."""
        def hit(t):
            return t[0] == 'controller' and t[1] == controller or \
                t[0] == 'path' and (t[2] is None or t[2] == verb) and route_matches(t[1], tail)
        out = []
        for mws, targets, excludes, ev, f in cfg['middlewares']:
            # an unread target or exclusion leaves the binding undecided: nothing is concluded from it
            if any(t[0] == 'unknown' for t in targets + excludes) or not any(map(hit, targets)) or any(map(hit, excludes)):
                continue
            for node in mws:
                v = self.val(node, f)
                if isinstance(v, InstV): v = v.cls
                w = {'name': text(node, f.src)[:120], 'kind': 'other', 'values': [], 'evidence': ev, 'scope': 'global',
                     'via': 'MiddlewareConsumer'}
                if isinstance(v, (ClassV, FuncV)) and v.node is not None:
                    body = text(v.node, v.file.src)
                    if AUTH_READ.search(body) and REJECTS.search(body):
                        w['kind'], w['basis'] = 'authentication', 'source'
                        if re.search(r'authorization|Bearer|jwt\.verify', body, re.I): w['scheme'] = 'bearerAuth'
                out.append(w)
        return out

    def pipe_whitelist(self, node, f):
        """`new ValidationPipe({ whitelist: true })` of @nestjs/common, the options object possibly a constant of another
        module -> True. Anything not statically settled -> False (request properties are then all kept)."""
        if node is None or node.type != 'new_expression': return False
        c = node.child_by_field_name('constructor')
        if c is None or c.type != 'identifier' or text(c, f.src) != 'ValidationPipe': return False
        b = self.ix.lookup(f, c, 'ValidationPipe')
        if b is None or b.kind != 'import' or b.spec != '@nestjs/common': return False
        args = self.ev.args_of(node)
        o = self.val(args[0], f) if args else None
        w = self.ev.deref(self.ev.obj_get(o, 'whitelist')) if isinstance(o, ObjV) and 'whitelist' in o.props else None
        return isinstance(w, Const) and w.value is True

    def interceptor_wrap(self, arg, f):
        """`new TransformInterceptor()` whose intercept() is `next.handle().pipe(map((data) => ({ success: true, data, ... })))`:
        -> (object literal node, parameter name, file, class name). Anything else (other operators, spreads, several maps) -> None."""
        try:
            self.ev.begin_unit()
            v = self.val(arg, f)
        except Exception:
            return None
        cls = v.cls if isinstance(v, InstV) else None
        if not isinstance(cls, ClassV): return None
        body = cls.node.child_by_field_name('body')
        meth = next((m for m in (body.named_children if body is not None else []) if m.type == 'method_definition' and
                     text(m.child_by_field_name('name'), cls.file.src) == 'intercept'), None)
        if meth is None: return None
        src = cls.file.src
        found = []
        stack = [meth.child_by_field_name('body')] if meth.child_by_field_name('body') is not None else []
        while stack:
            n = stack.pop()
            stack.extend(n.named_children)
            if n.type != 'call_expression': continue
            fn = n.child_by_field_name('function')
            name = text(fn, src).rsplit('.', 1)[-1] if fn is not None else ''
            if name in ('map', 'switchMap', 'mergeMap', 'concatMap', 'tap', 'catchError'):
                found.append(n)
        maps = [n for n in found if text(n.child_by_field_name('function'), src).rsplit('.', 1)[-1] == 'map']
        if len(maps) != 1 or len(found) != 1: return None
        args = self.ev.args_of(maps[0])
        cb = args[0] if len(args) == 1 else None
        if cb is None or cb.type != 'arrow_function': return None
        params = param_patterns(cb)
        if len(params) != 1 or params[0][1] is None or params[0][1].type != 'identifier': return None
        pname = text(params[0][1], src)
        obj = cb.child_by_field_name('body')
        while obj is not None and obj.type == 'parenthesized_expression': obj = obj.named_children[0] if obj.named_children else None
        if obj is None or obj.type != 'object' or any(c.type == 'spread_element' for c in obj.named_children): return None
        if not any((c.type == 'shorthand_property_identifier' and text(c, src) == pname) or
                   (c.type == 'pair' and text(c.child_by_field_name('value'), src) == pname) for c in obj.named_children):
            return None
        return (obj, pname, cls.file, cls.name, meth)

    def wrap_response(self, schema, wrap):
        """Handler response schema -> the global interceptor's envelope with the handler value at its `data` position."""
        obj, pname, wf, cname, meth = wrap
        props, required = {}, []
        frame = Frame(wf, meth, Ctx(wf, {}))
        for c in obj.named_children:
            if c.type == 'shorthand_property_identifier':
                key, val = text(c, wf.src), c
            elif c.type == 'pair':
                k = c.child_by_field_name('key')
                key, val = (string_value(k, wf.src) if k.type == 'string' else text(k, wf.src)), c.child_by_field_name('value')
            else:
                continue
            if text(val, wf.src) == pname: props[key] = copy.deepcopy(schema)
            else:
                try: props[key] = self.ha.infer(val, frame)
                except RecursionError: props[key] = unknown('inference-recursion')
            required.append(key)
        return {'type': 'object', 'properties': props, 'required': required,
                'x-sade-origin': 'global interceptor ' + cname + ' (' + wf.rel + ':' + str(line_of(obj)) + ')'}

    def version_values(self, v, node, f):
        versions = []
        for item in (v.items if isinstance(v, ArrV) else [v]):
            item = self.ev.deref(item)
            if isinstance(item, Const) and isinstance(item.value, str):
                versions.append(item.value)
            elif isinstance(item, ExtV) and item.module == '@nestjs/common' and item.path == ('VERSION_NEUTRAL',):
                versions.append(NEUTRAL_VERSION)
            else:
                versions.append(UNKNOWN_VERSION)
        if isinstance(v, ArrV) and not v.complete:
            versions.append(UNKNOWN_VERSION)
        return list(dict.fromkeys(versions))

    # ---------- modules / RouterModule ----------
    def module_maps(self):
        if self._module_prefix is not None: return
        self._module_prefix, self._controller_module = {}, {}
        for rel in sorted(self.ix.files):
            f = self.ix.files[rel]
            if b'@Module' not in f.src and b'RouterModule' not in f.src: continue
            stack = [f.root]
            while stack:
                n = stack.pop()
                stack.extend(n.named_children)
                if n.type in CLASS_TYPES:
                    for d in decorators_of(n):
                        name, args = decorator_parts(d, f.src)
                        if name != 'Module' or not args: continue
                        o = self.val(args[0], f)
                        if not isinstance(o, ObjV) or 'controllers' not in o.props: continue
                        arr = self.ev.deref(self.ev.obj_get(o, 'controllers'))
                        for c in (arr.items if isinstance(arr, ArrV) else []):
                            c = self.ev.deref(c)
                            if isinstance(c, ClassV): self._controller_module[(c.file.rel, c.node.start_byte)] = (f.rel, n.start_byte)
                if n.type == 'call_expression':
                    fn = n.child_by_field_name('function')
                    if fn is not None and re.search(r'RouterModule\.(register|forRoutes)$', text(fn, f.src)):
                        args = self.ev.args_of(n)
                        if args: self.router_routes(self.val(args[0], f), '', f)

    def router_routes(self, arr, prefix, f, depth=0):
        if depth > 8: return
        for item in (arr.items if isinstance(arr, ArrV) else []):
            item = self.ev.deref(item)
            if isinstance(item, ClassV):
                self._module_prefix.setdefault((item.file.rel, item.node.start_byte), prefix)
                continue
            if not isinstance(item, ObjV): continue
            p = self.ev.obj_get(item, 'path') if 'path' in item.props else Const('')
            path = join_path(prefix, p.value) if isinstance(p, Const) and isinstance(p.value, str) else None
            if path is None:
                self.diagnostics.append({'code': 'DYNAMIC_ROUTER_MODULE_PATH', 'file': f.rel, 'message': 'RouterModule path is not static.'})
                continue
            if 'module' in item.props:
                m = self.ev.deref(self.ev.obj_get(item, 'module'))
                if isinstance(m, ClassV): self._module_prefix[(m.file.rel, m.node.start_byte)] = path
            if 'children' in item.props:
                self.router_routes(self.ev.deref(self.ev.obj_get(item, 'children')), path, f, depth + 1)

    def module_prefix(self, f, cls):
        self.module_maps()
        mod = self._controller_module.get((f.rel, cls.start_byte))
        if mod is None: return ''
        return self._module_prefix.get(mod, '')

    # ---------- public / roles decorators ----------
    def public_decorators(self):
        if self._public is not None: return self._public
        names = set(PUBLIC_DECORATORS)
        self._public_keys, self._public_options = {}, {}
        for rel, f in self.ix.files.items():
            if b'SetMetadata' not in f.src: continue
            for m in re.finditer(rb'(?:const|function)\s+([A-Z]\w*)\s*=?\s*(?:\([^)]*\)\s*(?::\s*\w+\s*)?=>|\([^)]*\)\s*\{\s*return)\s*SetMetadata\(\s*([^,]+),\s*true', f.src):
                key = m.group(2).decode()
                # ALLOW_DURING_IMPERSONATION, SKIP_LOGGING ...: other metadata, not an opening of the route
                if PUBLIC_KEY.search(key):
                    names.add(m.group(1).decode()); self._public_keys[m.group(1).decode()] = key
            # option form: Authenticated = (options = {}) => SetMetadata(AUTH_ROUTE, options), opened by @Authenticated({ public: true })
            for m in re.finditer(rb'(?:const|function)\s+([A-Z]\w*)\s*=?\s*(?:<[^>()]*>)?\(\s*(\w+)', f.src):
                body = re.split(rb'\n(?:export\s+)?(?:const|function|class)\s', f.src[m.end():m.end() + 1200], maxsplit=1)[0]
                km = re.search(rb'SetMetadata\(\s*([^,()]+?)\s*,\s*' + re.escape(m.group(2)) + rb'\s*\)', body)
                if km: self._public_options[m.group(1).decode()] = km.group(1).decode()
        self._public = names
        return names

    def login_redirect_strategies(self):
        """Names of the project's passport strategies built on an OAuth / OIDC / SAML login package:
        `class GoogleStrategy extends PassportStrategy(Strategy, 'google')` with Strategy from passport-google-oauth20."""
        if getattr(self, '_redirects', None) is not None: return self._redirects
        self._redirects = set()
        for f in self.ix.files.values():
            if b'PassportStrategy' not in f.src: continue
            src = f.src.decode('utf-8', 'replace')
            imported = {}
            for m in re.finditer(r"""import\s*(?:type\s+)?\{([^}]*)\}\s*from\s*['"]([^'"]+)['"]""", src):
                for part in m.group(1).split(','):
                    names = part.replace('type ', '').split(' as ')
                    if names[0].strip(): imported[names[-1].strip()] = m.group(2)
            for m in re.finditer(r"""import\s*\*\s*as\s+(\w+)\s+from\s*['"]([^'"]+)['"]""", src):
                imported[m.group(1)] = m.group(2)
            for m in re.finditer(r"""PassportStrategy\(\s*([\w$.]+)\s*(?:,\s*['"`]([^'"`]+)['"`])?""", src):
                package = imported.get(m.group(1).split('.')[0])
                if package in LOGIN_REDIRECT_STRATEGIES:
                    self._redirects.add(m.group(2) or LOGIN_REDIRECT_STRATEGIES[package])
        return self._redirects

    def opens_route(self, dname, dargs, src):
        """The decorator makes the route public: @Public(), or an option-form decorator given `{ public: true }`."""
        if dname in self.public_decorators(): return True
        return dname in self._public_options and any(PUBLIC_OPTION.search(text(a, src)) for a in dargs)

    def honors_public(self, guard_src, dname):
        """The guard's file reads the metadata the public decorator sets (its key, or a `public` flag for the
        well-known decorator names that come without a key in source)."""
        key = self._public_keys.get(dname) or self._public_options.get(dname)
        if key:
            return key.strip('\'"`').split('.')[-1].encode() in guard_src
        return re.search(rb'isPublic|IS_PUBLIC|\.public\b|' + re.escape(dname.encode()), guard_src, re.I) is not None

    # ---------- controllers ----------
    def class_chain(self, f, cls, name, service):
        """[(ClassV, type-variable bindings)] from the controller class up its `extends` chain: generic base classes
        (`extends Base<Tag>` binds T), plain inheritance and mixin factories (`extends createCrud(Tag)`, evaluated
        statically). A base class that cannot be read from source is reported: routes it declares would be missing."""
        chain, seen = [], set()
        cv, tv = ClassV(cls, f, {}, name), {}
        while cv is not None and len(chain) < 10:
            key = (cv.file.rel, cv.node.start_byte)
            if key in seen: break
            seen.add(key)
            chain.append((cv, tv))
            heritage = next((c for c in cv.node.children if c.type == 'class_heritage'), None)
            ext = next((x for x in (heritage.named_children if heritage is not None else []) if x.type == 'extends_clause'), None)
            if ext is None: break
            val = ext.child_by_field_name('value') or (ext.named_children[0] if ext.named_children else None)
            targs = ext.child_by_field_name('type_arguments')
            try:
                self.ev.begin_unit()
                sup = self.ev.deref(self.ev.superclass(cv))
            except Exception as exc:
                sup = Unknown('superclass evaluation failed: ' + type(exc).__name__)
            if isinstance(sup, ClassV):
                params = self.sc.type_params(sup.node, sup.file)
                args = [c for c in (targs.named_children if targs is not None else []) if c.type != 'comment']
                ntv = {}
                for p, a in zip(params, args):
                    try: ntv[p] = self.sc.ts(a, cv.file, tv)
                    except RecursionError: pass
                cv, tv = sup, ntv
                continue
            label = text(val, cv.file.src)[:80] if val is not None else '?'
            if isinstance(sup, ExtV) and sup.module.startswith('@nestjs/'): break
            self.unresolved.append({'service': service, 'file': cv.file.rel, 'line': line_of(ext),
                                    'reason': 'controller ' + name + ' extends ' + label + ', which is not resolvable from the scanned source '
                                              '(' + ('external module ' + sup.module if isinstance(sup, ExtV) else 'computed base class') +
                                              '); routes declared on that base class are not listed', 'nest_method': name})
            break
        return chain

    def composed(self, dec, f, depth=0):
        """Custom method decorator built with applyDecorators(Get(path), HttpCode(202), UseGuards(G), ...) -> the decorators it
        applies, each as (name, argument nodes, node, file, evaluation context). The decorator factory is evaluated
        statically with its call arguments bound, so `GetList('custom')` yields Get('custom')."""
        inner = dec.named_children[0] if dec.named_children else None
        if inner is None or inner.type not in ('call_expression', 'identifier', 'member_expression'): return []
        fn = inner.child_by_field_name('function') if inner.type == 'call_expression' else inner
        while fn is not None and fn.type == 'member_expression': fn = fn.child_by_field_name('object')
        if fn is None or fn.type != 'identifier': return []
        b = self.ix.lookup(f, fn, text(fn, f.src))
        if b is None: return []
        if b.kind == 'import' and self.ix.resolve_module(f.rel, b.spec) is None: return []   # library decorator: nothing to expand
        try:
            self.ev.begin_unit()
            val = self.ev.deref(self.ev.ev(inner, Ctx(f, {})))
            return self.applied(val, depth)
        except Exception as exc:
            self.diagnostics.append({'code': 'ANALYSIS_ERROR', 'file': f.rel, 'line': line_of(dec),
                                     'message': 'Custom decorator expansion failed: ' + type(exc).__name__ + '; routes it declares may be missing.'})
            return []

    def applied(self, val, depth):
        if not (isinstance(val, CallV) and isinstance(val.callee, ExtV) and val.callee.path[-1:] == ('applyDecorators',)) or depth > 3:
            return []
        out = []
        for a in val.args:
            node = a
            if a.type == 'call_expression':
                fn = a.child_by_field_name('function')
                callee = self.ev.deref(self.ev.ev(fn, val.ctx))
                if isinstance(callee, FuncV):
                    out += self.applied(self.ev.deref(self.ev.ev(a, val.ctx)), depth + 1)
                    continue
                name = callee.path[-1] if isinstance(callee, ExtV) and callee.path else text(fn, val.file.src).rsplit('.', 1)[-1]
                out.append((name, self.ev.args_of(a), node, val.file, val.ctx))
            elif a.type in ('identifier', 'member_expression'):
                v = self.ev.deref(self.ev.ev(a, val.ctx))
                if isinstance(v, CallV): out += self.applied(v, depth + 1)
                else: out.append((text(a, val.file.src).rsplit('.', 1)[-1], [], node, val.file, val.ctx))
        return out

    def request_mapping(self, args, ctx):
        """RequestMapping({ path, method }) -> (verb or None when not static, path value). Nest defaults: GET, '/'."""
        o = self.ev.deref(self.ev.ev(args[0], ctx)) if args else None
        if o is not None and not isinstance(o, ObjV): return None, None
        pv = self.ev.deref(self.ev.obj_get(o, 'path')) if o is not None and 'path' in o.props else Const('')
        if o is None or 'method' not in o.props: return 'GET', pv
        mv = self.ev.deref(self.ev.obj_get(o, 'method'))
        name = None
        if isinstance(mv, ExtV) and len(mv.path) >= 2 and mv.path[-2] == 'RequestMethod': name = mv.path[-1]
        elif isinstance(mv, Const) and isinstance(mv.value, int) and 0 <= mv.value < len(REQUEST_METHODS): name = REQUEST_METHODS[mv.value]
        elif isinstance(mv, Const) and isinstance(mv.value, str): name = mv.value.upper()
        if name == 'ALL': return '*', pv
        return (name if name in ('GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD') else None), pv

    def controller_ops(self, f, cls, decs, service=None, cfg=None):
        src = f.src
        service = service if service is not None else self.a.service_of(f.rel)
        cfg = cfg if cfg is not None else self.service_config(service)
        name = text(cls.child_by_field_name('name'), src)
        ctrl = next(((p, d) for p, d in decs if p[0] == 'Controller'), None)
        (cname, cargs), cnode = ctrl
        prefixes, cversion, host = [''], None, None
        if cargs:
            v = self.val(cargs[0], f)
            if isinstance(v, Const) and isinstance(v.value, str): prefixes = [v.value]
            elif isinstance(v, ArrV) and all(isinstance(x, Const) for x in v.items): prefixes = [x.value for x in v.items]
            elif isinstance(v, ObjV):
                pv = self.ev.deref(self.ev.obj_get(v, 'path')) if 'path' in v.props else Const('')
                if isinstance(pv, Const): prefixes = [pv.value]
                elif isinstance(pv, ArrV): prefixes = [x.value for x in pv.items if isinstance(x, Const)]
                else: prefixes = [None]
                if 'version' in v.props:
                    cversion = self.version_values(self.ev.deref(self.ev.obj_get(v, 'version')), v.props['version'], f)
                if 'host' in v.props: host = self.sc.py(self.ev.obj_get(v, 'host'))
            else:
                prefixes = [None]
        class_decs = {p[0]: (p[1], d) for p, d in decs}
        if 'Version' in class_decs and class_decs['Version'][0]:
            cversion = self.version_values(self.val(class_decs['Version'][0][0], f), class_decs['Version'][0][0], f)
        mprefix = self.module_prefix(f, cls)
        tags, tag_origin = self.class_tags(decs, f, name)
        ops = []
        inst = InstV(ClassV(cls, f, {}, name), cls, typed=True)
        # own methods first, then inherited ones; a method redeclared in a subclass hides the base declaration (NestJS reads
        # route metadata from the most derived prototype method)
        declared = set()
        for level, (cv, tv) in enumerate(self.class_chain(f, cls, name, service)):
            mf = cv.file
            body = cv.node.child_by_field_name('body')
            for m in (body.named_children if body is not None else []):
                if m.type != 'method_definition' or self.ev.is_static(m): continue
                mname = text(m.child_by_field_name('name'), mf.src)
                if mname in declared: continue
                declared.add(mname)
                mdecs = [(decorator_parts(d, mf.src), d) for d in decorators_of(m)]
                verbs = [(HTTP_DECORATORS[p[0]], p[1], d, None) for p, d in mdecs if p[0] in HTTP_DECORATORS]
                extra = {'composed': [], 'decorators': []}
                for p, d in mdecs:
                    if p[0] == 'RequestMapping' and self.nest_decorator(mf, d):
                        verb, pv = self.request_mapping(p[1], Ctx(mf, {}))
                        if verb is None:
                            self.unresolved.append({'service': service, 'file': mf.rel, 'line': line_of(d), 'nest_method': name + '.' + mname,
                                                    'reason': '@RequestMapping method is not a static RequestMethod value'})
                        else: verbs.append((verb, p[1], d, (pv, d, mf)))
                        continue
                    if p[0] in HTTP_DECORATORS or not p[0][:1].isupper(): continue
                    applied = self.composed(d, mf)
                    if not applied: continue
                    extra['decorators'].append(p[0])
                    for (aname, aargs, anode, af, actx) in applied:
                        extra['composed'].append((aname, aargs, anode, af, actx, d))
                        if aname in HTTP_DECORATORS:
                            pv = self.ev.deref(self.ev.ev(aargs[0], actx)) if aargs else Const('')
                            verbs.append((HTTP_DECORATORS[aname], aargs, d, (pv, anode, af)))
                        elif aname == 'RequestMapping':
                            verb, pv = self.request_mapping(aargs, actx)
                            if verb is None:
                                self.unresolved.append({'service': service, 'file': af.rel, 'line': line_of(anode), 'nest_method': name + '.' + mname,
                                                        'reason': 'RequestMapping method in custom decorator @' + p[0] + ' is not a static RequestMethod value'})
                            else: verbs.append((verb, aargs, d, (pv, anode, af)))
                if not verbs: continue
                mdict = {p[0]: (p[1], d) for p, d in mdecs}
                mversion = cversion
                if 'Version' in mdict and mdict['Version'][0]:
                    mversion = self.version_values(self.val(mdict['Version'][0][0], mf), mdict['Version'][0][0], mf)
                for verb, vargs, vdec, pre in verbs:
                    paths = ['']
                    if pre is not None or vargs:
                        pv = pre[0] if pre is not None else self.val(vargs[0], mf)
                        if isinstance(pv, Const) and isinstance(pv.value, str): paths = [pv.value]
                        elif isinstance(pv, Const) and pv.value is None: paths = ['']
                        elif isinstance(pv, ArrV) and all(isinstance(x, Const) for x in pv.items): paths = [x.value for x in pv.items]
                        else:
                            expr = text(vargs[0], (pre[2] if pre is not None else mf).src)[:80] if vargs else '?'
                            self.unresolved.append({'service': service, 'file': mf.rel, 'line': line_of(vdec),
                                                    'reason': 'route path is not a static string: ' + expr, 'nest_method': name + '.' + mname})
                            continue
                    for cp in prefixes:
                        if cp is None:
                            self.unresolved.append({'service': service, 'file': f.rel, 'line': line_of(cnode),
                                                    'reason': 'controller path is not a static string', 'nest_method': name + '.' + mname})
                            continue
                        for p in paths:
                            for version in (mversion or cfg['default_version'] or [None]):
                                self._cur = {'tv': tv, 'extra': extra, 'mf': mf, 'base': cv.name if level else None, 'pre': pre}
                                try:
                                    ops.append(self.operation(f, cls, name, m, mname, mdecs, mdict, class_decs, decs, verb, cp, p, version,
                                                              mprefix, cfg, service, tags, tag_origin, inst, vdec, host))
                                    if self.ir is not None: self.ir.keep(ops[-1], f, cls, cfg, version, mprefix, cp, p, verb, vdec)
                                finally:
                                    self._cur = {}
        return [o for o in ops if o is not None]

    def tsx(self, t, f):
        """TypeScript type -> schema with the current controller's generic bindings (T of a generic base class)."""
        return self.sc.ts(t, f, (getattr(self, '_cur', None) or {}).get('tv') or None)

    def class_tags(self, decs, f, name):
        for p, d in decs:
            if p[0] == 'ApiTags' and p[1]:
                vals = [self.py(a, f) for a in p[1]]
                vals = [str(v) for v in vals if isinstance(v, str)]
                if vals: return vals, 'openapi-annotation'
        return [re.sub(r'Controller$', '', name) or name], 'class-name'

    def full_path(self, cfg, version, mprefix, cp, p, verb):
        tail = join_path(join_path(mprefix, cp), p)
        excluded = any((meth is None or meth == verb) and route_matches(ex, tail) for ex, meth in cfg['exclude'])
        base = ''
        if cfg['prefix'] and not excluded: base = '/' + cfg['prefix'].strip('/')
        if cfg['versioning'] == 'URI' and isinstance(version, str) and version:
            base = join_path(base, (cfg['version_prefix'] or '') + version)
        return join_path(base, tail), excluded

    # ---------- one operation ----------
    def operation(self, f, cls, cname, m, mname, mdecs, mdict, class_decs, decs, verb, cp, p, version, mprefix, cfg, service,
                  tags, tag_origin, inst, vdec, host):
        cur = getattr(self, '_cur', None) or {}
        mf = cur.get('mf') or f                 # file declaring the method (a base class file for inherited routes)
        raw, excluded = self.full_path(cfg, version, mprefix, cp, p, verb)
        path, patterns, optional, wildcard, reason = express_path(raw)
        if self.a.applications is not None and cfg.get('prefix_unknown'):
            path = None
        if reason:
            self.unresolved.append({'service': service, 'file': mf.rel, 'line': line_of(vdec), 'reason': reason, 'nest_method': cname + '.' + mname})
            return None
        handler = re.sub(r'\.[cm]?tsx?$', '', f.rel) + '.' + cname + '.' + mname
        identity = f'{service}|{verb}|{path}|{handler}'
        selector = cfg.get('version_selector')
        version_kind = cfg.get('versioning')
        request_version = None
        if version_kind in ('HEADER', 'MEDIA_TYPE'):
            state = 'neutral' if version is NEUTRAL_VERSION else 'exact' if isinstance(version, str) and selector else 'unresolved'
            request_version = {'kind': version_kind.lower(), 'state': state,
                               'file': mf.rel, 'line': line_of(vdec), 'handler': handler}
            if version_kind == 'MEDIA_TYPE':
                request_version['header'] = 'Accept'
                if selector: request_version['key'] = selector
            elif selector:
                request_version['header'] = selector
            if isinstance(version, str): request_version['value'] = version
            identity += repr((version_kind, selector, state, request_version.get('value')))
        if version is UNKNOWN_VERSION and version_kind == 'URI':
            path = None
        oid = hashlib.sha256(identity.encode()).hexdigest()[:20]
        op = {'id': oid, 'service': service, 'method': verb, 'path': path, 'source': mf.evidence(vdec, 'nest-route-decorator'),
              'handler': handler, 'operation_name': mname, 'framework': 'nestjs', 'tags': list(tags), 'tag_origin': tag_origin,
              'parameters': [], 'request_bodies': {}, 'request_schema': None, 'responses': {}, 'diagnostics': [],
              'scope': 'source-declared-not-runtime-verified', 'nest': {'controller': cname, 'method': mname}}
        if cur.get('base'):
            op['nest']['inherited_from'] = cur['base']
            op['diagnostics'].append({'code': 'NEST_INHERITED_ROUTE', 'message': 'Route declared on base class ' + cur['base'] + ' (' + mf.rel + ':' +
                                      str(line_of(vdec)) + ') and served by controller ' + cname + '.'})
        if cur.get('pre') is not None:
            pnode, pfile = cur['pre'][1], cur['pre'][2]
            deco = next((p2[0] for p2, d2 in mdecs if d2 == vdec), '?')
            op['nest']['composed_decorator'] = deco
            op['route_decorator_evidence'] = pfile.evidence(pnode, 'nest-applyDecorators')
            op['diagnostics'].append({'code': 'NEST_COMPOSED_DECORATOR', 'message': 'Route comes from custom decorator @' + deco + ' (applyDecorators, ' +
                                      pfile.rel + ':' + str(line_of(pnode)) + ').'})
        if raw != path: op['raw_path'] = raw
        if patterns: op['path_patterns'] = patterns
        if optional: op['optional_segments'] = optional
        if wildcard: op['wildcard'] = wildcard
        if isinstance(version, str): op['nest']['version'] = version
        elif version is NEUTRAL_VERSION: op['nest']['version'] = 'NEUTRAL'
        if request_version: op['request_versions'] = [request_version]
        if version_kind and version_kind != 'URI' and request_version is None:
            op['diagnostics'].append({'code': 'NON_URI_VERSIONING', 'message': 'Request matching for versioning type '
                                      + version_kind + ' could not be resolved.'})
        if host: op['nest']['host'] = host
        if verb == '*': op['diagnostics'].append({'code': 'ALL_METHODS_ROUTE', 'message': '@All() matches every HTTP method.'})
        if cfg.get('prefix_unknown'):
            op['diagnostics'].append({'code': 'DYNAMIC_GLOBAL_PREFIX', 'message': 'Global path configuration is not statically known.'})
        if excluded: op['nest']['global_prefix_excluded'] = True
        mtags = mdict.get('ApiTags')
        if mtags and mtags[0]:
            vals = [str(x) for x in (self.py(a, mf) for a in mtags[0]) if isinstance(x, str)]
            if vals: op['tags'], op['tag_origin'] = vals, 'openapi-annotation'
        self._route = (join_path(join_path(mprefix, cp), p), verb, (f.rel, cls.start_byte))   # for consumer.forRoutes()
        try:
            self.ev.begin_unit()
            self.analyse(op, f, cls, m, mdict, class_decs, mdecs, decs, verb, path, cfg, service, inst, mname)
        except Exception as exc:            # keep the declared route; report what could not be analysed
            code = 'ANALYSIS_BUDGET_EXCEEDED' if isinstance(exc, BudgetExceeded) else \
                'ANALYSIS_RECURSION_LIMIT' if isinstance(exc, RecursionError) else 'ANALYSIS_ERROR'
            op['diagnostics'].append({'code': code, 'message': 'Handler analysis failed: ' + type(exc).__name__ + (': ' + str(exc)[:160] if str(exc) else ''),
                                      'line': line_of(m)})
        op.setdefault('documentation', {'summary': name_words(mname), 'description': None, 'x-sade-origin': 'name-derived'})
        op.setdefault('access', {'authentication_declared': False, 'authorization_declared': False, 'rate_limited': False, 'requirements': [],
                                 'wrappers': [], 'basis': 'Access analysis did not complete for this operation.'})
        return op

    def analyse(self, op, f, cls, m, mdict, class_decs, mdecs, decs, verb, path, cfg, service, inst, mname):
        mf = (getattr(self, '_cur', None) or {}).get('mf') or f
        fv = FuncV(m, mf, {}, inst, mname, inst.cls)
        self.a.handler_funcs[op['id']] = fv      # code-worker: the handler, where flows and privacy start
        facts = HandlerFacts()
        # ValidationPipe({ whitelist: true }) global, on the controller or on the route strips undecorated DTO properties
        whitelist = cfg.get('whitelist') or any(self.pipe_whitelist(a, af) for d, af in ((mdict.get('UsePipes'), mf), (class_decs.get('UsePipes'), f))
                                                 if d for a in d[0])
        res_param = self.params(op, m, mf, mdict, facts, path, fv, whitelist)
        self.request_body(op, facts, mdict, mf)
        self.responses(op, m, mf, fv, mdict, class_decs, verb, res_param, facts, cfg)
        self.documentation(op, m, mf, mdict)
        self.access(op, f, cls, mdecs, decs, cfg, service, mf, route=self._route)
        # code-worker: interceptors, guards, pipes and exception filters on this route (and pipes given to a parameter
        # decorator: @Body(new TrimPipe())) run code the privacy trace does not follow
        def first_name(node, src):
            return re.match(r'\s*(?:new\s+)?([\w$]*)', text(node, src)).group(1)
        # the privacy trace reads those in source (code-worker privacy.request_path); the rest keep it partial
        components = self.a.nest_components.setdefault(op['id'], [])
        for key in NEST_NOT_TRACED:
            used = [(a, mf) for a in (mdict.get(key) or [[]])[0] or []] + [(a, f) for a in (class_decs.get(key) or [[]])[0] or []]
            components.extend((key, a, af) for a, af in used if first_name(a, af.src) not in NEST_QUIET[key])
        for _, _, _, _, pdecs in param_patterns(m):
            for d in pdecs or []:
                dname, dargs = decorator_parts(d, mf.src)
                if dname in ('Body', 'Query', 'Param', 'Headers'):
                    components.extend(('UsePipes', a, mf) for a in dargs if a.type not in ('string', 'template_string')
                                      and first_name(a, mf.src) not in NEST_QUIET['UsePipes'])
        if cfg.get('validation_pipe') or mdict.get('UsePipes') or class_decs.get('UsePipes'):
            if op['request_bodies'] or any(p['in'] in ('query', 'path') for p in op['parameters']):
                op['responses'].setdefault('400', []).append({'media_type': 'application/json', 'schema': copy.deepcopy(NEST_EXCEPTION_BODY),
                    'evidence': [cfg['evidence'].get('prefix') or op['source']], 'origin': 'ValidationPipe rejects invalid input', 'reachability': 'possible'})
        return op

    # ---------- parameters ----------
    def params(self, op, m, f, mdict, facts, path, fv=None, whitelist=False):
        src = f.src
        names = re.findall(r'\{([^{}]+)\}', path)
        params = {}
        res_param = None
        uploads = self.upload_fields(mdict, f)
        for i, pattern, tnode, default, pdecs in param_patterns(m):
            pname = text(pattern, src) if pattern is not None else ''
            optional = pattern is not None and pattern.parent is not None and pattern.parent.type == 'optional_parameter'
            for d in pdecs:
                dname, dargs = decorator_parts(d, src)
                ev = f.evidence(d, 'nest-param-decorator')
                key = string_value(dargs[0], src) if dargs else None
                if dargs and key is None and dargs[0].type in ('identifier', 'member_expression'):
                    kv = self.val(dargs[0], f)
                    if isinstance(kv, Const) and isinstance(kv.value, str): key = kv.value
                pipes = [a for a in dargs[1:]] if key is not None else list(dargs)
                strip = whitelist or any(self.pipe_whitelist(a, f) for a in pipes)
                if dname in ('Res', 'Response'):
                    passthrough = any(re.search(r'passthrough\s*:\s*true', text(a, src)) for a in dargs)
                    res_param = (pname, passthrough)
                    continue
                if dname in IGNORED_PARAM_DECORATORS: continue
                if dname == 'Param':
                    if key is not None:
                        s = self.param_schema(tnode, f, pipes)
                        params[('path', key)] = self.pentry(key, 'path', True, s, ev, '@Param')
                    else:
                        for k, ps, req in self.dto_props(tnode, f):
                            params[('path', k)] = self.pentry(k, 'path', True, ps, ev, '@Param() dto')
                elif dname == 'Query':
                    if key is not None:
                        s = self.param_schema(tnode, f, pipes)
                        req = not optional and self.pipe_required(pipes, f)
                        dflt = self.default_pipe(pipes, f)
                        if dflt is not None: s = {**s, 'default': dflt}; req = False
                        params[('query', key)] = self.pentry(key, 'query', req, s, ev, '@Query')
                    else:
                        props = self.dto_props(tnode, f, strip)
                        for k, ps, req in props:
                            params[('query', k)] = self.pentry(k, 'query', req, ps, ev, '@Query() dto')
                        if not props and pattern is not None:
                            # no DTO says which keys: the ones the code reads off the whole query object
                            keys, complete = self.query_keys(fv, pattern, pname)
                            for k, kev in keys.items():
                                params.setdefault(('query', k), self.pentry(k, 'query', False, {'type': 'string'}, kev, '@Query() read'))
                            if not complete:
                                op['diagnostics'].append({'code': 'DYNAMIC_QUERY', 'at': '/fields/request/parameters', 'message': '@Query() ' + pname[:40] +
                                                          ' has no type and is passed on where its keys are not read; accepted query parameters may be missing.'})
                elif dname == 'Headers':
                    if key is not None:
                        params[('header', key.lower())] = self.pentry(key.lower(), 'header', False, self.param_schema(tnode, f, pipes), ev, '@Headers')
                elif dname == 'Body':
                    if key is not None:
                        s = self.param_schema(tnode, f, pipes) if tnode is not None else {}
                        facts.body_fields[key] = (s, not optional, ev)
                    else:
                        s = self.tsx(tnode, f) if tnode is not None else unknown('untyped-body', '@Body() parameter has no type.')
                        array_strip = False
                        for a in pipes:
                            if 'ParseArrayPipe' in text(a, src) and a.type in ('new_expression', 'call_expression'):
                                pargs = self.ev.args_of(a)
                                o = self.val(pargs[0], f) if pargs else None
                                cls = self.ev.deref(self.ev.obj_get(o, 'items')) if isinstance(o, ObjV) and 'items' in o.props else None
                                if isinstance(cls, ClassV): s = {'type': 'array', 'items': self.sc.class_ref(cls.node, cls.file)}
                                w = self.ev.deref(self.ev.obj_get(o, 'whitelist')) if isinstance(o, ObjV) and 'whitelist' in o.props else None
                                array_strip = isinstance(w, Const) and w.value is True
                        # ValidationPipe skips Array / Object metatypes (toValidate): an array body loses properties only
                        # through ParseArrayPipe({ items, whitelist: true }), which validates each item with its own options
                        if (array_strip if s.get('type') == 'array' else strip): s = self.sc.whitelisted(s)
                        facts.body_schemas.append((s, ev, '@Body() ' + (text(tnode, src) if tnode is not None else '')))
                        op['request_body_required'] = True
                elif dname in ('UploadedFile', 'UploadedFiles'):
                    facts.__dict__['multipart'] = True
                    if uploads:
                        for name, s, uev in uploads: facts.files[name] = (s, uev)
                    else:
                        facts.files['file' if dname == 'UploadedFile' else 'files'] = ({'type': 'string', 'format': 'binary'} if dname == 'UploadedFile' else
                                                                                       {'type': 'array', 'items': {'type': 'string', 'format': 'binary'}}, ev)
                        op['diagnostics'].append({'code': 'UPLOAD_FIELD_NAME_ASSUMED', 'message': 'No FileInterceptor field name found; the parameter name is used.'})
                else:
                    op.setdefault('nest', {}).setdefault('custom_param_decorators', []).append(dname)
        # swagger @ApiParam / @ApiQuery / @ApiHeader documentation
        for (dname, dargs), d in [(decorator_parts(x, src), x) for x in decorators_of(m)]:
            if dname not in ('ApiParam', 'ApiQuery', 'ApiHeader') or not dargs: continue
            o = self.val(dargs[0], f)
            if not isinstance(o, ObjV) or 'name' not in o.props: continue
            nm = self.sc.py(self.ev.obj_get(o, 'name'))
            if not isinstance(nm, str): continue
            where = {'ApiParam': 'path', 'ApiQuery': 'query', 'ApiHeader': 'header'}[dname]
            if where == 'header': nm = nm.lower()
            desc = self.sc.py(self.ev.obj_get(o, 'description')) if 'description' in o.props else None
            entry = params.get((where, nm))
            if entry is None:
                if where == 'path' and nm not in names: continue
                req = self.sc.py(self.ev.obj_get(o, 'required')) if 'required' in o.props else (where == 'path')
                s = {'type': 'string'}
                if 'type' in o.props:
                    tv = self.ev.deref(self.ev.obj_get(o, 'type'))
                    if isinstance(tv, ExtV) and tv.path: s = {'Number': {'type': 'number'}, 'Boolean': {'type': 'boolean'}}.get(tv.path[-1], s)
                    elif isinstance(tv, Const) and tv.value in ('number', 'integer', 'boolean', 'string'): s = {'type': tv.value}
                if 'enum' in o.props:
                    vals = self.sc.enum_values(self.ev.deref(self.ev.obj_get(o, 'enum')))
                    if vals: s['enum'] = vals
                entry = self.pentry(nm, where, bool(req), s, f.evidence(d, 'openapi-annotation-parameter'), 'openapi-annotation ' + dname)
                params[(where, nm)] = entry
            if isinstance(desc, str) and desc:
                entry['description'] = desc; entry['x-sade-description-origin'] = 'openapi-annotation'
        for (where, nm), p in sorted(params.items()):
            if where == 'path' and nm not in names:
                op['diagnostics'].append({'code': 'PATH_PARAMETER_NOT_IN_ROUTE', 'message': '@Param(' + repr(nm) + ') has no :' + nm + ' segment in the route path.'})
                continue
            op['parameters'].append(p)
        for nm in names:
            if ('path', nm) not in params:
                schema = {'type': 'string'}
                op['parameters'].insert(0, {'name': nm, 'in': 'path', 'required': True, 'schema': schema, 'x-sade-evidence': [op['source']],
                                            'x-sade-binding': 'route-path-segment'})
        return res_param

    def query_keys(self, fv, pattern, pname, depth=0, seen=()):
        """Keys read off a whole @Query() object with no DTO: `query.tag`, `query['tag']`, `const { tag } = query`, in the
        handler and the project functions it hands the object to (articleService.findAll(query)). (keys, complete):
        incomplete when the object goes where its reads are not followed (an unresolved call, a spread, a return)."""
        keys = {}
        if pattern.type == 'object_pattern':      # @Query() { tag, limit }
            return {path[0]: fv.file.evidence(nn, 'nest-query-read') for _, path, _, nn in pattern_names(pattern, fv.file.src) if path},                 not any(c.type == 'rest_pattern' for c in pattern.named_children)
        if fv is None or pattern.type != 'identifier' or fv.node.id in seen: return keys, fv is not None and fv.node.id in seen
        f, body = fv.file, fv.node.child_by_field_name('body')
        if body is None: return keys, False
        ctx, complete, stack = Ctx(f, activate(fv.env, f, fv.node), fv.this, 1), True, [body]
        while stack:
            n = stack.pop()
            if n.type in FUNCTION_TYPES and any(text(pt, f.src) == pname for _, pt, *_ in param_patterns(n) if pt is not None):
                continue          # an inner function's own parameter of the same name: rows.map((query) => query.id)
            stack.extend(n.named_children)
            if n.type == 'shorthand_property_identifier' and text(n, f.src) == pname:
                complete = False  # passed on inside an object: this.s.find({ query })
                continue
            if n.type != 'identifier' or text(n, f.src) != pname: continue
            p = n.parent
            while p.type in ('as_expression', 'non_null_expression', 'satisfies_expression', 'parenthesized_expression'):
                n, p = p, p.parent    # (query as any).tag, query!.tag
            if p.type == 'member_expression' and p.child_by_field_name('object') == n:
                if p.parent.type == 'call_expression' and p.parent.child_by_field_name('function') == p:
                    continue      # a method of the object (query.hasOwnProperty('tag')), not a key
                keys.setdefault(text(p.child_by_field_name('property'), f.src), f.evidence(p, 'nest-query-read'))
            elif p.type == 'subscript_expression' and p.child_by_field_name('object') == n:
                k = string_value(p.child_by_field_name('index'), f.src)
                if k is None: complete = False
                else: keys.setdefault(k, f.evidence(p, 'nest-query-read'))
            elif p.type == 'variable_declarator' and p.child_by_field_name('value') == n:
                target = p.child_by_field_name('name')
                if target is not None and target.type == 'object_pattern':
                    more, done = self.query_keys(fv, target, pname)
                    for k, kev in more.items(): keys.setdefault(k, kev)
                    complete = complete and done
                else: complete = False
            elif p.type == 'arguments':
                callee = self.ev.deref(self.ev.ev(p.parent.child_by_field_name('function'), ctx))
                at = [c.id for c in p.named_children].index(n.id)
                target = next((pt for i, pt, *_ in param_patterns(callee.node) if i == at), None) if isinstance(callee, FuncV) else None
                if target is None or depth >= 3:
                    complete = False
                    continue
                more, done = self.query_keys(callee, target, text(target, callee.file.src), depth + 1, seen + (fv.node.id,))
                for k, kev in more.items(): keys.setdefault(k, kev)
                complete = complete and done
            elif p.type in ('spread_element', 'return_statement', 'assignment_expression', 'pair', 'array', 'arrow_function'):
                complete = False
        return keys, complete

    def pentry(self, name, where, required, schema, ev, binding):
        return {'name': name, 'in': where, 'required': bool(required) or where == 'path', 'schema': schema or {'type': 'string'},
                'x-sade-evidence': [ev], 'x-sade-binding': binding}

    def param_schema(self, tnode, f, pipes):
        for a in pipes:
            t = text(a, f.src)
            for pipe, s in PIPES.items():
                if pipe in t:
                    out = dict(s)
                    if pipe == 'ParseUUIDPipe': pass
                    return out
            if 'ParseEnumPipe' in t:
                args = a.child_by_field_name('arguments')
                if args is not None and args.named_children:
                    vals = self.sc.enum_values(self.val(args.named_children[0], f))
                    if vals: return {'type': 'string' if isinstance(vals[0], str) else 'integer', 'enum': vals}
        if tnode is None: return {'type': 'string'}
        s = self.tsx(tnode, f)
        if s.get('x-sade-unknown') and not s.get('properties'): return {'type': 'string'}
        if s.get('type') == 'number':
            return {'type': 'string', 'x-sade-declared-type': 'number', 'description': 'Declared as number in TypeScript; no ParseIntPipe/ParseFloatPipe, so the value arrives as a string.'} \
                if False else s
        return s

    def pipe_required(self, pipes, f):
        txt = ' '.join(text(a, f.src) for a in pipes)
        return bool(re.search(r'Parse(Int|Float|Bool|UUID|Enum|Array)Pipe', txt)) and 'DefaultValuePipe' not in txt and \
            not re.search(r'optional\s*:\s*true', txt)

    def default_pipe(self, pipes, f):
        for a in pipes:
            if 'DefaultValuePipe' in text(a, f.src):
                args = a.child_by_field_name('arguments')
                if args is not None and args.named_children:
                    return self.sc.py(self.ev.ev(args.named_children[0], self.ctx(f)))
        return None

    def dto_props(self, tnode, f, whitelist=False):
        if tnode is None: return []
        s = self.tsx(tnode, f)
        s = self.sc.deref(self.sc.whitelisted(s) if whitelist else s)
        req = set(s.get('required') or [])
        out = []
        for k, ps in (s.get('properties') or {}).items():
            out.append((k, {kk: vv for kk, vv in ps.items() if kk != 'x-sade-evidence'}, k in req))
        return out

    def upload_fields(self, mdict, f):
        out = []
        ui = mdict.get('UseInterceptors')
        if not ui: return out
        src = f.src
        for a in ui[0]:
            if a.type != 'call_expression': continue
            name = text(a.child_by_field_name('function'), src).rsplit('.', 1)[-1]
            args = self.ev.args_of(a)
            ev = f.evidence(a, 'nest-file-interceptor')
            if name == 'FileInterceptor' and args:
                fld = self.py(args[0], f)
                if isinstance(fld, str): out.append((fld, {'type': 'string', 'format': 'binary'}, ev))
            elif name == 'FilesInterceptor' and args:
                fld = self.py(args[0], f)
                mx = self.py(args[1], f) if len(args) > 1 else None
                if isinstance(fld, str):
                    s = {'type': 'array', 'items': {'type': 'string', 'format': 'binary'}}
                    if isinstance(mx, int): s['maxItems'] = mx
                    out.append((fld, s, ev))
            elif name == 'FileFieldsInterceptor' and args:
                arr = self.py(args[0], f)
                for item in arr or []:
                    if isinstance(item, dict) and isinstance(item.get('name'), str):
                        mc = item.get('maxCount')
                        s = {'type': 'string', 'format': 'binary'} if mc == 1 else {'type': 'array', 'items': {'type': 'string', 'format': 'binary'}}
                        out.append((item['name'], s, ev))
            elif name == 'AnyFilesInterceptor':
                out.append(('[any]', {'type': 'string', 'format': 'binary'}, ev))
        return out

    def request_body(self, op, facts, mdict, f):
        body = None
        if facts.body_schemas:
            body = facts.body_schemas[0][0] if len(facts.body_schemas) == 1 else merge_object([self.sc.deref(s) for s, _, _ in facts.body_schemas])
        if facts.body_fields:
            props, req = {}, []
            for k, (s, r, ev) in facts.body_fields.items():
                props[k] = dict(s, **({'x-sade-evidence': [ev]} if '$ref' not in s else {}))
                if r: req.append(k)
            fields = {'type': 'object', 'properties': props, **({'required': req} if req else {})}
            body = fields if body is None else merge_object([self.sc.deref(body), fields])
            op['request_body_required'] = True
        api_body = mdict.get('ApiBody')
        if api_body and api_body[0]:
            o = self.val(api_body[0][0], f)
            if body is None and isinstance(o, ObjV) and 'type' in o.props:
                tv = self.ev.deref(self.ev.obj_get(o, 'type'))
                if isinstance(tv, ClassV):
                    body = self.sc.class_ref(tv.node, tv.file)
                    op['diagnostics'].append({'code': 'BODY_FROM_DOCUMENTATION', 'message': 'Request body type comes from @ApiBody only (no @Body parameter).'})
            if isinstance(o, ObjV) and 'schema' in o.props:
                doc = self.sc.py(self.ev.obj_get(o, 'schema'))
                dprops = doc.get('properties') if isinstance(doc, dict) else None
                if isinstance(dprops, dict) and body is not None and '$ref' not in body:
                    for k, ps in (body.get('properties') or {}).items():
                        d = (dprops.get(k) or {}).get('description') if isinstance(dprops.get(k), dict) else None
                        if isinstance(d, str) and d and 'description' not in ps:
                            ps['description'] = d; ps['x-sade-description-origin'] = 'openapi-annotation'
        consumes = mdict.get('ApiConsumes')
        media = None
        if consumes and consumes[0]:
            media = self.py(consumes[0][0], f)
        if facts.files or facts.__dict__.get('multipart') or media == 'multipart/form-data':
            props = {k: dict(s, **{'x-sade-evidence': [ev]}) for k, (s, ev) in facts.files.items() if not k.startswith('[')}
            if body is not None:
                for k, v in (self.sc.deref(body).get('properties') or {}).items(): props.setdefault(k, v)
            mp = {'type': 'object', 'properties': props}
            if any(k.startswith('[') for k in facts.files) and not props:
                mp = {'type': 'object', 'x-sade-unknown': 'upload-field-names', 'description': 'File field names are not declared in source.',
                      'additionalProperties': {'type': 'string', 'format': 'binary'}}
            op['request_bodies']['multipart/form-data'] = mp
        elif body is not None:
            op['request_bodies'][media if isinstance(media, str) and '/' in media else 'application/json'] = body
        if op['request_bodies']:
            op['request_schema'] = op['request_bodies'].get('application/json') or next(iter(op['request_bodies'].values()))

    # ---------- responses ----------
    def responses(self, op, m, f, fv, mdict, class_decs, verb, res_param, facts, cfg):
        src = f.src
        ev = f.evidence(m, 'nest-handler-return')
        status = 201 if verb == 'POST' else 200
        hc = mdict.get('HttpCode')
        if hc and hc[0]:
            st = self.ha.status_value(hc[0][0], Frame(f, m, Ctx(f, {})))
            if st: status = st
        else:
            for aname, aargs, anode, af, actx, _ in ((getattr(self, '_cur', None) or {}).get('extra') or {}).get('composed', []):
                if aname == 'HttpCode' and aargs:
                    st = self.ha.status_value(aargs[0], Frame(af, anode, actx))
                    if st: status = st
        media = 'application/json'
        hdr = mdict.get('Header')
        if hdr and len(hdr[0]) >= 2 and (self.py(hdr[0][0], f) or '').lower() == 'content-type':
            media = self.py(hdr[0][1], f) or media
        if 'Sse' in mdict: media = 'text/event-stream'
        if 'Render' in mdict: media = 'text/html'
        if 'Redirect' in mdict:
            rargs = mdict['Redirect'][0]
            st = self.ha.status_value(rargs[1], Frame(f, m, Ctx(f, {}))) if len(rargs) > 1 else 302
            op['responses'].setdefault(str(st or 302), []).append({'media_type': None, 'schema': None, 'evidence': [f.evidence(mdict['Redirect'][1], 'nest-redirect')], 'origin': '@Redirect'})
        frame_facts = HandlerFacts()
        if res_param is not None and not res_param[1]:
            frame = Frame(f, m, Ctx(f, {}, fv.this, 1))
            frame.res.add(res_param[0])
            body = m.child_by_field_name('body')
            if body is not None: self.ha.walk(body, frame, frame_facts)
            for r in frame_facts.responses:
                item = {'media_type': r['media_type'], 'schema': r['schema'], 'evidence': r['evidence'], 'origin': r['origin'] + ' (@Res)'}
                if r.get('reachability'): item['reachability'] = r['reachability']
                op['responses'].setdefault(r['status'], []).append(item)
            op['diagnostics'].append({'code': 'NEST_RES_LIBRARY_MODE', 'message': '@Res() without passthrough: the handler writes the response itself.'})
        else:
            rt = m.child_by_field_name('return_type')
            schema, origin = None, None
            if rt is not None:
                schema = self.tsx(rt, f)
                origin = 'declared-return-type'
            if schema is None or schema.get('x-sade-unknown') and not schema.get('properties'):
                inferred = self.infer_return(m, fv)
                if inferred is not None:
                    schema, origin = inferred, 'inferred-return-expression'
            if schema is not None and schema.get('x-sade-void') and 'Redirect' not in mdict:
                op['responses'].setdefault(str(status), []).append({'media_type': None, 'schema': None, 'evidence': [ev], 'origin': origin or 'void return'})
            elif 'Redirect' not in mdict:
                if schema is not None and schema.get('format') == 'binary' and media == 'application/json':
                    media = 'application/octet-stream'          # an explicit @Header('Content-Type', ...) is kept
                if schema is None:
                    schema = unknown('response-body-type-not-inferred', 'Handler return type is not declared and could not be inferred.')
                    origin = 'undeclared-return'
                if status in (204, 304): op['responses'].setdefault(str(status), []).append({'media_type': None, 'schema': None, 'evidence': [ev], 'origin': origin + ' (@HttpCode ' + str(status) + ')'})
                else: op['responses'].setdefault(str(status), []).append({'media_type': media, 'schema': schema, 'evidence': [ev], 'origin': origin})
        if res_param is None or res_param[1]:
            for wrap in reversed(cfg.get('response_wraps') or []):
                for code, items in op['responses'].items():
                    if not code.startswith('2') or code == '204': continue
                    for i in items:
                        if i.get('media_type') == 'application/json' and i.get('schema') is not None:
                            i['schema'] = self.wrap_response(i['schema'], wrap)
                            i['origin'] += ' + global interceptor ' + wrap[3]
        # exceptions in the handler and one level into injected services
        for st, origin, eev, reach in self.exceptions(m, fv, f):
            item = {'media_type': 'application/json', 'schema': copy.deepcopy(NEST_EXCEPTION_BODY), 'evidence': [eev], 'origin': origin}
            if reach: item['reachability'] = reach
            if not any(i.get('origin') == origin for i in op['responses'].get(str(st), [])):
                op['responses'].setdefault(str(st), []).append(item)
        self.documented_responses(op, m, f, mdict, class_decs)

    def infer_return(self, m, fv):
        rets = self.ha.return_exprs(m)
        if not rets: return {'x-sade-void': True} if m.child_by_field_name('body') is not None else None
        frame = Frame(fv.file, m, Ctx(fv.file, {}, fv.this, 1))
        shapes = []
        for r in rets[:6]:
            try:
                shapes.append(self.ha.infer(r, frame))
            except RecursionError:
                shapes.append(unknown('inference-recursion'))
        known = [s for s in shapes if s and not s.get('x-sade-unknown')]
        if known: return self.ha.union(known)
        return shapes[0] if shapes else None

    def exceptions(self, m, fv, f, depth=0, seen=None):
        out = []
        seen = seen or set()
        body = m.child_by_field_name('body')
        if body is None or depth > 2: return out
        frame = Frame(fv.file, m, Ctx(fv.file, dict(fv.env), fv.this, 1))
        stack = [body]
        while stack:
            n = stack.pop()
            if n.type == 'throw_statement' and n.named_children:
                st, label = self.ha.error_status(n.named_children[0], frame)
                if isinstance(st, int):
                    out.append((st, label + (' thrown in ' + (fv.name or '') if depth else ' thrown in handler'), fv.file.evidence(n, 'nest-throw'),
                                None if depth == 0 else None))
            elif n.type == 'call_expression' and depth < 2:
                fn = n.child_by_field_name('function')
                if fn is not None and fn.type == 'member_expression' and text(fn.child_by_field_name('object'), fv.file.src).startswith('this.'):
                    callee = self.ev.deref(self.ev.ev(fn, frame.ctx))
                    if isinstance(callee, MemberV) and isinstance(callee.base, InstV):
                        callee = self.ev.inst_member(callee.base, callee.prop, None)
                    if isinstance(callee, FuncV) and (callee.file.rel, callee.node.id) not in seen and callee.node != m:
                        seen.add((callee.file.rel, callee.node.id))
                        owner = callee.cls.name if isinstance(callee.cls, ClassV) else ''
                        callee = FuncV(callee.node, callee.file, callee.env, callee.this, (owner + '.' if owner else '') + (callee.name or ''), callee.cls)
                        out += self.exceptions(callee.node, callee, callee.file, depth + 1, seen)
            if n.type in FUNCTION_TYPES and n != m and n.type != 'arrow_function': continue
            stack.extend(n.named_children)
        return out

    def documented_responses(self, op, m, f, mdict, class_decs):
        src = f.src
        found = []
        for (dname, dargs), d in [(decorator_parts(x, src), x) for x in decorators_of(m)]:
            if dname == 'ApiResponse' and dargs:
                o = self.val(dargs[0], f)
                st = self.sc.py(self.ev.obj_get(o, 'status')) if isinstance(o, ObjV) and 'status' in o.props else None
                if not isinstance(st, int) and isinstance(o, ObjV) and hasattr(o.props.get('status'), 'type'):
                    st = self.ha.status_value(o.props['status'], Frame(f, m, Ctx(f, {})))
                found.append((st, o, d))
            elif dname in API_RESPONSES:
                o = self.val(dargs[0], f) if dargs else None
                found.append((API_RESPONSES[dname], o, d))
        for st, o, d in found:
            if st is None: continue
            code = str(st)
            desc = self.sc.py(self.ev.obj_get(o, 'description')) if isinstance(o, ObjV) and 'description' in o.props else None
            schema = None
            if isinstance(o, ObjV) and 'type' in o.props:
                tv = self.ev.deref(self.ev.obj_get(o, 'type'))
                is_array = isinstance(o, ObjV) and 'isArray' in o.props and self.sc.py(self.ev.obj_get(o, 'isArray')) is True
                if isinstance(tv, ArrV) and tv.items: tv, is_array = self.ev.deref(tv.items[0]), True
                if isinstance(tv, ClassV):
                    schema = self.sc.class_ref(tv.node, tv.file)
                    if is_array: schema = {'type': 'array', 'items': schema}
            items = op['responses'].get(code)
            if items:
                for i in items:
                    if isinstance(desc, str) and desc: i['documented_description'] = desc
                    generic = str((i.get('schema') or {}).get('x-sade-origin', '')).startswith('well-known-type NestJS')
                    if schema is not None and (i.get('schema') is None or (i.get('schema') or {}).get('x-sade-unknown') or generic) and \
                            code not in ('204', '304'):
                        i['schema'], i['media_type'] = schema, 'application/json'
                        i['origin'] += ' + openapi-annotation type'
            else:
                op['responses'][code] = [{'media_type': 'application/json' if schema is not None else None, 'schema': schema,
                                          'evidence': [f.evidence(d, 'openapi-annotation-response')], 'origin': 'openapi-annotation @ApiResponse',
                                          'documented_description': desc if isinstance(desc, str) else None, 'reachability': 'possible'}]

    # ---------- docs ----------
    def documentation(self, op, m, f, mdict):
        api = mdict.get('ApiOperation')
        if api and api[0]:
            o = self.val(api[0][0], f)
            if isinstance(o, ObjV):
                summary = self.sc.py(self.ev.obj_get(o, 'summary')) if 'summary' in o.props else None
                desc = self.sc.py(self.ev.obj_get(o, 'description')) if 'description' in o.props else None
                if isinstance(summary, str) and summary or isinstance(desc, str) and desc:
                    op['documentation'] = {'summary': summary if isinstance(summary, str) and summary else desc.split('.')[0],
                                           'description': desc if isinstance(desc, str) and desc else None, 'x-sade-origin': 'openapi-annotation'}
                    if 'deprecated' in o.props and self.sc.py(self.ev.obj_get(o, 'deprecated')) is True: op['deprecated'] = True
                    return
        doc, origin = self.ix.doc_comment(f, m)
        parsed = parse_doc(doc) if doc else None
        if parsed and parsed.get('summary'):
            op['documentation'] = {'summary': parsed['summary'], 'description': parsed.get('description'), 'x-sade-origin': 'jsdoc' if origin == 'jsdoc' else 'comment'}
            for p in op['parameters']:
                d = parsed['params'].get(p['name'])
                if d and 'description' not in p: p['description'] = d; p['x-sade-description-origin'] = 'jsdoc'
            return
        op['documentation'] = {'summary': name_words(op['operation_name']), 'description': None, 'x-sade-origin': 'name-derived'}

    # ---------- access ----------
    def guard_info(self, node, f, ev):
        """@UseGuards argument / global guard -> wrapper dict."""
        src = f.src
        if isinstance(node, str):
            name = node
            b = self.ix.lookup(f, f.root, name) or self.ix.top_decl(f, name)
            v = self.ev.binding_value(b, name, Ctx(f, {})) if b is not None else Unknown('guard')
        else:
            name = text(node, src)
            v = self.val(node, f)
        w = {'name': name[:120], 'kind': 'other', 'values': [], 'evidence': ev}
        strategy, checks = None, False
        m = re.match(r'(?:new\s+)?AuthGuard\s*\(\s*([^)]*)\)', name)
        if m:
            strategy = m.group(1).strip(' \'"[]')
        if isinstance(v, InstV): v = v.cls
        if isinstance(v, ClassV):
            heritage = next((c for c in v.node.children if c.type == 'class_heritage'), None)
            htext = text(heritage, v.file.src) if heritage is not None else ''
            hm = re.search(r'AuthGuard\s*\(\s*([^)]*)\)', htext)
            if hm: strategy = hm.group(1).strip(' \'"[]')
            body = text(v.node, v.file.src)
            w['_src'] = v.file.src
            # a canActivate of its own that reads the caller's credential asks for one, whatever strategy it extends;
            # handleRequest is left out: OAuth callbacks throw UnauthorizedException there when the provider refuses
            checks = any(c.type == 'method_definition' and text(c.child_by_field_name('name'), v.file.src) == 'canActivate'
                         and re.search(r'authorization|Bearer|jwt\.verify|\breq(?:uest)?\.user\b', text(c, v.file.src), re.I)
                         for c in (v.node.child_by_field_name('body') or v.node).named_children)
            if strategy is None:
                if re.search(r'x-api-key|api-key|apikey', body, re.I):
                    w['scheme'] = 'apiKey'
                    km = re.search(r"""['"`]((?:x-)?api[-_]?key)['"`]""", body, re.I)
                    w['api_key_header'] = km.group(1) if km else 'x-api-key'
                elif re.search(r'authorization|Bearer|verifyAsync|jwtService\.verify|jwt\.verify', body, re.I):
                    w['scheme'] = 'bearerAuth'
            if not strategy and 'scheme' not in w:
                # access control by what the guard reads: the request user's roles / rights, or a refusal without
                # credentials. Reading route metadata (Reflector) alone is not: maintenance, read-only and
                # impersonation guards read it too.
                if re.search(r'\.user\b', body) and re.search(r'roles?\b|permission|scope|polic|ability|isAdmin|admin', body, re.I):
                    w['kind'] = 'authorization'
                elif REJECTS.search(body):
                    w['kind'] = 'authentication'
        if not m and not isinstance(node, str) and node.type == 'call_expression':
            strategy = self.factory_strategy(node, f) or strategy
        if strategy is not None:
            w['values'] = [s.strip(' \'"') for s in strategy.split(',') if s.strip(' \'"')]
            if w['values'] and not checks and all(s in self.login_redirect_strategies() for s in w['values']):
                w['kind'] = 'login-redirect'
                return w
            if any('jwt' in s or s == 'bearer' for s in w['values']) or not w['values']: w['scheme'] = 'bearerAuth'
            elif any(s in ('basic',) for s in w['values']): w['scheme'] = 'basicAuth'
            elif any('api' in s.lower() for s in w['values']): w['scheme'] = 'apiKey'
            w['kind'] = 'credentials' if w['values'] == ['local'] else 'authentication'
            return w
        if re.search(r'Throttler', name): w['kind'] = 'rate_limit'
        elif w['kind'] == 'other':
            if re.search(r'role|permission|polic|admin|owner|scope|acl|casl|ability', name, re.I): w['kind'] = 'authorization'
            # "...Guard" alone is every guard (ReadOnlyModeGuard, OidcEnabledGuard): not a sign of authentication
            elif re.search(r'auth|jwt|token|session|apikey|api_key', name, re.I) or w.get('scheme'): w['kind'] = 'authentication'
        return w

    def factory_strategy(self, node, f):
        """The strategy of a guard factory called with it: `OAuthCallbackGuard('google')` whose function builds
        `class … extends AuthGuard(strategy)` from its own parameter `strategy`."""
        fn = self.ev.deref(self.val(node.child_by_field_name('function'), f))
        if not isinstance(fn, FuncV): return None
        hm = re.search(r'extends\s+AuthGuard\s*\(\s*([A-Za-z_$][\w$]*)\s*\)', text(fn.node, fn.file.src))
        names = [text(p, fn.file.src) if p is not None else '' for _, p, *_ in param_patterns(fn.node)]
        args = self.ev.args_of(node)
        if not hm or hm.group(1) not in names or names.index(hm.group(1)) >= len(args): return None
        return string_value(args[names.index(hm.group(1))], f.src)

    def access(self, op, f, cls, mdecs, cdecs, cfg, service, mf=None, route=None):
        mf = mf or f
        wrappers, reqs = [], []
        public = self.public_decorators()
        composed = ((getattr(self, '_cur', None) or {}).get('extra') or {}).get('composed', [])
        openers = [p[0] for p, _ in mdecs if self.opens_route(p[0], p[1], mf.src)] + \
                  [p[0] for p, _ in cdecs if self.opens_route(p[0], p[1], f.src)] + [c[0] for c in composed if c[0] in public]
        is_public = bool(openers)
        late = []                 # guards / roles applied through custom decorators (applyDecorators)
        for (aname, aargs, anode, af, actx, deco) in composed:
            ev = af.evidence(anode, 'nest-applyDecorators')
            if aname == 'UseGuards':
                for a in aargs:
                    w = self.guard_info(a, af, ev); w['scope'] = 'method'; w['via'] = 'applyDecorators'
                    late.append(w)
            elif ROLE_DECORATORS.match(aname) and aargs:
                vals = []
                for a in aargs:
                    v = self.ev.deref(self.ev.ev(a, actx))
                    for x in (v.items if isinstance(v, ArrV) else [v]):
                        if isinstance(x, Const) and isinstance(x.value, (str, int)): vals.append(str(x.value))
                late.append({'name': '@' + aname, 'kind': 'authorization', 'values': vals, 'evidence': ev, 'scope': 'method', 'via': 'applyDecorators'})
                reqs += vals
        for scope, decs, df in (('controller', cdecs, f), ('method', mdecs, mf)):
            src = df.src
            for (dname, dargs), d in decs:
                ev = df.evidence(d, 'nest-' + scope + '-decorator')
                if dname == 'UseGuards':
                    for a in dargs:
                        w = self.guard_info(a, df, ev); w['scope'] = scope
                        wrappers.append(w)
                elif ROLE_DECORATORS.match(dname) and dargs:
                    vals = []
                    for a in dargs:
                        v = self.ev.deref(self.ev.ev(a, Ctx(df, {})))
                        for x in (v.items if isinstance(v, ArrV) else [v]):
                            if isinstance(x, Const) and isinstance(x.value, (str, int)): vals.append(str(x.value))
                            elif not isinstance(x, Const): vals.append(text(a, src))
                    wrappers.append({'name': '@' + dname, 'kind': 'authorization', 'values': vals, 'evidence': ev, 'scope': scope})
                    reqs += vals
                elif self.opens_route(dname, dargs, src):
                    wrappers.append({'name': '@' + dname, 'kind': 'public', 'values': [], 'evidence': ev, 'scope': scope})
                elif dname in ('ApiBearerAuth', 'ApiSecurity', 'ApiBasicAuth', 'ApiOAuth2', 'ApiCookieAuth'):
                    wrappers.append({'name': '@' + dname, 'kind': 'documented-security', 'values': [x for x in (self.py(a, df) for a in dargs) if isinstance(x, str)],
                                     'evidence': ev, 'scope': scope})
                elif dname == 'Throttle':
                    wrappers.append({'name': '@Throttle', 'kind': 'rate_limit', 'values': [], 'evidence': ev, 'scope': scope})
                elif dname == 'SkipThrottle':
                    wrappers.append({'name': '@SkipThrottle', 'kind': 'rate_limit-skip', 'values': [], 'evidence': ev, 'scope': scope})
        wrappers += late
        for g, gf, gev in cfg['global_guards']:
            w = self.guard_info(g, gf, gev); w['scope'] = 'global'
            if is_public and w['kind'] in ('authentication', 'authorization'):
                w['skipped_by_public_decorator'] = True
            wrappers.append(w)
        if route is not None:
            wrappers += self.route_middlewares(cfg, *route)
        honored = []
        for w in wrappers:
            src = w.pop('_src', None)
            if not is_public or w['name'].startswith('@') or w['kind'] not in ('authentication', 'authorization'):
                continue
            if src is not None and all(self.honors_public(src, d) for d in openers):
                # a route / controller guard that reads the public flag itself lets the request through too
                w['skipped_by_public_decorator'] = True
                honored.append(w)
            elif w.get('skipped_by_public_decorator'):
                honored.append(None)       # a global guard skipped without reading its source: not shown to honor it
        if is_public and honored and all(honored) and not any(
                w['kind'] in ('authentication', 'authorization') and not w.get('skipped_by_public_decorator')
                and not w['name'].startswith('@') for w in wrappers):
            # every credential guard on the route reads the public flag and lets the request through without one
            op['auth_evidence'] = {
                'mode': 'anonymous', 'conditions': ['credential_branch_skipped'],
                'declarations': [{'name': w['name'], 'values': [str(x) for x in w.get('values') or []],
                                  'source': {'file': w['evidence']['file'], 'line': w['evidence']['line']}}
                                 for w in wrappers if w['kind'] == 'public' or w in honored
                                 if (w.get('evidence') or {}).get('file') and (w.get('evidence') or {}).get('line')],
                'checks': []}
        active = [w for w in wrappers if not w.get('skipped_by_public_decorator')]
        guards = [w for w in active if not w['name'].startswith('@') and w['kind'] in ('authentication', 'authorization')]
        redirects = [w for w in active if w['kind'] == 'login-redirect']
        if redirects and not guards and 'auth_evidence' not in op:
            # an OAuth / OIDC sign-in route (start or callback) and no guard asking for a credential: anyone reaches it
            op['auth_evidence'] = {
                'mode': 'anonymous', 'conditions': [],
                'declarations': [{'name': re.match(r'(?:new\s+)?([\w$.]*)', w['name']).group(1) or w['name'],
                                  'values': [str(x) for x in w.get('values') or []],
                                  'source': {'file': w['evidence']['file'], 'line': w['evidence']['line']}}
                                 for w in redirects if (w.get('evidence') or {}).get('file') and (w.get('evidence') or {}).get('line')],
                'checks': []}
        roles_declared = any(w['kind'] == 'authorization' and w['name'].startswith('@') for w in active)
        authn = bool(guards)
        authz = any(w['kind'] == 'authorization' for w in guards) or (roles_declared and authn)
        if roles_declared and not authn:
            op['diagnostics'].append({'code': 'ROLE_METADATA_WITHOUT_GUARD', 'message': 'Role metadata decorator found but no guard reading it is declared for this route.'})
        rate = any(w['kind'] == 'rate_limit' for w in active) and not any(w['kind'] == 'rate_limit-skip' for w in active)
        op['access'] = {'authentication_declared': authn,
                        'authorization_declared': bool(authz), 'rate_limited': rate,
                        'requirements': sorted(set(reqs)) if authz else [], 'wrappers': wrappers,
                        'basis': 'NestJS guards (@UseGuards, useGlobalGuards, APP_GUARD), role metadata and public decorators; '
                                 'guards are classified by name and source, not runtime enforcement proof.'}
        if is_public: op['access']['public_route'] = True
        schemes = []
        if op['access']['authentication_declared']:
            for w in active:
                if w.get('scheme'): schemes.append(self.register_scheme(service, w))
        if not schemes and op['access']['authentication_declared']:
            for w in active:
                if w['kind'] == 'documented-security' and w['name'] == '@ApiBearerAuth': schemes.append(self.register_scheme(service, dict(w, scheme='bearerAuth')))
        if not op['access']['authentication_declared'] and not is_public:
            for w in wrappers:
                if w['kind'] == 'documented-security':
                    op['diagnostics'].append({'code': 'SECURITY_DOCUMENTED_ONLY', 'message': w['name'] + ' documents a security scheme but no guard is declared for this route.'})
        schemes = [s for s in schemes if s]
        if schemes: op['security_requirements'] = sorted(set(schemes))
        if op['access']['authentication_declared']:
            for st, why in (('401', 'guard rejects unauthenticated requests'),) + ((('403', 'guard rejects insufficient roles'),) if authz else ()):
                if st not in op['responses']:
                    op['responses'][st] = [{'media_type': 'application/json', 'schema': copy.deepcopy(NEST_EXCEPTION_BODY), 'evidence': [w['evidence'] for w in active if w.get('evidence')][:1] or [op['source']],
                                            'origin': why, 'reachability': 'possible'}]

    def register_scheme(self, service, w):
        name = w['scheme']
        if name == 'bearerAuth':
            scheme = {'type': 'http', 'scheme': 'bearer', 'bearerFormat': 'JWT', 'x-sade-origin': 'guard ' + w['name'][:60]}
        elif name == 'basicAuth':
            scheme = {'type': 'http', 'scheme': 'basic', 'x-sade-origin': 'guard ' + w['name'][:60]}
        elif name == 'apiKey':
            header = w.get('api_key_header') or 'x-api-key'
            name = 'apiKey_' + re.sub(r'\W', '_', header)
            scheme = {'type': 'apiKey', 'in': 'header', 'name': header, 'x-sade-origin': 'guard ' + w['name'][:60]}
        else:
            return None
        if w.get('evidence'): scheme['x-sade-evidence'] = [w['evidence']]
        self.schemes.setdefault(service, {}).setdefault(name, scheme)
        return name
