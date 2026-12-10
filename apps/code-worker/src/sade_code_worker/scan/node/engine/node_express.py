"""Express (and Router-compatible) operations from the statically evaluated router graph.

app/router.METHOD(path, ...mw, handler), router.route(path).get(h).post(h), app.use(prefix, router) across files,
nested routers, middleware lists (access, validation, uploads, rate limits), error-handling middleware and handler
bodies. Dynamic paths are reported as unresolved routes; nothing is invented.
"""
import copy
import hashlib
import re
from dataclasses import dataclass

from .node_index import text, line_of, string_value, param_patterns
from .node_eval import (Ctx, Const, Unknown, ObjV, ArrV, FuncV, ModuleV, ExtV, ClassV, InstV, CallV, MemberV, RouterV, why,
                        BudgetExceeded, UnresolvedArrayReduce, FEDERATED_STRATEGIES)
from .node_handler import HandlerAnalyzer, HandlerFacts, Frame, REQ_LOCATIONS
from .node_schema import unknown, merge_object, OBJECT_ID

AUTHZ = re.compile(r'permission|role|scope|authori[sz]|rbac|acl|policy|admin|owner|entitle|privilege|canAccess|isAllowed|restrict', re.I)
AUTHN = re.compile(r'auth|jwt|token|session|bearer|apikey|api_key|oauth|oidc|passport|protect|verify|login|loggedIn|signedIn|'
                   r'requireUser|currentUser|ensureUser|firebase|clerk|cognito|guard|secure', re.I)
RATE = re.compile(r'rate.?limit|limiter|throttl|slow.?down|quota|brute', re.I)
OPTIONAL_AUTH = re.compile(r'optional', re.I)
AUTH_READ = re.compile(r'''headers\s*(\.\s*authorization|\[\s*['"`]authorization['"`]\s*\])|\.(get|header)\(\s*['"`]authorization['"`]|'''
                       r'jwt\.verify|verifyToken\s*\(|verifyJwt|jwtVerify|passport\.authenticate|isAuthenticated\s*\(\)|req\.session\??\.user''', re.I)
WRAPPER_NAMES = re.compile(r'async|catch|wrap|handler|try|safe|errorBoundary|withError', re.I)
EV_FUNCS = {'body', 'check', 'param', 'query', 'header', 'cookie', 'checkSchema', 'oneOf', 'checkBody', 'checkQuery', 'checkParams'}


def express_path(raw, major=None):
    """Express 4/5 path pattern -> (template, patterns, optional names, wildcard, reason)."""
    out, patterns, optional, wildcard = [], {}, [], None
    i, n, unnamed, group = 0, len(raw), 0, False
    while i < n:
        c = raw[i]
        if c == '\\' and i + 1 < n:
            out.append(raw[i + 1]); i += 2; continue
        if c == ':':
            m = re.match(r':([A-Za-z_$][\w$]*)', raw[i:])
            if not m: return None, {}, [], None, 'unsupported path syntax'
            name = m.group(1); i += len(m.group(0))
            if i < n and raw[i] == '(':
                if major == 5: return None, {}, [], None, 'Express 5 disallows inline parameter patterns: ' + raw
                depth, j = 0, i
                while j < n:
                    if raw[j] == '\\': j += 2; continue
                    if raw[j] == '(': depth += 1
                    elif raw[j] == ')':
                        depth -= 1
                        if depth == 0: break
                    j += 1
                pattern = raw[i + 1:j]
                # Express 4 (path-to-regexp 0.1) turns '*' into '.*': ':path(*)' is a catch-all over several segments.
                star = re.sub(r'(?:^|(?<=[(|]))\*', '.*', pattern)
                if star != pattern: wildcard = {'parameter': name, 'syntax': ':' + name + '(' + pattern + ')'}
                patterns[name] = star
                i = j + 1
            mod = raw[i] if i < n and raw[i] in '?*+' else ''
            if mod and major == 5: return None, {}, [], None, 'Express 5 disallows legacy parameter modifiers: ' + raw
            if mod: i += 1
            out.append('{' + name + '}')
            if mod == '?' or group: optional.append(name)
            if mod in ('*', '+'): wildcard = {'parameter': name, 'syntax': ':' + name + mod}
            continue
        if c == '*':
            m = re.match(r'\*([A-Za-z_$][\w$]*)', raw[i:]) if major != 4 else None
            if major == 5 and not m: return None, {}, [], None, 'Express 5 requires a named wildcard: ' + raw
            if m:
                name = m.group(1); i += len(m.group(0))
            else:
                name = 'wildcard' if unnamed == 0 else 'wildcard' + str(unnamed); unnamed += 1; i += 1
            out.append('{' + name + '}')
            wildcard = {'parameter': name, 'syntax': '*' + (name if m else '')}
            continue
        if c in '{}' and major == 4:
            return None, {}, [], None, 'Express 4 literal braces cannot be represented as template parameters: ' + raw
        if c == '{': group = True; i += 1; continue
        if c == '}': group = False; i += 1; continue
        if c in '()?+[]': return None, {}, [], None, 'path uses regular-expression operators: ' + raw
        out.append(c); i += 1
    path = ''.join(out)
    path = re.sub(r'/{2,}', '/', path)
    if not path.startswith('/'): path = '/' + path
    if len(path) > 1: path = path.rstrip('/') or '/'
    return path, patterns, optional, wildcard, None


def optional_variants(path, optional, *, middle=False):
    """Trailing optional segments (/:a/:b?/:c?) -> the full template plus each shorter reachable template."""
    out = [(path, list(optional), [])]
    segs = path.split('/')
    if middle:
        for i in range(len(segs) - 1, 0, -1):
            name = segs[i][1:-1]
            if not segs[i].startswith('{') or segs[i] != '{' + name + '}' or name not in optional:
                continue
            for original, remaining, removed in list(out):
                segments = original.split('/')
                out.append(('/'.join(segments[:i] + segments[i+1:]) or '/',
                            [n for n in remaining if n != name], [name, *removed]))
                if len(out) >= 200:
                    return out
        return out
    dropped = []
    while len(segs) > 1 and re.fullmatch(r'\{([^{}]+)\}', segs[-1] or '') and segs[-1][1:-1] in optional:
        dropped.insert(0, segs[-1][1:-1])
        segs = segs[:-1]
        p = '/'.join(segs) or '/'
        out.append((p, [o for o in optional if o not in dropped], list(dropped)))
    return out


def group_variants(raw, limit=8):
    """Express 5 optional groups (`/users{/:id}`, `/:file{.:ext}`) -> [(path with the group either kept or removed, parameter
    names removed)], the path with every group kept first. Paths without groups come back unchanged."""
    if '{' not in raw: return [(raw, [])]
    i, depth, start = 0, 0, None
    while i < len(raw):
        c = raw[i]
        if c == '\\': i += 2; continue
        if c == '{':
            if depth == 0: start = i
            depth += 1
        elif c == '}' and depth:
            depth -= 1
            if depth == 0:
                inner, rest = raw[start + 1:i], raw[i + 1:]
                out = []
                for tail, dropped in group_variants(rest, limit):
                    for kept, d2 in group_variants(inner, limit):
                        out.append((raw[:start] + kept + tail, d2 + dropped))
                    names = re.findall(r'[:*]([A-Za-z_$][\w$]*)', inner)
                    out.append((raw[:start] + tail, names + dropped))
                return out[:limit]
        i += 1
    return [(raw, [])]


def pattern_regex(raw):
    """Express 4 path pattern -> regex over raw route paths (params as 'x'); None when not convertible."""
    out, i = ['^'], 0
    while i < len(raw):
        c = raw[i]
        if c == ':':
            m = re.match(r':[A-Za-z_$][\w$]*(\([^)]*\))?(\?)?', raw[i:])
            if not m: return None
            out.append('[^/]+' if not m.group(2) else '[^/]*'); i += len(m.group(0)); continue
        if c == '*': out.append('.*'); i += 1; continue
        if c in '()[]+?': return None
        out.append(re.escape(c)); i += 1
    out.append('/?$')
    try:
        return re.compile(''.join(out))
    except re.error:
        return None


def join_path(base, tail):
    base = (base or '').strip()
    tail = (tail or '').strip()
    if not tail or tail == '/': return base or '/'
    if not base or base == '/': return tail if tail.startswith('/') else '/' + tail
    return base.rstrip('/') + '/' + tail.lstrip('/')


def required_segments(path):
    """Exact segment count only for literal paths and whole, required named parameters."""
    if not path.startswith('/') or '//' in path:
        return None
    segments = path.strip('/').split('/') if path.strip('/') else []
    if any(not re.fullmatch(r':[A-Za-z_]\w*|[A-Za-z0-9_~.-]+', segment) for segment in segments):
        return None
    return len(segments)


def words_name(method, path):
    segs = [s for s in path.split('/') if s and not s.startswith('{')]
    params = [s[1:-1] for s in path.split('/') if s.startswith('{')]
    base = (segs[-1] if segs else 'root')
    name = method.lower() + ''.join(w[:1].upper() + w[1:] for w in re.findall(r'[A-Za-z0-9]+', base))
    if params: name += 'By' + ''.join(p[:1].upper() + p[1:] for p in re.findall(r'[A-Za-z0-9]+', params[-1]))
    return name


@dataclass(frozen=True)
class AuthRegistrationContext:
    handlers: tuple | None = ()
    uncertain_wrappers: frozenset = frozenset()


class ExpressBuilder:
    def __init__(self, adapter):
        self.a = adapter
        self.ix = adapter.ix
        self.ev = adapter.ev
        self.sc = adapter.schemas
        self.ha = HandlerAnalyzer(self.ix, self.ev, self.sc, response_evidence=True)
        self.unresolved = []
        self.diagnostics = []
        self.mounted = set()
        self.schemes = {}            # service -> {name: scheme}
        self._mw_cache = {}
        self._err_cache = {}
        self.ir = None               # shared-IR shadow mode: facts recorder, only when the adapter has a ledger
        if getattr(adapter, 'ir', None) is not None:
            from sade_code_worker.scan.node.ir_facts import express_recorder
            self.ir = express_recorder(self, adapter.ir)

    # ---------- graph ----------
    def build(self):
        ops = []
        routers = [r for r in self.ev.routers.values() if r.framework == 'express']
        for r in routers:
            for e in r.events:
                for _, v in e['args']:
                    for x in self.flatten(v):
                        if isinstance(x, RouterV): self.mounted.add(x.router.key)
        bound = self.ev.listening_apps | self.ev.entry_exports
        roots = [r for r in routers if r.kind in ('app', 'assumed-app')
                 and (r.key not in self.mounted or r.key in bound)]
        if self.ev.source_startup:
            anchored_packages = self.ev.startup_packages | {
                self.ix.package_of(r.site or r.file.rel) for r in roots if r.key in bound
            }
            roots = [r for r in roots if r.key in bound or self.ix.package_of(r.site or r.file.rel) not in anchored_packages]
        orphans = [r for r in routers if r.kind not in ('app', 'assumed-app') and r.key not in self.mounted and r.events]
        for r in sorted(roots + orphans, key=lambda r: (r.site or r.file.rel, r.file.rel, line_of(r.node))):
            service = self.a.service_of(r.site or r.file.rel)
            note = None
            if r.kind == 'assumed-app':
                note = {'code': 'APP_BINDING_ASSUMED', 'message': 'Routes registered on parameter `' + r.name + '` of a function no scanned code calls; '
                        'assumed to be the application (prefix "/").'}
            elif r.kind != 'app':
                note = {'code': 'ROUTER_MOUNT_NOT_FOUND', 'message': 'Router `' + (r.name or '?') + '` (' + r.file.rel + ':' + str(line_of(r.node)) +
                        ') is not mounted by any scanned app.use(); paths are relative to the router.'}
            if self.ir is not None: self.ir.root(r, service, r.kind)
            try:
                ops += self.walk(r, '', [], ([], AuthRegistrationContext()), (), service, note, r)
            except Exception as exc:            # one bad router must not abort the scan
                self.error_diag(exc, r.file, r.node, 'router walk')
        return ops

    def error_diag(self, exc, f, node, what):
        code = 'ANALYSIS_BUDGET_EXCEEDED' if isinstance(exc, BudgetExceeded) else \
            'ANALYSIS_RECURSION_LIMIT' if isinstance(exc, RecursionError) else 'ANALYSIS_ERROR'
        self.diagnostics.append({'code': code, 'file': f.rel if f is not None else None, 'line': line_of(node) if node is not None else None,
                                 'message': what + ' failed: ' + type(exc).__name__ + (': ' + str(exc)[:160] if str(exc) else '')})

    def flatten(self, v, depth=0):
        v = self.ev.deref(v) if isinstance(v, ModuleV) else v
        if isinstance(v, ArrV) and depth < 6:
            out = []
            for x in v.items: out += self.flatten(x, depth + 1)
            return out
        return [v]

    def flat_args(self, args, f=None):
        """Registration arguments with middleware arrays expanded: [(node in the registering file or None, value)]."""
        out = []
        for node, v in args:
            v2 = self.ev.deref(v) if isinstance(v, ModuleV) else v
            if isinstance(v2, ArrV):
                out += self.flat_array(node, v2, f)
            else:
                out.append((node, v2))
        return out

    def flat_array(self, node, arr, f, depth=0, nf=None):
        """`[verifyToken, requireRole('editor')]`: each element keeps its own source node (so `requireRole('editor')` is still
        described as a factory call with its arguments); elements from another file never borrow text of this one: a list
        declared elsewhere (`...guards.admin`) keeps its elements' nodes tagged with their own file."""
        nf = nf or f                    # file holding `node`
        kids = [c for c in node.named_children if c.type != 'comment'] if node is not None and node.type == 'array' else None
        if (kids is None or len(kids) != len(arr.items)) and arr.node is not None and arr.node.type == 'array' and \
                getattr(arr, 'file', None) is not None:
            node, nf = arr.node, arr.file
            kids = [c for c in node.named_children if c.type != 'comment']
        out = []
        if kids is not None and len(kids) == len(arr.items) and not any(k.type == 'spread_element' for k in kids):
            for k, x in zip(kids, arr.items):
                x = self.ev.deref(x) if isinstance(x, ModuleV) else x
                if isinstance(x, ArrV) and depth < 6: out += self.flat_array(k, x, f, depth + 1, nf)
                else: out.append((k if nf is f else Foreign(k, nf), x))
            return out
        for x in self.flatten(arr):
            n = x.node if isinstance(x, (CallV, FuncV)) else None
            if n is not None and (f is None or x.file is not f): n = None
            out.append((n, x))
        return out

    def mount_paths(self, e):
        """use(path?, ...): -> (paths [str|Unknown], handler args)"""
        args = e['args']
        if not args: return ['/'], []
        node, v = args[0]
        v = self.ev.deref(v) if isinstance(v, ModuleV) else v
        if isinstance(v, Const) and isinstance(v.value, str): return [v.value], args[1:]
        if isinstance(v, ArrV) and v.items and all(isinstance(x, Const) and isinstance(x.value, str) for x in v.items):
            return [x.value for x in v.items], args[1:]
        if node.type in ('string', 'template_string', 'binary_expression', 'regex'):
            if isinstance(v, (FuncV, RouterV)): return ['/'], args
            return [Unknown(why(v) if not isinstance(v, Unknown) else v.reason, node)], args[1:]
        if len(args) > 1 and not isinstance(v, (FuncV, RouterV, ArrV, ObjV)):
            library_factory = isinstance(v, CallV) and isinstance(v.callee, ExtV) and v.callee.module != 'global'
            pathlike = re.search(r'prefix|path|base|url|route|mount|endpoint|api', text(node, e['file'].src), re.I)
            later = any(isinstance(self.ev.deref(a[1]), (RouterV, FuncV)) for a in args[1:])
            if pathlike or (later and not library_factory and not isinstance(v, (CallV, ExtV)) ) or \
                    (later and isinstance(v, CallV) and isinstance(v.callee, ExtV) and v.callee.module == 'global'):
                return [Unknown('mount path ' + text(node, e['file'].src)[:60] + ' is not static', node)], args[1:]
        return ['/'], args

    def walk(self, router, prefix, inherited, errs, stack, service, note, root, filt=None):
        if router.key in stack or len(stack) > 12: return []
        stack = stack + (router.key,)
        ops = []
        local = []                     # (relative prefix or None, middleware descriptor)
        responses, auth_errors = errs
        uses = (e for e in router.events if e['kind'] == 'use')
        errs = (responses + self.error_handlers(router), self.auth_error_context(auth_errors, uses))
        # Registrations on the same route() instance share its dispatch stack.
        chain_errors = {}
        for e in router.events:
            chain = e.get('chain')
            if chain is not None:
                key = (chain.file.rel, chain.node.id)
                chain_errors[key] = self.auth_error_context(chain_errors.get(key, errs[1]), [e])
        for e in router.events:
            try:
                event_errors = errs
                if e['kind'] == 'route':
                    chain = e.get('chain')
                    auth_errors = (chain_errors[(chain.file.rel, chain.node.id)] if chain is not None
                                   else self.auth_error_context(errs[1], [e]))
                    event_errors = (errs[0], auth_errors)
                ops += self.walk_event(router, e, prefix, inherited, local, event_errors, stack, service, note, root, filt)
            except Exception as exc:            # report the registration, keep the rest of the router
                self.error_diag(exc, e['file'], e['node'], 'route registration analysis')
        return ops

    def walk_event(self, router, e, prefix, inherited, local, errs, stack, service, note, root, filt):
        ops = []
        if e['kind'] in ('use', 'route'):
            if e['kind'] == 'use':
                paths, rest = self.mount_paths(e)
                items = self.flat_args(rest, e['file'])
                for _, value in items:
                    if isinstance(value, UnresolvedArrayReduce):
                        self.unresolved.append({'service': service, 'file': e['file'].rel, 'line': line_of(e['node']),
                                                'reason': value.reason, 'expression': text(e['node'], e['file'].src)[:160]})
                children = [(n, v) for n, v in items if isinstance(v, RouterV)]
                if not children:
                    from .passport_strategies import reassigned_binding

                    def trusted(value):
                        return not isinstance(value, ArrV) or (value.complete and not getattr(value, 'membership_mutated', False)
                                                              and all(trusted(item) for item in value.items))

                    if filt is None and all(trusted(value) and not reassigned_binding(self.ev, node, e['ctx']) for node, value in rest):
                        for index, (node, value) in enumerate(items):
                            if self.terminal_handler(node, value):
                                event = dict(e, kind='route', method='all', paths=[Const(p) if isinstance(p, str) else p for p in paths],
                                             args=items[:index + 1], match_kind='prefix_handler')
                                self._ir_stack = stack
                                ops += self.route_ops(router, event, prefix, inherited, local, errs, service, note)
                                break
                    descs = []
                    for n, v in items:
                        d = self.describe(n, v, e['ctx'])
                        if d is None: continue
                        if d.get('error_handler'): continue
                        if d.get('special'): self.special_mount(d, paths, prefix, e, service); continue
                        descs.append(d)
                    for p in paths:
                        if isinstance(p, Unknown): continue
                        for d in descs: local.append((p if p != '/' else None, dict(d, dispatch_order=(router.events.index(e), 0))))
                    return ops
                before = []
                for n, v in items:
                    if isinstance(v, RouterV):
                        for p in paths:
                            if self.ir is not None: self.ir.mount(router, v.router, e, p, service)
                            if isinstance(p, Unknown):
                                self.unresolved_subtree(v.router, e, p, service)
                                continue
                            layers = [d for pp, d in local if pp is None or self.under(p, pp)]
                            layers += self.preceding_handlers(router, e, p, '*', descendant=True)
                            layers.sort(key=lambda d: d.get('dispatch_order', (0, 0)))
                            mws = inherited + layers + before
                            conds = list(e['conditions'])
                            sub = self.walk(v.router, join_path(prefix, p), mws, errs, stack, service, note, root, filt)
                            for op in sub:
                                op.setdefault('mounted_by', []).append(e['file'].evidence(e['node'], 'router-mount'))
                                if conds: op.setdefault('conditional', []).extend({'condition': c, **e['file'].evidence(e['node'], 'conditional-mount')} for c in conds)
                            ops += sub
                    else:
                        d = self.describe(n, v, e['ctx'])
                        if d is not None and not d.get('error_handler') and not d.get('special'): before.append(d)
            elif e['kind'] == 'route':
                items = self.flat_args(e['args'], e['file'])
                if e['method'] is not None and any(isinstance(v, RouterV) for _, v in items):
                    ops += self.router_as_handler(e, items, prefix, inherited, local, errs, stack, service, note, root, filt)
                    return ops
                self._ir_stack = stack
                ops += self.route_ops(router, e, prefix, inherited, local, errs, service, note, filt)
        return ops

    def terminal_handler(self, node, value):
        """Prove a linear handler ends with its own successful response, without forwarding control."""
        from .node_index import FUNCTION_TYPES
        from .passport_callback import response_kind
        from .passport_strategies import reassigned_binding

        if isinstance(node, Foreign): node = node.node
        if (not isinstance(value, FuncV) or value.is_bound or node is None
                or node.type not in FUNCTION_TYPES | {'identifier', 'member_expression', 'subscript_expression'}
                or any(child.type == '*' for child in value.node.children)):
            return False
        params = param_patterns(value.node)
        if len(params) not in (2, 3) or any(p is None or p.type != 'identifier' or default is not None
                                           for _, p, _, default, _ in params):
            return False
        names = [text(p, value.file.src) for _, p, *_ in params]
        if len(set(names)) != len(names): return False
        frame = self.ha.frame_for(value)
        declaration = value.node.parent if value.node.parent.type == 'variable_declarator' else value.node
        if reassigned_binding(self.ev, declaration.child_by_field_name('name'), frame.ctx): return False
        body = value.node.child_by_field_name('body')
        if body is None: return False
        def nodes(root):
            pending = [root] if root is not None else []
            while pending:
                child = pending.pop()
                self.ev.tick()
                yield child
                pending.extend(child.named_children)
        statements = [child for child in body.named_children if child.type != 'comment'] if body.type == 'statement_block' else []
        expression = body
        if statements:
            if statements[-1].type not in ('return_statement', 'expression_statement'): return False
            for statement in statements[:-1]:
                if statement.type not in ('lexical_declaration', 'variable_declaration', 'expression_statement'): return False
                if any(text(n, value.file.src) == names[1] for n in nodes(statement) if n.type == 'identifier'):
                    return False
            expression = next((n for n in statements[-1].named_children if n.type != 'comment'), None)
        # shortcut: only linear direct responses are proven; extend with control-flow proof for conditional helpers.
        for child in nodes(body):
            if child.type in FUNCTION_TYPES or child.type in {'assignment_expression', 'augmented_assignment_expression', 'update_expression'}:
                return False
            if child.type == 'identifier' and text(child, value.file.src) in names:
                name = text(child, value.file.src)
                parent = child.parent
                if (len(names) == 3 and name == names[2] or parent is None or parent.type not in ('member_expression', 'subscript_expression')
                        or parent.child_by_field_name('object') != child):
                    return False
        def passive(arg):
            return all(n.type not in FUNCTION_TYPES | {'call_expression', 'new_expression', 'assignment_expression', 'await_expression'}
                       for n in nodes(arg))
        return response_kind(self, expression, value.file.src, {names[1]}, passive) == 'response'

    def router_as_handler(self, e, items, prefix, inherited, local, errs, stack, service, note, root, filt):
        """app.all('/entries*', router) / app.get('/x', router): the router runs without a path prefix being stripped;
        only its routes matching the pattern (and method) are reachable through this registration."""
        ops = []
        before = []
        method = e['method']
        for pv in e['paths']:
            pv = self.ev.deref(pv) if isinstance(pv, ModuleV) else pv
            if not (isinstance(pv, Const) and isinstance(pv.value, str)):
                self.unresolved.append({'service': service, 'file': e['file'].rel, 'line': line_of(e['node']),
                                        'reason': 'router registered as handler for a path not known statically',
                                        'expression': text(e['node'], e['file'].src)[:160]})
                continue
            rx = pattern_regex(join_path(prefix, pv.value))
            for n, v in items:
                if isinstance(v, RouterV):
                    layers = [d for pp, d in local if pp is None or self.under(pv.value, pp)]
                    layers += self.preceding_handlers(self.ev.routers[stack[-1]], e, pv.value, method, descendant=True)
                    layers.sort(key=lambda d: d.get('dispatch_order', (0, 0)))
                    mws = inherited + layers + before
                    if self.ir is not None: self.ir.route_handler(stack[-1], v.router, e, pv.value, service)
                    def f2(raw, verb, rx=rx, outer=filt):
                        if outer is not None and not outer(raw, verb): return False
                        if method != 'all' and verb not in (method.upper(), '*'): return False
                        return rx is None or rx.match(re.sub(r':([A-Za-z_$][\w$]*)(\([^)]*\))?\??', 'x', raw)) is not None
                    sub = self.walk(v.router, prefix, mws, errs, stack, service, note, root, f2)
                    for op in sub: op.setdefault('mounted_by', []).append(e['file'].evidence(e['node'], 'router-as-route-handler'))
                    ops += sub
                else:
                    d = self.describe(n, v, e['ctx'])
                    if d is not None and not d.get('error_handler') and not d.get('special'): before.append(d)
        return ops

    def under(self, path, prefix):
        return path == prefix or path.startswith(prefix.rstrip('/') + '/')

    def unresolved_subtree(self, router, e, p, service, depth=0):
        count = 0
        for ev in router.events:
            if ev['kind'] == 'route': count += 1
        self.unresolved.append({'service': service, 'file': e['file'].rel, 'line': line_of(e['node']),
                                'reason': 'router mounted at a path not known statically (' + (p.reason if isinstance(p, Unknown) else '?') + '); '
                                          + str(count) + ' route registration(s) below it are not listed',
                                'expression': text(e['node'], e['file'].src)[:160]})

    def special_mount(self, d, paths, prefix, e, service):
        p = [x for x in paths if isinstance(x, str)]
        where = join_path(prefix, p[0]) if p else prefix or '/'
        code, msg = d['special']
        self.diagnostics.append({'code': code, 'message': msg + ' at ' + where, 'file': e['file'].rel, 'line': line_of(e['node']), 'service': service})

    def error_handlers(self, router):
        if router.key in self._err_cache: return self._err_cache[router.key]
        out = []
        for e in router.events:
            if e['kind'] != 'use': continue
            for n, v in self.flat_args(e['args'], e['file']):
                if isinstance(v, CallV) and isinstance(v.callee, ExtV) and v.callee.module == 'celebrate' and v.callee.path == ('errors',):
                    out.append({'name': 'celebrate errors()', 'requires': 'celebrate', 'body': None,
                                'evidence': e['file'].evidence(e['node'], 'celebrate-errors'),
                                'responses': [{'status': '400', 'media_type': 'application/json', 'schema': copy.deepcopy(CELEBRATE_ERROR),
                                               'origin': 'celebrate validation failure'}]})
                    continue
                fv = v if isinstance(v, FuncV) else None
                if fv is not None and len(param_patterns(fv.node)) == 4:
                    try:
                        self.ev.begin_unit()
                        out.append(self.error_handler_info(fv, e))
                    except Exception as exc:
                        self.error_diag(exc, fv.file, fv.node, 'error middleware analysis')
        self._err_cache[router.key] = out
        return out

    def auth_error_context(self, inherited, registrations):
        """All possible error handlers on this mount chain, or None for an unread layer."""
        closed = inherited.handlers is not None
        handlers = list(inherited.handlers or ())
        uncertain = set(inherited.uncertain_wrappers)

        def collect(value, depth, untrusted):
            value = self.ev.deref(value)
            if isinstance(value, ArrV):
                if depth >= 6:
                    return False
                untrusted = untrusted or not value.complete or getattr(value, 'membership_mutated', False)
                known = not untrusted
                for item in value.items:
                    if not collect(item, depth + 1, untrusted):
                        known = False
                return known
            if untrusted:
                if isinstance(value, FuncV):
                    uncertain.add((value.file.rel, value.node.id))
                return False
            if isinstance(value, FuncV):
                params = param_patterns(value.node)
                # Express tests Function.length, which stops at the first default or rest.
                arity = next((i for i, pattern, _, default, _ in params if default is not None
                              or pattern is not None and pattern.type == 'rest_pattern'), len(params))
                if value.is_bound and arity >= 4:
                    return False
                if arity == 4:
                    handlers.append(value)
                return True
            if isinstance(value, RouterV) or isinstance(value, Const) and isinstance(value.value, str):
                return True
            if isinstance(value, CallV) and isinstance(value.callee, ExtV):
                return (value.callee.module, value.callee.path) in {
                    ('express', ('json',)), ('express', ('urlencoded',)), ('express', ('raw',)),
                    ('express', ('text',)), ('express', ('static',)), ('cors', ()),
                    ('passport', ('initialize',)), ('passport', ('authenticate',)),
                }
            return False

        from .passport_strategies import reassigned_binding
        for event in registrations:
            for node, value in event['args']:
                if not collect(value, 0, reassigned_binding(self.ev, node, event['ctx'])):
                    closed = False
        return AuthRegistrationContext(tuple(handlers) if closed else None, frozenset(uncertain))

    def error_handler_info(self, fv, e):
        facts = HandlerFacts()
        frame = Frame(fv.file, fv.node, Ctx(fv.file, dict(fv.env), fv.this, 1))
        params = param_patterns(fv.node)
        names = [text(p[1], fv.file.src) if p[1] is not None and p[1].type == 'identifier' else '' for p in params]
        frame.req.add(names[1]); frame.res.add(names[2]); frame.nxt.add(names[3])
        body = fv.node.child_by_field_name('body')
        if body is not None: self.ha.walk(body, frame, facts)
        bodies = [r for r in facts.responses if r.get('schema') is not None and not r.get('error')]
        return {'name': fv.name or 'errorHandler', 'responses': facts.responses, 'body': bodies[0] if bodies else None,
                'evidence': fv.file.evidence(fv.node, 'express-error-middleware'), 'func': fv}

    # ---------- middleware description ----------
    def describe(self, node, v, ctx):
        if isinstance(node, Foreign): node, ctx = node.node, Ctx(node.file, {})
        f = ctx.file
        key = (f.rel, node.id if node is not None else 0, id(v))
        if key in self._mw_cache: return self._mw_cache[key]
        d = self._describe(node, v, ctx)
        self._mw_cache[key] = d
        return d

    def root_call(self, v):
        """CallV chain -> (root ExtV or value, [method names], first call node)."""
        if not isinstance(v, CallV): return None, []
        root_node, root = self.sc.root_ext(v.node, v.ctx)
        names = re.findall(r'\.(\w+)\s*\(', text(v.node, v.file.src))
        return root, names

    def _describe(self, node, v, ctx):
        f = ctx.file
        v = self.ev.deref(v) if isinstance(v, ModuleV) else v
        label = text(node, f.src)[:120] if node is not None else '?'
        d = {'name': re.sub(r'\s+', ' ', label), 'kind': 'other', 'values': [], 'value': v,
             'evidence': f.evidence(node, 'route-middleware') if node is not None else None}
        if isinstance(v, FuncV) and len(param_patterns(v.node)) == 4:
            d['error_handler'] = True
            return d
        if isinstance(v, CallV):
            root, names = self.root_call(v)
            if isinstance(v.callee, ExtV): root = v.callee
            mod = root.module if isinstance(root, ExtV) else ''
            first = root.path[0] if isinstance(root, ExtV) and root.path else ''
            if mod: d['module'] = mod
            args = self.ev.args_of(v.node) if v.node.type in ('call_expression', 'new_expression') else []
            strs = [x for x in (string_value(a, v.file.src) for a in args) if x]
            if mod in ('express',) and first == 'static' or mod == 'serve-static':
                d['special'] = ('STATIC_FILES', 'express.static serves files from ' + (strs[0] if strs else 'a directory') + ' (not API operations)')
                return d
            if mod == 'swagger-ui-express' or 'swaggerUi' in label or 'swagger' in label.lower() and 'setup' in label:
                d['special'] = ('DOCUMENTATION_ENDPOINTS', 'swagger-ui-express serves API documentation')
                return d
            if mod in ('express-graphql', 'graphql-http', 'apollo-server-express', '@apollo/server', 'graphql-yoga') or \
                    re.search(r'graphqlHTTP|expressMiddleware|createHandler|createYoga', label):
                d['special'] = ('GRAPHQL_ENDPOINT', 'GraphQL HTTP endpoint (operations are GraphQL queries, not REST paths)')
                return d
            if mod in ('http-proxy-middleware', 'express-http-proxy') or re.search(r'createProxyMiddleware|proxy\(', label):
                d['special'] = ('PROXY_ROUTE', 'HTTP proxy forwards requests to another service')
                return d
            if mod in ('express-validator', 'express-validator/check') and first in EV_FUNCS:
                d['kind'] = 'validation'
                d['validator'] = ('express-validator', v)
                return d
            if mod == 'celebrate' and first == 'errors':
                d['error_handler'] = True     # celebrate errors(): turns validation failures into 400 responses
                return d
            if mod == 'celebrate' or first == 'celebrate' or re.match(r'celebrate\s*\(', label):
                d['kind'] = 'validation'
                d['validator'] = ('celebrate', v)
                return d
            if mod == 'multer' or self.is_multer(v):
                d['kind'] = 'upload'
                d['upload'] = v
                return d
            if mod == 'passport' and isinstance(v.callee, ExtV) and v.callee.path == ('authenticate',):
                strategy = strs[0] if strs else ''
                if not strategy and args:
                    av = self.ev.deref(self.ev.ev(args[0], v.ctx))
                    if isinstance(av, ArrV): strategy = ','.join(str(x.value) for x in av.items if isinstance(x, Const))
                scope = self.ix.package_of(v.file.rel)
                registrations = self.ev.passport_strategies
                explicit = self.ev.ev(args[0], v.ctx) if args else None
                choices = explicit.items if isinstance(explicit, ArrV) and explicit.complete else [explicit]
                observed = self.ev.passport_registrations.get(v.callee.package, {})
                if (choices and (scope, None) not in registrations and None not in observed
                        and all(isinstance(item, Const) and len(observed.get(item.value, {})) == 1 for item in choices)
                        and all(isinstance(item, Const) and isinstance(item.value, str)
                                and registrations.get((scope, item.value), {None}) <= FEDERATED_STRATEGIES.keys()
                                for item in choices)):
                    d.update(kind='federated_login', values=[item.value for item in choices], library='passport.authenticate')
                    return d
                d['kind'] = 'authentication'
                d['values'] = [strategy] if strategy else []
                d['passport'] = strategy
                d['library'] = 'passport.authenticate'
                if re.search(r'failureRedirect\s*:', text(v.node, v.file.src)): d['failure_redirect'] = True
                if strategy in ('jwt', 'bearer') or 'jwt' in strategy: d['scheme'] = 'bearerAuth'
                elif strategy in ('basic',): d['scheme'] = 'basicAuth'
                elif strategy in ('headerapikey', 'apikey', 'api-key', 'localapikey'): d['scheme'] = 'apiKey'
                elif strategy == 'local':
                    d['kind'] = 'credentials'
                d['basis'] = 'library'
                return d
            if mod in ('express-jwt', 'express-oauth2-jwt-bearer', 'jwks-rsa', 'express-openid-connect') or re.match(r'(expressjwt|jwt|auth)\s*\(\s*\{', label):
                d['kind'] = 'authentication'; d['scheme'] = 'bearerAuth'
                if mod in ('express-jwt', 'express-oauth2-jwt-bearer'): d['library'] = mod
                d['basis'] = 'library' if mod in ('express-jwt', 'express-oauth2-jwt-bearer', 'jwks-rsa', 'express-openid-connect') else 'name'
                if re.search(r'credentialsRequired\s*:\s*false', text(v.node, v.file.src)): d['optional'] = True
                return d
            if mod in ('express-rate-limit', 'express-slow-down', 'rate-limiter-flexible', 'express-brute') or RATE.search(label):
                d['kind'] = 'rate_limit'
                return d
            if mod in ('cors', 'helmet', 'compression', 'morgan', 'cookie-parser', 'body-parser', 'express-session', 'csurf', 'hpp',
                       'express-mongo-sanitize', 'xss-clean', 'response-time') or (mod == 'express' and first in ('json', 'urlencoded', 'raw', 'text')):
                d['kind'] = 'infrastructure'
                if mod == 'csurf': d['kind'] = 'csrf'
                if (mod == 'express' or mod == 'body-parser') and first in ('json', 'urlencoded', 'raw', 'text'):
                    ptype = None
                    if args:
                        o = self.ev.deref(self.ev.ev(args[0], v.ctx))
                        t = self.ev.deref(self.ev.obj_get(o, 'type')) if isinstance(o, ObjV) and 'type' in o.props else None
                        if isinstance(t, Const) and isinstance(t.value, str) and '/' in t.value and '*' not in t.value: ptype = t.value
                    d['body_parser'] = (first, ptype)
                return d
            # user middleware factory: validate(schema), checkRole('admin'), validationMiddleware(Dto, 'body')
            d['values'] = strs
            callee_name = text(v.node.child_by_field_name('function') or v.node, v.file.src) if v.node.type == 'call_expression' else label
            d['name'] = callee_name + ('(' + ', '.join(repr(s) for s in strs) + ')' if strs else '')
            schemas = self.schema_args(args, v.ctx, callee_name, strs)
            if schemas:
                d['kind'] = 'validation'; d['schemas'] = schemas
                return d
            d['kind'] = self.classify(callee_name)
            d['basis'] = 'name'
            return d
        if isinstance(v, FuncV):
            name = v.name or ('(inline middleware)' if node is not None and node.type in ('arrow_function', 'function_expression', 'function') else label)
            if node is not None and node.type in ('arrow_function', 'function_expression', 'function'):
                d['name'] = name if v.name else '(inline middleware at line ' + str(line_of(node)) + ')'
            if node is not None and node.type == 'call_expression':
                fn = node.child_by_field_name('function')
                args = self.ev.args_of(node)
                strs = [x for x in (string_value(a, f.src) for a in args) if x]
                callee_name = text(fn, f.src)
                d['name'] = callee_name + ('(' + ', '.join(repr(s) for s in strs) + ')' if strs else '')
                d['values'] = strs
                schemas = self.schema_args(args, ctx, callee_name, strs)
                if schemas:
                    d['kind'] = 'validation'; d['schemas'] = schemas; d['func'] = v
                    return d
                if not strs:
                    # factory with non-literal arguments: checkRole(ROLES.ADMIN)
                    for a in args:
                        av = self.ev.deref(self.ev.ev(a, ctx))
                        for x in (av.items if isinstance(av, ArrV) else [av]):
                            if isinstance(x, Const) and isinstance(x.value, str): d['values'].append(x.value)
                name = callee_name
            if v.name and (node is None or node.type not in ('arrow_function', 'function_expression', 'function', 'call_expression',
                                                             'identifier', 'member_expression')):
                d['name'] = v.name           # a declaration node: its name, never its source text
            d['kind'] = self.classify(name)
            if d['kind'] == 'authentication' and d['values'] and node is not None and node.type == 'call_expression':
                d['kind'] = 'authorization'      # auth('manageUsers'), protect('admin'): factory arguments are required rights
            d['func'] = v
            body = v.node.child_by_field_name('body')
            btext = text(body, v.file.src) if body is not None else ''
            if d['kind'] == 'other':
                if 'validationResult' in btext: d['kind'] = 'validation'
                elif AUTH_READ.search(btext): d['kind'] = 'authentication'
            # code-worker: a name alone is not evidence of access control; the middleware's own code reading the
            # credentials (Authorization header, jwt.verify, passport.authenticate, the session user) is
            d['basis'] = 'source' if AUTH_READ.search(btext) else 'name'
            if OPTIONAL_AUTH.search(name) and d['kind'] in ('authentication',): d['optional'] = True
            d['scheme'] = self.scheme_from_body(v, d) if d['kind'] in ('authentication', 'authorization') else None
            return d
        if isinstance(v, (MemberV, ExtV, Unknown)):
            name = label
            if node is None or node.type not in ('identifier', 'member_expression', 'call_expression', 'subscript_expression'):
                d['kind'] = 'other'          # computed expression (spread, conditional): not classified by its text
                d['name'] = '(computed middleware) ' + name[:80]
                return d
            d['kind'] = self.classify(name)
            d['basis'] = 'name'
            if isinstance(v, ExtV): d['module'] = v.module
            if isinstance(v, ExtV) and v.module in ('express-validator',):
                d['kind'] = 'validation'
            if OPTIONAL_AUTH.search(name) and d['kind'] == 'authentication': d['optional'] = True
            return d
        if isinstance(v, RouterV) or isinstance(v, Const):
            return None
        return d

    def classify(self, name):
        if RATE.search(name): return 'rate_limit'
        if AUTHZ.search(name): return 'authorization'
        if AUTHN.search(name): return 'authentication'
        if re.search(r'valid|sanitiz|schema', name, re.I): return 'validation'
        if re.search(r'upload|multer', name, re.I): return 'upload'
        return 'other'

    def is_multer(self, v):
        root, names = self.root_call(v)
        if isinstance(root, ExtV) and root.module == 'multer': return True
        if v.node.type == 'call_expression':
            fn = v.node.child_by_field_name('function')
            if fn is not None and fn.type == 'member_expression':
                prop = text(fn.child_by_field_name('property'), v.file.src)
                if prop in ('single', 'array', 'fields', 'any', 'none'):
                    base = self.ev.deref(self.ev.ev(fn.child_by_field_name('object'), v.ctx))
                    if isinstance(base, CallV):
                        r2, _ = self.root_call(base)
                        if isinstance(r2, ExtV) and r2.module == 'multer': return True
                    if re.search(r'upload|multer', text(fn.child_by_field_name('object'), v.file.src), re.I): return True
        return False

    def scheme_from_body(self, fv, d, depth=0):
        body = fv.node.child_by_field_name('body')
        btext = text(body, fv.file.src) if body is not None else ''
        if re.search(r"""(x-api-key|api-key|apikey|x-access-key)""", btext, re.I):
            m = re.search(r"""['"`]((?:x-)?api[-_]?key|x-access-key)['"`]""", btext, re.I)
            d['api_key_header'] = m.group(1) if m else 'x-api-key'
            return 'apiKey'
        if re.search(r'req\.session\b|isAuthenticated\(\)', btext) and \
                not re.search(r'authorization|Bearer\s|jwt\.verify|verifyJwt|jwtVerify|verifyToken\s*\(', btext, re.I):
            return 'sessionCookie'           # express-session / passport session login: a cookie, not a bearer token
        if AUTH_READ.search(btext) or re.search(r'Bearer\s', btext):
            if re.search(r'req\.cookies\??\.\w*token|req\.cookies\??\.jwt|req\.signedCookies', btext, re.I) and not re.search(r'authorization', btext, re.I):
                m = re.search(r'req\.(?:signed)?[cC]ookies\??\.(\w+)', btext)
                d['cookie_name'] = m.group(1) if m else 'token'
                return 'cookieAuth'
            return 'bearerAuth'
        if re.search(r'req\.(?:signed)?[cC]ookies', btext):
            m = re.search(r'req\.(?:signed)?[cC]ookies\??\.(\w+)', btext)
            d['cookie_name'] = m.group(1) if m else 'token'
            return 'cookieAuth'
        if re.search(r'req\.session|isAuthenticated\(\)', btext):
            return 'sessionCookie'
        if depth < 2:
            # one level into helpers: protect -> verifyToken(req)
            for m in re.finditer(r'\b([A-Za-z_$][\w$]*)\s*\(\s*req\b', btext):
                b = self.ix.lookup(fv.file, body, m.group(1)) if body is not None else None
                if b is None: continue
                v = self.ev.binding_value(b, m.group(1), Ctx(fv.file, dict(fv.env)))
                if isinstance(v, FuncV) and v.node != fv.node:
                    s = self.scheme_from_body(v, d, depth + 1)
                    if s: return s
        return None

    def schema_args(self, args, ctx, callee_name, strs):
        """Arguments of a validation middleware factory -> [(location, schema, evidence, origin)]."""
        out = []
        loc_hint = None
        lname = callee_name.lower()
        for word, loc in (('body', 'body'), ('query', 'query'), ('param', 'path'), ('header', 'header')):
            if word in lname.rsplit('.', 1)[-1]: loc_hint = loc
        for s in strs:
            if s in ('body', 'query', 'params', 'headers'): loc_hint = REQ_LOCATIONS[s]
        for a in args:
            v = self.ev.deref(self.ev.ev(a, ctx))
            ev = ctx.file.evidence(a, 'validation-middleware-argument')
            if isinstance(v, CallV) and self.sc.library_of(v) in ('joi', 'zod', 'yup'):
                schema = self.sc.strip_required_markers(copy.deepcopy(self.sc.chain_schema(v.node, v.ctx, direction='input')))
                out.append((loc_hint, schema, ev, 'validation-' + self.sc.library_of(v)))
            elif isinstance(v, ClassV):
                out.append((loc_hint or 'body', self.sc.class_ref(v.node, v.file), ev, 'class-validator-dto'))
            elif isinstance(v, ObjV):
                segs = {}
                for k in v.props:
                    key = k.lower()
                    if key in ('body', 'query', 'params', 'headers', 'cookies'):
                        sv = self.ev.deref(self.ev.obj_get(v, k))
                        if isinstance(sv, CallV) and self.sc.library_of(sv) in ('joi', 'zod', 'yup'):
                            segs[key] = self.sc.strip_required_markers(copy.deepcopy(self.sc.chain_schema(sv.node, sv.ctx, direction='input')))
                        elif isinstance(sv, ObjV):
                            segs[key] = self.sc.strip_required_markers(self.sc.object_fields(sv, 0, self.sc.joi_field))
                        elif isinstance(sv, ClassV):
                            segs[key] = self.sc.class_ref(sv.node, sv.file)
                for key, s in segs.items():
                    out.append((REQ_LOCATIONS.get(key, 'body'), s, ev, 'validation-segment ' + key))
        return out

    # ---------- routes ----------
    def handler_of(self, items, ctx):
        """Last argument is the handler; wrappers (asyncHandler(fn), catchAsync(fn)) are unwrapped."""
        if not items: return None, None, [], []
        node, v = items[-1]
        if isinstance(node, Foreign): node = None
        wrappers = []
        mws = items[:-1]
        if isinstance(v, CallV) and isinstance(v.callee, ExtV) and v.callee.module == 'passport' and v.callee.path == ('authenticate',):
            return node, v, items, wrappers
        cur_node, cur = node, v
        for _ in range(3):
            if cur_node is not None and cur_node.type == 'call_expression':
                fn = cur_node.child_by_field_name('function')
                fname = text(fn, ctx.file.src)
                inner = None
                for a in self.ev.args_of(cur_node):
                    av = self.ev.deref(self.ev.ev(a, ctx))
                    if isinstance(av, FuncV) and len(param_patterns(av.node)) >= 1:
                        inner = (a, av); break
                if inner is not None and (isinstance(cur, (FuncV, CallV)) or WRAPPER_NAMES.search(fname)):
                    wrappers.append(fname)
                    cur_node, cur = inner
                    continue
            break
        inner = self.closure_target(cur) if isinstance(cur, FuncV) else None
        if inner is not None:
            wrappers.append(cur.name + ' (wrapper closure)' if cur.name else 'wrapper closure')
            cur = inner
        return cur_node, cur, mws, wrappers

    def closure_target(self, fv):
        """`const h = catchAsync(async (req, res) => ...)`: the value is the wrapper's returned closure, which only calls a
        function bound to one of the wrapper's parameters with (req, res, next); the bound function is the real handler."""
        body = fv.node.child_by_field_name('body')
        if body is None or len(text(body, fv.file.src)) > 600: return None
        params = {text(p[1], fv.file.src) for p in param_patterns(fv.node) if p[1] is not None and p[1].type == 'identifier'}
        if not params: return None
        stack = [body]
        while stack:
            n = stack.pop()
            if n.type == 'call_expression':
                fn = n.child_by_field_name('function')
                args = self.ev.args_of(n)
                if fn is not None and fn.type == 'identifier' and any(a.type == 'identifier' and text(a, fv.file.src) in params for a in args):
                    b = self.ix.lookup(fv.file, fn, text(fn, fv.file.src))
                    if b is not None and b.kind == 'param' and b.node != fv.node:
                        v = fv.env.get((b.file.rel, b.node.id, text(fn, fv.file.src)))
                        if isinstance(v, FuncV) and v.node != fv.node: return v
            stack.extend(n.named_children)
        return None

    def preceding_handlers(self, router, event, raw, method, *, descendant=False):
        """Include matching dispatch layers and router-local param callbacks in the access proof."""
        descriptors = []
        before = True
        for order, prior in enumerate(router.events):
            if prior is event:
                before = False
                continue
            if prior['kind'] == 'param':
                names = {text_name for value in prior['paths'] if isinstance(value, Const)
                         and isinstance((text_name := value.value), str)}
                params = set(re.findall(r':([A-Za-z_$][\w$]*)', raw))
                if names and len(names) == len(prior['paths']) and names.isdisjoint(params):
                    continue
                uncertain = len(names) != len(prior['paths'])
            elif before and prior['kind'] == 'route' and (descendant or prior['method'] in (method, 'all', None)):
                count = None if descendant else required_segments(raw)
                if count is not None and prior['paths'] and all(
                        isinstance(value, Const) and isinstance(value.value, str)
                        and (length := required_segments(value.value)) is not None and length != count
                        for value in prior['paths']):
                    continue
                uncertain = prior['method'] is None or descendant and prior['method'] != 'all'
                matches = False
                for value in prior['paths']:
                    pattern = pattern_regex(value.value) if isinstance(value, Const) and isinstance(value.value, str) else None
                    if pattern is None:
                        uncertain = True
                    else:
                        candidate = re.sub(r':([A-Za-z_$][\w$]*)(\([^)]*\))?\??', 'x', raw)
                        matches |= pattern.fullmatch(candidate) is not None
                        universal = value.value in {'*', '/*'} or value.value.endswith('*') and raw.startswith(value.value[:-1])
                        if (':' in raw or descendant) and value.value != raw and not universal:
                            base = re.split(r'[:*({]', value.value, maxsplit=1)[0]
                            target = re.split(r'[:*({]', raw, maxsplit=1)[0]
                            uncertain |= base.startswith(target) or target.startswith(base)
                if not matches and not uncertain:
                    continue
            else:
                continue
            prior_items = self.flat_args(prior['args'], prior['file'])
            if prior['kind'] == 'route' and any(isinstance(value, FuncV) and len(param_patterns(value.node)) == 4
                                               for _, value in prior_items):
                uncertain = True
            for node, value in prior_items:
                if isinstance(value, RouterV):
                    uncertain = True  # Its dispatch path is not proven by this route's source functions.
                descriptor = self.describe(node, value, prior['ctx'])
                if descriptor is None:
                    continue
                if descriptor.get('error_handler') and prior['kind'] != 'param':
                    continue
                descriptor = dict(descriptor, dispatch_order=(order, 0))
                if prior['kind'] == 'param' and isinstance(value, FuncV):
                    descriptor.update(func=value, kind='authentication' if AUTH_READ.search(text(value.node, value.file.src)) else 'other',
                                      basis='source', error_handler=False)
                    descriptor['auth_param_names'] = names & params
                    param_order = [name for name in re.findall(r':([A-Za-z_$][\w$]*)', raw) if name in names]
                    descriptor['dispatch_order'] = (router.events.index(event), -1, min(
                        (raw.index(':' + name) for name in param_order), default=0), order)
                if uncertain or prior['conditions'] or descriptor.get('special'):
                    descriptor['auth_registration_unresolved'] = True
                descriptors.append(descriptor)
        return descriptors

    def route_ops(self, router, e, prefix, inherited, local, errs, service, note, filt=None):
        f = e['file']
        ctx = e['ctx']
        items = self.flat_args(e['args'], f)
        ops = []
        method = e['method']
        if method is None:
            self.unresolved.append({'service': service, 'file': f.rel, 'line': line_of(e['node']),
                                    'reason': 'route method is not a static value (computed router[method] registration)',
                                    'expression': text(e['node'], f.src)[:160]})
            return ops
        for pv in e['paths']:
            pv = self.ev.deref(pv) if isinstance(pv, ModuleV) else pv
            if not (isinstance(pv, Const) and isinstance(pv.value, str)):
                rx = pv.node if isinstance(pv, Unknown) and pv.node is not None and pv.node.type == 'regex' else None
                if rx is not None and re.search(r'\.[*+]', text(rx.child_by_field_name('pattern') or rx, f.src)) and items:
                    # app.get(/.*/, (req, res) => res.sendFile(index.html)): a regex catch-all serving the SPA shell
                    fallback = self.fallback_kind(self.handler_of(items, ctx)[1], method, '/{wildcard}', {'parameter': 'wildcard'})
                    if fallback is not None:
                        self.diagnostics.append({'code': fallback[0], 'file': f.rel, 'line': line_of(e['node']), 'service': service,
                                                 'path': text(rx, f.src)[:80], 'message': fallback[1] + ' (' + method.upper() + ' ' +
                                                 text(rx, f.src)[:80] + '); not listed as an API operation.'})
                        continue
                reason = 'route path is not a static string: ' + why(pv)
                self.unresolved.append({'service': service, 'file': f.rel, 'line': line_of(e['node']), 'reason': reason,
                                        'expression': text(e['node'], f.src)[:160]})
                continue
            raw_rel = pv.value
            first = len(ops)
            raw = join_path(prefix, raw_rel)
            verb0 = 'ALL' if method == 'all' else method.upper()
            if filt is not None and not filt(raw, '*' if verb0 == 'ALL' else verb0): continue
            major = self.a.config.get('express_versions', {}).get(self.ix.package_of(f.rel))
            path, patterns, optional, wildcard, reason = express_path(raw, major)
            if reason:
                self.unresolved.append({'service': service, 'file': f.rel, 'line': line_of(e['node']), 'reason': reason,
                                        'expression': text(e['node'], f.src)[:160]})
                continue
            if not items:
                continue
            hnode, hval, mw_items, wrappers = self.handler_of(items, ctx)
            fallback = self.fallback_kind(hval, method, path, wildcard)
            if fallback is not None:
                code, msg = fallback
                self.diagnostics.append({'code': code, 'file': f.rel, 'line': line_of(e['node']), 'service': service, 'path': raw,
                                         'message': msg + ' (' + method.upper() + ' ' + raw + '); not listed as an API operation.'})
                continue
            layers = [d for pp, d in local if pp is None or self.under(raw_rel if raw_rel.startswith('/') else '/' + raw_rel, pp)]
            layers += self.preceding_handlers(router, e, raw_rel, method)
            layers.sort(key=lambda d: d.get('dispatch_order', (0, 0)))
            mws = list(inherited) + layers
            for n, v in mw_items:
                d = self.describe(n, v, ctx)
                if d is not None and not d.get('special') and not d.get('error_handler'): mws.append(dict(d, scope='route'))
            verb = 'ALL' if method == 'all' else method.upper()
            seen = set()
            for graw, gdropped in group_variants(raw):
                gpath, gpatterns, goptional, gwildcard, greason = express_path(graw, major) if graw != raw else (path, patterns, optional, wildcard, reason)
                if greason: continue
                if gdropped: goptional = [o for o in goptional if o not in gdropped]
                for vpath, vopt, dropped in optional_variants(gpath, goptional, middle=major == 4):
                    if vpath in seen: continue
                    seen.add(vpath)
                    dropped = gdropped + dropped
                    op = self.operation(service, verb, vpath, raw, gpatterns, vopt, gwildcard if not dropped or gwildcard and
                                        '{' + str(gwildcard.get('parameter')) + '}' in vpath else None, e, hnode, hval, wrappers, [d for d in mws if not d.get('auth_param_names')
                                            or d['auth_param_names'] - set(dropped)], errs, note, router)
                    if dropped:
                        op['diagnostics'].append({'code': 'OPTIONAL_SEGMENT_VARIANT', 'message': 'Path variant without optional segment(s) ' +
                                                  ', '.join(':' + d + '?' for d in dropped) + ' of ' + raw + '.'})
                    ops.append(op)
            if self.ir is not None and len(ops) > first:
                self.ir.route(router, e, raw_rel, method, prefix, self._ir_stack, ops[first:], major)
        return ops

    def fallback_kind(self, hval, method, path, wildcard):
        """A catch-all GET/ALL route that only serves a static file (SPA index.html fallback) or hands the request to the
        Next.js request handler of a custom server -> (diagnostic code, message); None for anything else."""
        if method not in ('get', 'all', 'head') or not wildcard or not re.fullmatch(r'/\{[^{}/]+\}', path) or not isinstance(hval, FuncV):
            return None
        body = hval.node.child_by_field_name('body')
        if body is None: return None
        src = hval.file.src
        btext = text(body, src)
        if re.search(r'\.(json|jsonp)\s*\(|\bstatus\s*\(\s*[45]\d\d', btext): return None
        if re.search(r'\.(sendFile|sendfile)\s*\(', btext):
            return 'SPA_FALLBACK_ROUTE', 'Catch-all route sends a static file' + (' (index.html)' if 'index.htm' in btext else '') + \
                ', the single-page-app fallback of a frontend server'
        for m in re.finditer(r'\b([A-Za-z_$][\w$]*)\s*\(\s*[A-Za-z_$][\w$]*\s*,\s*[A-Za-z_$][\w$]*', btext):
            b = self.ix.lookup(hval.file, body, m.group(1))
            if b is not None and b.kind == 'var' and 'getRequestHandler' in text(b.node, b.file.src):
                return 'NEXT_CUSTOM_SERVER_FALLBACK', 'Catch-all route hands requests to the Next.js request handler (pages/api and app ' \
                    'routes are listed from the file system)'
        return None

    def handler_identity(self, hnode, hval, e):
        f = e['file']
        if isinstance(hval, FuncV):
            hf = hval.file
            mod = re.sub(r'\.[cm]?[jt]sx?$', '', hf.rel)
            cls = ''
            if isinstance(hval.this, InstV) and isinstance(hval.this.cls, ClassV): cls = hval.this.cls.name
            elif isinstance(hval.this, ClassV): cls = hval.this.name
            elif hval.cls is not None and isinstance(hval.cls, ClassV): cls = hval.cls.name
            name = hval.name
            if not name:
                return mod + ':' + str(line_of(hval.node)) + ' (inline handler)', '', hval
            return mod + '.' + (cls + '.' if cls else '') + name, name, hval
        label = text(hnode, f.src)[:80] if hnode is not None else '?'
        return re.sub(r'\.[cm]?[jt]sx?$', '', f.rel) + ':' + label, label.rsplit('.', 1)[-1] if re.fullmatch(r'[\w$.]+', label) else '', None

    def operation(self, service, verb, path, raw, patterns, optional, wildcard, e, hnode, hval, wrappers, mws, errs, note, router):
        f = e['file']
        handler, name, fv = self.handler_identity(hnode, hval, e)
        method = '*' if verb == 'ALL' else verb
        oid = hashlib.sha256(f'{service}|{method}|{path}|{handler}'.encode()).hexdigest()[:20]
        op = {'id': oid, 'service': service, 'method': method, 'path': path, 'source': f.evidence(e['node'], 'express-route-registration'),
              'handler': handler, 'operation_name': name or words_name(verb if verb != 'ALL' else 'any', path),
              'framework': 'express', 'tags': [], 'tag_origin': '', 'parameters': [], 'request_bodies': {}, 'request_schema': None,
              'responses': {}, 'diagnostics': [], 'scope': 'source-declared-not-runtime-verified'}
        if e.get('match_kind'): op['match_kind'] = e['match_kind']
        if fv is not None: self.a.handler_funcs[oid] = fv     # code-worker: the handler, where flows and privacy start
        middleware = [d['func'] for d in mws if isinstance(d.get('func'), FuncV)]
        if middleware:
            self.a.hook_funcs[oid] = middleware
        if 'registration_sites' in e: op['registration_sites'] = e['registration_sites']
        if raw != path: op['raw_path'] = raw
        if patterns: op['path_patterns'] = patterns
        if optional: op['optional_segments'] = optional
        if wildcard: op['wildcard'] = wildcard
        if e['conditions']:
            op['conditional'] = [{'condition': c, **f.evidence(e['node'], 'conditional-registration')} for c in e['conditions']]
        if verb == 'ALL':
            op['diagnostics'].append({'code': 'ALL_METHODS_ROUTE', 'message': 'app.use() prefix handler matches every HTTP method.'
                                      if e.get('match_kind') else 'app.all()/router.all() matches every HTTP method.'})
        if note: op['diagnostics'].append(dict(note))
        if wrappers: op['handler_wrappers'] = wrappers
        try:
            self.ev.begin_unit()
            self.fill(op, e, hnode, hval, fv, mws, errs, path, verb, router)
        except RecursionError:
            op['diagnostics'].append({'code': 'ANALYSIS_RECURSION_LIMIT', 'message': 'Handler analysis recursion limit reached.'})
        except BudgetExceeded:
            op['diagnostics'].append({'code': 'ANALYSIS_BUDGET_EXCEEDED', 'message': 'Handler analysis step budget exhausted; request/response facts are partial.'})
        except Exception as exc:  # unmodelled syntax: keep the operation, report the gap
            op['diagnostics'].append({'code': 'ANALYSIS_ERROR', 'message': 'Handler analysis failed: ' + type(exc).__name__ + ': ' + str(exc)[:160]})
        op.setdefault('documentation', {'summary': name_words(op['operation_name']), 'description': None, 'x-sade-origin': 'name-derived'})
        if not op.get('tags'): op['tags'], op['tag_origin'] = ['default'], 'fallback'
        op.setdefault('access', {'authentication_declared': False, 'authorization_declared': False, 'rate_limited': False, 'requirements': [],
                                 'wrappers': [], 'basis': 'Access analysis did not complete for this operation.'})
        op.setdefault('auth_evidence', {'mode': 'unknown', 'conditions': ['express_analysis_incomplete'],
                                        'declarations': [], 'checks': []})
        return op

    def fill(self, op, e, hnode, hval, fv, mws, errs, path, verb, router):
        f = e['file']
        service = op['service']
        facts = HandlerFacts()
        if fv is None:
            op['diagnostics'].append({'code': 'HANDLER_UNRESOLVED', 'message': 'Handler `' + (text(hnode, f.src)[:80] if hnode is not None else '?') +
                                      '` is not resolvable from source; request and response are unknown.'})
        else:
            self.ha.analyze(fv, facts)
        # middleware: request reads, validation, uploads, early responses
        for d in mws:
            self.apply_middleware(d, facts, op)
        response_handlers, auth_errors = errs
        if fv is not None and op.get('handler_wrappers'):
            # handler_of can expose an argument without proving the registered factory invokes it.
            auth_errors = AuthRegistrationContext(auth_errors.handlers, auth_errors.uncertain_wrappers | {(fv.file.rel, fv.node.id)})
        self.assemble(op, facts, path, verb, response_handlers)
        self.required_upload(op, fv, facts)
        self.parser_media(op, mws, verb)
        self.documentation(op, fv, e, hnode)
        self.tags(op, fv, e, router)
        from .express_auth import analyze, openapi_security
        op['auth_evidence'] = analyze(self, hval, mws, auth_errors, route=(op['method'], path))
        op['openapi_security'] = openapi_security(self, hval, mws, op['auth_evidence'], auth_errors)
        self.access(op, mws, service)
        self.a.middleware_descs[op['id']] = (list(mws), list(response_handlers))   # code-worker: privacy follows them too

    # ---------- middleware effects ----------
    def apply_middleware(self, d, facts, op):
        kind = d.get('kind')
        if d.get('validator'):
            lib, v = d['validator']
            if lib == 'express-validator': self.express_validator(v, facts, op)
            elif lib == 'celebrate':
                self.celebrate(v, facts)
                facts.__dict__['validated_by'] = facts.__dict__.get('validated_by', set()) | {'celebrate'}
        mf = None
        fv = d.get('func')
        if isinstance(fv, FuncV) and kind not in ('infrastructure',):
            try:
                mf = self.ha.analyze(fv, label='middleware')
            except RecursionError:
                pass
        for loc, schema, ev, origin in d.get('schemas') or []:
            if mf is not None and origin in mf.validation_origins:
                continue  # The validator call supplies the location of a source factory's schema.
            if loc is None:
                if not self.ha.segmented(schema, facts, ev, origin): pass
            elif loc == 'body': self.ha.body_schema(schema, facts, ev, origin)
            else: self.ha.location_schema(schema, loc, facts, ev, origin)
        if d.get('upload') is not None:
            self.multer(d['upload'], facts, d)
        if kind == 'authentication' and not d.get('optional') and d.get('library') and d.get('evidence'):
            # passport.authenticate(strategy) / express-jwt reject unauthenticated requests (401, or the failureRedirect)
            st = '302' if d.get('failure_redirect') else '401'
            facts.responses.append({'status': st, 'media_type': None if st == '302' else 'text/plain', 'schema': None if st == '302' else {'type': 'string'},
                                    'evidence': [d['evidence']], 'origin': d['library'] + ' rejects unauthenticated requests', 'reachability': 'possible'})
        if mf is not None:
            for key, p in mf.params.items():
                if key[0] == 'header' and (key[1] in ('host', 'origin', 'referer', 'user-agent', 'via', 'forwarded',
                                                      'x-real-ip', 'if-modified-since', 'if-none-match', 'accept', 'accept-language') or
                                           key[1].startswith('x-forwarded-')): continue
                if p['x-sade-binding'] in mf.validation_origins:
                    for ev in p['x-sade-evidence']:
                        self.ha.add_param(facts, *key, p['schema'], ev, p['x-sade-binding'], required=p['required'], strong=True)
                elif key not in facts.params:
                    p = dict(p); p['x-sade-binding'] = p['x-sade-binding'] + ' (middleware ' + d['name'][:40] + ')'
                    facts.params[key] = p
            for r in mf.responses:
                if r['status'].startswith('2') or r['status'] == 'default':
                    from .express_responses import record
                    record(op, r['status'], r, r, basis='conditional', conditions=['middleware: ' + d['name'][:100]])
                    continue
                r = dict(r); r['origin'] = 'middleware ' + d['name'][:60] + ': ' + r['origin']; r['reachability'] = 'possible'
                r['_response_conditions'] = [*r.get('_response_conditions', []), 'middleware: ' + d['name'][:100]]
                facts.responses.append(r)
            if mf.body_schemas: facts.body_schemas += mf.body_schemas
            for k, v in mf.body_fields.items():
                facts.body_fields.setdefault(k, v)

    def express_validator(self, v, facts, op=None):
        root, calls, ctx, _ = self.sc.chain(v.node, v.ctx)
        if not calls: return
        fname, fargs = calls[0]
        if fname == 'checkSchema' and fargs:
            o = self.ev.deref(self.ev.ev(fargs[0], ctx))
            if isinstance(o, ObjV): self.check_schema(o, facts, ctx)
            return
        if fname == 'oneOf': return
        fields = []
        if fargs:
            fv = self.ev.deref(self.ev.ev(fargs[0], ctx))
            if isinstance(fv, Const) and isinstance(fv.value, str): fields = [fv.value]
            elif isinstance(fv, ArrV): fields = [x.value for x in fv.items if isinstance(x, Const) and isinstance(x.value, str)]
        where = {'body': 'body', 'checkBody': 'body', 'param': 'path', 'checkParams': 'path', 'query': 'query', 'checkQuery': 'query',
                 'header': 'header', 'cookie': 'cookie', 'check': None}.get(fname)
        s, required = {}, True
        for name, args in calls[1:]:
            if name == '__ctx__': ctx = args; continue
            n = lambda key: self.ev_opt(args, ctx, key)
            if name in ('isEmail', 'normalizeEmail'): s.update({'type': 'string', 'format': 'email'})
            elif name in ('isInt',):
                s['type'] = 'integer'
                lo, hi = n('min'), n('max')
                if lo is not None: s['minimum'] = lo
                if hi is not None: s['maximum'] = hi
            elif name in ('isFloat', 'isNumeric', 'isDecimal'):
                s['type'] = 'number'
                lo, hi = n('min'), n('max')
                if lo is not None: s['minimum'] = lo
                if hi is not None: s['maximum'] = hi
            elif name in ('isBoolean',): s['type'] = 'boolean'
            elif name in ('isString', 'trim', 'escape', 'isAlpha', 'isAlphanumeric', 'notEmpty', 'isLength', 'matches'):
                s.setdefault('type', 'string')
                if name == 'isLength':
                    lo, hi = n('min'), n('max')
                    if lo is not None: s['minLength'] = lo
                    if hi is not None: s['maxLength'] = hi
                if name == 'notEmpty': s.setdefault('minLength', 1); required = True
                if name == 'matches' and args and args[0].type == 'regex':
                    s['pattern'] = text(args[0].child_by_field_name('pattern'), ctx.file.src)
            elif name in ('isMongoId',): s.update(OBJECT_ID)
            elif name in ('isUUID',): s.update({'type': 'string', 'format': 'uuid'})
            elif name in ('isURL',): s.update({'type': 'string', 'format': 'uri'})
            elif name in ('isISO8601', 'isDate', 'toDate'): s.update({'type': 'string', 'format': 'date-time' if name != 'isDate' else 'date'})
            elif name in ('isArray',):
                s['type'] = 'array'; s.setdefault('items', {})
                lo, hi = n('min'), n('max')
                if lo is not None: s['minItems'] = lo
                if hi is not None: s['maxItems'] = hi
            elif name in ('isObject',): s['type'] = 'object'
            elif name in ('isIn',) and args:
                vals = self.sc._vals(args[:1], ctx)
                if vals: s['enum'] = [x for x in vals if x is not None]; s.setdefault('type', 'string')
            elif name in ('optional',): required = False
            elif name in ('exists', 'notEmpty'): required = True
            elif name in ('isStrongPassword',): s['type'] = 'string'
            elif name in ('toInt',): s['type'] = 'integer'
            elif name in ('toFloat',): s['type'] = 'number'
            elif name in ('toBoolean',): s['type'] = 'boolean'
        ev = ctx.file.evidence(v.node, 'express-validator')
        path = (op or {}).get('path', '')
        method = (op or {}).get('method', 'POST')
        for field in fields:
            loc = where
            if loc is None:   # check(): any location; decided by the route
                loc = 'path' if '{' + field + '}' in path else ('query' if method in ('GET', 'DELETE', 'HEAD') else 'body')
            self.apply_field(facts, loc, field, s, required, ev, 'express-validator ' + fname)

    def ev_opt(self, args, ctx, key):
        if not args: return None
        o = self.ev.deref(self.ev.ev(args[0], ctx))
        if isinstance(o, ObjV) and key in o.props:
            v = self.ev.obj_get(o, key)
            if isinstance(v, Const) and isinstance(v.value, (int, float)) and not isinstance(v.value, bool): return v.value
        return None

    def apply_field(self, facts, loc, field, s, required, ev, origin):
        s = copy.deepcopy(s) or {}
        if loc == 'body':
            parts = field.split('.')
            if len(parts) == 1:
                cur = facts.body_fields.get(field)
                facts.body_fields[field] = (s if s else (cur[0] if cur else {}), required, ev)
                facts.__dict__.setdefault('validated_fields', set()).add(field)
            else:
                top = parts[0]
                if parts[1] in ('*',) or parts[1].endswith(']'):
                    facts.body_fields[top] = ({'type': 'array', 'items': {'type': 'object'} if len(parts) > 2 else s}, False, ev)
                else:
                    cur = facts.body_fields.get(top)
                    obj = cur[0] if cur and cur[0].get('type') == 'object' else {'type': 'object', 'properties': {}}
                    obj.setdefault('properties', {})[parts[1]] = s
                    if required: obj.setdefault('required', []).append(parts[1])
                    facts.body_fields[top] = (obj, (cur[1] if cur else False) or required, ev)
            return
        self.ha.add_param(facts, loc, field.lower() if loc == 'header' else field, s or {'type': 'string'}, ev, origin, required=required, strong=True)

    def check_schema(self, o, facts, ctx):
        for field in o.props:
            spec = self.ev.deref(self.ev.obj_get(o, field))
            if not isinstance(spec, ObjV): continue
            loc = 'body'
            if 'in' in spec.props:
                inv = self.ev.deref(self.ev.obj_get(spec, 'in'))
                vals = [x.value for x in (inv.items if isinstance(inv, ArrV) else [inv]) if isinstance(x, Const)]
                if vals: loc = REQ_LOCATIONS.get(vals[0], 'body')
            s, required = {}, True
            for k in spec.props:
                if k == 'isEmail': s.update({'type': 'string', 'format': 'email'})
                elif k == 'isInt': s['type'] = 'integer'
                elif k in ('isFloat', 'isNumeric'): s['type'] = 'number'
                elif k == 'isBoolean': s['type'] = 'boolean'
                elif k in ('isString', 'trim', 'notEmpty'): s.setdefault('type', 'string')
                elif k == 'isMongoId': s.update(OBJECT_ID)
                elif k == 'isUUID': s.update({'type': 'string', 'format': 'uuid'})
                elif k == 'isArray': s['type'] = 'array'
                elif k == 'optional': required = False
                elif k == 'isLength':
                    lv = self.ev.deref(self.ev.obj_get(spec, k))
                    opts = self.ev.deref(self.ev.obj_get(lv, 'options')) if isinstance(lv, ObjV) and 'options' in lv.props else None
                    if isinstance(opts, ObjV):
                        for key, out in (('min', 'minLength'), ('max', 'maxLength')):
                            x = self.ev.obj_get(opts, key) if key in opts.props else None
                            if isinstance(x, Const) and isinstance(x.value, int): s[out] = x.value
            self.apply_field(facts, loc, field, s, required, ctx.file.evidence(spec.node, 'express-validator-checkSchema'), 'express-validator checkSchema')

    def celebrate(self, v, facts):
        args = self.ev.args_of(v.node)
        if not args: return
        o = self.ev.deref(self.ev.ev(args[0], v.ctx))
        if not isinstance(o, ObjV): return
        for key in o.props:
            loc = REQ_LOCATIONS.get(key.lower())
            if loc is None: continue
            sv = self.ev.deref(self.ev.obj_get(o, key))
            ev = v.file.evidence(v.node, 'celebrate')
            if isinstance(sv, CallV):
                schema = self.sc.strip_required_markers(copy.deepcopy(self.sc.chain_schema(sv.node, sv.ctx, direction='input')))
            elif isinstance(sv, ObjV):
                schema = self.sc.strip_required_markers(self.sc.object_fields(sv, 0, self.sc.joi_field))
            else:
                continue
            if loc == 'body': self.ha.body_schema(schema, facts, ev, 'celebrate-joi')
            else: self.ha.location_schema(schema, loc, facts, ev, 'celebrate-joi')

    def multer(self, v, facts, d):
        node = v.node
        ev = v.file.evidence(node, 'multer')
        if node.type != 'call_expression': return
        fn = node.child_by_field_name('function')
        method = text(fn.child_by_field_name('property'), v.file.src) if fn is not None and fn.type == 'member_expression' else ''
        args = self.ev.args_of(node)
        facts.__dict__['multipart'] = True
        if method == 'single' and args:
            name = string_value(args[0], v.file.src) or self.const_str(args[0], v.ctx)
            if name: facts.files[name] = ({'type': 'string', 'format': 'binary'}, ev)
        elif method == 'array' and args:
            name = string_value(args[0], v.file.src) or self.const_str(args[0], v.ctx)
            if name:
                s = {'type': 'array', 'items': {'type': 'string', 'format': 'binary'}}
                mx = self.ev.ev(args[1], v.ctx) if len(args) > 1 else None
                if isinstance(mx, Const) and isinstance(mx.value, int): s['maxItems'] = mx.value
                facts.files[name] = (s, ev)
        elif method == 'fields' and args:
            arr = self.ev.deref(self.ev.ev(args[0], v.ctx))
            for item in (arr.items if isinstance(arr, ArrV) else []):
                if isinstance(item, ObjV) and 'name' in item.props:
                    nm = self.ev.obj_get(item, 'name')
                    mc = self.ev.obj_get(item, 'maxCount') if 'maxCount' in item.props else None
                    if isinstance(nm, Const):
                        s = {'type': 'string', 'format': 'binary'} if isinstance(mc, Const) and mc.value == 1 else \
                            {'type': 'array', 'items': {'type': 'string', 'format': 'binary'}}
                        if isinstance(mc, Const) and isinstance(mc.value, int) and mc.value > 1: s['maxItems'] = mc.value
                        facts.files[str(nm.value)] = (s, ev)
        elif method == 'any':
            facts.files['[any]'] = ({'type': 'string', 'format': 'binary'}, ev)

    def const_str(self, node, ctx):
        v = self.ev.ev(node, ctx)
        return v.value if isinstance(v, Const) and isinstance(v.value, str) else None

    # ---------- assembly ----------
    def assemble(self, op, facts, path, verb, errs):
        names = re.findall(r'\{([^{}]+)\}', path)
        params = []
        for name in names:
            p = facts.params.get(('path', name))
            if p is None:
                schema = {'type': 'string'}
                if name in (op.get('path_patterns') or {}): schema['pattern'] = '^' + op['path_patterns'][name] + '$'
                p = {'name': name, 'in': 'path', 'required': True, 'schema': schema,
                     'x-sade-evidence': [op['source']], 'x-sade-binding': 'route-path-segment'}
            else:
                p = dict(p); p['required'] = True
                if name in (op.get('path_patterns') or {}) and 'pattern' not in p['schema']:
                    p['schema'] = {**p['schema'], 'pattern': '^' + op['path_patterns'][name] + '$'}
                if p['schema'].get('type') == 'number' and (op.get('path_patterns') or {}).get(name) in ('\\d+', '[0-9]+'):
                    p['schema'] = {**p['schema'], 'type': 'integer'}     # :id(\\d+) read with Number(): only whole numbers match
            params.append(p)
        for (where, name), p in sorted(facts.params.items(), key=lambda kv: (kv[0][0], kv[0][1])):
            if where == 'path':
                if name not in names and name not in ('0', 'wildcard'):
                    op['diagnostics'].append({'code': 'PATH_PARAMETER_NOT_IN_ROUTE', 'message': 'Handler reads req.params.' + name + ' but the route path has no :' + name + '.'})
                continue
            if where == 'header' and name in ('content-type', 'content-length', 'host', 'user-agent', 'accept'):
                continue
            params.append(p)
        op['parameters'] = params
        if facts.query_whole and not any(p['in'] == 'query' for p in params):
            op['diagnostics'].append({'code': 'DYNAMIC_QUERY', 'message': 'Handler passes req.query as a whole; accepted query parameters are not enumerable.'})
        # request body
        body = None
        if facts.body_schemas:
            schemas = [s for s, _, _ in facts.body_schemas]
            body = copy.deepcopy(schemas[0]) if len(schemas) == 1 else merge_object([copy.deepcopy(self.sc.deref(s)) for s in schemas])
            if facts.body_fields:
                resolved = self.sc.deref(body)
                extra = {k: v for k, v in facts.body_fields.items() if k not in (resolved.get('properties') or {})}
                if extra and (resolved.get('properties') or resolved.get('type') == 'object'):
                    if '$ref' in body:
                        body = {'allOf': [body, self.fields_schema(extra)]}
                    else:
                        body = merge_object([body, self.fields_schema(extra)])
        elif facts.body_fields:
            body = self.fields_schema(facts.body_fields)
        elif facts.body_whole:
            body = unknown('request-body-shape-not-declared', 'Handler reads req.body without a declared, typed or validated shape.')
            if facts.__dict__.get('body_array'):
                body = {'type': 'array', 'items': unknown('request-body-item-shape-not-declared', 'Handler treats req.body as an array; item shape is not declared.')}
        multipart = facts.files or facts.__dict__.get('multipart')
        if multipart:
            props, required = {}, []
            for name, (s, ev) in facts.files.items():
                if name.startswith('['):
                    continue
                props[name] = dict(s, **{'x-sade-evidence': [ev]})
            if body is not None:
                resolved = self.sc.deref(body)
                for k, v in (resolved.get('properties') or {}).items(): props.setdefault(k, v)
                required += [r for r in resolved.get('required') or [] if r in props]
            mp = {'type': 'object', 'properties': props}
            if required: mp['required'] = required
            if any(n.startswith('[') for n in facts.files) and not props:
                mp = {'type': 'object', 'x-sade-unknown': 'upload-field-names', 'description': 'File field names are not declared in source.',
                      'additionalProperties': {'type': 'string', 'format': 'binary'}}
            op['request_bodies']['multipart/form-data'] = mp
        elif body is not None:
            op['request_bodies']['application/json'] = body
        if op['request_bodies']:
            op['request_schema'] = op['request_bodies'].get('application/json') or next(iter(op['request_bodies'].values()))
            if verb in ('GET', 'HEAD', 'DELETE'):
                op['diagnostics'].append({'code': 'BODY_ON_' + verb, 'message': verb + ' handler reads a request body.'})
        # responses
        from .express_responses import record
        err_body = next((h['body'] for h in errs if h.get('body')), None)
        typed = facts.typed_response
        for r in facts.responses:
            status = r['status']
            item = {'media_type': r['media_type'], 'schema': r['schema'], 'evidence': r['evidence'], 'origin': r['origin']}
            if r.get('reachability'): item['reachability'] = r['reachability']
            if typed and status.startswith('2') and (item['schema'] is None or (item['schema'] or {}).get('x-sade-unknown')) and \
                    item['media_type'] in ('application/json', None) and status != '204':
                item['schema'] = typed[0]; item['media_type'] = 'application/json'; item['origin'] += ' + ts Response<T>'
            if r.get('error') and item['schema'] is None and err_body is not None:
                item['schema'], item['media_type'] = err_body['schema'], err_body['media_type']
                item['origin'] += ' (body from error middleware)'
            if r.get('location'): item['location'] = r['location']
            record(op, status, item, r)
            same = next((i for i in op['responses'].get(status, []) if i['media_type'] == item['media_type'] and
                         strip_evidence(i['schema']) == strip_evidence(item['schema']) and i.get('reachability') == item.get('reachability')), None)
            if same is not None:
                for e in item['evidence']:
                    if e not in same['evidence']: same['evidence'].append(e)
                if item['origin'] not in same['origin']: same['origin'] += '; ' + item['origin']
                continue
            op['responses'].setdefault(status, []).append(item)
        if typed and not any(s.startswith('2') for s in op['responses']) and facts.responses == []:
            op['responses']['200'] = [{'media_type': 'application/json', 'schema': typed[0], 'evidence': [typed[1]], 'origin': 'ts Response<T> generic'}]
            record(op, '200', op['responses']['200'][0], {'evidence': [typed[1]]}, basis='declared')
        for h in errs:
            if h.get('requires') and h['requires'] not in facts.__dict__.get('validated_by', ()): continue
            for r in h['responses']:
                st = r['status']
                if st.startswith('2') or st == 'default': continue
                item = {'media_type': r['media_type'], 'schema': r['schema'], 'evidence': [h['evidence']],
                        'origin': 'error middleware ' + h['name'] + ': ' + r['origin'], 'reachability': 'possible'}
                record(op, st, item, r, basis='conditional', conditions=['error middleware: ' + h['name']], fallback=h['evidence'])
                if not any(i.get('origin') == item['origin'] for i in op['responses'].get(st, [])):
                    op['responses'].setdefault(st, []).append(item)
        op['diagnostics'] += [d for d in facts.diagnostics if d['code'] not in ('EXPRESS_VALIDATOR_RESULT',)]
        if facts.uses_user: op['reads_authenticated_user'] = True

    def required_upload(self, op, fv, facts):
        """upload.single('avatar') + a handler that dereferences `req.file.x` (or rejects `!req.file`): without the file the
        handler fails or answers an error, so the field is required for the documented success response."""
        mp = op['request_bodies'].get('multipart/form-data')
        if not isinstance(fv, FuncV) or not mp or not isinstance(mp.get('properties'), dict): return
        params = param_patterns(fv.node)
        req = text(params[0][1], fv.file.src) if params and params[0][1] is not None and params[0][1].type == 'identifier' else None
        body = fv.node.child_by_field_name('body')
        if req is None or body is None: return
        btext = text(body, fv.file.src)
        r = re.escape(req)
        if not (re.search(r'(?<![\w$.])' + r + r'\.file\.[A-Za-z_$]', btext) or re.search(r'if\s*\(\s*!\s*' + r + r'\.file\s*\)', btext)): return
        singles = [k for k, (s, _) in facts.files.items() if not k.startswith('[') and s.get('format') == 'binary']
        if len(singles) != 1 or singles[0] not in mp['properties']: return
        req_list = mp.setdefault('required', [])
        if singles[0] not in req_list: req_list.append(singles[0])

    def parser_media(self, op, mws, verb):
        """A route-level body parser (express.text(), express.raw(), express.urlencoded()) decides the request media type."""
        parsers = [d['body_parser'] for d in mws if d.get('body_parser') and d.get('scope') == 'route']
        if not parsers or verb in ('GET', 'HEAD'): return
        kind, ptype = parsers[-1]
        if kind == 'json' and not ptype: return
        media = ptype or {'text': 'text/plain', 'raw': 'application/octet-stream', 'urlencoded': 'application/x-www-form-urlencoded',
                          'json': 'application/json'}[kind]
        current = op['request_bodies'].pop('application/json', None)
        if 'multipart/form-data' in op['request_bodies']: return
        if kind == 'text': schema = {'type': 'string'}
        elif kind == 'raw': schema = {'type': 'string', 'format': 'binary'}
        else: schema = current if current is not None else unknown('request-body-shape-not-declared', 'Body parser declared; fields not read in source.')
        schema = dict(schema, **{'x-sade-origin': 'body parser express.' + kind + '()' + (' type ' + ptype if ptype else '')}) if '$ref' not in schema else schema
        op['request_bodies'][media] = schema
        op['request_schema'] = schema

    def fields_schema(self, fields):
        props, required = {}, []
        for name, (s, req, ev) in fields.items():
            s = dict(s) if s else unknown('untyped-request-field', 'Field read from req.body; type not declared in source.')
            if '$ref' not in s: s.setdefault('x-sade-evidence', [ev])
            props[name] = s
            if req: required.append(name)
        out = {'type': 'object', 'properties': props}
        if required: out['required'] = required
        return out

    # ---------- documentation / tags ----------
    def documentation(self, op, fv, e, hnode):
        f = e['file']
        doc, origin = None, None
        if fv is not None:
            doc, origin = self.ix.doc_comment(fv.file, fv.node)
        if not doc:
            stmt = e['node']
            while stmt.parent is not None and stmt.parent.type not in ('program', 'statement_block'): stmt = stmt.parent
            doc, origin = self.ix.doc_comment(f, stmt) if stmt.type == 'expression_statement' else (None, None)
            if doc is None and stmt.type == 'expression_statement':
                prev = stmt.prev_sibling
                if prev is not None and prev.type == 'comment' and stmt.start_point[0] - prev.end_point[0] <= 1:
                    raw = text(prev, f.src)
                    doc, origin = (re.sub(r'^/\*\*?|\*/$', '', raw).strip(), 'jsdoc') if raw.startswith('/*') else (raw[2:].strip(), 'comment')
        parsed = parse_doc(doc) if doc else None
        if parsed and parsed.get('summary'):
            op['documentation'] = {'summary': parsed['summary'], 'description': parsed.get('description'),
                                   'x-sade-origin': 'jsdoc' if origin == 'jsdoc' else 'comment'}
            for p in op['parameters']:
                d = parsed['params'].get(p['name'])
                if d and 'description' not in p: p['description'] = d; p['x-sade-description-origin'] = 'jsdoc'
            if parsed.get('access'): op['documented_access'] = parsed['access']
        else:
            op['documentation'] = {'summary': name_words(op['operation_name']), 'description': None, 'x-sade-origin': 'name-derived'}
        sw = self.a.swagger_doc(op)
        if sw:
            op['documentation'] = {'summary': sw.get('summary') or op['documentation']['summary'],
                                   'description': sw.get('description') or op['documentation'].get('description'),
                                   'x-sade-origin': 'openapi-annotation'}
            if sw.get('tags'): op['tags'], op['tag_origin'] = [str(t) for t in sw['tags']], 'openapi-annotation'
            names = re.findall(r'\{([^{}]+)\}', op['path'])
            for ps in sw.get('param_specs') or []:
                cur = next((p for p in op['parameters'] if p['in'] == ps['in'] and p['name'] == ps['name']), None)
                ev = {'file': sw['file'], 'line': sw['line'], 'rule': 'openapi-annotation-parameter'}
                if cur is None:
                    if ps['in'] == 'path' and ps['name'] not in names: continue
                    op['parameters'].append({'name': ps['name'], 'in': ps['in'], 'required': ps['required'] or ps['in'] == 'path',
                                             'schema': dict(ps['schema']) or {'type': 'string'}, 'x-sade-evidence': [ev],
                                             'x-sade-binding': 'openapi-annotation swagger-jsdoc (documentation only)'})
                    continue
                sch = cur['schema']
                if '$ref' in sch: continue
                for k in ('enum', 'format', 'default', 'minimum', 'maximum'):
                    if k in ps['schema'] and k not in sch and (k != 'enum' or sch.get('type') in (None, 'string') or ps['schema'].get('type') == sch.get('type')):
                        sch[k] = ps['schema'][k]
            for p in op['parameters']:
                d = (sw.get('parameters') or {}).get((p['in'], p['name']))
                if d and 'description' not in p: p['description'] = d; p['x-sade-description-origin'] = 'openapi-annotation'
            for st, desc in (sw.get('responses') or {}).items():
                for item in op['responses'].get(st, []):
                    item['documented_description'] = desc
                if st not in op['responses'] and re.fullmatch(r'[1-5]\d\d|default', st):
                    op['responses'][st] = [{'media_type': None, 'schema': None, 'evidence': [{'file': sw['file'], 'line': sw['line'], 'rule': 'openapi-annotation-response'}],
                                            'origin': 'openapi-annotation swagger-jsdoc', 'documented_description': desc, 'reachability': 'possible'}]

    def tags(self, op, fv, e, router):
        if op.get('tags'): return
        if isinstance(fv, FuncV):
            cls = fv.this.cls.name if isinstance(fv.this, InstV) and isinstance(fv.this.cls, ClassV) else \
                fv.this.name if isinstance(fv.this, ClassV) else (fv.cls.name if isinstance(fv.cls, ClassV) else '')
            if cls:
                op['tags'], op['tag_origin'] = [re.sub(r'(Controller|Handler|Routes?|Router|Resource|Api)$', '', cls) or cls], 'class-name'
                return
        base = re.sub(r'\.[cm]?[jt]sx?$', '', e['file'].rel.rsplit('/', 1)[-1])
        base = re.sub(r'[._-]?(routes?|router|controller|ctrl|handlers?|api|endpoints?)$', '', base, flags=re.I)
        if base in ('index', 'app', 'server', 'main', ''):
            segs = [s for s in op['path'].split('/') if s and not s.startswith('{') and not re.fullmatch(r'api|v\d+', s)]
            base = segs[0] if segs else 'default'
        op['tags'], op['tag_origin'] = [base], 'router-file'

    # ---------- access ----------
    def access(self, op, mws, service):
        wrappers, reqs = [], []
        authn = authz = rate = False
        schemes = []
        for d in mws:
            kind = d.get('kind')
            if kind in ('infrastructure', 'upload', None) and not d.get('scheme'): continue
            w = {'name': d['name'], 'kind': kind, 'values': d.get('values') or [], 'evidence': d.get('evidence'), 'scope': d.get('scope', 'router')}
            if d.get('optional'): w['optional'] = True
            if 'authentication_mode' in d: w['authentication_mode'] = d['authentication_mode']
            if d.get('scheme'): w['scheme'] = d['scheme']
            if d.get('basis'): w['basis'] = d['basis']
            wrappers.append(w)
            if kind == 'authentication' and not d.get('optional'): authn = True
            if kind == 'authorization':
                authn = True; authz = True
                reqs += [v for v in d.get('values') or []]
            if kind == 'rate_limit': rate = True
            if d.get('scheme') and not d.get('optional') and kind in ('authentication', 'authorization'):
                schemes.append(self.register_scheme(service, d))
        if not schemes and authn:
            for d in mws:
                if d.get('kind') in ('authentication', 'authorization') and isinstance(d.get('func'), FuncV) and not d.get('scheme'):
                    s = self.scheme_from_body(d['func'], d)
                    if s: schemes.append(self.register_scheme(service, dict(d, scheme=s)))
        op['access'] = {'authentication_declared': authn, 'authorization_declared': authz, 'rate_limited': rate,
                        'requirements': sorted(set(str(r) for r in reqs)), 'wrappers': wrappers,
                        'basis': 'Express middleware lists (route, router.use, app.use and mount chains) classified by name and, for '
                                 'source middleware, by the headers / cookies they read; not runtime enforcement proof.'}
        schemes = [s for s in schemes if s]
        if authn and schemes: op['security_requirements'] = sorted(set(schemes))

    def register_scheme(self, service, d):
        name = d['scheme']
        ev = d.get('evidence')
        if name == 'bearerAuth':
            scheme = {'type': 'http', 'scheme': 'bearer', 'bearerFormat': 'JWT', 'x-sade-origin': 'middleware ' + d['name'][:60]}
        elif name == 'basicAuth':
            scheme = {'type': 'http', 'scheme': 'basic', 'x-sade-origin': 'middleware ' + d['name'][:60]}
        elif name == 'apiKey':
            header = d.get('api_key_header') or 'x-api-key'
            name = 'apiKey_' + re.sub(r'\W', '_', header)
            scheme = {'type': 'apiKey', 'in': 'header', 'name': header, 'x-sade-origin': 'middleware ' + d['name'][:60]}
        elif name == 'cookieAuth':
            scheme = {'type': 'apiKey', 'in': 'cookie', 'name': d.get('cookie_name') or 'token', 'x-sade-origin': 'middleware ' + d['name'][:60]}
        elif name == 'sessionCookie':
            scheme = {'type': 'apiKey', 'in': 'cookie', 'name': 'connect.sid', 'x-sade-origin': 'middleware ' + d['name'][:60] + ' (express-session default cookie name)'}
        else:
            return None
        if ev: scheme['x-sade-evidence'] = [ev]
        self.schemes.setdefault(service, {}).setdefault(name, scheme)
        return name


class Foreign:
    """A middleware list element's node declared in another file than the registration (`...guards.admin`)."""
    __slots__ = ('node', 'file')

    def __init__(self, node, file):
        self.node, self.file = node, file


CELEBRATE_ERROR = {'type': 'object', 'x-sade-origin': 'well-known-type celebrate errors() response body',
                   'properties': {'statusCode': {'type': 'integer'}, 'error': {'type': 'string'}, 'message': {'type': 'string'},
                                  'validation': {'type': 'object'}}}


def strip_evidence(schema):
    if isinstance(schema, dict):
        return {k: strip_evidence(v) for k, v in schema.items() if k != 'x-sade-evidence'}
    if isinstance(schema, list):
        return [strip_evidence(x) for x in schema]
    return schema


def name_words(name):
    w = re.sub(r'([a-z0-9])([A-Z])', r'\1 \2', name or '').replace('_', ' ').split()
    return ' '.join(w).capitalize() if w else (name or '')


def parse_doc(doc):
    """JSDoc / comment block -> summary, description, @param descriptions, @access."""
    if not doc: return None
    lines = doc.splitlines()
    body, tags = [], []
    for l in lines:
        if l.strip().startswith('@'): tags.append(l.strip())
        elif tags: tags[-1] += ' ' + l.strip()
        else: body.append(l)
    text_body = '\n'.join(body).strip()
    out = {'params': {}, 'summary': None, 'description': None}
    for t in tags:
        m = re.match(r'@(desc|description|summary)\s+(.+)', t, re.S)
        if m and not out['summary']:
            out['summary'] = re.sub(r'\s+', ' ', m.group(2)).strip()
        m = re.match(r'@param\s+(?:\{[^}]*\}\s*)?\[?([\w.$]+)[^\s]*\]?\s*-?\s*(.*)', t, re.S)
        if m and m.group(2).strip():
            out['params'][m.group(1).rsplit('.', 1)[-1]] = re.sub(r'\s+', ' ', m.group(2)).strip()
        m = re.match(r'@access\s+(.+)', t)
        if m: out['access'] = m.group(1).strip()
        if re.match(r'@(swagger|openapi)\b', t): return out if out['summary'] else None
    if text_body and not out['summary']:
        first = re.split(r'(?<=[.!?。])\s', text_body, maxsplit=1)
        out['summary'] = re.sub(r'\s+', ' ', first[0]).strip().rstrip('.')[:200]
        if len(first) > 1: out['description'] = text_body
    elif text_body:
        out['description'] = text_body
    if out['summary'] and re.fullmatch(r'(GET|POST|PUT|PATCH|DELETE)\s+\S+', out['summary']):
        out['summary'] = None
    return out if out['summary'] else None
