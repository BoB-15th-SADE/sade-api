"""Static evaluation of JavaScript / TypeScript registration code (no execution).

A small abstract interpreter: module top-level statements are walked in order; calls of user functions, `new` of
user classes, static array loops and callbacks are followed with bound arguments, so router objects created with
express() / express.Router() / Router() can be tracked across files (require / import / module.exports / class fields).
Values it cannot determine stay Unknown with a reason; registrations with unknown paths are reported, never invented.
"""
from dataclasses import dataclass, field, replace
import itertools
import json
import posixpath
import re
import time

from .node_index import (text, line_of, string_value, param_patterns, pattern_names, FUNCTION_TYPES, CLASS_TYPES)

HTTP_VERBS = ('get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'all')
ROUTER_METHODS = set(HTTP_VERBS) | {'use', 'route', 'param'}
EXPRESS_MODULES = {'express', 'express-promise-router', 'express-async-router'}
FEDERATED_STRATEGIES = {
    'passport-google-oauth20': 'google', 'passport-oauth2': 'oauth2', 'passport-openidconnect': 'openidconnect',
    'passport-saml': 'saml', '@node-saml/passport-saml': 'saml', 'passport-github2': 'github',
    'passport-facebook': 'facebook',
}
MAX_DEPTH = 14
MAX_STEPS = 400_000
MAX_ARRAY_ITERATIONS = 200
UNIT_STEPS = 150_000          # per-operation analysis budget after the registration pass
APP_PARAM = r'(app|server|application|api|express(App)?)'
ROUTER_PARAM = r'(router|routes?|r|apiRouter|v\d+Router)'
# Other HTTP frameworks whose app/router objects also have .get()/.post(): a parameter typed with (or a file wired only to)
# one of these is not an Express application.
OTHER_APP_PACKAGES = {'fastify', 'fastify-plugin', 'koa', '@koa/router', 'koa-router', 'hono', '@hapi/hapi', 'hapi', 'restify',
                      'elysia', 'h3', 'polka', 'micro', '@adonisjs/core', '@feathersjs/feathers', '@feathersjs/koa'}
MODULE_SPEC = re.compile(rb'''(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(\s*)['"]([^'"]+)['"]''')


def package_name(spec):
    parts = (spec or '').split('/')
    return '/'.join(parts[:2]) if (spec or '').startswith('@') else parts[0]


def other_app_package(spec):
    """Module of another HTTP framework (sub-paths and plugin packages included: hono/tiny, @fastify/autoload, koa-tree-router)."""
    pkg = package_name(spec or '')
    return pkg in OTHER_APP_PACKAGES or pkg.startswith(('@fastify/', '@hono/', '@koa/', 'fastify-', 'koa-'))


UNTYPED = {'', 'any', 'unknown', 'object', 'Object'}
RECEIVER = re.compile(rb'(?:\bthis\s*\.\s*)?\b([A-Za-z_$][\w$]*)\s*(?:\[[^\]]{1,40}\]|\.\s*(?:get|post|put|patch|delete|options|head|all|use|route))\s*\(')
OBJECT_PROTO = {'toString', 'valueOf', 'hasOwnProperty', 'constructor', 'toJSON', 'isPrototypeOf', 'propertyIsEnumerable',
                'toLocaleString', '__proto__'}
ACT = '__act__'               # env key prefix: (ACT, file, scope node id) -> activation serial
ROOT_MARK = '/__sade_root__'  # __dirname / __filename values: scanned-root-relative paths behind this marker
JS_SOURCE = re.compile(r'\.(?:js|cjs|mjs|json)$')
_SERIAL = itertools.count(1)


class BudgetExceeded(Exception):
    pass


class Val:
    pass


@dataclass(eq=False)
class Const(Val):
    value: object


SCHEMA_LIBRARIES = {'zod', 'joi', '@hapi/joi', 'yup', '@sinclair/typebox', 'valibot', 'superstruct', 'class-validator'}
ZOD_V4_FACTORIES = {
    name: name for name in (
        'any', 'array', 'bigint', 'boolean', 'custom', 'date', 'enum', 'file', 'intersection', 'lazy', 'literal',
        'map', 'nan', 'never', 'null', 'nullable', 'number', 'object', 'optional', 'pipe', 'record', 'set',
        'string', 'symbol', 'transform', 'tuple', 'undefined', 'union', 'unknown', 'void',
    )
} | {
    'strictObject': 'object', 'looseObject': 'object', 'discriminatedUnion': 'union', 'nativeEnum': 'enum',
    'preprocess': 'pipe', 'codec': 'pipe', 'partialRecord': 'record', 'int': 'number', 'int32': 'number',
    'email': 'string', 'url': 'string', 'uuid': 'string', 'guid': 'string', 'cuid': 'string', 'cuid2': 'string',
    'ulid': 'string', 'nanoid': 'string', 'ipv4': 'string', 'ipv6': 'string', 'base64': 'string',
}
ZOD_V4_WRAPPERS = {
    name: name for name in ('array', 'catch', 'default', 'nonoptional', 'nullable', 'optional', 'pipe', 'readonly')
} | {'and': 'intersection', 'or': 'union', 'transform': 'pipe', 'nullish': 'optional', 'prefault': 'prefault'}
ZOD_V4_SAME_KIND = {
    'object': {'extend', 'safeExtend', 'merge', 'pick', 'omit', 'partial', 'required', 'strict', 'strip',
               'passthrough', 'catchall'},
    'string': {'min', 'max', 'length', 'regex', 'trim', 'toLowerCase', 'toUpperCase', 'email', 'url', 'uuid',
               'startsWith', 'endsWith', 'includes', 'nonempty', 'datetime', 'date', 'time', 'duration'},
    'number': {'min', 'max', 'int', 'gte', 'gt', 'lte', 'lt', 'positive', 'nonnegative', 'negative', 'nonpositive',
               'multipleOf', 'finite', 'safe', 'step'},
    'array': {'min', 'max', 'length', 'nonempty'},
    'enum': {'extract', 'exclude'},
}


class EnvDefault(Const):
    """The source default of an environment-dependent value (`process.env.X || 'default'`)."""
    def __init__(self, value, env):
        super().__init__(value)
        self.env = env


class EnvValue(Const):
    """process.env.X read from the deployment (Compose environment, env_file, Dockerfile ENV, a .env file the code
    loads): code-worker supplies these through Evaluator.env_values; `source` says where the value came from."""
    def __init__(self, value, name, source):
        super().__init__(value)
        self.env_name = name
        self.source = source


@dataclass(eq=False)
class Unknown(Val):
    reason: str = 'unknown'
    node: object = None


class UnresolvedArrayReduce(Unknown):
    """An unresolved reduction whose result may be used as an Express mount."""


@dataclass(eq=False)
class ObjectChoice(Unknown):
    """A conditional receiver with multiple source-backed objects and no single selected value."""
    alternatives: tuple = ()
    source: tuple = ()


@dataclass(eq=False)
class ZodChoice(Unknown):
    source: tuple = ()
    alternatives: tuple = ()


@dataclass(eq=False)
class ZodProbe(Unknown):
    choice: ZodChoice | None = None
    results: tuple = ()


@dataclass(eq=False)
class ObjV(Val):
    node: object
    file: object
    ctx: object
    props: dict = field(default_factory=dict)      # name -> value node (or Val)
    cache: dict = field(default_factory=dict)
    spreads: list = field(default_factory=list)    # spread value nodes
    complete: bool = True


@dataclass(eq=False)
class ArrV(Val):
    items: list
    node: object = None
    complete: bool = True


@dataclass(eq=False)
class FuncV(Val):
    node: object
    file: object
    env: dict
    this: object = None
    name: str = ''
    cls: object = None
    is_bound: bool = False


@dataclass(eq=False)
class ModuleV(Val):
    file: object


@dataclass(eq=False)
class ExtV(Val):
    module: str
    path: tuple = ()
    package: str | None = None   # scope of an imported Passport singleton


@dataclass(eq=False)
class ClassV(Val):
    node: object
    file: object
    env: dict
    name: str = ''


@dataclass(eq=False)
class InstV(Val):
    cls: object
    node: object = None
    fields: dict = field(default_factory=dict)
    typed: bool = False             # created from a type annotation (dependency injection), constructor not run
    serial: int = field(default_factory=lambda: next(_SERIAL))


@dataclass(eq=False)
class CallV(Val):
    node: object
    file: object
    ctx: object
    callee: object
    args: list = field(default_factory=list)       # argument nodes
    new: bool = False


@dataclass(eq=False)
class MemberV(Val):
    base: object
    prop: str
    node: object = None


@dataclass(eq=False)
class Router:
    key: str
    kind: str                       # app | router | assumed-app | unbound
    file: object
    node: object
    name: str = ''
    events: list = field(default_factory=list)
    keys: set = field(default_factory=set)
    framework: str = 'express'
    site: str = None                # calling file in another package when created inside a shared factory


@dataclass(eq=False)
class RouterV(Val):
    router: Router


@dataclass(eq=False)
class NestAppV(Val):
    ctx: object
    node: object
    module: Val
    site: str
    configuration: list = field(default_factory=list)
    documentation: list = field(default_factory=list)


@dataclass(eq=False)
class HttpServerV(Val):
    app: RouterV


@dataclass(eq=False)
class BoundV(Val):
    router: Router
    method: str
    chain: object = None            # RouteChainV for router.route(path).get(...)


@dataclass(eq=False)
class RouteChainV(Val):
    router: Router
    paths: list
    node: object
    file: object


@dataclass
class Ctx:
    file: object
    env: dict
    this: object = None
    depth: int = 0
    conditions: tuple = ()


def is_unknown(v):
    return v is None or isinstance(v, Unknown)


def activate(env, f, node):
    """New environment for one execution of a function / loop iteration: values computed inside it (routers, local
    declarations) are keyed by this activation, so separate call sites never share them."""
    e = dict(env)
    e[(ACT, f.rel, node.id)] = next(_SERIAL)
    return e


def env_sig(env):
    return tuple(sorted((k[1], k[2], v) for k, v in env.items() if isinstance(k, tuple) and k and k[0] == ACT)) if env else ()


def this_key(this):
    if this is None: return 0
    if isinstance(this, InstV): return ('i', this.serial)
    if isinstance(this, ClassV): return ('c', this.file.rel, this.node.id)
    if isinstance(this, ModuleV): return ('module', this.file.rel)
    if isinstance(this, ObjV): return ('o', this.file.rel if this.file is not None else '', this.node.id if this.node is not None else id(this))
    return (type(this).__name__,)


def why(v):
    """Human-readable reason a value is not a static constant."""
    depth = 0
    props = []
    while isinstance(v, MemberV) and depth < 8:
        props.insert(0, v.prop); v = v.base; depth += 1
    base = v.reason if isinstance(v, Unknown) else type(v).__name__
    return base + (' (.' + '.'.join(props) + ')' if props else '')


class Evaluator:
    def __init__(self, index, deadline=None):
        self.ix = index
        self.max_steps = max(MAX_STEPS, 1500 * len(index.files))
        self.deadline = deadline
        self.routers = {}
        self.var_memo = {}
        self.call_memo = {}
        self.active = set()
        self.assigned = {}
        self.overwritten_parse_methods = set()
        self.interpreted = set()
        self.callbacks_run = set()
        self.steps = 0
        self.diagnostics = []
        self.dynamic_requires = []
        self.class_assign_cache = {}
        self.budget_hit = False
        self.exceeded = {}            # code-worker: 'steps' | 'deadline' -> times a BudgetExceeded was raised
        self.call_sites = []          # files of the active call sites (innermost last)
        self.filled_exports = set()   # modules whose exported object was filled by its keyed assignments
        self.commonjs_receivers = {}
        self.commonjs_stability = {}
        self.commonjs_revision = 0
        self.commonjs_changed_properties = {}
        self.commonjs_escaped = set()
        self.commonjs_effects_seen = set()
        self.listings = []            # fs.readdirSync folders listed statically (route auto-loading)
        # code-worker: {package dir: {NAME: (value, source)}} for process.env.NAME; empty = environment unknown
        self.env_values = {}
        self.dotenv_sources = {}
        self.routing_controller_factories = set()
        self.routing_controller_versions = {}
        self.config_lookup = None     # code-worker: scan.node.nest_config.ConfigLookup
        self.response_alternatives = None
        self.assume_present = None    # code-worker: list while a route schema is read (see ternary)
        self.env_reads = []           # (file rel, line, NAME, resolved) for MAPPING_CONFIG_UNRESOLVED decisions
        self.connection_modules = frozenset()
        self.connection_calls = {}
        self.passport_registrations = {}
        self.modified_jwt_strategies = set()
        self.modified_jwt_constructors = set()
        self.modified_jwt_extractors = set()
        self.module_loads = {}
        self.passport_strategies = {}
        self.startup_entries = {}
        self.startup_packages = set()
        self.evaluated_modules = set()
        self.nest_apps = []
        self.started_nest_apps = set()
        self.listening_apps = set()
        self.listen_sites = []        # actual Express app.listen arguments on a selected startup path
        self.startup_calls = []       # actual source calls, never callbacks merely found in declarations
        self.modified_listen_apps = set()
        self.modified_use_apps = set()
        self.modified_dispatch_apps = set()
        self.modified_gateway_modules = set()
        self.startup_entry = None
        self.entry_exports = set()
        self.source_startup = False
        self.collect_startup = False
        self.from_entry = False
        self.entry_directory = None

    # ---------- driver ----------
    def run(self, *, source_startup=False):
        self.source_startup = source_startup
        self.collect_startup = source_startup
        if source_startup:
            self.startup_entries = self.ix.startup_entries()
            self.startup_packages = {self.ix.package_of(rel) for rel in self.startup_entries}
            self.from_entry = True
            for rel, (is_package_entry, working_directory) in sorted(self.startup_entries.items()):
                if self.budget_hit:
                    break
                self.entry_directory = working_directory
                self.startup_entry = rel
                if self.entry_directory is None and is_package_entry:
                    pkg = self.ix.package_of(rel)
                    profile, source = self.env_values.get(pkg, {}).get('NODE_ENV', (None, {}))
                    if source.get('origin') == 'scan_request' and profile in (self.ix.packages.get(pkg, {}).get('scripts') or {}):
                        # A package-script profile is evaluated with npm's package-local working directory.
                        self.entry_directory = pkg
                self.run_module(rel)
                if is_package_entry and not self.budget_hit:
                    try:
                        self.collect_entry_export(rel)
                    except BudgetExceeded:
                        self.budget_hit = True
            self.startup_entry = None
            # A Nest package whose entry starts its applications in other processes (fork / worker threads of a
            # computed path) leaves no NestFactory.create on the startup path: each file that creates one is its
            # own entry, read the same way.
            found = {self.ix.package_of(app.site) for app in self.nest_apps}
            for rel in sorted(self.ix.files):
                if self.budget_hit:
                    break
                pkg = self.ix.package_of(rel)
                if (pkg in self.startup_packages and pkg not in found and rel not in self.startup_entries
                        and b'NestFactory.create' in self.ix.files[rel].src):
                    self.run_module(rel)
            self.from_entry = False
            self.entry_directory = None
        for rel in sorted(self.ix.files):
            if not source_startup or self.ix.package_of(rel) not in self.startup_packages:
                self.run_module(rel)
            if self.budget_hit:
                break
        self.collect_startup = False
        if not self.budget_hit:
            try:
                self.run_uncalled()
            except BudgetExceeded:
                self.budget_hit = True
            except Exception as exc:
                self.diagnostics.append({'code': 'ANALYSIS_ERROR', 'message': 'Evaluation of uncalled registration functions failed: ' + type(exc).__name__ + ': ' + str(exc)[:160]})
        if self.budget_hit:
            self.diagnostics.append({'code': 'ANALYSIS_BUDGET_EXCEEDED', 'message': 'Static evaluation step budget exhausted; some registrations may be missing.'})

    def run_module(self, rel):
        if self.budget_hit or rel in self.evaluated_modules:
            return
        f = self.ix.files[rel]
        self.evaluated_modules.add(rel)
        ctx = self.top_ctx(f)
        for stmt in f.root.named_children:
            try:
                if self.collect_startup and stmt.type in ('import_statement', 'export_statement'):
                    source = stmt.child_by_field_name('source')
                    if source is not None and not re.match(r'(?:import|export)\s+type\b', text(stmt, f.src)):
                        target = self.ix.resolve_module(rel, string_value(source, f.src))
                        if target is not None:
                            self.module_loads.setdefault(rel, set()).add(target)
                            self.run_module(target)
                self.run_stmt(stmt, ctx, [])
            except BudgetExceeded:
                self.budget_hit = True
                break
            except RecursionError:
                self.diagnostics.append({'code': 'ANALYSIS_RECURSION_LIMIT', 'file': rel, 'line': line_of(stmt),
                                         'message': 'Evaluation recursion limit reached in this statement.'})
            except Exception as exc:
                self.diagnostics.append({'code': 'ANALYSIS_ERROR', 'file': rel, 'line': line_of(stmt),
                                         'message': 'Static evaluation failed: ' + type(exc).__name__ + ': ' + str(exc)[:160]})

    def collect_entry_export(self, rel):
        f = self.ix.files[rel]
        ctx = Ctx(f, {})
        exports = [self.export_value(rel, 'default')] if 'default' in f.es_exports else []
        if f.cjs_whole is not None:
            exports.append(self.module_value(f))
        for value in exports:
            value = self.deref(value)
            if isinstance(value, FuncV):
                value = self.deref(self.call_func(value, [], f.root, ctx))
            if isinstance(value, RouterV) and value.router.kind == 'app':
                self.entry_exports.add(value.router.key)
            elif isinstance(value, NestAppV):
                self.started_nest_apps.add(value)

    def begin_unit(self, steps=UNIT_STEPS):
        """Fresh step allowance for one analysis unit (an operation) after the registration pass."""
        self.steps = 0
        self.max_steps = steps

    def tick(self):
        self.steps += 1
        if self.steps > self.max_steps:
            self.exceeded['steps'] = self.exceeded.get('steps', 0) + 1    # a caller may swallow it: kept for an issue
            raise BudgetExceeded()
        if self.deadline is not None and self.steps % 2000 == 0 and time.monotonic() > self.deadline:
            self.exceeded['deadline'] = self.exceeded.get('deadline', 0) + 1
            raise BudgetExceeded()

    def top_ctx(self, f):
        if f.rel not in self.commonjs_receivers:
            self.commonjs_receivers[f.rel] = None
            package = self.ix.packages.get(self.ix.package_of(f.rel), {})
            esm = f.rel.endswith(('.mjs', '.mts')) or (package.get('type') == 'module' and not f.rel.endswith(('.cjs', '.cts')))
            if (not esm and f.cjs_props and f.cjs_whole is None
                    and not any(n.type in ('import_statement', 'export_statement') for n in f.root.named_children)
                    and self.stable_commonjs_exports(f)):
                # With keyed exports only, the original wrapper receiver is still module.exports.
                self.commonjs_receivers[f.rel] = ModuleV(f)
        return Ctx(f, {}, self.commonjs_receivers[f.rel])

    def stable_commonjs_exports(self, f):
        if f.rel in self.commonjs_stability:
            return self.commonjs_stability[f.rel]
        self.commonjs_stability[f.rel] = False
        pending = [f.root]
        while pending:
            node = pending.pop()
            self.tick()
            pending.extend(node.named_children)
            if node.type == 'identifier' and text(node, f.src) in {'module', 'exports'}:
                name = text(node, f.src)
                if self.ix.lookup(f, node, name) is not None:
                    continue
                parent = node.parent
                if parent is None or parent.type != 'member_expression' or parent.child_by_field_name('object') != node:
                    return False  # aliases or reassigned wrapper bindings need a fuller module model
                if name == 'module' and text(parent.child_by_field_name('property'), f.src) == 'exports':
                    outer = parent.parent
                    if (outer is None or not (outer.type in ('member_expression', 'subscript_expression')
                            and outer.child_by_field_name('object') == parent
                            or outer.type == 'assignment_expression' and outer.child_by_field_name('left') == parent)):
                        return False
            if node.type == 'this' and (node.parent.type not in ('member_expression', 'subscript_expression')
                                       or node.parent.child_by_field_name('object') != node):
                return False
            if node.type == 'unary_expression' and text(node.child_by_field_name('operator'), f.src) == 'delete':
                return False
            if node.type in {'assignment_expression', 'augmented_assignment_expression', 'update_expression'}:
                target = node.child_by_field_name('left') or node.child_by_field_name('argument')
                raw = text(target, f.src).replace(' ', '')
                if raw.startswith('this.') or raw.startswith('this['): return False
                if raw.startswith(('module.exports.', 'exports.', 'module.exports[', 'exports[')):
                    parent = node.parent
                    while parent is not None and parent.type in {'assignment_expression', 'sequence_expression', 'parenthesized_expression'}:
                        parent = parent.parent
                    if (node.type != 'assignment_expression' or '[' in raw or parent is None
                            or parent.type != 'expression_statement' or parent.parent.type != 'program'):
                        return False
        self.commonjs_stability[f.rel] = True
        return True

    def call_target(self, node, ctx):
        """Bind a normal source function only at an actual object-member call; arrows keep lexical this."""
        target = self.deref(self.ev(node, ctx))
        if isinstance(target, FuncV) and target.node.type != 'arrow_function' and not target.is_bound:
            receiver = self.ev(node.child_by_field_name('object'), ctx) if node.type in ('member_expression', 'subscript_expression') else None
            return replace(target, this=receiver)
        return target

    def invalidate_commonjs(self, f, prop=None):
        if not f.cjs_props and f.cjs_whole is None:
            return
        if prop is None:
            changed = f.rel not in self.commonjs_escaped
            self.commonjs_escaped.add(f.rel)
        else:
            changed = prop not in self.commonjs_changed_properties.get(f.rel, ())
            self.commonjs_changed_properties.setdefault(f.rel, set()).add(prop)
        if changed: self.commonjs_revision += 1

    def commonjs_wrapper_this(self, f, node):
        if node is None or node.type != 'this' or f.cjs_whole is not None:
            return False
        package = self.ix.packages.get(self.ix.package_of(f.rel), {})
        if (f.rel.endswith(('.mjs', '.mts')) or package.get('type') == 'module' and not f.rel.endswith(('.cjs', '.cts'))
                or any(n.type in ('import_statement', 'export_statement') for n in f.root.named_children)):
            return False
        parent = node.parent
        while parent is not None:
            if parent.type in FUNCTION_TYPES and parent.type != 'arrow_function': return False
            if parent.type in CLASS_TYPES: return False
            parent = parent.parent
        return True

    def commonjs_property_unknown(self, f, prop):
        """Do not reuse an indexed property after a write the evaluator cannot model."""
        if f.rel not in self.commonjs_effects_seen:
            self.commonjs_effects_seen.add(f.rel)
            if f.cjs_props or f.cjs_whole is not None:
                pending = [f.root]
                while pending:
                    node = pending.pop()
                    self.tick()
                    pending.extend(node.named_children)
                    raw = text(node, f.src).replace(' ', '')
                    if node.type == 'identifier' and raw == 'module' and self.ix.lookup(f, node, 'module') is None:
                        parent = node.parent
                        if (parent is None or parent.type != 'member_expression'
                                or parent.child_by_field_name('object') != node):
                            self.invalidate_commonjs(f)
                    root = ('module' if node.type == 'member_expression' and raw == 'module.exports'
                            else 'exports' if node.type == 'identifier' and raw == 'exports' else None)
                    wrapper_this = self.commonjs_wrapper_this(f, node)
                    if wrapper_this or root is not None and self.ix.lookup(f, node, root) is None:
                        parent = node.parent
                        if (raw == 'module.exports' and parent is not None and parent.type == 'assignment_expression'
                                and parent.child_by_field_name('left') == node):
                            outer = parent.parent
                            while outer is not None and outer.type in {'assignment_expression', 'sequence_expression', 'parenthesized_expression'}:
                                outer = outer.parent
                            if outer is None or outer.type != 'expression_statement' or outer.parent.type != 'program':
                                self.invalidate_commonjs(f)
                        if (parent is None or not (
                                parent.type in ('member_expression', 'subscript_expression') and parent.child_by_field_name('object') == node
                                or raw == 'module.exports' and parent.type == 'assignment_expression' and parent.child_by_field_name('left') == node)):
                            self.invalidate_commonjs(f)
                    if node.type not in {'assignment_expression', 'augmented_assignment_expression', 'update_expression', 'unary_expression'}:
                        continue
                    if node.type == 'unary_expression' and text(node.child_by_field_name('operator'), f.src) != 'delete':
                        continue
                    target = node.child_by_field_name('left') or node.child_by_field_name('argument')
                    if target is None or target.type not in ('member_expression', 'subscript_expression'):
                        continue
                    base = target.child_by_field_name('object')
                    raw = text(base, f.src).replace(' ', '')
                    root = 'module' if raw == 'module.exports' else 'exports' if raw == 'exports' else None
                    wrapper_this = self.commonjs_wrapper_this(f, base)
                    if not wrapper_this and (root is None or self.ix.lookup(f, target, root) is not None):
                        continue
                    key = (text(target.child_by_field_name('property'), f.src) if target.type == 'member_expression'
                           else string_value(target.child_by_field_name('index'), f.src))
                    parent = node.parent
                    while parent is not None and parent.type in {'assignment_expression', 'sequence_expression', 'parenthesized_expression'}:
                        parent = parent.parent
                    if (wrapper_this or node.type != 'assignment_expression' or target.type != 'member_expression' or parent is None
                            or parent.type != 'expression_statement' or parent.parent.type != 'program'):
                        self.invalidate_commonjs(f, key)
        return f.rel in self.commonjs_escaped or prop in self.commonjs_changed_properties.get(f.rel, ())

    def run_uncalled(self):
        """Functions with router-like calls that no scanned code calls (framework loaders, dynamic require)."""
        pattern = re.compile(rb'\.\s*(get|post|put|patch|delete|options|head|all|use|route)\s*(<[^()]{0,200}?>)?\s*\(|'
                             rb'[(,]\s*(router|app|server|api)\s*[,)]')
        self.steps, self.max_steps = 0, max(MAX_STEPS, 600 * len(self.ix.files))
        for rel in sorted(self.ix.files):
            if self.source_startup and self.ix.package_of(rel) in self.startup_packages:
                continue
            f = self.ix.files[rel]
            if not pattern.search(f.src): continue
            stack = [f.root]
            todo = []
            while stack:
                n = stack.pop()
                if n.type in FUNCTION_TYPES:
                    todo.append(n)
                stack.extend(reversed(n.named_children))
            for fn in todo:
                if (rel, fn.id) in self.interpreted: continue
                body = fn.child_by_field_name('body')
                if body is None or not pattern.search(f.src[body.start_byte:body.end_byte]): continue
                if self._inside_interpreted(f, fn): continue
                if self._is_route_handler_arg(f, fn): continue
                if not self._router_like_params(f, fn) and not self._router_like_body(f, body): continue
                try:
                    self.interpret_unbound(f, fn)
                except (BudgetExceeded, RecursionError):
                    raise
                except Exception as exc:
                    self.diagnostics.append({'code': 'ANALYSIS_ERROR', 'file': rel, 'line': line_of(fn),
                                             'message': 'Evaluation failed: ' + type(exc).__name__ + ': ' + str(exc)[:160]})

    def _other_framework_receiver(self, f, tname):
        """A parameter typed with another framework's type (`app: FastifyInstance` in a Fastify plugin), or untyped (`any`) in a
        file / package wired to another framework and not to Express: its .get()/.post() calls are not Express routes.
        'ambiguous': untyped, in a package that depends on Express and another framework, with no source evidence either way."""
        tname = (tname or '').strip()
        for ident in re.findall(r'[A-Za-z_$][\w$]*', tname):
            b = f.imports.get(ident)
            if b is not None and other_app_package(b.spec):
                return True
        if re.search(r'\b(Fastify\w*|Hono|Koa|Elysia|RouteOptions)\b', tname): return True
        if tname not in UNTYPED: return False
        cache = self.__dict__.setdefault('_other_framework_files', {})
        if f.rel not in cache:
            used = {m.decode('utf-8', 'replace') for m in MODULE_SPEC.findall(f.src)}
            if any(package_name(u) in EXPRESS_MODULES for u in used): res = False
            elif any(other_app_package(u) for u in used): res = True
            else:
                deps = self.package_deps(f.rel)
                if not any(other_app_package(d) for d in deps): res = False
                elif f.rel in self.plugin_modules(): res = True       # passed to fastify.register(...) / wrapped by fastify-plugin
                elif deps & (EXPRESS_MODULES | {'@types/express'}): res = 'ambiguous'
                else: res = True
            cache[f.rel] = res
        return cache[f.rel]

    def package_deps(self, rel):
        pkg = self.ix.packages.get(self.ix.package_of(rel)) or {}
        deps = set()
        for key in ('dependencies', 'devDependencies', 'peerDependencies'):
            if isinstance(pkg.get(key), dict): deps |= set(pkg[key])
        return deps

    def plugin_modules(self):
        """Files whose module value is a plugin of another framework: passed to `x.register(...)` (Express has no register) or
        wrapped by fastify-plugin, in packages that depend on another HTTP framework."""
        if '_plugin_modules' in self.__dict__: return self._plugin_modules
        out = set()
        for rel in sorted(self.ix.files):
            f = self.ix.files[rel]
            if b'register' not in f.src and b'fastify-plugin' not in f.src: continue
            if not any(other_app_package(d) for d in self.package_deps(rel)): continue
            stack = [f.root]
            while stack:
                n = stack.pop()
                stack.extend(n.named_children)
                if n.type != 'call_expression': continue
                fn = n.child_by_field_name('function')
                args = self.args_of(n)
                if fn is None or not args: continue
                if fn.type == 'member_expression' and text(fn.child_by_field_name('property'), f.src) == 'register' or \
                        fn.type == 'identifier' and self._module_spec_of(f, fn) == 'fastify-plugin':
                    if fn.type == 'identifier' and n.parent is not None:
                        out.add(rel)              # module.exports = fp(async function (fastify, opts) {...})
                    target = self._module_target(f, args[0])
                    if target is not None: out.add(target)
        self._plugin_modules = out
        return out

    def _module_spec_of(self, f, node):
        """Module spec an identifier is bound to (import or `const x = require('spec')`), else None."""
        b = self.ix.lookup(f, node, text(node, f.src))
        if b is None: return None
        if b.kind == 'import': return b.spec
        if b.kind == 'var' and not b.path:
            val = b.node.child_by_field_name('value')
            while val is not None and val.type in ('await_expression', 'parenthesized_expression'):
                val = val.named_children[0] if val.named_children else None
            if val is not None and val.type == 'call_expression':
                fn = val.child_by_field_name('function')
                a = self.args_of(val)
                if fn is not None and text(fn, f.src) in ('require', 'import') and a: return string_value(a[0], f.src)
        return None

    def _module_target(self, f, node):
        """`register(plugin)` / `register(require('./x'))` / `register(import('./x'))` -> scanned file rel or None."""
        while node is not None and node.type in ('await_expression', 'parenthesized_expression'):
            node = node.named_children[0] if node.named_children else None
        if node is None: return None
        spec = None
        if node.type == 'identifier': spec = self._module_spec_of(f, node)
        elif node.type == 'call_expression':
            fn = node.child_by_field_name('function')
            a = self.args_of(node)
            if fn is not None and text(fn, f.src) in ('require', 'import') and a: spec = string_value(a[0], f.src)
        elif node.type == 'member_expression':     # require('./x').default / mod.default
            return self._module_target(f, node.child_by_field_name('object'))
        if spec is None: return None
        return self.ix.resolve_module(f.rel, spec)

    def _router_like_params(self, f, fn):
        for i, pattern, tnode, default, _ in param_patterns(fn):
            tname = text(tnode, f.src) if tnode is not None else ''
            if self._other_framework_receiver(f, tname) is True: continue
            for name, path, d, nnode in pattern_names(pattern, f.src):
                if not path and (re.fullmatch(APP_PARAM, name, re.I) or re.fullmatch(ROUTER_PARAM, name, re.I) or
                                 re.search(r'\b(Express|Application|I?Router)\b', tname)):
                    return True
        return False

    def _router_like_body(self, f, body):
        """Uncalled function worth interpreting: it creates a router/app, or registers on a receiver named like one."""
        raw = f.src[body.start_byte:body.end_byte]
        if re.search(rb'\b(express|Router)\s*\(', raw): return True
        for m in RECEIVER.finditer(raw):
            if re.fullmatch(rb'(app|server|application|api|router|routes?|r|\w*[Rr]outer|\w*App|\w*Api)', m.group(1)): return True
        return False

    def _inside_interpreted(self, f, fn):
        cur = fn.parent
        while cur is not None:
            if cur.type in FUNCTION_TYPES and (f.rel, cur.id) in self.interpreted: return True
            cur = cur.parent
        return False

    def _is_route_handler_arg(self, f, fn):
        p = fn.parent
        if p is not None and p.type == 'arguments':
            call = p.parent
            callee = call.child_by_field_name('function') if call is not None else None
            if callee is not None and callee.type == 'member_expression':
                prop = text(callee.child_by_field_name('property'), f.src)
                if prop in ROUTER_METHODS: return True
        return False

    def interpret_unbound(self, f, fn):
        env = activate({}, f, fn)
        this = None
        cls_node = fn.parent.parent if fn.type == 'method_definition' and fn.parent is not None else None
        if cls_node is not None and cls_node.type in CLASS_TYPES:
            name = cls_node.child_by_field_name('name')
            this = InstV(ClassV(cls_node, f, {}, text(name, f.src) if name is not None else ''), cls_node, typed=True)
        for i, pattern, tnode, default, _ in param_patterns(fn):
            tname = text(tnode, f.src) if tnode is not None else ''
            other = self._other_framework_receiver(f, tname)
            for name, path, d, nnode in pattern_names(pattern, f.src):
                v = Unknown('parameter ' + name + ' of an uncalled function')
                if other == 'ambiguous' and not path and (re.fullmatch(APP_PARAM, name, re.I) or re.fullmatch(ROUTER_PARAM, name, re.I)):
                    body = fn.child_by_field_name('body')
                    raw = f.src[body.start_byte:body.end_byte] if body is not None else b''
                    if any(m.group(1).decode('utf-8', 'replace') == name for m in RECEIVER.finditer(raw)):
                        self.diagnostics.append({'code': 'ROUTE_RECEIVER_FRAMEWORK_UNKNOWN', 'file': f.rel, 'line': line_of(fn),
                                                 'message': 'Routes are registered on untyped parameter `' + name + '` of a function no scanned '
                                                            'code calls, in a package that depends on Express and on another HTTP framework; '
                                                            'which framework serves them is not determinable from source, so they are not listed.'})
                if other:
                    pass
                elif not path and (re.fullmatch(APP_PARAM, name, re.I) or
                                 re.search(r'\b(Express|Application)\b', tname)):
                    v = RouterV(self.router_for('param:' + f.rel + ':' + str(nnode.start_byte), 'assumed-app', f, nnode, name))
                elif not path and (re.fullmatch(ROUTER_PARAM, name, re.I) or re.search(r'\bI?Router\b', tname)):
                    v = RouterV(self.router_for('param:' + f.rel + ':' + str(nnode.start_byte), 'unbound', f, nnode, name))
                env[(f.rel, fn.id, name)] = v
        fv = FuncV(fn, f, {}, this, '')
        self.interpreted.add((f.rel, fn.id))
        try:
            self._run_function(fv, env, Ctx(f, env, this, 1))
        except RecursionError:
            pass

    # ---------- routers ----------
    def router_for(self, key, kind, f, node, name='', framework='express'):
        r = self.routers.get(key)
        if r is None:
            r = Router(key, kind, f, node, name, framework=framework)
            self.routers[key] = r
        return r

    def new_router(self, kind, node, ctx):
        f = ctx.file
        name = ''
        p = node.parent
        while p is not None and p.type in ('await_expression', 'parenthesized_expression', 'as_expression'): p = p.parent
        if p is not None and p.type == 'variable_declarator':
            name = text(p.child_by_field_name('name'), f.src)
        elif p is not None and p.type in ('public_field_definition', 'field_definition', 'assignment_expression'):
            target = p.child_by_field_name('name') or p.child_by_field_name('property') or p.child_by_field_name('left')
            name = text(target, f.src)
        act = self.activation(ctx, node, f)
        key = f.rel + ':' + str(node.start_byte) + ('@' + str(act) if act else '')
        r = self.router_for(key, kind, f, node, name)
        if act and r.site is None:
            # created inside a function called from another package (a shared app factory such as createService()): the app
            # belongs to the calling package's service, not to the library's
            pkg = self.ix.package_of(f.rel)
            r.site = next((c for c in reversed(self.call_sites) if c is not None and self.ix.package_of(c) != pkg), None)
        return RouterV(r)

    def record(self, router, kind, method, path_vals, call, args, ctx, chain=None):
        if self.source_startup and not self.from_entry and self.ix.package_of(router.site or router.file.rel) in self.startup_packages:
            return
        key = (kind, method, call.id, ctx.file.rel, tuple(self.sig(v) for v in path_vals),
               tuple(self.sig(v) for _, v in args))
        if key in router.keys: return
        router.keys.add(key)
        router.events.append({'kind': kind, 'method': method, 'paths': path_vals, 'args': args, 'node': call,
                              'file': ctx.file, 'ctx': ctx, 'conditions': ctx.conditions, 'chain': chain,
                              'startup_entry': self.startup_entry if self.from_entry else None,
                              'startup_calls': tuple(self.startup_calls)})
        return router.events[-1]

    def sig(self, v):
        if isinstance(v, Const): return ('c', repr(v.value))
        if isinstance(v, ExtV): return ('external', v.module, v.path, v.package)
        if isinstance(v, ZodChoice): return ('zod-choice', v.source, id(v))
        if isinstance(v, ObjectChoice): return ('object-choice', v.source, tuple(self.sig(x) for x in v.alternatives))
        if isinstance(v, RouterV): return ('r', v.router.key)
        if isinstance(v, NestAppV): return ('nest-app', id(v))
        if isinstance(v, FuncV): return ('f', v.file.rel, v.node.id, this_key(v.this), env_sig(v.env))
        if isinstance(v, ArrV): return ('a', tuple(self.sig(x) for x in v.items[:20]))
        if isinstance(v, ModuleV): return ('m', v.file.rel)
        if isinstance(v, InstV): return ('i', v.serial)
        if isinstance(v, (CallV,)): return ('call', v.file.rel, v.node.id, env_sig(v.ctx.env) if v.ctx is not None else ())
        if isinstance(v, ObjV):
            return ('o', v.file.rel if v.file is not None else '', v.node.id if v.node is not None else id(v),
                    env_sig(v.ctx.env) if v.ctx is not None else ())
        return (type(v).__name__,)

    # ---------- statements ----------
    def run_block(self, block, ctx):
        rets = []
        for s in block.named_children:
            self.run_stmt(s, ctx, rets)
            if self.from_entry and s.type in ('return_statement', 'throw_statement'):
                break
        return rets

    def run_stmt(self, s, ctx, rets):
        self.tick()
        t = s.type
        if t == 'expression_statement':
            for c in s.named_children: self.ev(c, ctx)
        elif t in ('lexical_declaration', 'variable_declaration'):
            for d in s.named_children:
                if d.type == 'variable_declarator' and d.child_by_field_name('value') is not None:
                    self.declarator_value(d, ctx)
        elif t == 'export_statement':
            d = s.child_by_field_name('declaration')
            v = s.child_by_field_name('value')
            if d is not None: self.run_stmt(d, ctx, rets)
            elif v is not None: self.ev(v, ctx)
        elif t == 'return_statement':
            c = s.named_children[0] if s.named_children else None
            rets.append(self.ev(c, ctx) if c is not None else Const(None))
        elif t == 'if_statement':
            cond = s.child_by_field_name('condition')
            result = self.deref(self.ev(cond, ctx)) if self.from_entry else None
            if isinstance(result, Const):
                branch = s.child_by_field_name('consequence' if result.value else 'alternative')
                if branch is not None:
                    self.run_stmt(branch, ctx, rets)
                return
            cctx = Ctx(ctx.file, ctx.env, ctx.this, ctx.depth, ctx.conditions + (text(cond, ctx.file.src)[:160],))
            cons = s.child_by_field_name('consequence')
            if cons is not None: self.run_stmt(cons, cctx, rets)
            alt = s.child_by_field_name('alternative')
            if alt is not None:
                actx = Ctx(ctx.file, ctx.env, ctx.this, ctx.depth, ctx.conditions + ('!' + text(cond, ctx.file.src)[:160],))
                for c in alt.named_children: self.run_stmt(c, actx, rets)
        elif t in ('statement_block', 'else_clause', 'class_static_block'):
            for c in s.named_children: self.run_stmt(c, ctx, rets)
        elif t == 'for_in_statement':
            self.run_for_in(s, ctx, rets)
        elif t in ('for_statement', 'while_statement', 'do_statement'):
            body = s.child_by_field_name('body')
            if body is not None: self.run_stmt(body, ctx, rets)
        elif t == 'try_statement':
            for key in ('body', 'handler', 'finalizer'):
                c = s.child_by_field_name(key)
                if c is None: continue
                if c.type == 'catch_clause':
                    b = c.child_by_field_name('body')
                    if b is not None: self.run_stmt(b, ctx, rets)
                elif c.type == 'finally_clause':
                    for x in c.named_children: self.run_stmt(x, ctx, rets)
                else:
                    self.run_stmt(c, ctx, rets)
        elif t == 'switch_statement':
            body = s.child_by_field_name('body')
            for case in (body.named_children if body is not None else []):
                for c in case.named_children:
                    if c != case.child_by_field_name('value'): self.run_stmt(c, ctx, rets)
        elif t == 'labeled_statement':
            b = s.child_by_field_name('body')
            if b is not None: self.run_stmt(b, ctx, rets)

    def run_for_in(self, s, ctx, rets):
        f = ctx.file
        left = s.child_by_field_name('left')
        right = s.child_by_field_name('right')
        op = s.child_by_field_name('operator')
        body = s.child_by_field_name('body')
        if body is None: return
        coll = self.ev(right, ctx)
        names = pattern_names(left, f.src)
        items = None
        if isinstance(coll, ArrV) and coll.complete and text(op, f.src) == 'of':
            items = coll.items
        elif text(op, f.src) == 'of' and (pairs := self.map_entries(coll)) is not None:
            items = [ArrV([key, value], right) for key, value in pairs]
        elif isinstance(coll, ObjV) and text(op, f.src) == 'in':
            items = [Const(k) for k in coll.props]
        if items is None:
            env = activate(ctx.env, f, s)
            for name, path, d, _ in names:
                env[(f.rel, s.id, name)] = Unknown('loop over a value not known statically', right)
            self.run_stmt(body, Ctx(f, env, ctx.this, ctx.depth, ctx.conditions), rets)
            return
        for item in items[:200]:
            env = activate(ctx.env, f, s)
            for name, path, d, _ in names:
                env[(f.rel, s.id, name)] = self.destructure(item, path, d, ctx)
            self.run_stmt(body, Ctx(f, env, ctx.this, ctx.depth, ctx.conditions), rets)

    # ---------- bindings ----------
    def destructure(self, v, path, default, ctx):
        for p in path:
            if p == '...': return v if not is_unknown(v) else Unknown('rest element')
            v = self.member(v, p) if isinstance(p, str) else self.index(v, p)
        if (is_unknown(v) or (isinstance(v, Const) and v.value is None)) and default is not None:
            return self.ev(default, ctx)
        return v

    def index(self, v, i):
        if isinstance(v, ArrV) and isinstance(i, int) and i < len(v.items): return v.items[i]
        if isinstance(v, ObjV): return self.member(v, str(i))
        return Unknown('index of unknown value')

    def in_function(self, node):
        cur = node.parent
        while cur is not None:
            if cur.type in FUNCTION_TYPES or cur.type in CLASS_TYPES: return cur
            cur = cur.parent
        return None

    def scope_owner(self, node):
        cur = node.parent
        while cur is not None:
            if cur.type in FUNCTION_TYPES or cur.type in CLASS_TYPES or cur.type == 'for_in_statement': return cur
            cur = cur.parent
        return None

    def activation(self, ctx, node, f):
        """Identity of the execution that evaluates `node` (0 at module level)."""
        owner = self.scope_owner(node)
        if owner is None: return 0
        if owner.type in CLASS_TYPES: return ('this', this_key(ctx.this))
        return ctx.env.get((ACT, f.rel, owner.id), ('unbound', owner.id))

    def schema_condition_count(self):
        return len(self.assume_present or ()) + len(self.response_alternatives or ())

    def declarator_value(self, d, ctx):
        f = ctx.file if ctx.file is not None else None
        key = (f.rel, d.id, self.activation(ctx, d, f))
        if key in self.var_memo: return self.var_memo[key]
        self.var_memo[key] = Unknown('cyclic declaration', d)
        conditions = self.schema_condition_count()
        value = d.child_by_field_name('value')
        if value is None:
            v = self.assigned.get(key, Unknown('declared without value', d))
        else:
            v = self.ev(value, ctx)
        if self.schema_condition_count() == conditions:
            self.var_memo[key] = v
        else:
            del self.var_memo[key]  # A schema candidate must not be reused as a confirmed value.
        return v

    def binding_value(self, b, name, ctx):
        f = b.file
        if b.kind in ('param', 'loop', 'catch'):
            key = (f.rel, b.node.id, name)
            given = ctx.env.get(key)
            # an argument bound by the call: its value, unless it says nothing (unknown, or undefined / null) and the
            # parameter's TS type can say more below
            if key in ctx.env and not (b.kind == 'param' and not b.path and (
                    isinstance(given, Unknown) or isinstance(given, Const) and given.value is None)):
                return given
            if key not in ctx.env and b.kind == 'param' and b.default is not None:
                return self.ev(b.default, Ctx(f, ctx.env, ctx.this, ctx.depth))
            if b.kind == 'param' and not b.path:
                # code-worker (A5): function handle(repo: UserRepository) called with nothing known: the class it names
                # shortcut: a class of the scan only (not a TS interface or a package type); widen when interfaces map to classes
                params = param_patterns(b.node) if b.node is not None and b.node.type in FUNCTION_TYPES else []
                if b.index < len(params) and params[b.index][2] is not None:
                    typed = self.typed_instance(params[b.index][2], f, params[b.index][1])
                    if isinstance(typed, InstV) and isinstance(typed.cls, ClassV):
                        return typed
            return given if key in ctx.env else Unknown(b.kind + ' ' + name)
        if b.kind == 'var':
            vctx = ctx if ctx.file is f and self.in_function(b.node) is not None else self.top_ctx(f)
            v = self.declarator_value(b.node, vctx)
            if b.path:
                v = self.destructure(v, b.path, b.default, vctx)
            return v
        if b.kind == 'decl':
            n = b.node
            if n.type in CLASS_TYPES:
                nm = n.child_by_field_name('name')
                return ClassV(n, f, ctx.env if ctx.file is f else {}, text(nm, f.src) if nm is not None else '')
            if n.type in FUNCTION_TYPES:
                nm = n.child_by_field_name('name')
                return FuncV(n, f, ctx.env if ctx.file is f else {}, None, text(nm, f.src) if nm is not None else '')
            if n.type == 'enum_declaration':
                return self.enum_value(n, f)
            return Unknown('type declaration ' + name)
        if b.kind == 'import':
            return self.import_value(f, b)
        return Unknown('binding ' + b.kind)

    def enum_value(self, n, f):
        obj = ObjV(n, f, Ctx(f, {}))
        body = n.child_by_field_name('body')
        i = 0
        for c in (body.named_children if body is not None else []):
            if c.type == 'enum_assignment':
                k = text(c.child_by_field_name('name'), f.src).strip('\'"')
                val = c.child_by_field_name('value')
                sv = string_value(val, f.src)
                if sv is not None: obj.props[k] = Const(sv)
                elif val is not None and val.type == 'number':
                    try: i = int(text(val, f.src)); obj.props[k] = Const(i); i += 1
                    except ValueError: obj.props[k] = Unknown('enum value')
                else: obj.props[k] = Unknown('computed enum value')
            elif c.type in ('property_identifier', 'string'):
                obj.props[text(c, f.src).strip('\'"')] = Const(i); i += 1
        obj.enum = True
        return obj

    def imported_external(self, file, module, path=()):
        return ExtV(module, path, self.ix.package_of(file.rel) if module in {'passport', 'passport-jwt'} else None)

    def import_value(self, f, b):
        mode = 'require' if b.imported == 'cjs' else 'import'
        target = self.ix.resolve_module(f.rel, b.spec, mode)
        if target is None:
            pinned = self.pinned_value(f, b.spec, mode, b.imported)
            if pinned is not None:
                return pinned
            data = self.ix.json_module(f.rel, b.spec)
            if data is not None:
                v = self.json_value(data[1], f)
                return v if b.imported in ('default', '*', 'cjs') else self.member(v, b.imported)
            if b.imported in ('default', '*', 'cjs'): return self.imported_external(f, b.spec or '?')
            return self.imported_external(f, b.spec or '?', (b.imported,))
        if b.imported == 'cjs': return self.module_value(self.ix.files[target])
        return self.export_value(target, b.imported)

    def pinned_value(self, f, spec, mode, binding):
        record = getattr(self, 'dependency_data', {}).get((f.rel, spec, mode))
        if not record:
            return None
        value = self.json_value(record.value, f)
        if binding in ('*', 'cjs') or (record.kind == 'commonjs' and binding == 'default'):
            return value
        return self.member(value, binding)

    def export_value(self, rel, name, seen=None):
        seen = seen or set()
        if (rel, name) in seen: return Unknown('cyclic re-export')
        seen.add((rel, name))
        f = self.ix.files[rel]
        if name == '*': return ModuleV(f)
        e = f.es_exports.get(name)
        if e is not None:
            return self.export_entry(f, e, seen)
        if name == 'default':
            # `exports.default = router` (TypeScript / Babel CommonJS output): the default export is that property
            if 'default' in f.cjs_props and f.cjs_whole is None:
                if self.commonjs_property_unknown(f, 'default'): return Unknown('CommonJS export may have changed')
                return self.ev(f.cjs_props['default'], self.top_ctx(f))
            if f.cjs_whole is not None or f.cjs_props: return self.module_value(f)
            return Unknown('no default export in ' + rel)
        if name in f.cjs_props:
            if self.commonjs_property_unknown(f, name):
                return Unknown('CommonJS export may have changed')
            return self.ev(f.cjs_props[name], self.top_ctx(f))
        if f.cjs_whole is not None:
            if self.commonjs_property_unknown(f, name):
                return Unknown('CommonJS export may have changed')
            self.fill_exported_object(f)
            return self.member(self.ev(f.cjs_whole, self.top_ctx(f)), name)
        for spec in f.star_exports:
            target = self.ix.resolve_module(rel, spec)
            if target is not None:
                tf = self.ix.files[target]
                if name in tf.es_exports or name in tf.cjs_props or tf.star_exports:
                    v = self.export_value(target, name, seen)
                    if not is_unknown(v): return v
        return Unknown('export ' + name + ' not found in ' + rel)

    def export_entry(self, f, e, seen):
        if e[0] == 'local':
            b = self.ix.scope_names(f, f.root).get(e[1])
            if b is None: return Unknown('export of undeclared ' + e[1])
            return self.binding_value(b, e[1], self.top_ctx(f))
        if e[0] == 'node':
            n = e[1]
            if n.type in CLASS_TYPES:
                nm = n.child_by_field_name('name')
                return ClassV(n, f, {}, text(nm, f.src) if nm is not None else '')
            if n.type in FUNCTION_TYPES and n.type != 'arrow_function':
                nm = n.child_by_field_name('name')
                return FuncV(n, f, {}, None, text(nm, f.src) if nm is not None else 'default')
            return self.ev(n, self.top_ctx(f))
        if e[0] == 'reexport':
            target = self.ix.resolve_module(f.rel, e[1])
            if target is None: return self.imported_external(f, e[1], () if e[2] in ('default', '*') else (e[2],))
            return self.export_value(target, e[2], seen)
        return Unknown('export')

    def module_value(self, f):
        """What `require(file)` returns when used as a value: module.exports, else the ES default export."""
        if f.cjs_whole is not None:
            self.fill_exported_object(f)
            value = self.ev(f.cjs_whole, self.top_ctx(f))
            if isinstance(value, ObjV): value.commonjs_exports = f
            return value
        if f.cjs_props:
            obj = ObjV(None, f, self.top_ctx(f))
            obj.props = dict(f.cjs_props)
            obj.commonjs_exports = f
            return obj
        if 'default' in f.es_exports:
            return self.export_value(f.rel, 'default')
        return ModuleV(f)

    def fill_exported_object(self, f):
        """module.exports = db where top-level statements fill db by key (db[model.name] = model, a model auto-loader):
        run those statements once so the keys they set are members of the export."""
        node = f.cjs_whole
        if node.type != 'identifier' or f.rel in self.filled_exports or self.budget_hit:
            return
        self.filled_exports.add(f.rel)
        fill = re.compile(r'\b' + re.escape(text(node, f.src)) + r'\s*\[[^\]]+\]\s*=(?!=)')
        for stmt in f.root.named_children:
            if stmt.type == 'expression_statement' and fill.search(text(stmt, f.src)):
                try:
                    self.run_stmt(stmt, self.top_ctx(f), [])
                except BudgetExceeded:
                    raise
                except Exception:
                    continue

    def deref(self, v):
        if isinstance(v, ModuleV):
            if v.file.cjs_whole is not None or v.file.cjs_props or 'default' in v.file.es_exports:
                return self.module_value(v.file)
        return v

    def global_value(self, name):
        return ExtV('global', (name,))

    # ---------- expressions ----------
    def ev(self, node, ctx):
        if node is None: return Unknown('missing expression')
        self.tick()
        t = node.type
        f = ctx.file
        src = f.src
        if t in ('string', 'template_string'):
            s = string_value(node, src)
            if s is not None: return Const(s)
            if t == 'template_string': return self.template(node, ctx)
            return Unknown('string')
        if t == 'number':
            raw = text(node, src).replace('_', '')
            try:
                return Const(int(raw, 0) if re.fullmatch(r'0[xob][\da-f]+|\d+', raw, re.I) else float(raw))
            except ValueError:
                return Unknown('number')
        if t in ('true', 'false'): return Const(t == 'true')
        if t in ('null', 'undefined'): return Const(None)
        if t == 'regex': return Unknown('regular expression', node)
        if t == 'identifier' or t == 'shorthand_property_identifier':
            name = text(node, src)
            if name == 'undefined': return Const(None)
            b = self.ix.lookup(f, node, name)
            if b is None:
                if name in ('__dirname', '__filename'):
                    d = f.rel if name == '__filename' else posixpath.dirname(f.rel)
                    return Const(ROOT_MARK + ('/' + d if d else ''))
                return self.global_value(name)
            return self.binding_value(b, name, ctx)
        if t == 'this':
            if isinstance(ctx.this, ModuleV) and (ctx.this.file.cjs_props or ctx.this.file.cjs_whole is not None):
                file = ctx.this.file
                if (file.rel in self.commonjs_escaped or not self.stable_commonjs_exports(file)
                        or file.cjs_props and file.cjs_whole is not None):
                    return Unknown('CommonJS receiver may have changed', node)
            return ctx.this if ctx.this is not None else Unknown('this outside a class')
        if t == 'member_expression' and text(node, src) == 'import.meta.url':
            return Const(ROOT_MARK + '/' + f.rel)
        if t in ('parenthesized_expression', 'await_expression', 'non_null_expression', 'as_expression',
                 'satisfies_expression', 'type_assertion', 'spread_element'):
            inner = [c for c in node.named_children if c.type not in ('type_identifier', 'type_arguments', 'generic_type', 'predefined_type',
                                                                     'object_type', 'array_type', 'union_type', 'type_annotation',
                                                                     'nested_type_identifier', 'literal_type', 'intersection_type')]
            if t == 'type_assertion' and len(node.named_children) == 2: inner = [node.named_children[1]]
            return self.ev(inner[0], ctx) if inner else Unknown('expression')
        if t == 'sequence_expression':
            last = None
            for c in node.named_children: last = self.ev(c, ctx)
            return last or Unknown('sequence')
        if t == 'binary_expression':
            return self.binary(node, ctx)
        if t == 'ternary_expression':
            cond = self.ev(node.child_by_field_name('condition'), ctx)
            truth = self.truthy(cond)
            if truth is not None:
                return self.ev(node.child_by_field_name('consequence' if truth else 'alternative'), ctx)
            if isinstance(cond, ZodProbe) and self.response_alternatives is not None:
                choice = cond.choice
                for (guard, schema), selected in zip(choice.alternatives, cond.results):
                    if selected is not None:
                        arm = node.child_by_field_name('consequence' if selected else 'alternative')
                        file, line = choice.source
                        self.response_alternatives.append((file, line, guard, self.ev(arm, ctx), (choice, schema)))
                return Unknown('conditional Zod response', node)
            if self.assume_present is not None:
                # code-worker, schema reading only: `cond ? schema : undefined` with a condition that cannot be
                # computed keeps the schema, and the caller reports the assumption (never silently)
                cons = self.ev(node.child_by_field_name('consequence'), ctx)
                alt = self.ev(node.child_by_field_name('alternative'), ctx)
                if self.nothing(alt) and not self.nothing(cons) and not is_unknown(cons):
                    self.assume_present.append(text(node.child_by_field_name('condition'), ctx.file.src)[:160])
                    return cons
                if self.nothing(cons) and not self.nothing(alt) and not is_unknown(alt):
                    self.assume_present.append('!' + text(node.child_by_field_name('condition'), ctx.file.src)[:160])
                    return alt
            cons = self.ev(node.child_by_field_name('consequence'), ctx)
            alt = self.ev(node.child_by_field_name('alternative'), ctx)
            if self.sig(cons) == self.sig(alt):
                return cons
            if self.response_alternatives is not None:
                guard = text(node.child_by_field_name('condition'), ctx.file.src)[:160]
                self.response_alternatives.extend(((ctx.file.rel, line_of(node), guard, cons, None),
                                                   (ctx.file.rel, line_of(node), '!(' + guard + ')', alt, None)))
            if self.zod_v4_kind(cons) is not None or self.zod_v4_kind(alt) is not None:
                guard = text(node.child_by_field_name('condition'), ctx.file.src)[:160]
                return ZodChoice('conditional Zod schema', node, (ctx.file.rel, line_of(node)),
                                 ((guard, cons), ('!(' + guard + ')', alt)))
            if isinstance(cons, (ObjV, InstV)) and isinstance(alt, (ObjV, InstV)):
                return ObjectChoice('conditional object', node, (cons, alt), (f.rel, line_of(node)))
            return Unknown('conditional value', node)
        if t == 'member_expression':
            obj = node.child_by_field_name('object')
            prop = node.child_by_field_name('property')
            pname = text(prop, src)
            if pname in f.cjs_props and f.cjs_whole is None and self.is_exports_object(obj, f):
                # `exports.router = Router(); exports.router.get(...)`: the module's own export property
                key = ('own-export', f.rel, pname)
                if key in self.active: return Unknown('cyclic export ' + pname, node)
                self.active.add(key)
                try:
                    return self.export_value(f.rel, pname)
                finally:
                    self.active.discard(key)
            base = self.ev(obj, ctx)
            self.member_file = f
            return self.member(base, text(prop, src), node)
        if t == 'subscript_expression':
            base = self.ev(node.child_by_field_name('object'), ctx)
            idx = self.ev(node.child_by_field_name('index'), ctx)
            self.member_file = f
            if isinstance(idx, Const):
                if isinstance(idx.value, int) and isinstance(base, ArrV): return self.index(base, idx.value)
                return self.member(base, str(idx.value), node)
            if isinstance(base, (RouterV, RouteChainV)):
                # router[method](...) with a method not known statically: reported, never expanded to guesses
                return BoundV(base.router, None, base if isinstance(base, RouteChainV) else None)
            return Unknown('computed member', node)
        if t == 'object':
            return self.object(node, ctx)
        if t == 'array':
            items, complete = [], True
            previous = '['
            for c in node.children:
                if c.type == 'comment':
                    continue
                if c.type in ('[', ']', ','):
                    if c.type == ',' and previous in ('[', ','):
                        complete = False
                    previous = c.type
                    continue
                previous = c.type
                if c.type == 'spread_element':
                    v = self.ev(c.named_children[0], ctx) if c.named_children else Unknown('spread')
                    v = self.deref(v)
                    if isinstance(v, ArrV):
                        items.extend(v.items)
                        complete &= v.complete
                    else:
                        complete = False
                        items.append(v)
                else:
                    items.append(self.ev(c, ctx))
            arr = ArrV(items, node, complete)
            arr.file = f
            return arr
        if t in ('arrow_function', 'function_expression', 'function', 'generator_function'):
            nm = node.child_by_field_name('name')
            receiver = None if t != 'arrow_function' and isinstance(ctx.this, ModuleV) else ctx.this
            return FuncV(node, f, ctx.env, receiver, text(nm, src) if nm is not None else self.assigned_name(node, f))
        if t in ('class', 'class_declaration'):
            nm = node.child_by_field_name('name')
            return ClassV(node, f, ctx.env, text(nm, src) if nm is not None else '')
        if t == 'call_expression':
            return self.call(node, ctx)
        if t == 'new_expression':
            return self.new(node, ctx)
        if t == 'assignment_expression':
            return self.assign(node, ctx)
        if t in ('augmented_assignment_expression', 'update_expression'):
            target = node.child_by_field_name('left' if t == 'augmented_assignment_expression' else 'argument')
            self.mark_unmodelled_write(target, ctx, binding=True)
            return Unknown(t, node)
        if t == 'unary_expression':
            operator = node.child_by_field_name('operator')
            op = text(operator, src)
            if op == 'delete':
                self.mark_unmodelled_write(node.child_by_field_name('argument'), ctx)
            if op == 'void':
                self.ev(node.child_by_field_name('argument'), ctx)
                return Const(None)
            if op == '!':
                truth = self.truthy(self.ev(node.child_by_field_name('argument'), ctx))
                if truth is not None: return Const(not truth)
            if op == '-':
                value = self.deref(self.ev(node.child_by_field_name('argument'), ctx))
                if isinstance(value, Const) and isinstance(value.value, (int, float)) and not isinstance(value.value, bool):
                    return Const(-value.value)
            return Unknown('unary')
        return Unknown(t, node)

    def is_exports_object(self, node, f):
        """`exports` / `module.exports` of the file itself (not shadowed by a local binding)."""
        if node.type == 'identifier':
            return text(node, f.src) == 'exports' and self.ix.lookup(f, node, 'exports') is None
        if node.type == 'member_expression':
            o = node.child_by_field_name('object')
            return o is not None and o.type == 'identifier' and text(o, f.src) == 'module' and \
                text(node.child_by_field_name('property'), f.src) == 'exports' and self.ix.lookup(f, o, 'module') is None
        return False

    def assigned_name(self, node, f):
        p = node.parent
        if p is not None and p.type == 'arguments' and p.parent is not None and p.parent.type == 'call_expression':
            # const createUser = catchAsync(async (req, res) => ...): the wrapped function takes the variable's name
            p, node = p.parent.parent, p.parent
            while p is not None and p.type in ('await_expression', 'parenthesized_expression'): node, p = p, p.parent
            if p is None or p.type not in ('variable_declarator', 'pair', 'public_field_definition', 'field_definition', 'assignment_expression'):
                return ''
        if p is not None and p.type == 'variable_declarator':
            return text(p.child_by_field_name('name'), f.src)
        if p is not None and p.type == 'pair':
            return text(p.child_by_field_name('key'), f.src).strip('\'"')
        if p is not None and p.type in ('public_field_definition', 'field_definition'):
            return text(p.child_by_field_name('name') or p.child_by_field_name('property'), f.src)
        if p is not None and p.type == 'assignment_expression':
            return text(p.child_by_field_name('left'), f.src).rsplit('.', 1)[-1]
        return ''

    def template(self, node, ctx):
        out = []
        for c in node.named_children:
            if c.type == 'string_fragment': out.append(text(c, ctx.file.src))
            elif c.type == 'escape_sequence': out.append(text(c, ctx.file.src))
            elif c.type == 'template_substitution':
                v = self.ev(c.named_children[0] if c.named_children else None, ctx)
                if isinstance(v, Const) and isinstance(v.value, (str, int, float)) and not isinstance(v.value, bool):
                    out.append(str(v.value))
                else:
                    return Unknown('template substitution ' + text(c, ctx.file.src)[:80], node)
        return Const(''.join(out))

    def binary(self, node, ctx):
        op = node.child_by_field_name('operator')
        op = text(op, ctx.file.src) if op is not None else ''
        left = self.ev(node.child_by_field_name('left'), ctx)
        if op in ('||', '??'):
            if self.truthy(left) is True:
                return left
            if isinstance(left, Const) and left.value not in (None, '', False, 0): return left
            if isinstance(left, Const) and op == '??' and left.value is not None: return left
            right = self.ev(node.child_by_field_name('right'), ctx)
            # Mongoose caches compiled models across hot reloads. Both branches
            # must name the same registry, connection and literal model.
            if (isinstance(left, ExtV) and left.module == 'mongoose'
                    and len(left.path) >= 2 and left.path[-2] == 'models'
                    and isinstance(right, CallV) and isinstance(right.callee, ExtV)
                    and right.callee.module == left.module
                    and right.callee.path == left.path[:-2] + ('model',) and right.args):
                model_name = self.ev(right.args[0], right.ctx or ctx)
                if isinstance(model_name, Const) and model_name.value == left.path[-1]:
                    return right
            ltext = text(node.child_by_field_name('left'), ctx.file.src)
            if is_unknown(left) and isinstance(right, Const) and isinstance(right.value, (str, int, float)) and \
                    re.search(r'process\.env|\benv\b|config|Config|options|opts', ltext):
                return EnvDefault(right.value, ltext[:120])
            if isinstance(left, ExtV) and isinstance(right, Const) and left.module == 'global' and left.path[:1] == ('process',):
                return EnvDefault(right.value, ltext[:120])
            if isinstance(left, Const):
                return right
            # code-worker: `global.prisma || new PrismaClient()` — a cache of the same value the right side creates:
            # the right side is the only value the source states (an object, not a literal default)
            if isinstance(right, (InstV, CallV)) and re.match(r'(?:global|globalThis|this)\b', ltext):
                return right
            return Unknown('logical expression', node)
        if op == '&&' and isinstance(left, Const):
            if left.value in (None, '', False, 0): return left
            return self.ev(node.child_by_field_name('right'), ctx)
        if op == '&&' and self.truthy(left) is True:
            return self.ev(node.child_by_field_name('right'), ctx)
        right = self.ev(node.child_by_field_name('right'), ctx)
        if op == 'in' and isinstance(left, Const) and isinstance(left.value, str):
            # code-worker: "params" in e — known when e is an object literal (its keys, spreads included)
            keys = self.object_keys(self.deref(right))
            if keys is not None: return Const(left.value in keys)
        if op in ('===', '!==', '==', '!=') and isinstance(left, Const) and isinstance(right, Const) and \
                all(isinstance(x.value, (str, int, float, bool)) or x.value is None for x in (left, right)):
            return Const((left.value == right.value) == (op in ('===', '==')))
        if op == '+' and isinstance(left, Const) and isinstance(right, Const):
            a, b = left.value, right.value
            if isinstance(a, str) or isinstance(b, str):
                if a is None or b is None or isinstance(a, bool) or isinstance(b, bool): return Unknown('concat', node)
                return Const(str(a) + str(b))
            if isinstance(a, (int, float)) and isinstance(b, (int, float)): return Const(a + b)
        return Unknown('binary ' + op, node)

    def nothing(self, v):
        """undefined / null / an empty object literal: a value that adds nothing to a schema."""
        v = self.deref(v) if isinstance(v, ModuleV) else v
        if isinstance(v, Const) and v.value is None:
            return True
        if isinstance(v, ExtV) and v.module == 'global' and tuple(v.path) == ('undefined',):
            return True
        return isinstance(v, ObjV) and not v.props and not v.spreads

    def truthy(self, v):
        """JavaScript truthiness when it is known: a literal by its value, an object / function / instance is always
        truthy; None when the value is not known."""
        v = self.deref(v) if isinstance(v, ModuleV) else v
        if isinstance(v, Const):
            return v.value not in (None, False, 0, '') and not (isinstance(v.value, float) and v.value != v.value)
        if isinstance(v, (ObjV, ArrV, FuncV, ClassV, InstV, ModuleV)):
            return True
        if isinstance(v, CallV) and v.new:
            return True
        if isinstance(v, (CallV, MemberV)):
            # a schema built by a validation library (z.object(…).optional(), Joi.string(), yup.object()) is an object
            root = v
            for _ in range(40):
                if isinstance(root, MemberV): root = root.base
                elif isinstance(root, CallV): root = self.deref(root.callee) if not isinstance(root.callee, (MemberV, CallV)) else root.callee
                else: break
            root = self.deref(root) if isinstance(root, ModuleV) else root
            if isinstance(root, ExtV) and root.module in SCHEMA_LIBRARIES:
                return True
        return None

    def literal_members(self, v):
        """Values of an array literal or of new Set([...]) built from one, when every member is a literal."""
        if getattr(v, 'membership_mutated', False):
            return None
        if isinstance(v, CallV) and v.new and isinstance(self.deref(v.callee), ExtV) and \
                self.deref(v.callee).module == 'global' and tuple(self.deref(v.callee).path) == ('Set',) and v.args:
            v = self.deref(self.ev(v.args[0], v.ctx or self.top_ctx(v.file)))
        if isinstance(v, ArrV) and v.complete and not getattr(v, 'membership_mutated', False):
            items = [self.deref(item) for item in v.items]
            if all(isinstance(item, Const) for item in items):
                return {item.value for item in items}
        return None

    def zod_v4_kind(self, value, depth=0):
        """The Zod runtime discriminator, independent of the schema's serialized JSON type."""
        if not isinstance(value, CallV) or value.new or depth >= MAX_DEPTH:
            return None
        callee = self.deref(value.callee)
        if isinstance(callee, ExtV):
            if callee.module == 'zod':
                package = self.ix.packages.get(self.ix.package_of(value.file.rel), {})
                versions = [deps['zod'] for group in ('dependencies', 'devDependencies', 'peerDependencies')
                            if isinstance(deps := package.get(group), dict) and 'zod' in deps]
                if not versions or any(not isinstance(v, str) or not re.fullmatch(r'[~^=]?4(?:\.\d+){0,2}', v)
                                       for v in versions):
                    return None
            elif callee.module != 'zod/v4':
                return None
            path = callee.path[1:] if callee.path[:1] in (('z',), ('default',)) else callee.path
            if len(path) == 1:
                return ZOD_V4_FACTORIES.get(path[0])
            if path in {('iso', name) for name in ('datetime', 'date', 'time', 'duration')}:
                return 'string'
            if len(path) == 2 and path[0] == 'coerce' and path[1] in {'string', 'number', 'bigint', 'boolean', 'date'}:
                return path[1]
        if isinstance(callee, MemberV):
            inner = self.zod_v4_kind(self.deref(callee.base), depth + 1)
            if inner is not None:
                if callee.prop in ZOD_V4_WRAPPERS:
                    return ZOD_V4_WRAPPERS[callee.prop]
                if callee.prop in ZOD_V4_SAME_KIND.get(inner, ()) or callee.prop in {
                    'brand', 'check', 'clone', 'describe', 'meta', 'refine', 'superRefine',
                }:
                    return inner
        return None

    def object_keys(self, v, depth=0):
        """Keys of an object literal value, spreads included; None when a spread is not known."""
        if not isinstance(v, ObjV) or depth > 8:
            return None
        keys = set(v.props)
        for s in v.spreads:
            sv = self.deref(self.ev(s, v.ctx or self.top_ctx(v.file))) if s is not None else None
            if isinstance(sv, Const) and sv.value in (None, False, '', 0):
                continue                      # ...(cond ? {...} : {}) / ...(x && {...}) that adds nothing
            more = self.object_keys(sv, depth + 1)
            if more is None: return None
            keys |= more
        return keys

    def object(self, node, ctx):
        f = ctx.file
        obj = ObjV(node, f, ctx)
        for c in node.named_children:
            if c.type == 'pair':
                k = c.child_by_field_name('key')
                if k.type == 'computed_property_name':
                    kv = self.ev(k.named_children[0] if k.named_children else None, ctx)
                    if isinstance(kv, ExtV) and len(kv.path) >= 2 and kv.path[-2] == 'Segments':
                        kv = Const({'SIGNEDCOOKIES': 'signedCookies'}.get(kv.path[-1], kv.path[-1].lower()))   # celebrate Segments
                    if isinstance(kv, Const): obj.props[str(kv.value)] = c.child_by_field_name('value')
                    else: obj.complete = False
                    continue
                name = string_value(k, f.src) if k.type == 'string' else text(k, f.src)
                obj.props[name] = c.child_by_field_name('value')
            elif c.type == 'shorthand_property_identifier':
                obj.props[text(c, f.src)] = c
            elif c.type == 'method_definition':
                obj.props[text(c.child_by_field_name('name'), f.src)] = c
            elif c.type == 'spread_element':
                obj.spreads.append(c.named_children[0] if c.named_children else None)
        return obj

    def obj_get(self, obj, name):
        source = getattr(obj, 'commonjs_exports', None)
        if source is not None and self.commonjs_property_unknown(source, name):
            return Unknown('CommonJS export may have changed')
        if name in obj.cache: return obj.cache[name]
        if name in obj.props:
            conditions = self.schema_condition_count()
            n = obj.props[name]
            if isinstance(n, Val): v = n
            elif n.type == 'method_definition': v = FuncV(n, obj.file, obj.ctx.env if obj.ctx else {}, obj, name)
            else:
                v = self.ev(n, obj.ctx or self.top_ctx(obj.file))
                if isinstance(v, FuncV) and not v.name: v.name = name
            if self.schema_condition_count() == conditions:
                obj.cache[name] = v
            return v
        for s in reversed(obj.spreads):
            sv = self.deref(self.ev(s, obj.ctx or self.top_ctx(obj.file)))
            if isinstance(sv, ObjV):
                keys = self.object_keys(sv)
                if keys is not None and name not in keys:
                    continue          # code-worker: a later spread without the key does not hide an earlier one
            if isinstance(sv, (ObjV, ModuleV, InstV)):
                v = self.member(sv, name)
                if not is_unknown(v): return v
        if obj.complete and not obj.spreads and obj.node is not None and obj.node.type == 'object' and name not in OBJECT_PROTO:
            return Const(None)          # absent key of a fully literal object: undefined
        return Unknown('property ' + name)

    def member(self, base, prop, node=None):
        self.tick()
        if (isinstance(base, ExtV) and base.module == 'global' and tuple(base.path) == ('process', 'env')
                and isinstance(prop, str) and self.env_values):
            f = getattr(self, 'member_file', None)
            values = self.env_values.get(self.ix.package_of(f.rel)) if f is not None else None
            found = (values or {}).get(prop)
            if f is not None:
                self.env_reads.append((f.rel, line_of(node) if node is not None else None, prop, found is not None))
            if found is not None:
                return EnvValue(found[0], prop, found[1])
        if isinstance(base, ModuleV):
            if prop == 'default' and 'default' not in base.file.es_exports:
                # require('./x').default: `exports.default = ...` is that value; otherwise module.exports itself
                if 'default' in base.file.cjs_props and base.file.cjs_whole is None:
                    if self.commonjs_property_unknown(base.file, 'default'): return Unknown('CommonJS export may have changed')
                    return self.ev(base.file.cjs_props['default'], self.top_ctx(base.file))
                mv = self.module_value(base.file)
                if isinstance(mv, ObjV) and 'default' in mv.props: return self.obj_get(mv, 'default')   # module.exports = { default: r }
                return mv
            if (base.file.es_exports and prop not in base.file.es_exports and not base.file.star_exports
                    and not base.file.cjs_props and base.file.cjs_whole is None):
                return Const(None)  # absent named property of a known ES module namespace
            return self.export_value(base.file.rel, prop)
        if isinstance(base, ObjV):
            return self.obj_get(base, prop)
        if isinstance(base, ArrV):
            if prop == 'length' and base.complete: return Const(len(base.items))
            return MemberV(base, prop, node)
        if isinstance(base, Const) and isinstance(base.value, str) and prop == 'length':
            return Const(len(base.value))
        if isinstance(base, ExtV):
            return ExtV(base.module, base.path + (prop,), base.package)
        if isinstance(base, RouterV):
            return BoundV(base.router, prop)
        if isinstance(base, RouteChainV):
            return BoundV(base.router, prop, base)
        if isinstance(base, InstV):
            return self.inst_member(base, prop, node)
        if isinstance(base, ClassV):
            return self.class_static(base, prop, node)
        if (prop == 'type' and isinstance(base, MemberV) and base.prop == 'def'
                and isinstance(base.base, MemberV) and base.base.prop == '_zod'):
            schema = self.deref(base.base.base)
            if isinstance(schema, ZodChoice):
                return ZodProbe('conditional Zod kind', node, schema,
                                tuple(self.zod_v4_kind(value) for _, value in schema.alternatives))
            kind = self.zod_v4_kind(schema)
            if kind is not None:
                return Const(kind)
        return MemberV(base, prop, node)

    # ---------- classes ----------
    def class_body_members(self, cls):
        body = cls.node.child_by_field_name('body')
        return body.named_children if body is not None else []

    def superclass(self, cls):
        n = cls.node
        for c in n.children:
            if c.type == 'class_heritage':
                for x in c.named_children:
                    if x.type == 'extends_clause':
                        val = x.child_by_field_name('value') or (x.named_children[0] if x.named_children else None)
                        if val is not None: return self.ev(val, Ctx(cls.file, cls.env))
                    elif x.type not in ('implements_clause',):
                        return self.ev(x, Ctx(cls.file, cls.env))
        return None

    def member_name(self, m, src):
        n = m.child_by_field_name('name') or m.child_by_field_name('property')
        if n is None: return None
        return string_value(n, src) if n.type == 'string' else text(n, src)

    def is_static(self, m):
        return any(c.type == 'static' for c in m.children)

    def inst_member(self, inst, prop, node):
        if prop in inst.fields: return inst.fields[prop]
        cls = inst.cls
        seen = 0
        while isinstance(cls, ClassV) and seen < 8:
            seen += 1
            src = cls.file.src
            for m in self.class_body_members(cls):
                if m.type in ('public_field_definition', 'field_definition') and not self.is_static(m):
                    if self.member_name(m, src) == prop:
                        val = m.child_by_field_name('value')
                        if val is not None:
                            v = self.ev(val, Ctx(cls.file, cls.env, inst))
                            if isinstance(v, FuncV) and not v.name: v.name = prop
                            if isinstance(v, FuncV): v.cls = cls
                            inst.fields[prop] = v
                            return v
                        typed = self.typed_instance(m.child_by_field_name('type'), cls.file, m)
                        if typed is not None:
                            inst.fields[prop] = typed
                            return typed
                elif m.type == 'method_definition' and not self.is_static(m) and self.member_name(m, src) == prop:
                    fv = FuncV(m, cls.file, cls.env, inst, prop, cls)
                    if any(c.type == 'get' for c in m.children):
                        return self.call_func(fv, [], m, Ctx(cls.file, cls.env, inst, 1))
                    return fv
            # constructor parameter properties and this.x = ... assignments
            ctor = self.constructor(cls)
            if ctor is not None:
                for i, pattern, tnode, default, decs in param_patterns(ctor):
                    p = pattern.parent if pattern is not None else None
                    if p is not None and any(c.type in ('accessibility_modifier', 'readonly') for c in p.children) and \
                            text(pattern, src) == prop:
                        typed = self.typed_instance(tnode, cls.file, p)
                        v = typed if typed is not None else Unknown('injected ' + prop)
                        inst.fields[prop] = v
                        return v
                if not inst.typed:
                    pass
                assigned = self.ctor_assignment(cls, ctor, prop)
                if assigned is not None and inst.typed:
                    v = self.ev(assigned, Ctx(cls.file, cls.env, inst))
                    inst.fields[prop] = v
                    return v
            sup = self.superclass(cls)
            if isinstance(sup, ClassV):
                cls = sup
                continue
            if isinstance(sup, (ExtV, CallV)):
                return MemberV(inst, prop, node)
            break
        return MemberV(inst, prop, node)

    def ctor_assignment(self, cls, ctor, prop):
        key = (cls.file.rel, ctor.id, prop)
        if key in self.class_assign_cache: return self.class_assign_cache[key]
        found = None
        body = ctor.child_by_field_name('body')
        stack = [body] if body is not None else []
        while stack and found is None:
            n = stack.pop()
            if n.type == 'assignment_expression':
                left = n.child_by_field_name('left')
                if left is not None and left.type == 'member_expression' and text(left, cls.file.src).replace(' ', '') == 'this.' + prop:
                    found = n.child_by_field_name('right')
                    break
            if n.type in FUNCTION_TYPES and n != ctor: continue
            stack.extend(n.named_children)
        self.class_assign_cache[key] = found
        return found

    def constructor(self, cls):
        for m in self.class_body_members(cls):
            if m.type == 'method_definition' and self.member_name(m, cls.file.src) == 'constructor': return m
        return None

    def class_static(self, cls, prop, node):
        src = cls.file.src
        for m in self.class_body_members(cls):
            if not self.is_static(m): continue
            if self.member_name(m, src) != prop: continue
            if m.type == 'method_definition':
                fv = FuncV(m, cls.file, cls.env, cls, prop, cls)
                if any(c.type == 'get' for c in m.children):
                    return self.call_func(fv, [], m, Ctx(cls.file, cls.env, cls, 1))
                return fv
            val = m.child_by_field_name('value')
            if val is not None: return self.ev(val, Ctx(cls.file, cls.env, cls))
        if prop == 'name' and cls.name: return Const(cls.name)     # a class's own name (no static `name` declared)
        sup = self.superclass(cls)
        if isinstance(sup, ClassV): return self.class_static(sup, prop, node)
        return MemberV(cls, prop, node)

    def typed_instance(self, tnode, f, at):
        """Instance of a source class named by a type annotation (constructor injection, typed fields)."""
        if tnode is None: return None
        if tnode.type == 'type_annotation':
            tnode = tnode.named_children[0] if tnode.named_children else None
        if tnode is None: return None
        if tnode.type == 'type_query':
            # `typeof User` (@InjectModel(User) private userModel: typeof User): the class itself, not an instance
            target = tnode.named_children[0] if tnode.named_children else None
            if target is None or target.type != 'identifier': return None
            b = self.ix.lookup(f, at, text(target, f.src))
            v = self.binding_value(b, text(target, f.src), Ctx(f, {})) if b is not None else None
            return v if isinstance(v, (ClassV, ExtV)) else None
        if tnode.type == 'generic_type':
            name_node = tnode.child_by_field_name('name')
        elif tnode.type in ('type_identifier', 'nested_type_identifier'):
            name_node = tnode
        else:
            return None
        name = text(name_node, f.src)
        if name_node.type == 'nested_type_identifier': return None
        b = self.ix.lookup(f, at, name)
        if b is None: return None
        v = self.binding_value(b, name, Ctx(f, {}))
        if isinstance(v, ClassV):
            return InstV(v, at, typed=True, fields={'__type_node__': tnode, '__type_file__': f} if tnode.type == 'generic_type' else {})
        if isinstance(v, ExtV):
            inst = InstV(v, at, typed=True)
            inst.fields['__type_node__'] = tnode
            inst.fields['__type_file__'] = f
            return inst
        return None

    # ---------- calls ----------
    def args_of(self, node):
        a = node.child_by_field_name('arguments')
        if a is None: return []
        if a.type == 'template_string': return [a]
        return [c for c in a.named_children if c.type != 'comment']

    def call(self, node, ctx):
        f = ctx.file
        fn = node.child_by_field_name('function')
        args = self.args_of(node)
        if fn is None: return Unknown('call')
        if fn.type == 'identifier' and text(fn, f.src) == 'require' and self.is_require(f, fn):
            return self.require(args, node, ctx)
        if fn.type == 'import':
            return self.require(args, node, ctx)
        if fn.type == 'super':
            return self.super_call(args, node, ctx)
        callee = self.call_target(fn, ctx)
        if isinstance(callee, ModuleV): callee = self.deref(callee)
        if isinstance(callee, BoundV):
            return self.router_call(callee, node, args, ctx)
        # code-worker: @nestjs/config ConfigService.get('ns.key') read through registerAs / the deployment environment
        if self.config_lookup is not None and isinstance(callee, MemberV) and callee.prop in ('get', 'getOrThrow') \
                and args and args[0].type == 'string' and self.config_lookup.is_config_service(callee.base, ctx):
            key = string_value(args[0], f.src)
            found = self.config_lookup.get(key, args[1] if len(args) > 1 else None, ctx, self.ix.package_of(f.rel)) \
                if key else None
            if found is not None:
                return found
        if (isinstance(callee, MemberV) and callee.prop == 'reduce'
                or isinstance(callee, ExtV) and callee.path[-1:] == ('reduce',)):
            receiver = fn.child_by_field_name('object')
            return self.array_reduce(callee.base if isinstance(callee, MemberV) else None, receiver, args, node, ctx)
        if isinstance(callee, ExtV):
            return self.ext_call(callee, node, args, ctx)
        if isinstance(callee, FuncV):
            vals = self.arg_values(args, ctx)
            return self.call_func(callee, vals, node, ctx)
        if isinstance(callee, MemberV):
            base = callee.base
            if isinstance(base, NestAppV):
                if callee.prop == 'then' and args:
                    callback = self.ev(args[0], ctx)
                    if isinstance(callback, FuncV):
                        return self.call_func(callback, [base], node, ctx)
                if self.collect_startup and callee.prop in {'setGlobalPrefix', 'enableVersioning', 'useGlobalGuards',
                                                          'useGlobalPipes', 'useGlobalInterceptors'}:
                    base.configuration.append((callee.prop, node, ctx, self.arg_values(args, ctx)))
                    return base
                if callee.prop in {'listen', 'init'}:
                    if self.collect_startup:
                        self.started_nest_apps.add(base)
                    return base
                return self.external_call(node, ctx, callee, args)
            if isinstance(base, HttpServerV) and callee.prop == 'listen':
                if self.collect_startup:
                    self.listening_apps.add(base.app.router.key)
                return base
            if ((isinstance(base, CallV) and base.new and isinstance(base.callee, ExtV)
                 and base.callee.module == 'global'
                 and ((base.callee.path == ('Set',) and callee.prop in {'add', 'delete', 'clear'})
                      or (base.callee.path == ('Map',) and callee.prop in {'set', 'delete', 'clear'})))
                    or (isinstance(base, ArrV) and callee.prop in {'pop', 'push', 'shift', 'splice', 'unshift', 'fill',
                                                                'copyWithin', 'reverse', 'sort'})):
                base.membership_mutated = True
                if isinstance(base, ArrV):
                    base.complete = False
            # code-worker: new Set([...literals]).has(x) / [...literals].includes(x) with a known x
            if callee.prop in ('has', 'includes') and args:
                members = self.literal_members(self.deref(base))
                probe = self.deref(self.ev(args[0], ctx))
                if members is not None and isinstance(probe, Const):
                    return Const(probe.value in members)
                if members is not None and isinstance(probe, ZodProbe):
                    results = tuple(kind in members if isinstance(kind, str) else None for kind in probe.results)
                    if all(result is True for result in results):
                        return Const(True)  # this branch always skips schema registration
                    return ZodProbe('conditional Zod membership', node, probe.choice, results)
            # code-worker: new Map([[key, value], …]).get(key) with a known key
            if callee.prop == 'get' and args:
                pairs = self.map_entries(self.deref(base))
                probe = self.deref(self.ev(args[0], ctx))
                if pairs is not None and isinstance(probe, Const):
                    hit = next((value for key, value in pairs if key.value == probe.value
                                and isinstance(key.value, bool) == isinstance(probe.value, bool)), None)
                    return hit if hit is not None else Const(None)
            if isinstance(base, Const) and isinstance(base.value, str):
                v = self.string_method(base.value, callee.prop, self.arg_values(args, ctx))
                if v is not None: return v
            if isinstance(base, ArrV) and callee.prop in ('forEach', 'map', 'flatMap', 'filter', 'some', 'every'):
                return self.array_iter(base, callee.prop, args, ctx)
            if isinstance(base, ArrV) and callee.prop == 'includes' and args and base.complete:
                probe = self.deref(self.ev(args[0], ctx))
                items = [self.deref(item) for item in base.items]
                if isinstance(probe, Const) and all(isinstance(item, Const) for item in items):
                    return Const(any(item.value == probe.value for item in items))
            if isinstance(base, ArrV) and callee.prop == 'concat':
                items = list(base.items)
                complete = base.complete
                for a in args:
                    v = self.deref(self.ev(a, ctx))
                    if isinstance(v, ArrV):
                        items.extend(v.items)
                        complete &= v.complete
                    else:
                        items.append(v)
                return ArrV(items, node, complete)
            if isinstance(base, FuncV) and callee.prop in ('call', 'apply', 'bind'):
                vals = self.arg_values(args, ctx)
                if callee.prop == 'bind': return replace(base, is_bound=True)
                rest = vals[1:] if callee.prop == 'call' else (vals[1].items if len(vals) > 1 and isinstance(vals[1], ArrV) else [])
                return self.call_func(FuncV(base.node, base.file, base.env, vals[0] if vals else None, base.name, base.cls), rest, node, ctx)
        self.side_effect_args(args, ctx, callee)
        return self.external_call(node, ctx, callee, args)

    def escape_commonjs_arguments(self, args, ctx):
        """An unmodelled call can mutate a source module's exported receiver."""
        for arg in args:
            value = self.ev(arg, ctx)
            if isinstance(value, ModuleV) and (value.file.cjs_props or value.file.cjs_whole is not None):
                self.invalidate_commonjs(value.file)

    def external_call(self, node, ctx, callee, args, *, new=False):
        self.escape_commonjs_arguments(args, ctx)
        value = CallV(node, ctx.file, ctx, callee, args, new=new)
        if isinstance(callee, ExtV) and callee.module in self.connection_modules:
            key = (ctx.file.rel, node.id)
            calls = self.connection_calls.setdefault(key, [])
            if len(calls) <= 32:
                calls.append(value)
        return value

    def is_require(self, f, fn):
        """`require` is the CommonJS global, or an ESM local made by `createRequire(import.meta.url)` (node:module)."""
        b = self.ix.lookup(f, fn, 'require')
        if b is None: return True
        if b.kind != 'var' or b.path: return False
        val = b.node.child_by_field_name('value')
        callee = val.child_by_field_name('function') if val is not None and val.type == 'call_expression' else None
        if callee is None or text(callee, b.file.src).rsplit('.', 1)[-1] != 'createRequire': return False
        cb = self.ix.lookup(b.file, callee, text(callee, b.file.src).split('.', 1)[0])
        return cb is None or cb.kind != 'import' or cb.spec in ('module', 'node:module') or \
            self._module_spec_of(b.file, callee if callee.type == 'identifier' else callee.child_by_field_name('object')) in ('module', 'node:module')

    def string_method(self, s, prop, vals):
        """String methods file-name code uses (auto-loaders): constant receiver and arguments -> Const, else None."""
        if not all(isinstance(v, Const) for v in vals): return None
        a = [v.value for v in vals]
        strs = all(isinstance(x, str) for x in a)
        if prop == 'split' and len(a) == 1 and strs:
            return ArrV([Const(part) for part in (s.split(a[0]) if a[0] else list(s))], None)
        if prop in ('endsWith', 'startsWith', 'includes') and len(a) == 1 and strs:
            return Const(getattr(s, {'endsWith': 'endswith', 'startsWith': 'startswith'}.get(prop, '__contains__'))(a[0]))
        if prop == 'replace' and len(a) == 2 and strs: return Const(s.replace(a[0], a[1], 1))
        if prop in ('indexOf', 'lastIndexOf') and len(a) == 1 and strs:
            return Const(s.find(a[0]) if prop == 'indexOf' else s.rfind(a[0]))
        if prop in ('toLowerCase', 'toUpperCase', 'trim') and not a:
            return Const({'toLowerCase': s.lower, 'toUpperCase': s.upper, 'trim': s.strip}[prop]())
        if prop in ('slice', 'substring') and 1 <= len(a) <= 2 and all(isinstance(x, int) and not isinstance(x, bool) for x in a):
            if prop == 'substring' and any(x < 0 for x in a): return None
            return Const(s[a[0]:a[1]] if len(a) == 2 else s[a[0]:])
        return None

    def path_call(self, fname, vals):
        """node:path helpers over constant strings (join / resolve / basename / extname / dirname) -> Const, else None.
        resolve() is only static when it starts from a known absolute path (__dirname)."""
        if not vals or not all(isinstance(v, Const) and isinstance(v.value, str) for v in vals): return None
        a = [v.value for v in vals]
        if fname == 'join': return Const(posixpath.normpath(posixpath.join(*a)) if any(a) else '.')
        if fname == 'resolve':
            start = max((i for i, x in enumerate(a) if x.startswith('/')), default=None)
            if start is None:
                if self.entry_directory is None: return None
                return Const(posixpath.normpath(posixpath.join(ROOT_MARK, self.entry_directory, *a)))
            return Const(posixpath.normpath(posixpath.join(*a[start:])))
        if fname == 'basename' and len(a) <= 2:
            b = posixpath.basename(a[0].rstrip('/'))
            return Const(b[:-len(a[1])] if len(a) == 2 and a[1] and b.endswith(a[1]) and b != a[1] else b)
        if fname == 'extname' and len(a) == 1: return Const(posixpath.splitext(a[0])[1])
        if fname == 'dirname' and len(a) == 1: return Const(posixpath.dirname(a[0]))
        return None

    def read_dir(self, value, node, ctx):
        """fs.readdirSync(__dirname | path.join(__dirname, 'routes')) over a folder of plain JavaScript sources -> the file names
        (an auto-loader then requires each one). Folders holding TypeScript (compiled before running, so the runtime folder
        differs from the source one) or not inside the scanned tree are not listed statically."""
        if not (isinstance(value, str) and (value == ROOT_MARK or value.startswith(ROOT_MARK + '/'))): return None
        rel = value[len(ROOT_MARK):].strip('/')
        d = self.ix.root / rel if rel else self.ix.root
        try:
            if not d.is_dir() or d.is_symlink(): return None
            names = sorted(p.name for p in d.iterdir())
        except OSError:
            return None
        for n in names:
            sub = (rel + '/' + n) if rel else n
            if (d / n).is_dir():
                if any(r.startswith(sub + '/') and not JS_SOURCE.search(r) for r in self.ix.files): return None
            elif re.search(r'\.[cm]?tsx?$', n):
                return None
        if len(names) > 200: return None
        arr = ArrV([Const(n) for n in names], node)
        arr.listing = (ctx.file.rel, rel or '.')
        self.listings.append({'file': ctx.file.rel, 'line': line_of(node), 'dir': rel or '.', 'entries': len(names)})
        return arr

    def arg_values(self, args, ctx):
        vals = []
        for a in args:
            if a.type == 'spread_element':
                v = self.deref(self.ev(a.named_children[0] if a.named_children else None, ctx))
                if isinstance(v, ArrV):
                    if v.complete:
                        vals.extend(v.items)
                    else:
                        vals.append(Unknown('incomplete spread arguments', a))
                else:
                    vals.append(v)
            else:
                vals.append(self.ev(a, ctx))
        return vals

    def side_effect_args(self, args, ctx, callee):
        """Arguments of calls the evaluator does not model: run callbacks once (with unknown parameters) and evaluate
        nested calls so registrations inside them (`.then(() => app.use(...))`, `start(createApp())`) are seen."""
        for a in args:
            if a.type in ('arrow_function', 'function_expression', 'function'):
                if self.from_entry and not (isinstance(callee, MemberV) and callee.prop in ('then', 'catch', 'finally')):
                    continue
                key = (ctx.file.rel, a.id)
                if key in self.callbacks_run or ctx.depth > MAX_DEPTH: continue
                self.callbacks_run.add(key)
                fv = FuncV(a, ctx.file, ctx.env, ctx.this, '')
                self.interpreted.add(key)
                env = activate(ctx.env, ctx.file, a)
                self._run_function(fv, env, Ctx(ctx.file, env, ctx.this, ctx.depth + 1, ctx.conditions))
            elif a.type in ('call_expression', 'new_expression', 'await_expression', 'object', 'array', 'identifier'):
                if a.type == 'identifier': continue
                self.ev(a, ctx)

    def array_iter(self, arr, op, args, ctx):
        cb = self.ev(args[0], ctx) if args else None
        if not isinstance(cb, FuncV): return MemberV(arr, op)
        results = []
        for i, item in enumerate(arr.items[:MAX_ARRAY_ITERATIONS]):
            results.append(self.call_func(cb, [item, Const(i)], args[0], ctx, memo=False))
        complete = arr.complete and len(results) == len(arr.items)
        if op in ('map', 'flatMap'):
            out = ArrV(results, args[0], complete)
            if getattr(arr, 'listing', None) and all(isinstance(r, Const) for r in results): out.listing = arr.listing
            return out
        if op in ('some', 'every'):
            # code-worker: a list of literals tested with a callback that gives literals (redaction key lists)
            if complete and all(isinstance(r, Const) for r in results):
                hits = [r.value not in (None, False, 0, '') for r in results]
                return Const(any(hits) if op == 'some' else all(hits))
            return Unknown(op + ' over values not known statically')
        if op == 'filter':
            if all(isinstance(r, Const) for r in results):
                out = ArrV([x for x, r in zip(arr.items, results) if r.value not in (None, False, 0, '')], args[0], complete)
                if getattr(arr, 'listing', None): out.listing = arr.listing
                return out
            if getattr(arr, 'listing', None): return Unknown('directory listing filtered by a predicate not known statically')
            if not complete:
                return ArrV(arr.items, args[0], False)
        return arr

    def array_reduce(self, arr, receiver, args, node, ctx):
        from .passport_strategies import reassigned_binding

        callback_node = self.unwrap_parentheses(args[0]) if args else None
        definitions = self.reduce_definitions(callback_node, ctx.file, callback=True)
        if (not isinstance(arr, ArrV) or not arr.complete or len(arr.items) > MAX_ARRAY_ITERATIONS
                or reassigned_binding(self, receiver, ctx)
                or any(not isinstance(self.deref(item), (Const, ObjV, ArrV, FuncV, RouterV)) for item in arr.items)):
            return UnresolvedArrayReduce('Array.reduce receiver is not a complete static array of at most 200 items', node)
        array_file = getattr(arr, 'file', None)
        if (array_file is None or (array_file.rel, arr.node.id) not in self.reduce_definitions(receiver, ctx.file)
                or not self.simple_reduce_value(arr.node)):
            return UnresolvedArrayReduce('Array.reduce receiver does not resolve to a static array literal', node)
        if len(args) != 2 or any(arg.type == 'spread_element' for arg in args):
            return UnresolvedArrayReduce('Array.reduce requires an explicit initial Router', node)
        if (not definitions or callback_node.type not in
                FUNCTION_TYPES | {'identifier', 'member_expression', 'subscript_expression'}):
            return UnresolvedArrayReduce('Array.reduce callback is not a supported synchronous source function', node)
        callback = self.deref(self.ev(callback_node, ctx))
        if not isinstance(callback, FuncV):
            return UnresolvedArrayReduce('Array.reduce callback is not a supported synchronous source function', node)
        callback_key = (callback.file.rel, callback.node.id)
        self.interpreted.add(callback_key)
        if callback_key not in definitions or reassigned_binding(self, callback_node, ctx) or not self.simple_reducer(callback):
            return UnresolvedArrayReduce('Array.reduce callback is not a supported synchronous source function', node)
        factory_node = self.reduce_initial_factory(args[1], ctx)
        if (factory_node is None or reassigned_binding(self, args[1], ctx)
                or reassigned_binding(self, factory_node, ctx)):
            return UnresolvedArrayReduce('Array.reduce initial value is not a known Router', node)
        factory = self.deref(self.ev(factory_node, ctx))
        if (not isinstance(factory, ExtV) or factory.module not in EXPRESS_MODULES
                or factory.path not in ((), ('Router',), ('default',), ('default', 'Router'))):
            return UnresolvedArrayReduce('Array.reduce initial value is not a known Router', node)
        accumulator = self.deref(self.ev(args[1], ctx))
        if not isinstance(accumulator, RouterV):
            return UnresolvedArrayReduce('Array.reduce initial value is not a known Router', node)
        for index, item in enumerate(arr.items):
            if not arr.complete:
                return UnresolvedArrayReduce('Array.reduce source array was modified', node)
            result = self.call_func(callback, [accumulator, item, Const(index), arr], node, ctx, memo=False)
            accumulator = self.deref(result)
            if not isinstance(accumulator, RouterV):
                return UnresolvedArrayReduce('Array.reduce callback does not return a known Router', node)
        return accumulator

    def reduce_initial_factory(self, node, ctx):
        """Find the direct Express constructor behind a possible chain of local Router aliases."""
        for _ in range(16):
            node = self.unwrap_parentheses(node)
            if node is None: break
            if node.type == 'call_expression': return node.child_by_field_name('function')
            if node.type == 'new_expression': return node.child_by_field_name('constructor')
            if node.type != 'identifier': break
            binding = self.ix.lookup(ctx.file, node, text(node, ctx.file.src))
            if binding is None or binding.kind != 'var' or binding.path: break
            node = binding.node.child_by_field_name('value')
        return None

    @staticmethod
    def unwrap_parentheses(node):
        while node is not None and node.type == 'parenthesized_expression':
            node = next((child for child in node.named_children if child.type != 'comment'), None)
        return node

    def reduce_definitions(self, node, f, *, callback=False):
        """Find literal source definitions without interpreting a factory or choosing a branch."""
        pending, seen, definitions = [(f, node, (), True)], set(), set()

        def push_binding(binding, path, direct):
            if binding is None: return
            if binding.kind == 'import':
                mode = 'require' if binding.imported == 'cjs' else 'import'
                prefix = () if binding.imported in ('*', 'cjs') else (binding.imported,)
                push_module(binding.file, binding.spec, mode, prefix + path, direct)
            elif binding.kind == 'decl':
                pending.append((binding.file, binding.node, path, direct))
            elif binding.kind == 'var':
                pending.append((binding.file, binding.node.child_by_field_name('value'), binding.path + path, direct))

        def push_module(source, spec, mode, path, direct):
            rel = self.ix.resolve_module(source.rel, spec, mode) if spec else None
            if rel is None: return
            module = self.ix.files[rel]
            if path:
                name, rest = path[0], path[1:]
                export = module.es_exports.get(name)
                if export and export[0] == 'local':
                    local = self.ix.scope_names(module, module.root).get(export[1])
                    if local is not None and local.kind in ('var', 'decl'):
                        push_binding(local, rest, direct)
                elif export and export[0] == 'node':
                    pending.append((module, export[1], rest, direct))
                elif name in module.cjs_props:
                    pending.append((module, module.cjs_props[name], rest, direct))
                elif module.cjs_whole is not None:
                    pending.append((module, module.cjs_whole, rest if name == 'default' else path, direct))
            elif module.cjs_whole is not None:
                pending.append((module, module.cjs_whole, (), direct))

        while pending:
            source, candidate, path, direct = pending.pop()
            if candidate is None or len(path) > 8 or (not direct and not callback): continue
            key = source.rel, candidate.id, path, direct
            if key in seen: continue
            seen.add(key)
            self.tick()
            src = source.src
            if callback and candidate.type in FUNCTION_TYPES and not path:
                key = (source.rel, candidate.id)
                self.interpreted.add(key)
                if direct: definitions.add(key)
            elif not callback and candidate.type == 'array' and not path:
                definitions.add((source.rel, candidate.id))
            elif candidate.type in ('identifier', 'shorthand_property_identifier'):
                push_binding(self.ix.lookup(source, candidate, text(candidate, src)), path, direct)
            elif candidate.type in ('member_expression', 'subscript_expression'):
                prop = candidate.child_by_field_name('property')
                index = candidate.child_by_field_name('index')
                name = text(prop, src) if prop is not None else string_value(index, src)
                receiver = candidate.child_by_field_name('object')
                pending.append((source, receiver, (name,) + path, direct and name is not None))
            elif candidate.type == 'object':
                for member in candidate.named_children:
                    name = member.child_by_field_name('key') or member.child_by_field_name('name') or member
                    value = member.child_by_field_name('value') if member.type == 'pair' else member
                    if not path or path[0] is None or (string_value(name, src) or text(name, src)) == path[0]:
                        pending.append((source, value, path[1:], direct and bool(path)))
            elif candidate.type == 'call_expression':
                args = self.args_of(candidate)
                fn = candidate.child_by_field_name('function')
                if (fn is not None and fn.type == 'identifier' and text(fn, src) == 'require'
                        and len(args) == 1 and self.is_require(source, fn)):
                    push_module(source, string_value(args[0], src), 'require', path, direct)
                else:
                    pending.extend((source, arg, (), False) for arg in args)
                    if fn is not None and fn.type == 'member_expression' and text(fn.child_by_field_name('property'), src) == 'bind':
                        pending.append((source, fn.child_by_field_name('object'), path, False))
            elif candidate.type in ('parenthesized_expression', 'as_expression', 'non_null_expression'):
                pending.extend((source, child, path, direct) for child in candidate.named_children)
            elif candidate.type in ('binary_expression', 'ternary_expression', 'spread_element', 'array'):
                pending.extend((source, child, path, False) for child in candidate.named_children)
        return definitions

    def simple_reducer(self, callback):
        # The registration interpreter visits both arms of unsupported control flow. Only linear reducers
        # with an explicit result on the supplied Router are safe to replay with concrete arguments.
        if callback.is_bound or any(child.type in ('async', '*') for child in callback.node.children):
            return False
        params = param_patterns(callback.node)
        if not params or params[0][1] is None or params[0][1].type != 'identifier':
            return False
        src = callback.file.src
        for _, pattern, _, default, _ in params:
            if (pattern is None or default is not None or pattern.type == 'rest_pattern'
                    or any(d is not None or '...' in path for _, path, d, _ in pattern_names(pattern, src))):
                return False
        name = text(params[0][1], src)
        body = callback.node.child_by_field_name('body')
        if body is None: return False
        if body.type == 'statement_block':
            statements = [child for child in body.named_children if child.type != 'comment']
            if not statements or statements[-1].type != 'return_statement': return False
            for statement in statements[:-1]:
                if statement.type in ('lexical_declaration', 'variable_declaration'):
                    if not self.simple_reduce_value(statement): return False
                elif statement.type == 'expression_statement':
                    if not self.reducer_method(statement.named_children[0], name, src): return False
                else:
                    return False
            body = next((child for child in statements[-1].named_children if child.type != 'comment'), None)
        body = self.unwrap_parentheses(body)
        return body is not None and (body.type == 'identifier' and text(body, src) == name
                                     or self.reducer_method(body, name, src))

    def reducer_method(self, node, accumulator, src):
        node = self.unwrap_parentheses(node)
        if node is None or node.type != 'call_expression': return False
        function = node.child_by_field_name('function')
        if function is None or function.type not in ('member_expression', 'subscript_expression'): return False
        receiver = function.child_by_field_name('object')
        prop = function.child_by_field_name('property')
        return (receiver is not None and receiver.type == 'identifier' and text(receiver, src) == accumulator
                and (prop is None or text(prop, src) in ROUTER_METHODS)
                and self.simple_reduce_value(function) and all(self.simple_reduce_value(arg) for arg in self.args_of(node)))

    @staticmethod
    def simple_reduce_value(node):
        pending = [node]
        while pending:
            child = pending.pop()
            if child.type in ('call_expression', 'new_expression', 'assignment_expression', 'augmented_assignment_expression',
                              'update_expression', 'await_expression', 'yield_expression', 'sequence_expression', 'class'):
                return False
            if child.type == 'unary_expression' and any(token.type == 'delete' for token in child.children):
                return False
            if child.type not in FUNCTION_TYPES:
                pending.extend(child.named_children)
        return True

    def require(self, args, node, ctx):
        if not args: return Unknown('require without argument')
        v = self.ev(args[0], ctx)
        if not isinstance(v, Const) or not isinstance(v.value, str):
            self.dynamic_requires.append({'file': ctx.file.rel, 'line': line_of(node), 'expression': text(args[0], ctx.file.src)[:120]})
            return Unknown('dynamic require', node)
        spec = v.value
        if spec == ROOT_MARK or spec.startswith(ROOT_MARK + '/'):
            spec = '/' + spec[len(ROOT_MARK):].strip('/')        # require(path.join(__dirname, file)): scanned-root relative
        mode = 'import' if node.child_by_field_name('function').type == 'import' else 'require'
        target = self.ix.resolve_module(ctx.file.rel, spec, mode)
        if target is None:
            pinned = self.pinned_value(ctx.file, spec, mode, 'cjs' if mode == 'require' else '*')
            if pinned is not None:
                return pinned
            data = self.ix.json_module(ctx.file.rel, spec)
            if data is not None: return self.json_value(data[1], ctx.file)
            if spec != v.value: return Unknown('module path outside the scanned source', node)
            return self.imported_external(ctx.file, v.value)
        if self.collect_startup:
            parent = node.parent
            while parent is not None and parent.type in {'member_expression', 'variable_declarator',
                    'lexical_declaration', 'variable_declaration', 'expression_statement'}:
                parent = parent.parent
            if not ctx.conditions and parent is not None and parent.type == 'program' and mode == 'require':
                self.module_loads.setdefault(ctx.file.rel, set()).add(target)
            self.run_module(target)
        return ModuleV(self.ix.files[target])

    def json_value(self, data, f, depth=0):
        if isinstance(data, dict) and depth < 12:
            obj = ObjV(None, f, None)
            obj.props = {str(k): self.json_value(v, f, depth + 1) for k, v in data.items()}
            return obj
        if isinstance(data, list) and depth < 12:
            return ArrV([self.json_value(v, f, depth + 1) for v in data[:500]], None)
        if isinstance(data, (str, int, float, bool)) or data is None:
            return Const(data)
        return Unknown('json value')

    def call_func(self, fv, vals, node, ctx, memo=True):
        if fv.node.type not in FUNCTION_TYPES: return Unknown('not a function')
        if ctx.depth > MAX_DEPTH: return Unknown('call depth limit')
        caller = self.ix.package_of(ctx.file.rel) if ctx.file is not None else None
        key = (fv.file.rel, fv.node.id, this_key(fv.this), env_sig(fv.env), tuple(self.sig(v) for v in vals),
               caller if caller != self.ix.package_of(fv.file.rel) else None,
               (ctx.file.rel, node.id) if self.collect_startup and node is not None else None, self.commonjs_revision)
        if memo and key in self.call_memo: return self.call_memo[key]
        if key in self.active: return Unknown('recursive call')
        self.active.add(key)
        self.call_sites.append(ctx.file.rel if ctx.file is not None else None)
        f = fv.file
        env = activate(fv.env, f, fv.node)
        params = param_patterns(fv.node)
        for i, pattern, _, default, _ in params:
            if pattern is not None and pattern.type == 'rest_pattern':
                v = ArrV(vals[i:], None)
            else:
                v = vals[i] if i < len(vals) else Const(None)
            for name, path, d, _ in pattern_names(pattern, f.src):
                dv = d if path else (d if d is not None else default)
                if path and path[-1] == '...' and isinstance(v, ArrV):
                    env[(f.rel, fv.node.id, name)] = v
                    continue
                env[(f.rel, fv.node.id, name)] = self.destructure(v, path, dv, Ctx(f, env, fv.this, ctx.depth + 1))
        self.interpreted.add((f.rel, fv.node.id))
        from .passport_strategies import reassigned_binding
        stable = not reassigned_binding(self, node.child_by_field_name('function') if node is not None else None, ctx)
        self.startup_calls.append((node, ctx.file, fv.node, f, tuple(ctx.conditions), stable))
        try:
            result = self._run_function(fv, env, Ctx(f, env, fv.this, ctx.depth + 1, ctx.conditions))
        finally:
            self.active.discard(key)
            self.call_sites.pop()
            self.startup_calls.pop()
        if memo: self.call_memo[key] = result
        return result

    def _run_function(self, fv, env, ctx):
        body = fv.node.child_by_field_name('body')
        if body is None: return Unknown('function without body')
        if body.type == 'statement_block':
            rets = self.run_block(body, ctx)
            known = [r for r in rets if not is_unknown(r)]
            return known[0] if known else (rets[0] if rets else Const(None))
        return self.ev(body, ctx)

    def super_call(self, args, node, ctx):
        inst = ctx.this
        cls = self.enclosing_class(node, ctx.file)
        if isinstance(inst, InstV) and cls is not None:
            sup = self.superclass(cls)
            if isinstance(sup, ClassV):
                vals = self.arg_values(args, ctx)
                self.construct(sup, inst, vals, node, ctx)
        return Unknown('super')

    def enclosing_class(self, node, f):
        cur = node.parent
        while cur is not None:
            if cur.type in CLASS_TYPES:
                nm = cur.child_by_field_name('name')
                return ClassV(cur, f, {}, text(nm, f.src) if nm is not None else '')
            cur = cur.parent
        return None

    def map_entries(self, v):
        """Entries of an unmodified Map with literal keys, in JavaScript insertion order."""
        if not (isinstance(v, CallV) and v.new) or getattr(v, 'membership_mutated', False):
            return None
        callee = self.deref(v.callee) if v.callee is not None else None
        if not (isinstance(callee, ExtV) and callee.module == 'global' and tuple(callee.path) == ('Map',)) or not v.args:
            return None
        entries = self.deref(self.ev(v.args[0], v.ctx or Ctx(v.file, {})))
        if not isinstance(entries, ArrV) or not entries.complete:
            return None
        pairs = {}
        for entry in entries.items:
            entry = self.deref(entry)
            if not isinstance(entry, ArrV) or len(entry.items) != 2:
                return None
            key = self.deref(entry.items[0])
            if not isinstance(key, Const) or not isinstance(key.value, (str, bool, int, float)):
                return None
            # Map#set replaces a duplicate's value without moving the original key.
            kind = 'number' if type(key.value) in (int, float) else type(key.value)
            pairs[(kind, key.value)] = (key, self.deref(entry.items[1]))
        return list(pairs.values())

    def new(self, node, ctx):
        ctor = node.child_by_field_name('constructor')
        args = self.args_of(node)
        if len(args) == 2 and text(ctor, ctx.file.src) == 'URL' and text(args[1], ctx.file.src) == 'import.meta.url':
            spec = string_value(args[0], ctx.file.src)
            if spec and spec.startswith(('./', '../')) and self.ix.lookup(ctx.file, ctor, 'URL') is None:
                return Const(posixpath.normpath(posixpath.join(ROOT_MARK, posixpath.dirname(ctx.file.rel), spec)))
        cv = self.ev(ctor, ctx)
        cv = self.deref(cv)
        if isinstance(cv, ClassV):
            inst = InstV(cv, node)
            self.construct(cv, inst, self.arg_values(args, ctx), node, ctx)
            return inst
        if isinstance(cv, FuncV):
            inst = InstV(cv, node)
            self.call_func(FuncV(cv.node, cv.file, cv.env, inst, cv.name), self.arg_values(args, ctx), node, ctx)
            return inst
        if isinstance(cv, ExtV):
            if cv.module in EXPRESS_MODULES and cv.path in (('Router',), ()):
                return self.new_router('router' if cv.path else 'app', node, ctx)
            self.side_effect_args(args, ctx, cv)
            instance = self.external_call(node, ctx, cv, args, new=True)
            if (cv.module, cv.path) == ('passport-jwt', ('Strategy',)) and cv.package not in self.modified_jwt_constructors:
                from .passport_strategies import snapshot_extractor
                snapshot_extractor(self, instance)
            return instance
        self.side_effect_args(args, ctx, cv)
        return CallV(node, ctx.file, ctx, cv, args, new=True)

    def construct(self, cls, inst, vals, node, ctx):
        if ctx.depth > MAX_DEPTH: return
        ctor = self.constructor(cls)
        if ctor is not None:
            self.call_func(FuncV(ctor, cls.file, cls.env, inst, 'constructor', cls), vals, node, ctx)
            src = cls.file.src
            for i, pattern, tnode, default, decs in param_patterns(ctor):
                p = pattern.parent if pattern is not None else None
                if p is not None and any(c.type in ('accessibility_modifier', 'readonly') for c in p.children):
                    name = text(pattern, src)
                    if i < len(vals) and not is_unknown(vals[i]): inst.fields.setdefault(name, vals[i])
        else:
            sup = self.superclass(cls)
            if isinstance(sup, ClassV): self.construct(sup, inst, vals, node, ctx)

    def mark_unmodelled_write(self, target, ctx, *, binding=False):
        if target is None: return
        if target.type in ('member_expression', 'subscript_expression'):
            base = self.ev(target.child_by_field_name('object'), ctx)
            if isinstance(base, RouterV):
                prop = (text(target.child_by_field_name('property'), ctx.file.src) if target.type == 'member_expression'
                        else string_value(target.child_by_field_name('index'), ctx.file.src))
                if prop in {'listen', None}:
                    self.modified_listen_apps.add(base.router.key)
                if prop in {'use', None}:
                    self.modified_use_apps.add(base.router.key)
                if prop is None or prop in (*HTTP_VERBS, 'route', 'use'):
                    self.modified_dispatch_apps.add(base.router.key)
            if isinstance(base, ExtV) and base.module in {'express', 'cors', 'express-http-proxy', 'http-proxy-middleware'}:
                self.modified_gateway_modules.add((base.module, base.package))
            if isinstance(base, ModuleV):
                prop = (text(target.child_by_field_name('property'), ctx.file.src) if target.type == 'member_expression'
                        else string_value(target.child_by_field_name('index'), ctx.file.src))
                self.invalidate_commonjs(base.file, prop)
            if isinstance(base, ArrV):
                base.membership_mutated = True
                base.complete = False
        elif binding and target.type == 'identifier':
            b = self.ix.lookup(ctx.file, target, text(target, ctx.file.src))
            if b is not None and b.kind in ('var', 'decl') and not b.path:
                key = (b.file.rel, b.node.id, self.activation(ctx, b.node, b.file) if b.file is ctx.file else 0)
                if b.kind == 'decl' or isinstance(self.var_memo.get(key), (ArrV, FuncV, RouterV)):
                    self.assigned[key] = Unknown('unmodelled write', target)

    def assign(self, node, ctx):
        left = node.child_by_field_name('left')
        right = node.child_by_field_name('right')
        v = self.ev(right, ctx)
        f = ctx.file
        if left is None: return v
        if left.type in ('member_expression', 'subscript_expression'):
            if left.type == 'member_expression':
                prop = text(left.child_by_field_name('property'), f.src)
            else:
                key = self.deref(self.ev(left.child_by_field_name('index'), ctx))
                prop = key.value if isinstance(key, Const) and isinstance(key.value, str) else None
            base = self.ev(left.child_by_field_name('object'), ctx)
            if isinstance(base, ModuleV):
                self.invalidate_commonjs(base.file, prop)
            if isinstance(base, InstV) and prop is not None: base.fields[prop] = v
            elif isinstance(base, ObjV):
                if prop is not None:
                    base.cache[prop] = v
                if prop == 'jwtFromRequest':
                    base.jwt_extractor_assignment = (right, ctx)
                if prop in {'jwtFromRequest', 'failWithError', None} and (
                        prop is None or ctx.conditions or node.parent.type != 'expression_statement'
                        or node.parent.parent.type != 'program'):
                    base.uncertain_auth_options = True
            elif isinstance(base, ArrV):
                base.membership_mutated = True
                base.complete = False
            elif isinstance(base, CallV) and prop in ('parse', 'parseAsync'):
                self.overwritten_parse_methods.add((base.file.rel, base.node.id, prop))
            target = self.deref(base)
            if isinstance(target, RouterV) and prop in {'listen', None}:
                self.modified_listen_apps.add(target.router.key)
            if isinstance(target, RouterV) and prop in {'use', None}:
                self.modified_use_apps.add(target.router.key)
            if isinstance(target, RouterV) and (prop is None or prop in (*HTTP_VERBS, 'route', 'use')):
                self.modified_dispatch_apps.add(target.router.key)
            if isinstance(target, ExtV) and target.module in {'express', 'cors', 'express-http-proxy', 'http-proxy-middleware'}:
                self.modified_gateway_modules.add((target.module, target.package))
            if isinstance(target, ExtV) and (target.module, target.path) == ('passport', ()) and prop in {
                    'authenticate', 'use', 'unuse', None}:
                self.passport_registrations.setdefault(target.package, {})[None] = {}
            elif isinstance(target, ExtV) and target.module == 'passport-jwt':
                if not target.path and prop in {'Strategy', None}:
                    self.modified_jwt_constructors.add(target.package)
                if (not target.path and prop in {'ExtractJwt', None} or target.path == ('ExtractJwt',)
                        and prop in {'fromAuthHeaderAsBearerToken', 'fromExtractors', None}):
                    self.modified_jwt_extractors.add(target.package)
            elif (isinstance(target, CallV) and target.new and isinstance(target.callee, ExtV)
                  and (target.callee.module, target.callee.path) == ('passport-jwt', ('Strategy',))):
                self.modified_jwt_strategies.add(self.sig(target))
        elif left.type == 'identifier':
            b = self.ix.lookup(f, left, text(left, f.src))
            if b is not None and b.kind in ('var', 'decl') and not b.path:
                key = (b.file.rel, b.node.id, self.activation(ctx, b.node, b.file) if b.file is f else 0)
                self.assigned[key] = v
                if key in self.var_memo and is_unknown(self.var_memo[key]): self.var_memo[key] = v
            elif b is not None and b.kind in ('param', 'loop'):
                ctx.env[(b.file.rel, b.node.id, text(left, f.src))] = v
        return v

    # ---------- framework calls ----------
    def ext_call(self, callee, node, args, ctx):
        mod, path = callee.module, callee.path
        if mod == 'passport' and path == ('use',) and self.from_entry and args:
            strategy = self.deref(self.ev(args[-1], ctx))
            constructor = strategy.callee if isinstance(strategy, CallV) and strategy.new else None
            package = (constructor.module if isinstance(constructor, ExtV)
                       and constructor.path in ((), ('Strategy',)) else None)
            name = self.ev(args[0], ctx) if len(args) == 2 else Const(
                'jwt' if package == 'passport-jwt' else FEDERATED_STRATEGIES.get(package))
            scope = self.ix.package_of(ctx.file.rel)
            key = name.value if isinstance(name, Const) and isinstance(name.value, str) else None
            self.passport_strategies.setdefault((scope, key), set()).add(None if ctx.conditions else package)
        if (mod, path) == ('global', ('Object', 'assign')) and args:
            receiver = self.deref(self.ev(args[0], ctx))
            if isinstance(receiver, ExtV) and receiver.module in {'express', 'cors', 'express-http-proxy', 'http-proxy-middleware'}:
                self.modified_gateway_modules.add((receiver.module, receiver.package))
            if isinstance(receiver, RouterV):
                for arg in args[1:]:
                    keys = self.object_keys(self.deref(self.ev(arg, ctx)))
                    if keys is None or 'listen' in keys:
                        self.modified_listen_apps.add(receiver.router.key)
                    if keys is None or 'use' in keys:
                        self.modified_use_apps.add(receiver.router.key)
                    if keys is None or set(keys).intersection((*HTTP_VERBS, 'route', 'use')):
                        self.modified_dispatch_apps.add(receiver.router.key)
        if mod == 'passport' and path in {('use',), ('unuse',)}:
            from .passport_strategies import observe
            observe(self, callee, node, args, ctx)
            return ExtV('passport', package=callee.package)
        if mod in ('url', 'node:url') and path == ('fileURLToPath',) and len(args) == 1:
            value = self.ev(args[0], ctx)
            if isinstance(value, Const) and isinstance(value.value, str) and value.value.startswith(ROOT_MARK + '/'):
                return value  # import.meta.url and local new URL(...) already use the snapshot path marker
        if mod == 'global' and path == ('process', 'cwd') and self.entry_directory is not None:
            return Const(posixpath.normpath(posixpath.join(ROOT_MARK, self.entry_directory)))
        if mod == 'dotenv' and path == ('config',) and args and self.from_entry:
            options = self.deref(self.ev(args[0], ctx))
            if isinstance(options, ObjV):
                ref = self.obj_get(options, 'path')
                if isinstance(ref, Const) and isinstance(ref.value, str):
                    rel = ref.value.removeprefix(ROOT_MARK + '/') if ref.value.startswith(ROOT_MARK + '/') else (
                        posixpath.normpath(posixpath.join(self.entry_directory, ref.value)) if self.entry_directory is not None else None)
                    values = self.env_values.setdefault(self.ix.package_of(ctx.file.rel), {})
                    for key, item in self.dotenv_sources.get(rel, {}).items():
                        values.setdefault(key, item)
        if mod == 'microframework-w3tec' and path == ('bootstrapMicroframework',) and args:
            options = self.deref(self.ev(args[0], ctx))
            loaders = self.obj_get(options, 'loaders') if isinstance(options, ObjV) else options
            if isinstance(loaders, ArrV):
                settings = ObjV(node, ctx.file, ctx, props={'setData': ExtV(mod, ('MicroframeworkSettings', 'setData'))})
                for loader in loaders.items:
                    loader = self.deref(loader)
                    if isinstance(loader, FuncV):
                        self.call_func(loader, [settings], node, ctx)
            return self.external_call(node, ctx, callee, args)
        if mod == 'microframework-w3tec' and path == ('MicroframeworkSettings', 'setData') and len(args) == 2:
            stored = self.deref(self.ev(args[1], ctx))
            if self.collect_startup and isinstance(stored, RouterV) and stored.router.kind == 'app':
                self.entry_exports.add(stored.router.key)
            return Const(None)
        if args and mod in ('fs', 'node:fs') and path == ('readFileSync',):
            reference = self.deref(self.ev(args[0], ctx))
            if isinstance(reference, Const) and isinstance(reference.value, str):
                spec = reference.value
                if spec.startswith(ROOT_MARK + '/'):
                    source = spec[len(ROOT_MARK):]
                elif self.entry_directory is not None and not spec.startswith(('/', '\\')) and ':' not in spec and '\\' not in spec:
                    source = '/' + posixpath.normpath(posixpath.join(self.entry_directory, spec))
                else:
                    source = None
                data = self.ix.repository_data(ctx.file.rel, source)
                if data is not None:
                    return Const(data[1])
        parsers = {('global', ('JSON', 'parse')): 'json', ('yaml', ('parse',)): 'yaml',
                   ('js-yaml', ('load',)): 'yaml', ('js-yaml', ('safeLoad',)): 'yaml'}
        syntax = parsers.get((mod, path))
        if syntax is not None and len(args) == 1:
            value = self.deref(self.ev(args[0], ctx))
            if isinstance(value, Const) and isinstance(value.value, str):
                try:
                    return self.json_value(self.parse_data(value.value, syntax), ctx.file)
                except (ValueError, RecursionError):
                    return Unknown('repository data is not valid ' + syntax, node)
        if self.collect_startup and mod == '@nestjs/core' and path == ('NestFactory', 'create'):
            module = self.deref(self.ev(args[0], ctx)) if args else Unknown('NestFactory.create root module')
            site = next((file for file in self.call_sites if file is not None), ctx.file.rel)
            app = NestAppV(ctx, node, module, site)
            self.nest_apps.append(app)
            return app
        if self.collect_startup and mod == '@nestjs/swagger' and path == ('SwaggerModule', 'setup') and len(args) >= 3:
            app = self.deref(self.ev(args[1], ctx))
            if isinstance(app, NestAppV):
                options = self.deref(self.ev(args[3], ctx)) if len(args) > 3 else Const(None)
                base = self.deref(self.ev(args[0], ctx))
                app.documentation.append((node, ctx, base, options, tuple(app.configuration)))
            return Const(None)
        if self.collect_startup and mod in ('http', 'node:http', 'https', 'node:https') and path == ('createServer',):
            for arg in args:
                target = self.deref(self.ev(arg, ctx))
                if isinstance(target, RouterV) and target.router.kind == 'app':
                    return HttpServerV(target)
        if mod == 'global' and path[:1] == ('Object',) and len(path) == 2 and path[1] in ('keys', 'values', 'entries') and args:
            o = self.deref(self.ev(args[0], ctx))
            if isinstance(o, ObjV) and o.complete and not o.spreads:
                keys = list(o.props)
                if path[1] == 'keys': return ArrV([Const(k) for k in keys], node)
                if path[1] == 'values': return ArrV([self.obj_get(o, k) for k in keys], node)
                return ArrV([ArrV([Const(k), self.obj_get(o, k)], node) for k in keys], node)
        if mod in ('path', 'node:path') and len(path) == 1 and path[0] in ('join', 'resolve', 'basename', 'extname', 'dirname'):
            v = self.path_call(path[0], self.arg_values(args, ctx))
            if v is not None: return v
        if mod in ('fs', 'node:fs') and path == ('readdirSync',) and len(args) == 1:
            d = self.deref(self.ev(args[0], ctx))
            v = self.read_dir(d.value if isinstance(d, Const) else None, node, ctx)
            if v is not None: return v
        if mod == 'global' and path[:1] == ('Array',) and path[1:] == ('from',) and args:
            v = self.deref(self.ev(args[0], ctx))
            if isinstance(v, ArrV): return v
        if mod == 'routing-controllers' and path in (('createExpressServer',), ('useExpressServer',)):
            from .routing_controllers import register_controllers
            if path == ('useExpressServer',):
                target = self.deref(self.ev(args[0], ctx)) if args else None
                args = args[1:]
            else:
                target = self.new_router('app', node, ctx)
            if isinstance(target, RouterV):
                options = self.deref(self.ev(args[0], ctx)) if args else None
                register_controllers(self, target, options, node, ctx)
                return target
            return Unknown('routing-controllers target app unresolved', node)
        if mod in EXPRESS_MODULES:
            if path == ():
                return self.new_router('router' if mod != 'express' else 'app', node, ctx)
            if path in (('Router',), ('default', 'Router')):
                return self.new_router('router', node, ctx)
            if path == ('default',):
                return self.new_router('app', node, ctx)
        self.side_effect_args(args, ctx, callee)
        self.escape_commonjs_arguments(args, ctx)
        return CallV(node, ctx.file, ctx, callee, args)

    @staticmethod
    def parse_data(source, syntax):
        if syntax == 'json':
            return json.loads(source)
        import yaml
        try:
            if any(isinstance(token, yaml.AliasToken) for token in yaml.scan(source)):
                raise ValueError('YAML aliases are not statically expanded')
            return yaml.safe_load(source)
        except yaml.YAMLError as exc:
            raise ValueError('invalid YAML') from exc

    def router_call(self, bound, node, args, ctx):
        router, method = bound.router, bound.method
        f = ctx.file
        if method is None:
            if args:
                vals = [(a, self.ev(a, ctx)) for a in args[1:]]
                paths = bound.chain.paths if bound.chain is not None else self.path_values(args[0], self.ev(args[0], ctx), ctx)
                self.record(router, 'route', None, paths, node, vals, ctx)
            return RouterV(router)
        if bound.chain is not None:
            if method in HTTP_VERBS:
                vals = [(a, self.ev(a, ctx)) for a in args]
                self.record(router, 'route', method, bound.chain.paths, node, vals, ctx, chain=bound.chain)
            return bound.chain
        if method == 'route':
            p = self.ev(args[0], ctx) if args else Unknown('route without path')
            return RouteChainV(router, self.path_values(args[0] if args else None, p, ctx), node, f)
        if method in HTTP_VERBS:
            if method == 'get' and len(args) == 1:
                return Unknown('app setting')
            if not args: return RouterV(router)
            p = self.ev(args[0], ctx)
            vals = [(a, self.ev(a, ctx)) for a in args[1:]]
            self.record(router, 'route', method, self.path_values(args[0], p, ctx), node, vals, ctx)
            return RouterV(router)
        if method == 'use':
            vals = [(a, self.ev(a, ctx)) for a in args]
            self.record(router, 'use', 'use', [], node, vals, ctx)
            return RouterV(router)
        if method == 'param':
            if args:
                self.record(router, 'param', 'param', self.path_values(args[0], self.ev(args[0], ctx), ctx),
                            node, [(a, self.ev(a, ctx)) for a in args[1:]], ctx)
            return RouterV(router)
        if method in ('listen', 'set', 'enable', 'disable', 'engine', 'disable'):
            if method == 'listen' and self.collect_startup:
                self.listening_apps.add(router.key)
                if self.from_entry and router.framework == 'express' and router.kind == 'app':
                    self.listen_sites.append((router, self.arg_values(args, ctx), ctx.file, node, ctx.conditions,
                                              self.startup_entry, tuple(self.startup_calls)))
            self.side_effect_args(args, ctx, None)
            return RouterV(router) if method != 'listen' else Unknown('server')
        return MemberV(RouterV(router), method, node)

    def path_values(self, node, v, ctx):
        """Route path argument -> list of values (array paths expand)."""
        v = self.deref(v)
        if isinstance(v, ArrV): return list(v.items)
        if node is not None and node.type == 'regex':
            return [Unknown('regular-expression path ' + text(node, ctx.file.src)[:80], node)]
        return [v]
