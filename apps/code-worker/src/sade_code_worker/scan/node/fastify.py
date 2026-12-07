"""Fastify routes (6-4 / 6-5 for Fastify), read statically with the engine's evaluator.

  const app = Fastify() / require('fastify')({…})          an application (root instance)
  "start": "fastify start app.js" (fastify-cli)              the default export of app.js is the root plugin
  app.get|post|put|patch|delete|head|options|all(url, [opts], handler)
  app.route({ method: 'GET' | ['GET', 'POST'], url, schema, preHandler, handler })
  app.register(plugin, { prefix })                          prefixes nest; plugin is a function, an imported module,
                                                            import('./x') or require('./x')
  app.register(fp(plugin))                                   fastify-plugin: not encapsulated, `prefix` does not apply
  app.register(autoload, { dir: path.join(__dirname, 'routes'), options: { prefix } })
                                                            @fastify/autoload: every file is a plugin, its folder
                                                            path is its prefix (dirNameRoutePrefix), `autoPrefix`
                                                            export honoured
  helper(app) / routes(fastify)                              a function that receives the instance is read too
  schema: { body, querystring, params, headers, response }  JSON Schema literals become request and response fields
A route whose method or url is not static, or a plugin that cannot be resolved, is API_MAPPING_UNRESOLVED.
"""

import posixpath
import re

from sade_code_worker.scan.node.engine.node_eval import (
    ArrV, CallV, Const, Ctx, ExtV, FuncV, ModuleV, ObjV, ROOT_MARK, Unknown, activate,
)
from sade_code_worker.scan.node.engine.node_index import (
    FUNCTION_TYPES, line_of, param_patterns, pattern_names, string_value, text,
)
from sade_code_worker.scan.node.fastify_startup import Instance, REQUEST_HOOKS, Startup, literal_branch
from .fastify_responses import handler_responses
from .fastify_signatures import SignatureChecks

VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "all"}
# methods that return the same instance (or a typed view of it): const typed = app.withTypeProvider<…>()
SAME_INSTANCE = {"withTypeProvider", "after", "setValidatorCompiler", "setSerializerCompiler", "decorate",
                 "decorateRequest", "decorateReply", "addHook", "setErrorHandler", "setNotFoundHandler"}
WRAPPERS = ("await_expression", "parenthesized_expression", "as_expression", "non_null_expression",
            "satisfies_expression", "type_assertion")
AUTOLOAD = {"@fastify/autoload", "fastify-autoload"}
PLUGIN_WRAPPERS = {"fastify-plugin"}
_NON_ROUTING_PLUGINS = {
    "@fastify/cookie", "@fastify/cors", "@fastify/env", "@fastify/helmet", "@fastify/multipart",
    "@fastify/rate-limit", "@fastify/sensible", "@fastify/session", "@fastify/swagger",
}
ROUTE_HOOKS_NOT_TRACED = ("preParsing", "preSerialization", "onSend", "onResponse", "onError", "onTimeout", "onRequestAbort")
SOURCE = re.compile(r"\.(?:[cm]?js|[cm]?ts)$")


def _destructured_from(identifier, name: str, src: bytes):
    """The `const { …name… } = value` declarator of the function around `identifier` that binds `name`."""
    scope = identifier.parent
    while scope is not None and scope.type not in FUNCTION_TYPES and scope.type != "program":
        scope = scope.parent
    stack = [scope] if scope is not None else []
    while stack:
        node = stack.pop()
        if node.type == "variable_declarator":
            pattern = node.child_by_field_name("name")
            if pattern is not None and pattern.type == "object_pattern" and name in _pattern_keys(pattern, src)                     and node.child_by_field_name("value") is not None:
                return node
        stack.extend(child for child in node.named_children if child.type not in FUNCTION_TYPES)
    return None


def _pattern_keys(pattern, src: bytes) -> dict:
    """{ method, path: url, level = 'x' } -> {local name: property name}"""
    keys = {}
    for child in pattern.named_children if pattern is not None else []:
        if child.type == "shorthand_property_identifier_pattern":
            keys[text(child, src)] = text(child, src)
        elif child.type == "pair_pattern":
            key, value = child.child_by_field_name("key"), child.child_by_field_name("value")
            if value is not None and value.type == "identifier":
                keys[text(value, src)] = text(key, src)
        elif child.type == "object_assignment_pattern":
            left = child.child_by_field_name("left")
            if left is not None:
                keys[text(left, src)] = text(left, src)
    return keys


def _path(prefix: str, url: str) -> str:
    joined = (prefix.rstrip("/") + "/" + url.lstrip("/")) if url not in ("", "/") else (prefix or "/")
    joined = re.sub(r"/+", "/", joined) or "/"
    joined = re.sub(r":([A-Za-z_][\w]*)(?:\([^)]*\))?", r"{\1}", joined)
    joined = re.sub(r"/\*$", "/{wildcard}", joined)
    return joined if joined == "/" else joined.rstrip("/") or "/"


class FastifyReader:
    startup_alias_methods = SAME_INSTANCE | {"register", "addSchema"}

    def __init__(self, adapter, files: dict[str, str]):
        self.a, self.ev, self.files = adapter, adapter.ev, files
        self.ops: list[dict] = []
        self.issues: list[dict] = []
        self.seen: set = set()
        self.mounted_roots = set()
        # fastify.decorate(name, value): the values every plugin's instance, `this` in a route handler and
        # request.server / reply.server carry (encapsulation is not modelled: one set for the scan)
        self.decorations: dict = {}
        self.shared_schemas: dict = {}        # fastify.addSchema({ $id, … }): $id -> schema, for { $ref: 'id#' }
        self.instance = ObjV(None, None, None, self.decorations, complete=False)
        self.startup_instance = None
        self.startup_frame = None
        self.invocations = ()
        self.signatures = SignatureChecks(self)
        self.signature_hooks = ()

    # ---------- values ----------
    def _value(self, node, ctx):
        try:
            return self.ev.deref(self.ev.ev(node, ctx))
        except Exception:
            return None

    def _py(self, value, depth=0, selected_schema=None):
        """An evaluated literal as plain data (JSON Schema objects); None for anything not static."""
        value = self.ev.deref(value) if value is not None else None
        if selected_schema is not None and value is selected_schema[0]:
            value = selected_schema[1]
        if depth > 12:
            return None
        if isinstance(value, Const):
            return value.value
        if isinstance(value, ArrV) and value.complete:
            return [self._py(item, depth + 1, selected_schema) for item in value.items]
        if isinstance(value, ObjV):
            out = {}
            keys = self.ev.object_keys(value)
            if keys is None:                       # some spread is not known: keep the keys of the ones that are
                keys = set(value.props)
                for spread in value.spreads:
                    known = self._value(spread, value.ctx or Ctx(value.file, {})) if spread is not None else None
                    more = self.ev.object_keys(known) if isinstance(known, ObjV) else None
                    keys |= more or set()
            for key in sorted(keys, key=lambda k: (k not in value.props, k)):
                out[key] = self._py(self.ev.obj_get(value, key), depth + 1, selected_schema)
            return out
        if isinstance(value, CallV):          # z.object({…}) with fastify-type-provider-zod, Joi, yup
            try:
                schema = self.a.schemas.value_schema(value)
            except Exception:
                schema = None
            if isinstance(schema, dict) and "x-sade-unknown" not in schema:
                return schema
        return None

    def _plugin(self, value):
        """(function, wrapped by fastify-plugin) of a register() argument."""
        for _ in range(4):
            if isinstance(value, ModuleV):
                value = self.ev.deref(self.ev.module_value(value.file))
            if isinstance(value, CallV):
                callee = self.ev.deref(value.callee)
                if isinstance(callee, ExtV) and callee.module in PLUGIN_WRAPPERS and value.args:
                    inner = self._value(value.args[0], value.ctx or Ctx(value.file, {}))
                    function, _ = self._plugin(inner)
                    return function, True
                return None, False
            if isinstance(value, ObjV) and "default" in value.props:       # import('./x') namespace
                value = self.ev.deref(self.ev.obj_get(value, "default"))
                continue
            break
        return (value, False) if isinstance(value, FuncV) and value.node is not None else (None, False)

    # ---------- traversal ----------
    def cli_roots(self, packages):
        """fastify-cli: "fastify start [options] app.js" runs the default export of app.js as the root plugin."""
        for package in packages:
            if "fastify" not in package.frameworks:
                continue
            scripts = package.manifest.get("scripts") if isinstance(package.manifest.get("scripts"), dict) else {}
            for script in scripts.values():
                match = re.search(r"fastify\s+start\s+(?:-\S+(?:\s+[^-\s]\S*)?\s+)*([\w./-]+\.[cm]?[jt]s)", str(script))
                if not match:
                    continue
                rel = posixpath.normpath(posixpath.join(package.directory, match.group(1))) if package.directory != "." \
                    else posixpath.normpath(match.group(1))
                candidates = [rel, re.sub(r"\.js$", ".ts", rel), re.sub(r"^dist/", "src/", re.sub(r"\.js$", ".ts", rel))]
                f = next((self.a.ix.files[c] for c in candidates if c in self.a.ix.files), None)
                if f is not None:
                    function, _ = self._plugin(ModuleV(f))
                    if function is not None:
                        yield function
                        continue
                anchor = next((index for index, line in enumerate(self.files.get(package.manifest_file, "").splitlines(), 1)
                               if "fastify start" in line), 1)
                self.issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                                    "detail": f"{package.manifest_file}:{anchor}: Fastify CLI entry plugin is not available"})

    def run(self, packages) -> None:
        startup = Startup(self)
        for frame in startup.run(packages):
            for instance, names in frame.aliases.items():
                if instance in frame.parameters:
                    continue  # the caller's existing instance-argument traversal owns this function
                self.startup_instance = instance
                self.startup_frame = frame
                self.invocations = frame.chain
                self.signature_hooks = ()
                self.ev.begin_unit()
                self.visit(frame.scope, frame.ctx.file, names, "", frame.ctx, len(frame.chain))
        self.startup_frame = None
        for function in self.cli_roots(packages):
            key = (function.file.rel, function.node.start_byte)
            if key in self.mounted_roots:
                continue
            self.mounted_roots.add(key)
            self.startup_instance = Instance(function.file.rel, line_of(function.node), mode="cli")
            self.invocations = ((function.file.rel, function.node.start_byte),)
            self.signature_hooks = ()
            self.visit_function(function, "", 0, {0}, [self.instance, ObjV(None, None, None)])
        self.startup_instance = None
        self.invocations = ()
        traced = {self.a.ix.package_of(instance.file) for instance in startup.instances}
        traced.update(self.a.ix.package_of(file) for file, _ in self.mounted_roots)
        for rel, frame in startup.modules.items():
            # A factory exists in the entry/import graph but no instance reached the route traversal.
            # A working empty app and commented-out declarations need no warning.
            owner = self.a.ix.package_of(rel)
            if owner in traced or b"fastify" not in frame.ctx.file.src:
                continue
            for call in _walk(frame.scope):
                if call.type != "call_expression":
                    continue
                fn = call.child_by_field_name("function")
                if fn is None or fn.type not in {"identifier", "member_expression"}:
                    continue
                self.ev.begin_unit()
                target = self._value(fn, frame.ctx)
                if (isinstance(target, ExtV) and target.module == "fastify"
                        and target.path in {(), ("default",), ("fastify",), ("Fastify",)}):
                    self.unresolved(call, frame.ctx.file, "Fastify server creation could not be traced from startup")
                    traced.add(owner)
                    break

    def bind(self, function: FuncV, values: list, depth: int) -> Ctx:
        """A context for one execution of `function` with the call site's argument values (as the evaluator's own
        call_func binds them), so expressions inside — endpoints[name], e.method — are computed per call site."""
        env = activate(function.env, function.file, function.node)
        ctx = Ctx(function.file, env, function.this, depth + 1)
        for index, pattern, _, default, _ in param_patterns(function.node):
            if pattern is None:
                continue
            value = values[index] if index < len(values) and values[index] is not None else Unknown("parameter")
            for name, path, nested_default, _ in pattern_names(pattern, function.file.src):
                fallback = nested_default if path else (nested_default if nested_default is not None else default)
                try:
                    env[(function.file.rel, function.node.id, name)] = self.ev.destructure(value, path, fallback, ctx)
                except Exception:
                    env[(function.file.rel, function.node.id, name)] = Unknown("parameter")
        return ctx

    def instance_names(self, function: FuncV, indexes: set[int], held: dict | None = None) -> set[str]:
        params = [pattern for _, pattern, *_ in param_patterns(function.node)]
        names = {text(params[i], function.file.src) for i in indexes
                 if i < len(params) and params[i] is not None and params[i].type == "identifier"}
        for i, keys in (held or {}).items():       # the instance as a property of an object parameter
            param = params[i] if i < len(params) else None
            if param is not None and param.type == "identifier":
                names |= {f"{text(param, function.file.src)}.{key}" for key in keys}          # opts.server
            elif param is not None and param.type == "object_pattern":
                names |= self._destructured(param, function.file.src, keys)                   # ({ server })
        return names

    @staticmethod
    def _destructured(pattern, src, keys) -> set[str]:
        """Local names an object pattern binds to the properties `keys`: { server } / { server: app }."""
        found = set()
        for prop in pattern.named_children:
            if prop.type == "shorthand_property_identifier_pattern" and text(prop, src) in keys:
                found.add(text(prop, src))
            elif prop.type == "pair_pattern" and text(prop.child_by_field_name("key"), src).strip("'\"") in keys:
                value = prop.child_by_field_name("value")
                if value is not None and value.type == "identifier":
                    found.add(text(value, src))
        return found

    def visit_function(self, function: FuncV, prefix: str, depth: int, indexes: set[int], values: list,
                       held: dict | None = None) -> None:
        names = self.instance_names(function, indexes, held)
        if not names:
            return
        signature = tuple(self.ev.sig(value) if value is not None else None for value in values) \
            if hasattr(self.ev, "sig") else ()
        key = (function.file.rel, function.node.start_byte, prefix, signature, self.invocations)
        if key in self.seen or depth > 16 or len(self.seen) > 20000:
            return
        self.seen.add(key)
        body = function.node.child_by_field_name("body")
        if body is None:
            return
        self.ev.begin_unit()
        ctx = self.bind(function, values, depth)
        if body.type != "statement_block":
            self.visit(body, function.file, names, prefix, ctx, depth)
        else:
            self.visit(body, function.file, names, prefix, ctx, depth)

    def _strip(self, node):
        while node is not None and node.type in WRAPPERS:
            node = node.named_children[0] if node.named_children else None
        return node

    def _instance_expr(self, node, f, names) -> bool:
        """`app`, `app.withTypeProvider<…>()`, `await app.after()`: an expression that is the instance itself."""
        node = self._strip(node)
        if node is None:
            return False
        if node.type in ("identifier", "member_expression"):          # app, or opts.server handed over in an object
            return text(node, f.src) in names
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None and fn.type == "member_expression":
                return text(fn.child_by_field_name("property"), f.src) in SAME_INSTANCE and \
                    self._instance_expr(fn.child_by_field_name("object"), f, names)
        return False

    def visit(self, scope, f, names: set[str], prefix: str, ctx, depth: int, factories: dict | None = None) -> None:
        names = set(names)
        factories = dict(factories or {})              # local name -> (factory function, instance argument indexes)
        stack = list(reversed(scope.named_children)) if scope.type != "call_expression" else [scope]
        while stack:
            node = stack.pop()
            if node.type in FUNCTION_TYPES and node is not scope:
                continue          # functions are read at modeled call sites, never at their declaration
            if node.type in {"return_statement", "throw_statement"} and node.parent == scope:
                stack.clear()     # keep the return/throw expression, but not following sibling statements
            if node.type == "if_statement":
                branch = literal_branch(node)
                if branch != node:
                    if branch is not None:
                        stack.append(branch)
                    continue
            if node.type == "for_in_statement" and self.each_item(node, f, names, prefix, ctx, depth, factories):
                continue          # read once per item of a collection known statically
            if node.type == "call_expression" and self.each_call(node, f, names, prefix, ctx, depth, factories):
                continue
            stack.extend(reversed(node.named_children))
            if node.type == "variable_declarator":
                name, value = node.child_by_field_name("name"), self._strip(node.child_by_field_name("value"))
                if name is not None and name.type == "object_pattern" and value is not None and value.type == "identifier":
                    # const { server } = opts, where opts.server is the instance
                    held = {key.split(".", 1)[1] for key in names if key.startswith(text(value, f.src) + ".")}
                    names |= self._destructured(name, f.src, held)
                if name is None or name.type != "identifier" or value is None:
                    continue
                local = text(name, f.src)
                if self._instance_expr(value, f, names):
                    names.add(local)                     # an alias of the instance
                elif value.type == "call_expression":
                    indexes = {index for index, arg in enumerate(self.ev.args_of(value))
                               if self._instance_expr(arg, f, names)}
                    if indexes:
                        factory = self._value(value.child_by_field_name("function"), ctx)
                        if isinstance(factory, FuncV) and factory.node is not None:
                            factories[local] = (factory, indexes)
                continue
            if node.type == "assignment_expression":
                left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
                if left is not None and left.type == "identifier" and self._instance_expr(right, f, names):
                    names.add(text(left, f.src))
                continue
            if node.type != "call_expression":
                continue
            fn = node.child_by_field_name("function")
            if fn is None:
                continue
            args = self.ev.args_of(node)
            if self.startup_frame is not None and node.id in self.startup_frame.values:
                receiver_matches = self.startup_frame.receivers.get(node.id) is self.startup_instance
            else:
                receiver_matches = fn.type == "member_expression" and self._instance_expr(
                    fn.child_by_field_name("object"), f, names)
            if fn.type == "member_expression" and receiver_matches:
                method = text(fn.child_by_field_name("property"), f.src)
                if method in VERBS:
                    self.with_registration(node, f, self.shorthand, method, args, prefix, ctx)
                elif method == "route" and args:
                    self.with_registration(node, f, self.route, args[0], prefix, ctx)
                elif method == "register" and args:
                    self.with_invocation(node, f, self.register, node, f, args, prefix, ctx, depth)
                elif method == "addHook" and len(args) == 2:
                    statement = node.parent
                    if statement.type == "await_expression":
                        statement = statement.parent
                    if (statement.type == "expression_statement" and statement.parent == scope
                            and string_value(args[0], f.src) in REQUEST_HOOKS):
                        hook = self._value(args[1], ctx)
                        if isinstance(hook, FuncV):
                            self.signature_hooks = (*self.signature_hooks, hook)
                elif method == "addSchema" and args:
                    shared = self._py(self._value(args[0], ctx))
                    if isinstance(shared, dict) and isinstance(shared.get("$id"), str):
                        self.shared_schemas[shared["$id"]] = shared
                elif method == "decorate" and len(args) >= 2:
                    name = self._py(self._value(args[0], ctx))
                    if isinstance(name, str) and name:
                        value = self._value(args[1], ctx)
                        self.decorations[name] = value if value is not None else Unknown("decorated value")
                continue
            if fn.type == "identifier" and text(fn, f.src) in factories:
                # route('news.list', handler): the function a factory returned, computed for this call site
                factory, indexes = factories[text(fn, f.src)]
                produced = self._value(fn, ctx)
                if isinstance(produced, FuncV) and produced.node is not None and produced.node is not factory.node:
                    inner_names = self.closure_names(factory, indexes, produced)
                    values = [self._value(arg, ctx) for arg in args]
                    self.with_invocation(node, f, self.visit_closure, produced, inner_names, prefix,
                                         depth + 1, values, node, f)
                continue
            # a helper that receives the instance: routes(app) / setup(fastify, deps)
            indexes = {index for index, arg in enumerate(args) if self._instance_expr(arg, f, names)}
            if indexes:
                target = self._value(fn, ctx)
                if isinstance(target, FuncV) and target.node is not None:
                    self.with_invocation(node, f, self.visit_function, target, prefix, depth + 1, indexes,
                                         [self._value(arg, ctx) for arg in args])
                elif isinstance(target, ExtV):
                    # a library function handed the instance and a route prefix (file-based routers such as
                    # routes(app, { prefix: '/api' })): it registers routes the scan cannot see
                    for arg in args:
                        options = self._value(arg, ctx)
                        if isinstance(options, ObjV) and "prefix" in options.props:
                            given = self._py(self.ev.obj_get(options, "prefix"))
                            where = _path(prefix, given) if isinstance(given, str) else "a prefix the scan cannot compute"
                            self.issues.append({"code": "FRAMEWORK_UNSUPPORTED", "at": "/apis",
                                                "detail": f"{f.rel}:{line_of(node)}: {target.module} registers routes "
                                                          f"under {where} that are not in the source; they are not listed"})
                            break
            elif held := self._held_instances(args, f, names):
                # bootstrap({ server, db }): the instance handed over as a property of an object argument
                target = self._value(fn, ctx)
                if isinstance(target, FuncV) and target.node is not None:
                    self.with_invocation(node, f, lambda *given: self.visit_function(*given, held=held), target, prefix,
                                         depth + 1, set(), [self._value(arg, ctx) for arg in args])

            elif fn.type == "identifier" and args and depth < 16:
                target = self._value(fn, ctx)
                if (isinstance(target, FuncV) and target.file is f and target.node is not None
                        and scope.start_byte <= target.node.start_byte < target.node.end_byte <= scope.end_byte
                        and any(arg.type == "call_expression" and (callee := arg.child_by_field_name("function")) is not None
                                and callee.type == "import" for arg in args)):
                    body = target.node.child_by_field_name("body")
                    captured = {name for name in names if self.a.ix.lookup(f, body, name.split(".")[0])
                                is self.a.ix.lookup(f, fn, name.split(".")[0])}
                    if captured:
                        # A dynamic import passes a module namespace with both default and named exports.
                        values = [self.ev.ev(arg, ctx) for arg in args]
                        self.with_invocation(node, f, self.visit, body, f, captured, prefix,
                                             self.bind(target, values, depth), depth + 1)

    def _held_instances(self, args, f, names) -> dict:
        """{argument index: {property}} for object literal arguments that carry the instance: { server } / { app: x }."""
        held = {}
        for index, arg in enumerate(args):
            arg = self._strip(arg)
            if arg is None or arg.type != "object":
                continue
            for prop in arg.named_children:
                if prop.type == "shorthand_property_identifier" and text(prop, f.src) in names:
                    held.setdefault(index, set()).add(text(prop, f.src))
                elif prop.type == "pair" and self._instance_expr(prop.child_by_field_name("value"), f, names):
                    held.setdefault(index, set()).add(text(prop.child_by_field_name("key"), f.src).strip("'\""))
        return held

    def with_invocation(self, node, f, action, *args, iteration=None):
        enclosing = self.invocations
        site = (f.rel, node.start_byte) if iteration is None else (f.rel, node.start_byte, iteration)
        self.invocations = (*enclosing, site)
        try:
            action(*args)
        finally:
            self.invocations = enclosing

    def with_registration(self, node, f, action, *args):
        start = len(self.ops)
        action(node, f, *args)
        for op in self.ops[start:]:
            original = op["id"]
            site = (*self.invocations, (f.rel, node.start_byte))
            op["registration_site"] = site
            op["id"] = original + ":" + repr(site)
            for registry in (self.a.handler_funcs, self.a.wrapper_funcs, self.a.hook_funcs):
                if original in registry:
                    registry[op["id"]] = registry.pop(original)
            if original in self.a.unseen_paths:          # the untraced hooks move with the operation's new id
                self.a.unseen_paths[op["id"]] = self.a.unseen_paths.pop(original)
            if self.startup_instance is not None:
                op["registration"] = {
                    **self.startup_instance.evidence(),
                    "site": {"file": f.rel, "line": line_of(node), "column": node.start_point.column + 1},
                    "invocations": [{"file": entry[0], "byte_offset": entry[1],
                                     **({"iteration": entry[2]} if len(entry) == 3 else {})}
                                    for entry in self.invocations],
                }
                if self.startup_instance.owner_file is not None:
                    op["service"] = self.a.service_of(self.startup_instance.owner_file)

    def items_of(self, collection, keys: bool = False):
        """The items of a collection known statically: an array literal, an object's values (keys with for..in), a
        Map built from an array of [key, value] pairs. None when not known."""
        collection = self.ev.deref(collection) if collection is not None else None
        if isinstance(collection, ArrV) and collection.complete:
            return list(collection.items)
        if isinstance(collection, ObjV) and collection.complete and not collection.spreads:
            return [Const(key) for key in collection.props] if keys else                 [self.ev.deref(self.ev.obj_get(collection, key)) for key in collection.props]
        pairs = self.map_pairs(collection)
        if pairs is not None:
            return [key for key, _ in pairs] if keys else [ArrV([key, value], True) if False else value for key, value in pairs]
        return None

    def map_pairs(self, value):
        """new Map([[k, v], …]) -> [(k, v)]"""
        node = getattr(value, "node", None)
        if node is None or getattr(node, "type", None) != "new_expression":
            return None
        ctor = node.child_by_field_name("constructor")
        file = getattr(value, "file", None)
        if ctor is None or file is None or text(ctor, file.src) != "Map":
            return None
        args = node.child_by_field_name("arguments")
        first = args.named_children[0] if args is not None and args.named_children else None
        entries = self._value(first, Ctx(file, getattr(getattr(value, "ctx", None), "env", {}) or {})) if first is not None else None
        if not isinstance(entries, ArrV) or not entries.complete:
            return None
        pairs = []
        for entry in entries.items:
            entry = self.ev.deref(entry)
            if not isinstance(entry, ArrV) or len(entry.items) != 2:
                return None
            pairs.append((self.ev.deref(entry.items[0]), self.ev.deref(entry.items[1])))
        return pairs

    def each_item(self, node, f, names, prefix, ctx, depth, factories) -> bool:
        """for (const x of TABLE) { app.route({ … x … }) }: the body once per item, x bound to it."""
        left, right, op = (node.child_by_field_name(k) for k in ("left", "right", "operator"))
        body = node.child_by_field_name("body")
        if left is None or right is None or body is None:
            return False
        kind = text(op, f.src) if op is not None else "of"
        collection = self._value(right, ctx)
        items = self.items_of(collection, keys=kind == "in")
        if kind == "of" and items is None and isinstance(collection, ArrV) is False:
            items = None
        if items is None:
            return False
        for index, item in enumerate(items[:500]):
            env = activate(ctx.env, f, node)
            for name, path, default, _ in pattern_names(left, f.src):
                try:
                    env[(f.rel, node.id, name)] = self.ev.destructure(item, path, default, ctx)
                except Exception:
                    env[(f.rel, node.id, name)] = Unknown("loop item")
            self.with_invocation(node, f, self.visit, body, f, names, prefix,
                                 Ctx(f, env, ctx.this, ctx.depth, ctx.conditions), depth, factories, iteration=index)
        return True

    def each_call(self, node, f, names, prefix, ctx, depth, factories) -> bool:
        """TABLE.forEach((x, i) => …) / .map / .flatMap / Object.values(TABLE).forEach: the callback once per item."""
        fn = node.child_by_field_name("function")
        if fn is None or fn.type != "member_expression"                 or text(fn.child_by_field_name("property"), f.src) not in ("forEach", "map", "flatMap"):
            return False
        args = self.ev.args_of(node)
        callback = self._value(args[0], ctx) if args else None
        if not isinstance(callback, FuncV) or callback.node is None or callback.node.child_by_field_name("body") is None:
            return False
        items = self.items_of(self._value(fn.child_by_field_name("object"), ctx))
        if items is None:
            return False
        for index, item in enumerate(items[:500]):
            inner = self.bind(callback, [item, Const(index)], depth)
            body = callback.node.child_by_field_name("body")
            self.with_invocation(node, f, self.visit, body if body.type == "statement_block" else callback.node,
                                 callback.file, names, prefix, inner, depth, factories, iteration=index)
        return True

    def closure_names(self, factory: FuncV, indexes: set[int], produced: FuncV) -> set[str]:
        """Names that hold the instance inside the factory (its parameters and their aliases) — the closure the
        produced function registers routes through."""
        names = self.instance_names(factory, indexes)
        body = factory.node.child_by_field_name("body")
        stack = list(body.named_children) if body is not None else []
        changed = True
        while changed:
            changed = False
            for node in list(_walk(body)) if body is not None else []:
                if node.type == "variable_declarator":
                    name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
                    if name is not None and name.type == "identifier" and text(name, factory.file.src) not in names \
                            and self._instance_expr(value, factory.file, names):
                        names.add(text(name, factory.file.src))
                        changed = True
        del stack
        return names

    def visit_closure(self, produced: FuncV, names: set[str], prefix: str, depth: int, values: list, call, f) -> None:
        key = (produced.file.rel, produced.node.start_byte, prefix, self.invocations)
        if key in self.seen or depth > 16:
            return
        self.seen.add(key)
        body = produced.node.child_by_field_name("body")
        if body is None:
            return
        self.ev.begin_unit()
        ctx = self.bind(produced, values, depth)
        self.call_site = (f.rel, line_of(call), values)
        self.closure_env = ctx.env
        try:
            self.visit(body, produced.file, names, prefix, ctx, depth)
        finally:
            self.call_site = None
            self.closure_env = None

    def register(self, node, f, args, prefix, ctx, depth) -> None:
        plugin_value = self._value(args[0], ctx)
        options = self._value(args[1], ctx) if len(args) > 1 else None
        if isinstance(plugin_value, ExtV) and plugin_value.module in AUTOLOAD:
            self.autoload(node, f, options, prefix, ctx, depth)
            return
        if isinstance(plugin_value, ExtV):
            # a library plugin (@fastify/cors …): no routes in source. One given a route prefix serves routes of its
            # own (a tRPC / GraphQL adapter, an auth handler): say they are not listed rather than nothing
            for key in ("prefix", "routePrefix"):
                if isinstance(options, ObjV) and key in options.props:
                    given = self._py(self.ev.obj_get(options, key))
                    where = _path(prefix, given) if isinstance(given, str) else "a prefix the scan cannot compute"
                    self.issues.append({"code": "FRAMEWORK_UNSUPPORTED", "at": "/apis",
                                        "detail": f"{f.rel}:{line_of(node)}: {plugin_value.module} registered under "
                                                  f"{where} may serve routes outside scanned source"})
                    return
            if plugin_value.module not in _NON_ROUTING_PLUGINS:
                self.unresolved(node, f, "External Fastify plugin registration is outside scanned source")
            return
        function, wrapped = self._plugin(plugin_value)
        if function is None:
            self.issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                                "detail": f"{f.rel}:{line_of(node)}: Fastify plugin is not statically known; "
                                          "its routes are not listed"})
            return
        own = None if wrapped else self.registration_prefix(options)
        if isinstance(own, Unknown):
            self.unresolved(node, f, "Fastify registration prefix cannot be determined")
            return
        mounted = _path(prefix, own) if own else prefix
        if not mounted and len(args) == 1:
            self.mounted_roots.add((function.file.rel, function.node.start_byte))
        parent_hooks = self.signature_hooks
        try:
            self.visit_function(function, mounted, depth + 1, {0},
                                [self.instance, options if options is not None else ObjV(None, None, None)])
        finally:
            self.signature_hooks = parent_hooks

    def registration_prefix(self, value, depth=0):
        """Read the final prefix, respecting later overrides in merged registration options."""
        if depth > 16:
            return Unknown("recursive registration options")
        if value is None or isinstance(value, Const) and value.value is None:
            return None
        value = self.ev.deref(value)
        if isinstance(value, CallV) and isinstance(value.callee, ExtV) and (
                value.callee.module, value.callee.path) == ("global", ("Object", "assign")):
            for argument in reversed(value.args):
                prefix = self.registration_prefix(self._value(argument, value.ctx), depth + 1)
                if prefix is not None:
                    return prefix
            return None
        if isinstance(value, ObjV):
            if value.node is not None and value.node.type == "object":
                for prop in reversed(value.node.named_children):
                    if prop.type == "spread_element" and prop.named_children:
                        prefix = self.registration_prefix(self._value(prop.named_children[0], value.ctx), depth + 1)
                        if prefix is not None:
                            return prefix
                    key = prop.child_by_field_name("key")
                    if key is not None and key.type == "computed_property_name":
                        return Unknown("computed option")
                    if ((key is not None and text(key, value.file.src).strip("'\"") == "prefix") or
                            prop.type == "shorthand_property_identifier" and text(prop, value.file.src) == "prefix"):
                        break
                else:
                    return None
            if "prefix" not in value.props:
                return None if value.complete else Unknown("prefix")
            prefix = self.ev.deref(self.ev.obj_get(value, "prefix"))
            if isinstance(prefix, Const) and (prefix.value is None or isinstance(prefix.value, str)):
                return prefix.value or ""
        return Unknown("prefix")

    def autoload(self, node, f, options, prefix, ctx, depth) -> None:
        directory = None
        if isinstance(options, ObjV) and "dir" in options.props:
            raw = options.props["dir"]
            resolved = self._py(self.ev.obj_get(options, "dir"))
            if isinstance(resolved, str) and resolved.startswith(ROOT_MARK + "/"):
                directory = resolved[len(ROOT_MARK) + 1:]
            elif getattr(raw, "type", None) == "call_expression":
                args = self.ev.args_of(raw)
                join = self._value(raw.child_by_field_name("function"), options.ctx)
                if (args and isinstance(join, ExtV) and join.module in {"path", "node:path"}
                        and join.path in {("resolve",), ("join",)}):
                    base_node = args[0]
                    binding = self.a.ix.lookup(f, base_node, text(base_node, f.src)) if base_node.type == "identifier" else None
                    if binding is not None and binding.kind == "var":
                        base_node = binding.node.child_by_field_name("value")
                    if getattr(base_node, "type", None) == "call_expression" and not self.ev.args_of(base_node):
                        base_fn = self._value(base_node.child_by_field_name("function"), options.ctx)
                        if isinstance(base_fn, ExtV) and (base_fn.module, base_fn.path) in {
                                ("path", ("resolve",)), ("node:path", ("resolve",)), ("global", ("process", "cwd"))}:
                            parts = [self._py(self._value(arg, options.ctx)) for arg in args[1:]]
                            if all(isinstance(part, str) and not posixpath.isabs(part) for part in parts):
                                directory = posixpath.normpath(posixpath.join(self.a.ix.package_of(f.rel) or ".", *parts))
        if directory is None:
            self.issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                                "detail": f"{f.rel}:{line_of(node)}: @fastify/autoload folder is not static; its routes are not listed"})
            return
        nested = self.ev.obj_get(options, "options") if "options" in options.props else None
        extra = self.registration_prefix(nested)
        if isinstance(extra, Unknown):
            self.unresolved(node, f, "Fastify autoload prefix cannot be determined")
            return
        base = _path(prefix, extra) if extra else prefix
        candidates = sorted(rel for rel in self.a.ix.files if rel.startswith(directory + "/") and SOURCE.search(rel)
                            and not re.search(r"(?:^|/)_|\.d\.ts$", rel[len(directory) + 1:]))
        if not candidates:                     # a TypeScript project scanned from src/ while dir points at dist/
            alt = re.sub(r"(^|/)dist(/|$)", r"\1src\2", directory)
            candidates = sorted(rel for rel in self.a.ix.files if rel.startswith(alt + "/") and SOURCE.search(rel))
            directory = alt
        if not candidates:
            self.unresolved(node, f, "@fastify/autoload has no scanned plugin files")
            return
        # @fastify/autoload options: dirNameRoutePrefix (false: the folder is not part of the path), matchFilter /
        # ignoreFilter (a function of the file path, evaluated per file; a result the scan cannot compute keeps it)
        folder_prefix = True
        if isinstance(options, ObjV) and "dirNameRoutePrefix" in options.props:
            folder_prefix = self._py(self.ev.obj_get(options, "dirNameRoutePrefix")) is not False
        filters = {}
        for key in ("matchFilter", "ignoreFilter"):
            if isinstance(options, ObjV) and key in options.props:
                filters[key] = self.ev.deref(self.ev.obj_get(options, key))

        candidates = self.autoload_entries(candidates, directory, options, node, f)

        def wanted(rel):
            for key, function in filters.items():
                verdict = None
                if isinstance(function, FuncV) and function.node is not None:
                    try:
                        verdict = self.ev.truthy(self.ev.call_func(function, [Const("/" + rel)], function.node,
                                                                   Ctx(function.file, function.env or {})))
                    except Exception:
                        verdict = None
                elif isinstance(function, Const) and isinstance(function.value, str):
                    verdict = function.value in rel
                if verdict is not None and verdict != (key == "matchFilter"):
                    return False
            return True
        for rel in candidates:
            if not wanted(rel):
                continue
            folder = posixpath.dirname(rel[len(directory) + 1:]) if folder_prefix else ""
            target = self.a.ix.files[rel]
            module = ModuleV(target)
            auto = target.es_exports.get("autoPrefix") or target.cjs_props.get("autoPrefix")
            own = None
            if auto is not None:
                own = self._py(self.ev.export_value(rel, "autoPrefix"))
            function, wrapped = self._plugin(module)
            if function is None:
                self.issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                                    "detail": f"{rel}:1: @fastify/autoload plugin export is not statically known "
                                              f"(registration at {f.rel}:{line_of(node)})"})
                continue
            plugin_prefix = base if wrapped else _path(base, "/" + folder) if folder else base
            if isinstance(own, str) and not wrapped:
                plugin_prefix = _path(plugin_prefix, own)
            self.with_invocation(target.root, target, self.visit_function, function, plugin_prefix,
                                 depth + 1, {0}, [self.instance])

    def autoload_entries(self, candidates, directory, options, node, f):
        """An index plugin owns its directory's routes; sibling modules may be imported by it."""
        patterns = {"indexPattern": re.compile(r"^index\.(?:[cm]?js|ts)$", re.I), "ignorePattern": None}
        for key in patterns:
            if key not in options.props:
                continue
            raw = options.props[key]
            pattern = raw.child_by_field_name("pattern") if getattr(raw, "type", None) == "regex" else None
            flags = raw.child_by_field_name("flags") if pattern is not None else None
            source = text(pattern, options.file.src) if pattern is not None else ""
            # Only filename literals and short literal alternatives. Never evaluate arbitrary JS regexes.
            atom = r"(?:[A-Za-z0-9_-]|\\\.)"
            group = rf"\({atom}+(?:\|{atom}+)+\)"
            expression = rf"\^?(?:\.\*)?(?:{atom}|{group})+\$?"
            if (not source or len(source) > 160 or source.count("(") > 3
                    or not re.fullmatch(expression, source)
                    or flags is not None and text(flags, options.file.src) != "i"):
                self.unresolved(node, f, f"Fastify autoload {key} is not a supported filename pattern")
                patterns[key] = None
                continue
            source = re.sub(r"^\^?\.\*", "", source)  # search already skips a leading wildcard
            patterns[key] = re.compile(source, re.I if flags is not None else 0)
        index, ignore = patterns["indexPattern"], patterns["ignorePattern"]
        by_dir = {}
        if index is not None:
            for path in candidates:
                if index.search(posixpath.basename(path)):
                    by_dir.setdefault(posixpath.dirname(path), path)
        chosen = []
        for path in candidates:
            parts = posixpath.relpath(path, directory).split("/")
            if ignore is not None and any(ignore.search(part) for part in parts[:-1]):
                continue
            entry = by_dir.get(posixpath.dirname(path))
            if entry == path or entry is None and not (ignore and ignore.search(parts[-1])):
                chosen.append(path)
        return chosen

    # ---------- routes ----------
    def shorthand(self, node, f, verb, args, prefix, ctx) -> None:
        if not args:
            return
        url = self._py(self._value(args[0], ctx))
        if not isinstance(url, str):
            self.unresolved(node, f, "route path is not static")
            return
        options = self._value(args[1], ctx) if len(args) > 2 else None
        handler = self._value(args[-1], ctx) if len(args) > 1 else None
        if len(args) == 2 and isinstance(handler, ObjV):          # app.get('/x', { handler, schema })
            options = handler
            handler = self.ev.deref(self.ev.obj_get(options, "handler")) if "handler" in options.props else None
        self.emit(node, f, [verb.upper()], url, options if isinstance(options, ObjV) else None, handler, prefix)

    def route(self, node, f, argument, prefix, ctx) -> None:
        options = self._value(argument, ctx)
        if not isinstance(options, ObjV):
            self.unresolved(node, f, "route options are not static")
            return
        method = self._py(self.ev.obj_get(options, "method")) if "method" in options.props else None
        url = self._py(self.ev.obj_get(options, "url" if "url" in options.props else "path")) \
            if "url" in options.props or "path" in options.props else None
        methods = [method] if isinstance(method, str) else method if isinstance(method, list) else None
        if not isinstance(url, str) or not methods or not all(isinstance(item, str) for item in methods):
            self.unresolved(node, f, "route method or url is not static")
            return
        handler = self.ev.deref(self.ev.obj_get(options, "handler")) if "handler" in options.props else None
        self.emit(node, f, [item.upper() for item in methods], url, options, handler, prefix)

    def unresolved(self, node, f, why) -> None:
        self.issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis", "detail": f"{f.rel}:{line_of(node)}: {why}"})

    def emit(self, node, f, methods, url, options, handler, prefix) -> None:
        self.ev.assume_present = []
        self.ev.response_alternatives = []
        try:
            value = self.ev.obj_get(options, "schema") if options is not None and "schema" in options.props else None
            if isinstance(value, ObjV):
                self._py(self.ev.obj_get(value, "response"))
            alternatives = self.ev.response_alternatives
            self.ev.response_alternatives = None
            assumed = list(dict.fromkeys(self.ev.assume_present))
            schema = self._py(value)
        finally:
            self.ev.assume_present = self.ev.response_alternatives = None
        schema = self.shared(schema) if isinstance(schema, dict) else {}
        hooks = []
        for hook in REQUEST_HOOKS:
            if options is not None and hook in options.props:
                raw = options.props[hook]
                items = raw.named_children if hasattr(raw, "type") and raw.type == "array" else [raw] if hasattr(raw, "type") else []
                hooks.extend(item for item in items if item.type != "comment")
        declared = self.declared_auth(options, url)
        # hooks after the handler or around parsing (onSend, onResponse, preSerialization …) are not traced
        unseen = sorted(hook for hook in ROUTE_HOOKS_NOT_TRACED if options is not None and hook in options.props)
        hook_functions = []           # what runs before the handler for this route: traced as part of the API's flow
        for hook in hooks:
            value = self._value(hook, options.ctx or Ctx(options.file, {})) if options is not None else None
            for item in (value.items if isinstance(value, ArrV) else [value]):
                item = self.ev.deref(item) if item is not None else None
                if isinstance(item, FuncV) and item.node is not None:
                    hook_functions.append(item)
                else:
                    unseen.append(text(hook, f.src)[:80])     # a hook the evaluator cannot name: its code is not read
        path = _path(prefix, url)
        site = getattr(self, "call_site", None)
        wrapper = None
        if site is not None:
            if not isinstance(handler, FuncV) or handler.node is None or handler.file.rel == f.rel:
                chosen = next((value for value in reversed(site[2]) if isinstance(value, FuncV)), handler)
                if chosen is not handler and isinstance(handler, FuncV) and handler.node is not None:
                    wrapper = handler       # route('x', h) wraps h: what the wrapper itself calls (loadUser …) also runs
                handler = chosen
        declared_responses = self.responses(schema)
        response_evidence = handler_responses(self.a, handler, wrapper)
        if not declared_responses:
            for file, line, guard, candidate, selected_schema in alternatives:
                branch = self._py(candidate, selected_schema=selected_schema)
                if not isinstance(branch, dict):
                    continue
                responses = self.responses(self.shared({"response": branch.get("response", branch)}))
                if responses:
                    record = {"basis": "conditional", "source": {"file": file, "line": line},
                              "conditions": [guard], "responses": responses}
                    if record not in response_evidence:
                        response_evidence.append(record)
        if declared_responses:
            declaration = {"basis": "conditional" if assumed else "declared",
                           "source": {"file": f.rel, "line": line_of(node)}, "responses": declared_responses}
            if assumed:
                declaration["conditions"] = assumed
            response_evidence.insert(0, declaration)
        effective_responses = {}
        for evidence in response_evidence:
            if evidence["basis"] == "conditional":
                continue
            for status, variants in evidence["responses"].items():
                if evidence["basis"] == "handler" and not assumed and status in declared_responses:
                    continue
                for variant in variants:
                    if variant not in effective_responses.setdefault(status, []):
                        effective_responses[status].append(variant)
        for method in methods:
            method = "*" if method == "ALL" else method
            where = {"file": site[0], "line": site[1]} if site is not None else {"file": f.rel, "line": line_of(node)}
            op = {"id": f"fastify:{where['file']}:{where['line']}:{method}:{path}", "service": self.a.service_of(where["file"]),
                  "method": method, "path": path, "source": where,
                  "handler": (handler.name if isinstance(handler, FuncV) and handler.name else "(inline handler)"),
                  "framework": "fastify", "parameters": self.parameters(schema), "request_bodies": self.body(schema),
                  "responses": effective_responses, "response_evidence": response_evidence, "diagnostics": [],
                  "access": {"wrappers": [{"name": text(hook, f.src)[:120], "kind": "other", "values": [],
                                           "evidence": {"file": f.rel, "line": line_of(hook)}, "scope": "route"}
                                          for hook in hooks] + declared}}
            roots = [value for value in [wrapper, handler, *hook_functions] if isinstance(value, FuncV)]
            startup_hooks = self.startup_instance.request_hooks if self.startup_instance is not None else ()
            op["auth_evidence"], op["openapi_security"] = self.auth_evidence(
                roots, declared, len(hook_functions) < len(hooks), startup_hooks,
            )
            if assumed:
                op["diagnostics"].append({"code": "SCHEMA_ASSUMED", "at": "/fields/responses" if "response" in schema else "",
                                          "file": f.rel, "line": line_of(node), "shared": True,
                                          "message": "The route schema is chosen by a condition the scan cannot compute ("
                                                     + "; ".join(assumed) + "); the schema is a conditional candidate."})
            if isinstance(handler, FuncV) and handler.node is not None:
                self.a.handler_funcs[op["id"]] = self.as_route_handler(handler)
                if wrapper is not None:
                    self.a.wrapper_funcs[op["id"]] = wrapper
            if hook_functions:
                self.a.hook_funcs[op["id"]] = hook_functions
            if unseen:
                self.a.unseen_paths.setdefault(op["id"], set()).add("hook_not_traced")
            self.ops.append(op)

    def shared(self, value, depth: int = 0):
        """{ $ref: 'id#' } / 'id#/properties/x' / 'id' to a schema added with addSchema(): that schema inlined (a
        reference to a schema not added in the scan stays a reference, reported later as unresolved)."""
        if depth > 16:
            return value
        if isinstance(value, list):
            return [self.shared(item, depth + 1) for item in value]
        if not isinstance(value, dict):
            return value
        ref = value.get("$ref")
        if isinstance(ref, str) and not ref.startswith("#"):
            identifier, _, pointer = ref.partition("#")
            target = self.shared_schemas.get(identifier)
            for part in [p for p in pointer.split("/") if p] if target is not None else []:
                target = target.get(part.replace("~1", "/").replace("~0", "~")) if isinstance(target, dict) else None
            if isinstance(target, dict):
                inlined = {key: item for key, item in target.items() if key != "$id"}
                return self.shared(inlined, depth + 1)
        return {key: self.shared(item, depth + 1) for key, item in value.items()}

    def as_route_handler(self, handler: FuncV) -> FuncV:
        """The handler as Fastify calls it: `this` is the instance (non-arrow functions) and request.server /
        reply.server are the instance, so decorated values (this.db, request.server.billing) are known."""
        env = dict(handler.env or {})
        params = [pattern for _, pattern, *_ in param_patterns(handler.node)][:2]
        for pattern in params:
            if pattern is not None and pattern.type == "identifier":
                key = (handler.file.rel, handler.node.id, text(pattern, handler.file.src))
                env.setdefault(key, ObjV(None, None, None, {"server": self.instance}, complete=False))
        this = handler.this if handler.this is not None or handler.node.type == "arrow_function" else self.instance
        return FuncV(handler.node, handler.file, env, this, handler.name, handler.cls)

    def declared_auth(self, options, url) -> list[dict]:
        """Values of the table entry a route was built from that the route's request-time code reads.

        A registration factory takes an entry ({ method, path, <any>: 'x', ... }) from a table and passes its fields
        to app.route(). A field that the handler, a hook (onRequest / preValidation / preHandler / preParsing) or the
        route config reads (`if (e.level === 'staff')`, `preHandler: guards[e.level]`, `config: { scope: e.scope }`)
        decides something per request: it is recorded as an access declaration with the entry's value — what the
        project declares, not confirmed access control. Which field it is comes from that use, never from its name."""
        if not isinstance(options, ObjV):
            return []
        ctx = options.ctx or Ctx(options.file, {})
        raw_url = options.props.get("url", options.props.get("path"))
        raw_method = options.props.get("method")
        entry, entry_name, bindings, structural = None, None, {}, set()
        if hasattr(raw_url, "type") and raw_url.type == "member_expression":
            target = raw_url.child_by_field_name("object")
            entry, entry_name = self._value(target, ctx), text(target, options.file.src)
            structural.add(text(raw_url.child_by_field_name("property"), options.file.src))
            if hasattr(raw_method, "type") and raw_method.type == "member_expression":
                structural.add(text(raw_method.child_by_field_name("property"), options.file.src))
        elif hasattr(raw_url, "type") and raw_url.type == "identifier":
            # const { method, path, level } = table[name]: the pattern's other names are the entry's fields
            declarator = _destructured_from(raw_url, text(raw_url, options.file.src), options.file.src)
            if declarator is not None:
                entry = self._value(declarator.child_by_field_name("value"), ctx)
                bindings = _pattern_keys(declarator.child_by_field_name("name"), options.file.src)
                structural |= {bindings.get(text(raw_url, options.file.src))}
                if hasattr(raw_method, "type") and raw_method.type == "identifier":
                    structural.add(bindings.get(text(raw_method, options.file.src)))
        entry = self.ev.deref(entry) if entry is not None else None
        if not isinstance(entry, ObjV):
            return []
        used = []
        for key in ("handler", "onRequest", "preValidation", "preHandler", "preParsing", "config"):
            raw = options.props.get(key)
            stack = [raw] if hasattr(raw, "type") else []
            while stack:
                node = stack.pop()
                name = None
                if node.type == "member_expression" and entry_name is not None                         and text(node.child_by_field_name("object"), options.file.src) == entry_name:
                    name = text(node.child_by_field_name("property"), options.file.src)
                elif node.type == "identifier" and bindings:
                    name = bindings.get(text(node, options.file.src))
                if name and name not in used:
                    used.append(name)
                stack.extend(reversed(node.named_children))
        site = getattr(self, "call_site", None)
        found = []
        for name in used:
            if name in structural or name not in entry.props:
                continue
            value = self._py(self.ev.obj_get(entry, name))
            values = [value] if isinstance(value, (str, bool, int)) and not isinstance(value, float) else value
            if not isinstance(values, list) or not values or not all(isinstance(v, (str, bool, int)) for v in values):
                continue
            node = entry.props.get(name)
            line = line_of(node) if hasattr(node, "type") else (site[1] if site else 1)
            found.append({"name": name, "kind": "other", "values": [str(v).lower() if isinstance(v, bool) else str(v)
                                                                       for v in values if str(v)],
                          "evidence": {"file": entry.file.rel if entry.file is not None else site[0], "line": line},
                          "scope": "route"})
        return found

    def auth_evidence(self, roots, declarations, unresolved_hooks, startup_hooks):
        """Use request data and rejecting control flow, independently of project symbol names."""
        checks, conditions = set(), set()
        transports = set()
        bearer_required = False
        inspected = {}
        remaining = 1800

        def location(function, node, kind):
            return function.file.rel, line_of(node), kind

        def known(node, ctx):
            if node is None:
                return None
            if node.type == "parenthesized_expression" and node.named_children:
                return known(node.named_children[0], ctx)
            if node.type == "binary_expression":
                op = text(node.child_by_field_name("operator"), ctx.file.src)
                if op in {"&&", "||"}:
                    left = known(node.child_by_field_name("left"), ctx)
                    right = known(node.child_by_field_name("right"), ctx)
                    if (op == "&&" and False in (left, right)) or (op == "||" and True in (left, right)):
                        return op == "||"
                    return left if left is right else None
            value = self._value(node, ctx)
            return value.value if isinstance(value, Const) and type(value.value) is bool else None

        def inspect(function, req_indices, reply_index, depth, reachable=True, conditional=False, arguments=(),
                    signature_only=False):
            nonlocal remaining, bearer_required
            if not function.node or not req_indices or depth > 4 or remaining <= 0:
                return False, False
            key = (function.file.rel, function.node.id, req_indices, reply_index, reachable, conditional, arguments,
                   signature_only)
            if key in inspected:
                return inspected[key]
            inspected[key] = False, False
            ctx = (self.bind(function, [None if item is None else Const(item) for item in arguments], depth)
                   if arguments else Ctx(function.file, function.env or {}, function.this))
            src = function.file.src
            params = {i: text(pattern, src) for i, pattern, *_ in param_patterns(function.node)
                      if pattern is not None and pattern.type == "identifier"}
            requests = {params[i] for i in req_indices if i in params}
            reply = params.get(reply_index)
            aliases = set()
            transport_aliases = {}
            used = denied = skipped = False

            def credential_source(node):
                if node is None or node.type not in {"member_expression", "subscript_expression"}:
                    return None
                base = text(node.child_by_field_name("object"), src)
                prop = node.child_by_field_name("property") or node.child_by_field_name("index")
                value = self._value(prop, ctx) if node.type == "subscript_expression" else None
                name = (value.value if isinstance(value, Const) and isinstance(value.value, str)
                        else text(prop, src) if node.type == "member_expression" and prop is not None else None)
                if name and name.lower() == "authorization" and any(base == req + ".headers" for req in requests):
                    return "authorization_header", None
                if any(base == req + ".cookies" for req in requests):
                    return "request_cookie", name
                return None

            def transport_of(node, depth=0):
                node = self._strip(node)
                if node is None or depth >= 10:
                    return None
                if source := credential_source(node):
                    return source
                if node.type == "identifier":
                    return transport_aliases.get(text(node, src))
                if node.type == "binary_expression" and text(node.child_by_field_name("operator"), src) in {"??", "||"}:
                    fallback = self._value(node.child_by_field_name("right"), ctx)
                    if isinstance(fallback, Const) and fallback.value in (None, ""):
                        return transport_of(node.child_by_field_name("left"), depth + 1)
                if node.type != "call_expression":
                    return None
                member = node.child_by_field_name("function")
                if member is None or member.type != "member_expression":
                    return None
                method = text(member.child_by_field_name("property"), src)
                base = self._strip(member.child_by_field_name("object"))
                args = self.ev.args_of(node)
                if method == "trim" and not args:
                    return transport_of(base, depth + 1)
                if method == "startsWith" and len(args) == 1 and string_value(args[0], src) == "Bearer ":
                    if transport_of(base, depth + 1) == ("authorization_header", None):
                        return "bearer", None
                if method in {"exec", "test"} and len(args) == 1 and base is not None and base.type == "regex":
                    pattern = text(base.child_by_field_name("pattern"), src)
                    flags = text(base.child_by_field_name("flags"), src)
                    if (re.match(r"^\^Bearer(?:\\s[+]| +)", pattern) and "|" not in pattern and "m" not in flags
                            and transport_of(args[0], depth + 1) == ("authorization_header", None)):
                        return "bearer", None
                return None

            def cred(node, active, conditional):
                nonlocal denied
                if node is None or node.type in FUNCTION_TYPES:
                    return False
                if node.type == "identifier":
                    return text(node, src) in aliases
                if source := credential_source(node):
                    if active:
                        conditions.add(source[0])
                        transports.add(source)
                    return True
                if node.type == "call_expression":
                    args = node.child_by_field_name("arguments")
                    items = [arg for arg in args.named_children if arg.type != "comment"] if args else []
                    passed = tuple(i for i, arg in enumerate(items) if text(arg, src) in requests)
                    if passed:
                        callee = self._value(node.child_by_field_name("function"), ctx)
                        if isinstance(callee, FuncV):
                            values = [None if i in passed else self._value(arg, ctx) for i, arg in enumerate(items)]
                            literals = tuple(value.value if isinstance(value, Const) and type(value.value) in (str, int, bool)
                                             else None for value in values)
                            reads, rejects = inspect(callee, passed, None, depth + 1, active, conditional, literals)
                            denied |= rejects and active
                            if reads:
                                return True
                # Read every branch to detect competing credential carriers.
                return any([cred(child, active, conditional) for child in node.named_children])

            def missing_value(predicate, wrong_scheme=False):
                """Evaluate credential guards with an absent credential or a non-Bearer authorization header."""
                if predicate is None:
                    return None
                predicate = self._strip(predicate)
                if predicate is None:
                    return None
                transport = transport_of(predicate)
                if transport == ("bearer", None):
                    return False
                if wrong_scheme and transport == ("authorization_header", None):
                    return True
                if credential_source(predicate) or (predicate.type == "identifier" and text(predicate, src) in aliases):
                    if wrong_scheme:
                        return None
                    return False
                if predicate.type == "unary_expression" and text(predicate.child_by_field_name("operator"), src) == "!":
                    value = missing_value(predicate.child_by_field_name("argument"), wrong_scheme)
                    return None if value is None else not value
                if predicate.type == "binary_expression":
                    op = text(predicate.child_by_field_name("operator"), src)
                    if op in {"&&", "||"}:
                        left = missing_value(predicate.child_by_field_name("left"), wrong_scheme)
                        right = missing_value(predicate.child_by_field_name("right"), wrong_scheme)
                        if (op == "&&" and False in (left, right)) or (op == "||" and True in (left, right)):
                            return op == "||"
                        return left if left is right else None
                return known(predicate, ctx)

            def reject(node):
                if node.type == "throw_statement" and node.named_children:
                    value = self._value(node.named_children[0], ctx)
                    if value is not None:
                        status = self.ev.member(value, "status")
                        if isinstance(status, Const) and status.value in (401, 403):
                            return status.value
                if node.type in {"return_statement", "expression_statement"} and reply:
                    send = node.named_children[0] if node.named_children else None
                    member = send.child_by_field_name("function") if send is not None else None
                    if member is None or text(member.child_by_field_name("property"), src) != "send":
                        return None
                    call = member.child_by_field_name("object")
                    method = call.child_by_field_name("function") if call is not None else None
                    if method is None or text(method.child_by_field_name("object"), src) != reply:
                        return None
                    if text(method.child_by_field_name("property"), src) not in {"code", "status"}:
                        return None
                    args = call.child_by_field_name("arguments")
                    value = self._value(args.named_children[0], ctx) if args and args.named_children else None
                    if isinstance(value, Const) and value.value in (401, 403):
                        return value.value
                return None

            def visit(node, active, credential_guard=False, conditional=False, bearer_guard=False):
                nonlocal remaining, used, denied, skipped, bearer_required
                if node is None or node.type in FUNCTION_TYPES or remaining <= 0:
                    return
                remaining -= 1
                if node.type in {"statement_block", "else_clause", "lexical_declaration", "variable_declaration"}:
                    for child in node.named_children:
                        visit(child, active, credential_guard, conditional, bearer_guard)
                        if child.type in {"throw_statement", "return_statement"}:
                            break
                        if child.type == "if_statement":
                            predicate = child.child_by_field_name("condition")
                            decision = missing_value(predicate)
                            for branch, branch_value in (("consequence", True), ("alternative", False)):
                                branch_node = child.child_by_field_name(branch)
                                if branch_node is not None and decision is not (not branch_value):
                                    conditional |= any(part.type == "return_statement" for part in _walk(branch_node))
                    return
                if node.type == "if_statement":
                    predicate = node.child_by_field_name("condition")
                    reads = cred(predicate, active, conditional)
                    decision = known(predicate, ctx)
                    if reads:
                        used |= active
                        skipped |= not active
                        if active:
                            checks.add(location(function, predicate, "credential_check"))
                    # A runtime predicate involving something other than credential presence
                    # may still admit an unauthenticated request.
                    missing = missing_value(predicate) if reads else decision
                    bearer_failure = (missing_value(predicate, wrong_scheme=True)
                                      if reads and any(transport_of(part) == ("bearer", None)
                                                       for part in _walk(predicate)) else None)
                    for branch, branch_value in (("consequence", True), ("alternative", False)):
                        visit(node.child_by_field_name(branch), active and decision is not (not branch_value),
                              credential_guard or reads,
                              conditional or missing is not branch_value,
                              bearer_guard or bearer_failure is branch_value)
                    return
                assignment = node.named_children[0] if node.type == "expression_statement" and node.named_children else node
                if assignment.type == "variable_declarator":
                    name, expr = assignment.child_by_field_name("name"), assignment.child_by_field_name("value")
                elif assignment.type == "assignment_expression":
                    name, expr = assignment.child_by_field_name("left"), assignment.child_by_field_name("right")
                else:
                    name, expr = None, node
                reads = cred(expr, active, conditional)
                if reads:
                    used |= active
                    skipped |= not active
                    if active:
                        checks.add(location(function, node, "credential_read"))
                if active and name is not None and name.type == "identifier":
                    name = text(name, src)
                    if reads and expr.type != "unary_expression":
                        aliases.add(name)
                    elif not conditional:
                        aliases.discard(name)
                    # A conditional reassignment cannot establish the transport of the value after the branch.
                    if not conditional and (transport := transport_of(expr)) is not None:
                        transport_aliases[name] = transport
                    else:
                        transport_aliases.pop(name, None)
                if credential_guard or reads:
                    status = reject(node)
                    if status is not None:
                        denied |= active and not conditional
                        bearer_required |= active and not conditional and bearer_guard
                        skipped |= not active
                        if active:
                            checks.add(location(function, node, str(status)))

            if not signature_only:
                visit(function.node.child_by_field_name("body"), reachable, conditional=conditional)
            if depth == 0 and reachable and not conditional and not denied:
                signature = self.signatures.rejected_guard(function, ctx, params.get(0), reject)
                if signature is not None:
                    predicate, statement, status = signature
                    conditions.add("request_signature")
                    checks.add(location(function, predicate, "credential_check"))
                    checks.add(location(function, statement, str(status)))
                    used = denied = True
            if skipped:
                conditions.add("credential_branch_skipped")
            inspected[key] = used or skipped, denied
            return inspected[key]

        read, denied = False, False
        for root in roots:
            used, rejects = inspect(root, (0,), 1, 0)
            read |= used
            denied |= rejects
        if not denied and not unresolved_hooks:
            for hook in self.signature_hooks:
                if isinstance(hook, FuncV) and self.instance_names(hook, {0}):
                    used, rejects = inspect(hook, (0,), 1, 0, signature_only=True)
                    read |= used
                    denied |= rejects
        active = bool(checks)
        bypass = bool(declarations and "credential_branch_skipped" in conditions)
        mode = "required" if denied else "unknown"
        if not denied and not unresolved_hooks and remaining > 0 and bypass:
            mode = "optional" if active and not any(kind in {"401", "403"} for _, _, kind in checks) else (
                "anonymous" if read and not active else "unknown")
        evidence = {"mode": mode, "conditions": sorted(conditions),
                    "declarations": [{"name": item["name"], "values": item["values"], "source": item["evidence"]}
                                     for item in declarations],
                    "checks": [{"kind": kind, "file": file, "line": line} for file, line, kind in sorted(checks)]}
        security = None
        if unresolved_hooks or remaining <= 0 or mode == "unknown" or "request_signature" in conditions:
            return evidence, security
        route_transports = set(transports)
        transports.clear()
        if any(not isinstance(hook, FuncV) or not self.instance_names(hook, {0})
               or any(inspect(hook, (0,), 1, 0)) for hook in startup_hooks) or transports or remaining <= 0:
            return evidence, security
        if mode == "anonymous" and not route_transports:
            security = {"mode": mode}
        elif len(route_transports) == 1 and mode in {"required", "optional"}:
            carrier, name = next(iter(route_transports))
            if carrier == "request_cookie" and name and re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
                security = {"mode": mode, "scheme": {"type": "apiKey", "in": "cookie", "name": name}}
            elif carrier == "authorization_header" and mode == "required" and bearer_required:
                security = {"mode": mode, "scheme": {"type": "http", "scheme": "bearer"}}
        return evidence, security

    @staticmethod
    def parameters(schema: dict) -> list[dict]:
        out = []
        for key, location in (("params", "path"), ("querystring", "query"), ("query", "query"), ("headers", "header")):
            part = schema.get(key)
            if not isinstance(part, dict):
                continue
            required = set(part.get("required") or [])
            for name, child in (part.get("properties") or {}).items():
                out.append({"name": name, "in": location, "required": location == "path" or name in required,
                            "schema": child if isinstance(child, dict) else {}})
        return out

    @staticmethod
    def body(schema: dict) -> dict:
        body = schema.get("body")
        return {"application/json": body} if isinstance(body, dict) else {}

    @staticmethod
    def responses(schema: dict) -> dict:
        response = schema.get("response")
        if not isinstance(response, dict):
            return {}
        out = {}
        for code, value in response.items():
            code = str(code)
            if re.fullmatch(r"[1-5](?:\d\d|xx|XX)|default", code) and isinstance(value, dict):
                out[code.upper() if "x" in code.lower() else code] = [{"media_type": "application/json", "schema": value}]
        return out


def fastify_operations(adapter, files, packages) -> tuple[list[dict], list[dict]]:
    reader = FastifyReader(adapter, files)
    reader.run(packages)
    unique, seen = [], set()
    for op in reader.ops:
        key = (op["service"], op["method"], op["path"], op["registration_site"])
        if key not in seen:
            seen.add(key)
            unique.append(op)
    return unique, reader.issues


def _walk(node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.named_children))
