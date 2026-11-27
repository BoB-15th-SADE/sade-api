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
    ArrV, CallV, Const, Ctx, ExtV, FuncV, ModuleV, ObjV, Unknown, activate,
)
from sade_code_worker.scan.node.engine.node_index import (
    FUNCTION_TYPES, line_of, param_patterns, pattern_names, string_value, text,
)

VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "all"}
# methods that return the same instance (or a typed view of it): const typed = app.withTypeProvider<…>()
SAME_INSTANCE = {"withTypeProvider", "after", "setValidatorCompiler", "setSerializerCompiler", "decorate",
                 "decorateRequest", "decorateReply", "addHook", "setErrorHandler", "setNotFoundHandler"}
WRAPPERS = ("await_expression", "parenthesized_expression", "as_expression", "non_null_expression",
            "satisfies_expression", "type_assertion")
AUTOLOAD = {"@fastify/autoload", "fastify-autoload"}
PLUGIN_WRAPPERS = {"fastify-plugin"}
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
    def __init__(self, adapter, files: dict[str, str]):
        self.a, self.ev, self.files = adapter, adapter.ev, files
        self.ops: list[dict] = []
        self.issues: list[dict] = []
        self.seen: set = set()
        # fastify.decorate(name, value): the values every plugin's instance, `this` in a route handler and
        # request.server / reply.server carry (encapsulation is not modelled: one set for the scan)
        self.decorations: dict = {}
        self.shared_schemas: dict = {}        # fastify.addSchema({ $id, … }): $id -> schema, for { $ref: 'id#' }
        self.instance = ObjV(None, None, None, self.decorations, complete=False)

    # ---------- values ----------
    def _value(self, node, ctx):
        try:
            return self.ev.deref(self.ev.ev(node, ctx))
        except Exception:
            return None

    def _py(self, value, depth=0):
        """An evaluated literal as plain data (JSON Schema objects); None for anything not static."""
        value = self.ev.deref(value) if value is not None else None
        if depth > 12:
            return None
        if isinstance(value, Const):
            return value.value
        if isinstance(value, ArrV) and value.complete:
            return [self._py(item, depth + 1) for item in value.items]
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
                out[key] = self._py(self.ev.obj_get(value, key), depth + 1)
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
    def root_instances(self):
        for rel in sorted(self.a.ix.files):
            f = self.a.ix.files[rel]
            if b"fastify" not in f.src.lower():
                continue
            stack = [f.root]
            while stack:
                node = stack.pop()
                stack.extend(node.named_children)
                if node.type != "variable_declarator":
                    continue
                value = node.child_by_field_name("value")
                name = node.child_by_field_name("name")
                while value is not None and value.type in ("await_expression", "parenthesized_expression"):
                    value = value.named_children[0] if value.named_children else None
                if value is None or value.type != "call_expression" or name is None or name.type != "identifier":
                    continue
                callee = self._value(value.child_by_field_name("function"), Ctx(f, {}))
                if isinstance(callee, ExtV) and callee.module == "fastify" and tuple(callee.path) in ((), ("default",), ("fastify",), ("Fastify",)):
                    scope = node
                    while scope.parent is not None and scope.type not in ("program", "statement_block"):
                        scope = scope.parent
                    yield f, scope, {text(name, f.src)}

    def caller_ctx(self, f, scope) -> Ctx:
        """The application is built inside a function (buildApp(deps)): bind its parameters to the values of the
        place that calls it (server.ts: buildApp(await buildDeps(config))), so dependencies handed to the route
        modules (deps.db, deps.kv) are known in the handlers. Without a caller in the scan: unbound."""
        function = scope.parent
        while function is not None and function.type not in FUNCTION_TYPES:
            function = function.parent
        if function is None:
            return Ctx(f, {})
        name_node = function.child_by_field_name("name")
        if name_node is None and function.parent is not None and function.parent.type == "variable_declarator":
            name_node = function.parent.child_by_field_name("name")
        if name_node is None:
            return Ctx(f, {})
        name = text(name_node, f.src)
        target = FuncV(function, f, {}, None, name)
        for rel in sorted(self.a.ix.files):
            caller_file = self.a.ix.files[rel]
            if name.encode() not in caller_file.src or "/test" in "/" + rel or ".spec." in rel or ".test." in rel:
                continue
            stack = [caller_file.root]
            while stack:
                node = stack.pop()
                stack.extend(node.named_children)
                if node.type != "call_expression":
                    continue
                fn = node.child_by_field_name("function")
                if fn is None or text(fn, caller_file.src).rsplit(".", 1)[-1] != name:
                    continue
                enclosing = node.parent
                while enclosing is not None and enclosing.type not in FUNCTION_TYPES:
                    enclosing = enclosing.parent
                outer = Ctx(caller_file, {})
                if enclosing is not None:
                    holder = FuncV(enclosing, caller_file, {}, None, "")
                    outer = Ctx(caller_file, activate({}, caller_file, enclosing), None, 1)
                    del holder
                callee = self._value(fn, outer)
                if isinstance(callee, FuncV) and callee.node is not None and callee.node.id == function.id:
                    values = [self._value(arg, outer) for arg in self.ev.args_of(node)]
                    return self.bind(target, values, 0)
        return Ctx(f, {})

    def cli_roots(self, packages):
        """fastify-cli: "fastify start [options] app.js" runs the default export of app.js as the root plugin."""
        for package in packages:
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

    def run(self, packages) -> None:
        for f, scope, names in self.root_instances():
            self.visit(scope, f, names, "", self.caller_ctx(f, scope), 0)
        for function in self.cli_roots(packages):
            self.visit_function(function, "", 0, {0}, [self.instance])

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

    def instance_names(self, function: FuncV, indexes: set[int]) -> set[str]:
        params = [pattern for _, pattern, *_ in param_patterns(function.node)]
        return {text(params[i], function.file.src) for i in indexes
                if i < len(params) and params[i] is not None and params[i].type == "identifier"}

    def visit_function(self, function: FuncV, prefix: str, depth: int, indexes: set[int], values: list) -> None:
        names = self.instance_names(function, indexes)
        if not names:
            return
        signature = tuple(self.ev.sig(value) if value is not None else None for value in values) \
            if hasattr(self.ev, "sig") else ()
        key = (function.file.rel, function.node.start_byte, prefix, signature)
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
        if node.type == "identifier":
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
            if node.type in FUNCTION_TYPES and node is not scope and (
                    node.type in ("function_declaration", "generator_function_declaration", "method_definition")
                    or node.parent is not None and node.parent.type in ("return_statement", "variable_declarator")):
                continue          # defined here, run elsewhere (a factory's returned route function): read at its calls
            if node.type == "for_in_statement" and self.each_item(node, f, names, prefix, ctx, depth, factories):
                continue          # read once per item of a collection known statically
            if node.type == "call_expression" and self.each_call(node, f, names, prefix, ctx, depth, factories):
                continue
            stack.extend(reversed(node.named_children))
            if node.type == "variable_declarator":
                name, value = node.child_by_field_name("name"), self._strip(node.child_by_field_name("value"))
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
            if fn.type == "member_expression" and self._instance_expr(fn.child_by_field_name("object"), f, names):
                method = text(fn.child_by_field_name("property"), f.src)
                if method in VERBS:
                    self.shorthand(node, f, method, args, prefix, ctx)
                elif method == "route" and args:
                    self.route(node, f, args[0], prefix, ctx)
                elif method == "register" and args:
                    self.register(node, f, args, prefix, ctx, depth)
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
                    self.visit_closure(produced, inner_names, prefix, depth + 1, values, node, f)
                continue
            # a helper that receives the instance: routes(app) / setup(fastify, deps)
            indexes = {index for index, arg in enumerate(args) if self._instance_expr(arg, f, names)}
            if indexes:
                target = self._value(fn, ctx)
                if isinstance(target, FuncV) and target.node is not None:
                    self.visit_function(target, prefix, depth + 1, indexes, [self._value(arg, ctx) for arg in args])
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
        for item in items[:500]:
            env = activate(ctx.env, f, node)
            for name, path, default, _ in pattern_names(left, f.src):
                try:
                    env[(f.rel, node.id, name)] = self.ev.destructure(item, path, default, ctx)
                except Exception:
                    env[(f.rel, node.id, name)] = Unknown("loop item")
            self.visit(body, f, names, prefix, Ctx(f, env, ctx.this, ctx.depth, ctx.conditions), depth, factories)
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
            self.visit(body if body.type == "statement_block" else callback.node, callback.file, names, prefix, inner,
                       depth, factories)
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
        key = (produced.file.rel, produced.node.start_byte, prefix, f.rel, call.start_byte)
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
                given = self._py(self.ev.obj_get(options, key)) if isinstance(options, ObjV) and key in options.props else None
                if key in (options.props if isinstance(options, ObjV) else {}):
                    where = _path(prefix, given) if isinstance(given, str) else "a prefix the scan cannot compute"
                    self.issues.append({"code": "FRAMEWORK_UNSUPPORTED", "at": "/apis",
                                        "detail": f"{f.rel}:{line_of(node)}: {plugin_value.module} registered under "
                                                  f"{where} serves routes of its own; they are not listed"})
                    break
            return
        function, wrapped = self._plugin(plugin_value)
        if function is None:
            self.issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                                "detail": f"{f.rel}:{line_of(node)}: Fastify plugin {text(args[0], f.src)[:80]} is not "
                                          f"statically known; its routes are not listed"})
            return
        own = self._py(self.ev.obj_get(options, "prefix")) if isinstance(options, ObjV) and "prefix" in options.props else None
        if isinstance(options, ObjV) and "prefix" in options.props and not isinstance(own, str):
            self.issues.append({"code": "PATH_PREFIX_UNRESOLVED", "at": "/apis",
                                "detail": f"{f.rel}:{line_of(node)}: register() prefix is not static; routes are listed without it"})
            own = None
        self.visit_function(function, prefix if wrapped or not own else _path(prefix, own), depth + 1, {0},
                            [self.instance])

    def autoload(self, node, f, options, prefix, ctx, depth) -> None:
        directory = None
        if isinstance(options, ObjV) and "dir" in options.props:
            raw = options.props["dir"]
            literal = [string_value(child, f.src) for child in (raw.named_children if hasattr(raw, "named_children") else [])
                       if child.type == "string"] if hasattr(raw, "type") and raw.type == "call_expression" else []
            arguments = raw.child_by_field_name("arguments") if hasattr(raw, "type") and raw.type == "call_expression" else None
            if arguments is not None:
                literal = [string_value(child, f.src) for child in arguments.named_children if child.type == "string"]
            if literal:
                directory = posixpath.normpath(posixpath.join(posixpath.dirname(f.rel), *literal))
        if directory is None:
            self.issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                                "detail": f"{f.rel}:{line_of(node)}: @fastify/autoload folder is not static; its routes are not listed"})
            return
        extra = ""
        nested = self.ev.deref(self.ev.obj_get(options, "options")) if "options" in options.props else None
        if isinstance(nested, ObjV) and "prefix" in nested.props:
            extra = self._py(self.ev.obj_get(nested, "prefix")) or ""
        base = _path(prefix, extra) if extra else prefix
        candidates = sorted(rel for rel in self.a.ix.files if rel.startswith(directory + "/") and SOURCE.search(rel)
                            and not re.search(r"(?:^|/)_|\.d\.ts$", rel[len(directory) + 1:]))
        if not candidates:                     # a TypeScript project scanned from src/ while dir points at dist/
            alt = re.sub(r"(^|/)dist(/|$)", r"\1src\2", directory)
            candidates = sorted(rel for rel in self.a.ix.files if rel.startswith(alt + "/") and SOURCE.search(rel))
            directory = alt
        # @fastify/autoload options: dirNameRoutePrefix (false: the folder is not part of the path), matchFilter /
        # ignoreFilter (a function of the file path, evaluated per file; a result the scan cannot compute keeps it)
        folder_prefix = True
        if isinstance(options, ObjV) and "dirNameRoutePrefix" in options.props:
            folder_prefix = self._py(self.ev.obj_get(options, "dirNameRoutePrefix")) is not False
        filters = {}
        for key in ("matchFilter", "ignoreFilter"):
            if isinstance(options, ObjV) and key in options.props:
                filters[key] = self.ev.deref(self.ev.obj_get(options, key))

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
                continue
            plugin_prefix = base if wrapped else _path(base, "/" + folder) if folder else base
            if isinstance(own, str) and not wrapped:
                plugin_prefix = _path(plugin_prefix, own)
            self.visit_function(function, plugin_prefix, depth + 1, {0}, [self.instance])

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
        try:
            schema = self._py(self.ev.obj_get(options, "schema")) if options is not None and "schema" in options.props else None
            assumed = list(dict.fromkeys(self.ev.assume_present))
        finally:
            self.ev.assume_present = None
        schema = self.shared(schema) if isinstance(schema, dict) else {}
        hooks = []
        for hook in ("onRequest", "preValidation", "preHandler"):
            if options is not None and hook in options.props:
                raw = options.props[hook]
                items = raw.named_children if hasattr(raw, "type") and raw.type == "array" else [raw] if hasattr(raw, "type") else []
                hooks.extend(item for item in items if item.type != "comment")
        declared = self.declared_auth(options, url)
        hook_functions = []           # what runs before the handler for this route: traced as part of the API's flow
        for hook in hooks:
            value = self._value(hook, options.ctx or Ctx(options.file, {})) if options is not None else None
            for item in (value.items if isinstance(value, ArrV) else [value]):
                item = self.ev.deref(item) if item is not None else None
                if isinstance(item, FuncV) and item.node is not None:
                    hook_functions.append(item)
        path = _path(prefix, url)
        site = getattr(self, "call_site", None)
        wrapper = None
        if site is not None:
            if not isinstance(handler, FuncV) or handler.node is None or handler.file.rel == f.rel:
                chosen = next((value for value in reversed(site[2]) if isinstance(value, FuncV)), handler)
                if chosen is not handler and isinstance(handler, FuncV) and handler.node is not None:
                    wrapper = handler       # route('x', h) wraps h: what the wrapper itself calls (loadUser …) also runs
                handler = chosen
        for method in methods:
            method = "*" if method == "ALL" else method
            where = {"file": site[0], "line": site[1]} if site is not None else {"file": f.rel, "line": line_of(node)}
            op = {"id": f"fastify:{where['file']}:{where['line']}:{method}:{path}", "service": self.a.service_of(where["file"]),
                  "method": method, "path": path, "source": where,
                  "handler": (handler.name if isinstance(handler, FuncV) and handler.name else "(inline handler)"),
                  "framework": "fastify", "parameters": self.parameters(schema), "request_bodies": self.body(schema),
                  "responses": self.responses(schema), "diagnostics": [],
                  "access": {"wrappers": [{"name": text(hook, f.src)[:120], "kind": "other", "values": [],
                                           "evidence": {"file": f.rel, "line": line_of(hook)}, "scope": "route"}
                                          for hook in hooks] + declared}}
            if assumed:
                op["diagnostics"].append({"code": "SCHEMA_ASSUMED", "at": "/fields/responses" if "response" in schema else "",
                                          "file": f.rel, "line": line_of(node), "shared": True,
                                          "message": "The route schema is chosen by a condition the scan cannot compute ("
                                                     + "; ".join(assumed) + "); the schema it would add is shown."})
            if isinstance(handler, FuncV) and handler.node is not None:
                self.a.handler_funcs[op["id"]] = self.as_route_handler(handler)
                if wrapper is not None:
                    self.a.wrapper_funcs[op["id"]] = wrapper
            if hook_functions:
                self.a.hook_funcs[op["id"]] = hook_functions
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
        key = (op["service"], op["method"], op["path"], op["source"]["file"], op["source"]["line"])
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
