"""6-6 / 6-7 for Node.js: from each API handler, follow the calls the evaluator resolves and record HTTP and
database edges, plus the calls between source functions (call_graph).

A call is followed when the evaluator names its target: a function or method in source (Nest constructor
injection, `this.helper()`, an imported function, a callback passed to then / map — every call written in the
handler's body is read, nested callbacks included). It is a sink when its receiver comes from a client library:
  HTTP  fetch, axios (and axios.create instances with baseURL), node-fetch, got, undici, superagent, Nest HttpService
  DB    Prisma, TypeORM (Repository, DataSource), Mongoose, Sequelize, Knex, pg, mysql2
Otherwise, when the code clearly calls something of its own (`this.x.y()`, an imported local function) and the
target is not known: CALL_TARGET_UNRESOLVED. Calls into JavaScript built-ins and unknown libraries are left alone.
"""

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from sade_code_worker.scan import call_probe
from sade_code_worker.scan.node.engine.node_eval import (
    ArrV, BudgetExceeded, CallV, ClassV, Const, Ctx, ExtV, FuncV, InstV, MemberV, ObjV, Unknown, activate,
)
from sade_code_worker.scan.node.engine.node_index import FUNCTION_TYPES, line_of, param_patterns, pattern_names, string_value, text
from sade_code_worker.scan.node.flow_sdks import ClientInitializations, direct_contentful_read, sdk_host

CALL_LIMIT = 100
# One source function may now have multiple distinct request URL and adapter bindings.
CALL_CONTEXT_LIMIT = 4 * CALL_LIMIT
# A literal Express mount does not provide a sibling's named path parameter. Keep the branch if
# source instead populates the params object, or aliases it so subsequent writes cannot be ruled out.
CUSTOM_ROUTE_PARAMS = re.compile(
    rb"""(?:\.params|\[['"]params['"]\])\s*(?:(?:\.\w+|\[[^\]\n]*\])\s*)?(?:=(?!=)|\+=|\|\|=|\?\?=)"""
    rb"|(?:Object\.assign|Reflect\.set|Object\.defineProperty)\s*\(\s*[\w.]+\.params\b"
    rb"|\b\w+\s*=\s*[\w.]+\.params\s*[,;\n]"
)
TOOLING = re.compile(r"/(?:scripts?|seeds?|seeders?|migrations?|fixtures|__fixtures__|tools)/|/seed[^/]*\.[cm]?[jt]s$")
HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options"}
HTTP_LIBRARIES = {"global": "fetch", "node-fetch": "node-fetch", "undici": "undici", "axios": "axios", "got": "got",
                  "superagent": "superagent", "@nestjs/axios": "@nestjs/axios HttpService", "request": "request",
                  "request-promise": "request-promise", "cross-fetch": "cross-fetch", "isomorphic-fetch": "isomorphic-fetch"}
DB_LIBRARIES = {"@prisma/client": "prisma", "typeorm": "typeorm", "mongoose": "mongoose", "@nestjs/mongoose": "mongoose",
                "sequelize": "sequelize", "sequelize-typescript": "sequelize", "knex": "knex", "pg": "pg", "mongodb": "mongodb",
                "mysql2": "mysql2", "mysql2/promise": "mysql2", "mysql": "mysql2", "postgres": "postgres",
                "ioredis": "redis", "redis": "redis", "drizzle-orm": "drizzle", "kysely": "kysely"}
# Kysely query builders: the verb that starts a chain, and whether it writes
KYSELY_VERBS = {"selectFrom": "read", "insertInto": "write", "replaceInto": "write", "updateTable": "write",
                "deleteFrom": "write", "mergeInto": "write"}
KYSELY_TERMINALS = {"execute", "executeTakeFirst", "executeTakeFirstOrThrow", "stream"}
PRISMA_RAW = {"$queryRaw", "$queryRawUnsafe", "$executeRaw", "$executeRawUnsafe"}
PRISMA_MODEL = {
    "findUnique", "findUniqueOrThrow", "findFirst", "findFirstOrThrow", "findMany",
    "count", "aggregate", "groupBy", "create", "createMany", "createManyAndReturn",
    "update", "updateMany", "updateManyAndReturn", "upsert", "delete", "deleteMany",
    "findRaw", "aggregateRaw",
}
TYPEORM_READ_TERMINALS = {"getOne", "getOneOrFail", "getMany", "getManyAndCount", "getCount", "getExists",
                         "getRawOne", "getRawMany", "getRawAndEntities", "stream"}
TYPEORM_BUILDER_WRITES = {"insert", "update", "delete", "softDelete", "restore"}
REDIS_READ = {"get", "mget", "hget", "hgetall", "hmget", "exists", "smembers", "sismember", "lrange", "zrange",
              "zrangebyscore", "zscore", "keys", "scan", "ttl", "pttl", "llen", "scard", "zcard", "getex", "strlen"}
REDIS_IGNORED = {"connect", "quit", "disconnect", "on", "once", "off", "duplicate", "pipeline", "multi", "exec",
                 "ping", "status", "subscribe", "psubscribe", "unsubscribe", "select"}
DRIZZLE_WRITE = {"insert", "update", "delete"}
MONGOOSE_FIND_WRITES = {
    "findByIdAndDelete", "findByIdAndRemove", "findByIdAndUpdate",
    "findOneAndDelete", "findOneAndRemove", "findOneAndReplace", "findOneAndUpdate",
}
MONGOOSE_QUERY_WRITES = MONGOOSE_FIND_WRITES | {
    "deleteMany", "deleteOne", "remove", "replaceOne", "update", "updateMany", "updateOne",
}
# Document setters and array operations affect local state; save/update perform the persistence.
MONGOOSE_MEMORY_METHODS = {
    "push", "pull", "unshift", "shift", "pop", "splice", "addToSet", "nonAtomicPush",
    "indexOf", "lastIndexOf", "includes", "set", "markModified", "unmarkModified",
}
MONGOOSE_DOCUMENT_MEMORY = {"set", "markModified", "unmarkModified"}
MONGOOSE_DOCUMENT_RESULTS = MONGOOSE_FIND_WRITES | {"findById", "findOne", "create", "hydrate"}
MONGOOSE_ARRAY_RESULTS = {"find", "insertMany", "aggregate", "distinct"}
MONGOOSE_RESULT_MODIFIERS = {"exec", "lean", "select", "where", "equals", "in", "populate", "sort",
                             "limit", "skip", "setOptions", "setQuery", "setUpdate", "save"}
READ = re.compile(r"^(?:find|get|count|aggregate|exists|query|select|where|first|pluck|distinct|search|load|read|"
                  r"groupBy|sum|avg|min|max|paginate|lean|populate|exec)", re.I)
WRITE = re.compile(r"^(?:create|insert|save|update|upsert|delete|remove|destroy|increment|decrement|bulk|restore|"
                   r"replace|truncate|drop|softDelete|softRemove|merge|set|push|pull)", re.I)
BUILTIN_METHODS = {"toString", "valueOf", "toISOString", "toJSON", "toFixed", "toLowerCase", "toUpperCase",
                   "trim", "split", "join", "map", "filter", "reduce", "forEach", "find", "some", "every", "includes",
                   "push", "slice", "concat", "keys", "values", "entries", "getTime", "localeCompare", "padStart",
                   "replace", "startsWith", "endsWith", "indexOf", "flat", "flatMap", "sort", "then", "catch", "finally"}
BUILTIN_ROOTS = {"JSON", "Math", "Object", "Array", "Promise", "console", "Number", "String", "Boolean", "Date",
                 "Reflect", "Buffer", "process", "Symbol", "Error", "RegExp", "Map", "Set", "parseInt", "parseFloat",
                 "setTimeout", "setInterval", "clearTimeout", "require", "super", "res", "req", "next"}


@dataclass
class Sink:
    kind: str                         # "http" | "db"
    library: str
    method: str | None = None
    url: str | None = None
    url_known: bool = False
    path_known: bool = False
    operation: str | None = None
    table: str | None = None
    entity: str | None = None
    receiver: str = ""
    call: str = ""
    query: str | None = None
    unresolved: str | None = None
    entry_origin: dict | None = None
    conditional: bool = False
    ir: dict | None = field(default=None, repr=False, compare=False)   # shared-IR shadow mode: Call fact parts


@dataclass
class FlowResult:
    edges: list = field(default_factory=list)            # (entry api | None, sink, call site, via)
    issues: list = field(default_factory=list)
    functions: list = field(default_factory=list)
    graph_edges: set = field(default_factory=set)
    sites: set = field(default_factory=set)


class FlowTracer:
    def __init__(self, adapter):
        self.a = adapter
        self.ev = adapter.ev
        self.ix = adapter.ix
        self.compiler_calls = getattr(adapter, "compiler_calls", None)
        self._client_modules = set()
        for rel, module in self.ix.files.items():
            if self.ix.package_of(rel) not in adapter.config.get("next_app_roots", ()):
                continue
            for stmt in module.root.named_children:
                if stmt.type in {"comment", "hash_bang_line"}:
                    continue
                if stmt.type != "expression_statement" or not stmt.named_children or stmt.named_children[0].type != "string":
                    break
                if string_value(stmt.named_children[0], module.src) == "use client":
                    self._client_modules.add(rel)
                    break
        # If source can supply additional request parameters, keep mount-dependent branches as candidates.
        self.custom_route_params = any(CUSTOM_ROUTE_PARAMS.search(file.src) for file in self.ix.files.values())
        self.ids: dict = {}
        self.result = FlowResult()
        from sade_code_worker.scan.node.providers import Providers
        from sade_code_worker.scan.node.ts_types import TypeIndex
        self.providers = Providers(adapter)
        self.types = TypeIndex(adapter.ix)
        from .flow_origins import background_origins
        self.background = background_origins(self)
        from .flow_adapters import InjectedMethods
        self.injected = InjectedMethods(self)

    # ---------- values ----------
    def _ctx(self, fv: FuncV) -> Ctx:
        return Ctx(fv.file, activate(fv.env, fv.file, fv.node), fv.this, 1)

    def _invocation(self, target, call, caller):
        """Bind this particular invocation, including destructured parameters and forwarded options."""
        args = self.ev.args_of(call)
        values = []
        for index, arg in enumerate(args):
            if arg.type == "spread_element":
                # f(...xs, 'b'): a known array spreads into its items; otherwise the positions of it and of every later
                # argument are not known, so none of them binds a parameter
                spread = self.ev.deref(self._value(arg, caller))
                if not isinstance(spread, ArrV):
                    values += [Unknown("spread argument")] * (len(args) - index)
                    break
                values += spread.items
                continue
            value = self._value(arg, caller)
            if arg.type == "template_string" and not isinstance(value, Const):
                template, known = self._template_path(arg, caller)
                if known:
                    value = Const(template)
            values.append(value if value is not None else Unknown("unresolved argument"))
        return self._bound_invocation(target, call, caller, values)

    def _bound_invocation(self, target, call, caller, values):
        ctx = self._ctx(target)
        for index, pattern, _, default, _ in param_patterns(target.node):
            if pattern is None:
                continue
            value = ArrV(values[index:], None) if pattern.type == "rest_pattern" else (
                values[index] if index < len(values) else Const(None))
            for name, path, nested_default, _ in pattern_names(pattern, target.file.src):
                fallback = nested_default if path or nested_default is not None else default
                ctx.env[(target.file.rel, target.node.id, name)] = self.ev.destructure(value, path, fallback, ctx)
        return ctx, (caller.file.rel, call.start_byte, tuple(self.ev.sig(value) for value in values))

    def _truth(self, node, ctx):
        try:
            return self.ev.truthy(self.ev.ev(node, ctx))
        except Exception:                            # the evaluator never fails a scan
            return None

    def _same(self, left, right, ctx):
        """switch (subject) { case value: } -> True / False when both are literals, None otherwise."""
        a, b = self._value(left, ctx), self._value(right, ctx)
        if isinstance(a, Const) and isinstance(b, Const):
            return a.value == b.value and type(a.value) is type(b.value)
        return None

    def _value(self, node, ctx):
        try:
            return self.ev.ev(node, ctx)
        except (BudgetExceeded, RecursionError):
            return None
        except Exception:                            # the evaluator never fails a scan
            return None

    def _heritage(self, cls: ClassV):
        heritage = next((child for child in cls.node.children if child.type == "class_heritage"), None)
        if heritage is None:
            return None
        clause = heritage.named_children[0] if heritage.named_children else None
        target = clause.named_children[0] if clause is not None and clause.named_children else clause
        return self.ev.deref(self._value(target, Ctx(cls.file, {}))) if target is not None else None

    def library_root(self, value, depth: int = 0):
        """(module, path, creating call value) of a value coming from a package, or None. The path keeps the
        member names and marks calls "()" and instances "#": axios.create(cfg).post -> ("axios", (create, (), post))."""
        if value is None or depth > 40:              # a query-builder chain is one level per member and call
            return None
        value = self.ev.deref(value) if not isinstance(value, (MemberV, CallV)) else value
        if isinstance(value, ExtV):
            return value.module, tuple(value.path), None
        if isinstance(value, MemberV):
            root = self.library_root(value.base, depth + 1)
            return (root[0], (*root[1], value.prop), root[2]) if root else None
        if isinstance(value, CallV):
            root = self.library_root(value.callee, depth + 1)
            return (root[0], (*root[1], "()"), value) if root else None
        if isinstance(value, InstV):
            cls = value.cls
            if isinstance(cls, ExtV):
                return cls.module, (*cls.path, "#"), value
            if isinstance(cls, ClassV):
                parent = self._heritage(cls)
                if isinstance(parent, ExtV):
                    return parent.module, (*parent.path, "#"), value
        if isinstance(value, ClassV):
            parent = self._heritage(value)
            if isinstance(parent, ExtV):
                return parent.module, (*parent.path, "static"), value
        return None

    # ---------- sinks ----------
    def _string(self, node, ctx) -> tuple[str | None, bool]:
        if node is None:
            return None, False
        value = string_value(node, ctx.file.src)
        if value is not None:
            return value, True
        result = self.ev.deref(self._value(node, ctx))
        if isinstance(result, Const) and isinstance(result.value, str):
            return result.value, True
        if node.type == "template_string":
            return self._template_path(node, ctx)
        return None, False

    def _template_path(self, node, ctx) -> tuple[str | None, bool]:
        """`${base}/orders/${id}`: known parts are kept, an unknown value inside the path becomes a {name} template
        variable (like a Spring URI template); an unknown value before the path (scheme, host) stays unresolved."""
        out = []
        for child in node.named_children:
            if child.type == "string_fragment":
                out.append(text(child, ctx.file.src))
            elif child.type == "template_substitution":
                expr = child.named_children[0] if child.named_children else None
                value = self.ev.deref(self._value(expr, ctx)) if expr is not None else None
                if isinstance(value, Const) and isinstance(value.value, (str, int)) and not isinstance(value.value, bool):
                    out.append(str(value.value))
                    continue
                so_far = "".join(out)
                if not (so_far.startswith("/") or re.match(r"^[a-z]+://[^/]+/", so_far)):
                    return None, False
                name = re.sub(r"[^A-Za-z0-9_]", "", text(expr, ctx.file.src).rsplit(".", 1)[-1]) or "param"
                out.append("{" + name + "}")
            elif child.type == "escape_sequence":
                out.append(text(child, ctx.file.src))
        return "".join(out), True

    def _option(self, node, ctx, key):
        value = self.ev.deref(self._value(node, ctx)) if node is not None else None
        if isinstance(value, ObjV) and key in value.props:
            got = self.ev.deref(self.ev.obj_get(value, key))
            if isinstance(got, Const) and isinstance(got.value, str):
                return got.value
        return None

    def _call_root(self, call, value, ctx):
        root = self.library_root(value)
        if root is None:
            # the value is not known (built through dynamic imports, reassigned lets …): the TypeScript annotation of
            # the receiver says which library it is (deps: Deps -> db: Db -> PgDatabase from drizzle-orm/pg-core)
            fn = call.child_by_field_name("function") or call.child_by_field_name("constructor")
            typed = self.types.library_of(ctx.file, fn) if fn is not None else None
            if typed is None:
                return None
            root = (typed[0], tuple(typed[1]), None)
        return root

    def sink(self, call, value, ctx) -> Sink | None:
        root = self._call_root(call, value, ctx)
        if root is None:
            return None
        module, path, creator = root
        args = self.ev.args_of(call)
        names = [name for name in path if name not in ("()", "#", "static")]
        last = names[-1] if names else ""
        if "()" in path and last in {"then", "catch", "finally"}:
            # The inner DB/HTTP operation is visited separately. Its Promise continuation is not another I/O call.
            return None
        if direct_contentful_read(root):
            sink = Sink("http", "contentful", method="GET", call=last, unresolved="SDK origin is not statically known")
            if isinstance(creator, CallV) and creator.args:
                options = self._value(creator.args[0], creator.ctx)
                host = self._option(creator.args[0], creator.ctx, "host")
                if isinstance(options, ObjV) and options.complete and not options.spreads and host and re.fullmatch(
                    r"[A-Za-z0-9.-]+(?::[0-9]{1,5})?", host
                ):
                    insecure = self.ev.obj_get(options, "insecure") if "insecure" in options.props else Const(False)
                    if isinstance(insecure, Const) and isinstance(insecure.value, bool):
                        sink.url = ("http://" if insecure.value else "https://") + host
            return sink
        if host := sdk_host(root):
            # One edge per API call to the vendor host; the request path is the SDK's, not the code's.
            return Sink("http", module, url="https://" + host, url_known=True, call=last)
        if module in HTTP_LIBRARIES and not (module == "global" and path != ("fetch",)):
            sink = self._http_sink(module, path, last, args, ctx, creator)
            if sink.ir is not None:
                sink.ir["where"] = (ctx.file.rel, line_of(call), call.start_byte)
            return sink
        family = DB_LIBRARIES.get(module) or ("drizzle" if module.startswith("drizzle-orm") else None)
        # Nest's PrismaService exposes the Prisma client through dependency injection.
        # Keep module helpers and unrelated service methods out of the DB graph.
        if module == "nestjs-prisma" and names[:1] == ["PrismaService"]:
            family = "prisma"
        if family == "drizzle":
            return self._drizzle_sink(call, names, ctx)
        if family == "kysely":
            return self._kysely_sink(value, names)
        if family == "redis":
            if last in REDIS_IGNORED or not last:
                return None
            if call.type == "new_expression" or last == "createClient":
                return Sink("db", "redis", call=last, receiver="redis")
            return Sink("db", "redis", call=last, receiver="redis",
                        operation="read" if last.lower() in REDIS_READ else "write")
        if family == "postgres":                    # postgres.js: sql`…` and sql.unsafe('…')
            if last not in ("", "unsafe", "begin") or (last == "" and not args):
                return None
            statement = _template(args[0], ctx) if args else None
            sink = Sink("db", "postgres", call=last or "sql", receiver="postgres", query=statement)
            if statement:
                sink.operation = "read" if re.match(r"\s*(select|with|show)\b", statement, re.I) else "write"
                tables = re.findall(r"\b(?:from|into|update|join)\s+([A-Za-z_][\w.]*)", statement, re.I)
                sink.table = tables[0] if tables else None
            return sink
        if family:
            return self._db_sink(family, path, names, last, args, ctx, value, call)
        return None

    def _drizzle_sink(self, call, names, ctx) -> Sink | None:
        """db.select().from(news) / db.insert(t).values(…) / db.query.users.findMany(): one edge for the whole chain
        (only its outermost call is a sink), operation from the verb, table from pgTable('name') / mysqlTable(…)."""
        if chain_continues(call, ctx.file.src):
            return None
        verbs = [name for name in names if name in ("select", "selectDistinct", "insert", "update", "delete", "query",
                                                    "execute")]
        if not verbs:
            return None
        sink = Sink("db", "drizzle", call=verbs[0], receiver="drizzle")
        sink.operation = "write" if verbs[0] in DRIZZLE_WRITE else "read"
        if verbs[0] == "query":
            index = names.index("query")
            sink.table = sink.entity = names[index + 1] if index + 1 < len(names) else None
            return sink
        node = call
        while node is not None and node.type == "call_expression":
            fn = node.child_by_field_name("function")
            method = text(fn.child_by_field_name("property"), ctx.file.src) if fn is not None and fn.type == "member_expression" else ""
            if method in ("from", "insert", "update", "delete", "into") and self.ev.args_of(node):
                table = self._drizzle_table(self.ev.args_of(node)[0], ctx)
                if table:
                    sink.table = table
                    break
            node = fn.child_by_field_name("object") if fn is not None and fn.type == "member_expression" else None
        return sink

    def _kysely_sink(self, value, names) -> Sink | None:
        """The builder sends a query at its first execution. Its return value is ordinary application data."""
        if not names or names[-1] not in KYSELY_TERMINALS or KYSELY_TERMINALS.intersection(names[:-1]):
            return None
        verb = next((name for name in names if name in KYSELY_VERBS), None)
        if verb is None:
            return None
        sink = Sink("db", "kysely", call=verb, receiver="kysely", operation=KYSELY_VERBS[verb])
        source = value.base if isinstance(value, MemberV) else None
        while isinstance(source, CallV) and isinstance(source.callee, MemberV):
            if source.callee.prop == verb and source.args:
                table, _ = self._string(source.args[0], source.ctx)
                if table:
                    sink.table = sink.entity = table.split(" as ")[0].strip()
                break
            source = source.callee.base
        return sink

    def _drizzle_table(self, node, ctx) -> str | None:
        value = self._value(node, ctx)
        value = self.ev.deref(value) if value is not None and not isinstance(value, (MemberV, CallV)) else value
        if isinstance(value, CallV) and value.args:
            name, _ = self._string(value.args[0], value.ctx or Ctx(value.file, {}))
            return name
        return None

    def _http_sink(self, module, path, last, args, ctx, creator) -> Sink:
        library = HTTP_LIBRARIES[module]
        sink = Sink("http", library)
        verb = last.lower() if last.lower() in HTTP_VERBS else None
        url_node, options = (args[0] if args else None), (args[1] if len(args) > 1 else None)
        if module in ("global", "node-fetch", "undici", "cross-fetch", "isomorphic-fetch") or (module == "got" and not verb):
            sink.method = (self._option(options, ctx, "method") or "GET").upper()
        elif verb:
            sink.method = verb.upper()
        elif last in ("request", "") or path[-1:] == ("()",):
            config = args[0] if args else None
            sink.method = (self._option(config, ctx, "method") or "GET").upper()
            url_node = None
            url = self._option(config, ctx, "url")
            sink.url, sink.url_known = url, url is not None
        if url_node is not None:
            sink.url, sink.url_known = self._string(url_node, ctx)
        if url_node is not None and url_node.type == "spread_element" and url_node.named_children:
            sink.method = None
            forwarded = self.ev.deref(self._value(url_node.named_children[0], ctx))
            if isinstance(forwarded, ArrV) and forwarded.items:
                dest = self.ev.deref(forwarded.items[0])
                if isinstance(dest, Const) and isinstance(dest.value, str):
                    sink.url, sink.url_known = dest.value, True
                    if len(forwarded.items) == 1 and forwarded.complete:
                        sink.method = "GET"
                if len(forwarded.items) >= 2:
                    options_value = self.ev.deref(forwarded.items[1])
                    method = self.ev.deref(self.ev.obj_get(options_value, "method")) if isinstance(options_value, ObjV) else None
                    if isinstance(method, Const) and isinstance(method.value, str):
                        sink.method = method.value.upper()
                    elif (isinstance(options_value, ObjV) and options_value.complete and not options_value.spreads
                          and "method" not in options_value.props and sink.url_known):
                        sink.method = "GET"
        base = None
        if isinstance(creator, CallV) and creator.args:          # axios.create({ baseURL }) / got.extend({ prefixUrl })
            config_ctx = creator.ctx or Ctx(creator.file, {})
            base = self._option(creator.args[0], config_ctx, "baseURL") or self._option(creator.args[0], config_ctx, "prefixUrl")
        if sink.url is not None and base and not re.match(r"^[a-z]+://", sink.url):
            sink.url = base.rstrip("/") + "/" + sink.url.lstrip("/")
        if sink.url is None and url_node is not None:
            sink.unresolved = f"URL {text(url_node, ctx.file.src)[:80]} is not statically known"
        sink.path_known = sink.url is not None
        if getattr(self.a, "ir", None) is not None:
            from sade_code_worker.scan.node.ir_facts import sink_parts
            sink.ir = sink_parts(self.ev, url_node, ctx, sink, base)
        sink.call = "/".join(name for name in path if name not in ("()", "#"))
        return sink

    def _db_sink(self, system, path, names, last, args, ctx, value, call) -> Sink | None:
        if system == "sequelize" and "()" in path and last in BUILTIN_METHODS:
            return None                         # rows.map(...) / list.filter(...) on what a query gave back: no I/O
        if system in {"mongoose", "typeorm"}:
            # Local entity construction, query filters and result transformations do not perform I/O.
            if call.type == "new_expression" or last in {"toString", "toJSON", "toObject", "map", "filter",
                                                         "reduce", "forEach", "slice", "sort", "limit", "skip"}:
                return None
            if system == "typeorm" and last in {"create", "merge", "In", "Not", "IsNull", "Like", "ILike",
                                                "Between", "MoreThan", "LessThan", "Equal", "getRepository"}:
                return None
            if (system == "mongoose" and last in MONGOOSE_MEMORY_METHODS
                    and self._mongoose_memory_receiver(value, last)):
                return None
            if system == "mongoose" and last in {"model", "Schema", "lean", "select", "where",
                                                 "setOptions", "setQuery", "setUpdate"}:
                return None
            if system == "mongoose" and last == "exec" and MONGOOSE_QUERY_WRITES.intersection(names[:-1]):
                # The inner mutation is visited separately. exec() does not also issue a read.
                return None
        sink = Sink("db", system, call=last)
        if system == "mongodb":
            # Selecting a DB/collection or constructing a cursor does not send the query.
            receiver = value.base if isinstance(value, MemberV) else None
            if not isinstance(receiver, CallV) or not isinstance(receiver.callee, MemberV):
                return None
            if receiver.callee.prop != "collection" or not receiver.args or "MongoClient" not in path:
                return None
            if last in {"findOne", "countDocuments", "estimatedDocumentCount", "distinct"}:
                sink.operation = "read"
            elif last in {"insertOne", "insertMany", "updateOne", "updateMany", "replaceOne", "deleteOne", "deleteMany",
                          "findOneAndDelete", "findOneAndReplace", "findOneAndUpdate", "bulkWrite"}:
                sink.operation = "write"
            else:
                return None
            sink.table, _ = self._string(receiver.args[0], receiver.ctx)
            sink.receiver = "Collection"
        elif system == "prisma":
            if path[:1] in {("PrismaService",), ("PrismaClient",)}:
                delegate = path[1:]
            elif path[:2] == ("Prisma", "TransactionClient"):
                delegate = path[2:]
            else:
                return None
            if delegate[:1] in {("#",), ("()",)}:
                delegate = delegate[1:]
            while delegate[:2] == ("$extends", "()"):
                delegate = delegate[2:]
            if len(delegate) == 1 and last in PRISMA_RAW:
                sink.operation = "read" if last.startswith("$query") else "write"
                sink.query = _template(args[0], ctx) if args else None
                return sink
            if len(delegate) != 2 or last not in PRISMA_MODEL:
                return None
            sink.table = sink.entity = names[-2]
            sink.receiver = "prisma." + names[-2]
        elif system == "typeorm":
            # Only the execution call is a sink. A materialized result can still trace back to its library.
            if "createQueryBuilder" in names:
                builder = names[names.index("createQueryBuilder") + 1:]
                terminals = TYPEORM_READ_TERMINALS | {"execute"}
                relation_writes = {"add", "remove", "set", "addAndRemove"}
                relation_reads = {"loadOne", "loadMany"}
                if "relation" in builder:
                    terminals = terminals | relation_writes | relation_reads
                if not builder or terminals.intersection(builder[:-1]):
                    return None
                if last == "execute":
                    sink.operation = "write" if TYPEORM_BUILDER_WRITES.intersection(builder) else "read"
                elif "relation" in builder and last in relation_writes | relation_reads:
                    sink.operation = "write" if last in relation_writes else "read"
                elif last in TYPEORM_READ_TERMINALS:
                    sink.operation = "read"
                else:
                    return None
            elif (path[:2] == ("BaseEntity", "static") and len(path) == 5 and path[-2] == "()"
                  and path[2] in {"findOne", "findOneBy", "findOneOrFail", "findOneByOrFail"}
                  and last in {"save", "remove", "softRemove", "recover", "reload"}):
                sink.operation = "read" if last == "reload" else "write"
            elif last in BUILTIN_METHODS - {"find"} or any(
                name in {"query", "save", "remove", "count", "insert", "update", "delete", "upsert"}
                or name.startswith("find") for name in names[:-1]
            ):
                return None
            entity = self._typeorm_entity(value)
            if entity:
                sink.entity, sink.table = entity
            sink.receiver = "Repository"
        elif system == "mongoose":
            if last in MONGOOSE_FIND_WRITES:
                sink.operation = "write"
            model = self._mongoose_model(value)
            if model:
                sink.entity = sink.table = model
            sink.receiver = "Model"
        elif system == "sequelize":
            cls = _class_of(value)
            if cls is not None:
                sink.entity, sink.table = cls.name, _decorated_table(cls) or cls.name
            sink.receiver = sink.entity or "Model"
        elif system == "knex":
            table = self._knex_table(value)
            if table:
                sink.table = table
            if last in ("raw",) and args:
                sink.query = _template(args[0], ctx)
            sink.receiver = "knex"
        elif system in ("pg", "mysql2"):
            if last not in ("query", "execute"):
                return None
            sink.query = _template(args[0], ctx) if args else None
            sink.receiver = system
            if sink.query:
                sink.operation = "read" if re.match(r"\s*(select|with|show)\b", sink.query, re.I) else "write"
                tables = re.findall(r"\b(?:from|into|update|join)\s+([A-Za-z_][\w.]*)", sink.query, re.I)
                sink.table = tables[0] if tables else None
            return sink
        if sink.operation is None:
            sink.operation = "read" if READ.match(last) else "write" if WRITE.match(last) else None
        return sink

    def _typeorm_entity(self, value):
        base = value.base if isinstance(value, MemberV) else None
        while isinstance(base, (MemberV, CallV)):
            if isinstance(base, MemberV):
                base = base.base
            elif isinstance(base.callee, MemberV) and base.callee.prop not in {"getRepository", "createQueryBuilder", "relation"}:
                base = base.callee.base
            else:
                break
        if isinstance(base, ClassV):
            return base.name, _decorated_table(base) or base.name
        if isinstance(base, InstV) and "__type_node__" in base.fields:
            node, file = base.fields["__type_node__"], base.fields["__type_file__"]
            arguments = next((child for child in node.named_children if child.type == "type_arguments"), None)
            if arguments is not None and arguments.named_children:
                name = text(arguments.named_children[0], file.src)
                cls = self.ev.deref(self._value_of_name(name, file))
                table = _decorated_table(cls) if isinstance(cls, ClassV) else None
                return name, table or name
        if isinstance(base, CallV) and base.args:            # dataSource.getRepository(User) / getRepository(User)
            cls = self.ev.deref(self._value(base.args[0], base.ctx or Ctx(base.file, {})))
            if isinstance(cls, ClassV):
                return cls.name, _decorated_table(cls) or cls.name
            if isinstance(base.callee, MemberV) and base.callee.prop == "createQueryBuilder":
                return self._typeorm_entity(base.callee)
        return None

    def _value_of_name(self, name, file):
        binding = self.ix.lookup(file, file.root, name) or self.ix.top_decl(file, name)
        return self.ev.binding_value(binding, name, Ctx(file, {})) if binding is not None else None

    def _mongoose_memory_receiver(self, value, method):
        receiver = value.base if isinstance(value, MemberV) else None
        kind = self._mongoose_data_kind(receiver)
        return kind is not None and (method in MONGOOSE_DOCUMENT_MEMORY
                                     or isinstance(receiver, MemberV) or kind == "array")

    def _mongoose_data_kind(self, value, depth=0):
        if depth > 12:
            return None
        if isinstance(value, MemberV):
            return self._mongoose_data_kind(value.base, depth + 1)
        if not isinstance(value, CallV):
            return None
        callee = value.callee
        model_receiver = callee if value.new else callee.base if isinstance(callee, MemberV) else None
        root = self.library_root(model_receiver)
        model = root and root[0] == "mongoose" and root[1][-2:] in {
            ("model", "()"), ("Model", "#"), ("Model", "static")}
        if value.new:
            return "document" if model else None
        if not isinstance(callee, MemberV):
            return None
        if model and callee.prop in MONGOOSE_DOCUMENT_RESULTS | MONGOOSE_ARRAY_RESULTS:
            return "array" if callee.prop in MONGOOSE_ARRAY_RESULTS else "document"
        if callee.prop in MONGOOSE_RESULT_MODIFIERS:
            return self._mongoose_data_kind(callee.base, depth + 1)
        return None

    def _mongoose_model(self, value):
        base = value.base if isinstance(value, MemberV) else value
        # Follow a document or query back to mongoose.model(name, ...). A findById
        # argument identifies a document and must never become the table name.
        while isinstance(base, (MemberV, CallV)):
            if isinstance(base, CallV):
                root = self.library_root(base.callee)
                if root and root[0] == "mongoose" and root[1][-1:] == ("model",) and base.args:
                    name, _ = self._string(base.args[0], base.ctx or Ctx(base.file, {}))
                    return name
                base = base.callee
            else:
                base = base.base
        if isinstance(base, InstV) and "__type_node__" in base.fields:
            node, file = base.fields["__type_node__"], base.fields["__type_file__"]
            arguments = next((child for child in node.named_children if child.type == "type_arguments"), None)
            if arguments is not None and arguments.named_children:
                return re.sub(r"Document$", "", text(arguments.named_children[0], file.src))
        return None

    def _knex_table(self, value):
        node = value
        while isinstance(node, (MemberV, CallV)):
            if isinstance(node, CallV) and isinstance(self.ev.deref(node.callee), ExtV) and node.args:
                table, _ = self._string(node.args[0], node.ctx or Ctx(node.file, {}))
                return table
            node = node.base if isinstance(node, MemberV) else node.callee
        return None

    # ---------- traversal ----------
    def _health_indicators(self, fn, call, value, ctx):
        prop = fn.child_by_field_name("property")
        if prop is None or prop.text != b"check":
            return ()
        root = self._call_root(call, value, ctx)
        if not root or root[0] != "@nestjs/terminus" or tuple(
            part for part in root[1] if part != "#"
        ) != ("HealthCheckService", "check"):
            return ()
        args = self.ev.args_of(call)
        indicators = self._value(args[0], ctx) if args else None
        if not isinstance(indicators, ArrV):
            return ()
        return (indicator for indicator in indicators.items if isinstance(indicator, FuncV) and indicator.node is not None)

    def _kysely_callback(self, callee, call, ctx):
        if not isinstance(callee, MemberV) or callee.prop != "execute":
            return None
        builder = callee.base
        if not isinstance(builder, CallV) or not isinstance(builder.callee, MemberV):
            return None
        factory = builder.callee
        if factory.prop not in {"transaction", "connection"}:
            return None
        root = self.library_root(factory.base)
        args = self.ev.args_of(call)
        if not root or root[0] != "kysely" or len(args) != 1:
            return None
        callback = self._value(args[0], ctx)
        if isinstance(callback, FuncV):
            return callback, factory.base
        return None

    def function_id(self, fv: FuncV, service: str) -> int:
        key = (fv.file.rel, fv.node.start_byte)
        if key not in self.ids:
            owner = fv.cls.name if isinstance(fv.cls, ClassV) else (
                fv.this.cls.name if isinstance(fv.this, InstV) and isinstance(fv.this.cls, ClassV) else "")
            self.ids[key] = len(self.result.functions)
            self.result.functions.append({
                "id": len(self.result.functions), "function": (owner + "." if owner else "") + (fv.name or "(anonymous)"),
                "file": fv.file.rel, "line": line_of(fv.node), "end_line": fv.node.end_point.row + 1,
                "service": service, "entry_apis": []})
        return self.ids[key]

    def trace(self, entry: dict | None, start: FuncV, service: str, wrapper: FuncV | None = None,
              hooks=(), absent_params=(), pages_scope=None) -> None:
        """wrapper: the route wrapper's own handler (route('name', h) registering `async (req) => { … h(…) }`); its
        branches that the endpoint's values decide (`if (e.level === 'x')`) are followed only when they hold.
        hooks: functions the route runs before its handler (Fastify onRequest / preHandler …), part of the same API."""
        start_id = self.function_id(start, service)
        if entry and entry not in self.result.functions[start_id]["entry_apis"]:
            self.result.functions[start_id]["entry_apis"].append(entry)
        queue = [(start, [_ref(start)], self._ctx(start), (), False)]
        if wrapper is not None and wrapper.node is not None and wrapper.node is not start.node:
            queue.append((wrapper, [_ref(wrapper)], self._ctx(wrapper), (), False))
        for hook in hooks or ():
            if hook.node is not None and hook.node is not start.node:
                queue.append((hook, [_ref(hook)], self._ctx(hook), ("hook", self.ev.sig(hook)), False))
        seen: set = set()
        functions = set()
        emitted = set()
        entry_nodes = {item[0].node for item in queue}    # handler, wrapper and hooks: the framework calls them
        clients = ClientInitializations(self)
        while queue:
            fv, via, ctx, signature, inherited_condition = queue.pop(0)
            if fv.file.rel in self._client_modules:
                continue
            key = (fv.file.rel, fv.node.start_byte, signature, inherited_condition)
            if key in seen:
                continue
            seen.add(key)
            functions.add(key[:2])
            if len(functions) > CALL_LIMIT or len(seen) > CALL_CONTEXT_LIMIT:
                self.result.issues.append({"code": "CALL_LIMIT", "at": "/edges",
                                           "detail": f"Call graph limit at {start.file.rel}:{line_of(start.node)}"})
                break
            body = fv.node.child_by_field_name("body")
            if body is None:
                continue
            self.ev.begin_unit()
            certain: set = set()            # switch cases this invocation's values surely run
            if pages_scope is not None and fv.file.rel == start.file.rel and fv.node == start.node:
                owned, skip, partitioned = pages_scope
                calls = (call for region in (owned if partitioned else [body]) for call in _calls(region, skip=skip))
            elif fv is wrapper:
                calls = _decided_calls(body, lambda node: self._truth(node, ctx), lambda a, b: self._same(a, b, ctx))
            elif fv is start and absent_params and not self.custom_route_params:
                calls = _decided_calls(body, lambda node: self._absent_param_guard(node, fv, absent_params),
                                       lambda a, b: None)
            else:
                # switch (permission) on a value the caller passed: only the matching cases (if-branches stay)
                stable: dict = {}

                def same(a, b, fv=fv, ctx=ctx, stable=stable):
                    if _span(a) not in stable:
                        stable[_span(a)] = _stable_subject(a, fv.node, fv.file.src)
                    return self._same(a, b, ctx) if stable[_span(a)] else None
                calls = _decided_calls(body, lambda node: None, same, certain=certain)
            for call in calls:
                conditional = inherited_condition or (fv is not wrapper and _in_branch(call, body, certain))
                fn = call.child_by_field_name("function") or call.child_by_field_name("constructor")
                if fn is None:
                    continue
                value = self._value(fn, ctx)
                compiler_proof = None
                binding = self.compiler_calls.lookup(service, fv.file.rel, call) if self.compiler_calls else None
                if binding:
                    compiled, proof = binding
                    previous = self.ev.deref(value) if value is not None and not isinstance(value, (MemberV, CallV)) else value
                    if not isinstance(previous, FuncV) or previous.file.rel != compiled.file.rel or previous.node != compiled.node:
                        # A compile-time alias or moduleSuffixes setting may differ from runtime resolution.
                        if isinstance(previous, FuncV) and previous.node is not None:
                            conditional = True
                            self.result.issues.append({
                                "code": "CALL_TARGET_SEVERAL", "at": "/edges",
                                "detail": f"Call at {fv.file.rel}:{line_of(call)} resolves in source to "
                                          f"{previous.file.rel}:{line_of(previous.node)} and in TypeScript to "
                                          f"{compiled.file.rel}:{line_of(compiled.node)}. Runtime target unverified.",
                            })
                        value, compiler_proof = compiled, proof
                if not compiler_proof and (bound := self._kysely_callback(value, call, ctx)):
                    callback, db = bound
                    self.result.graph_edges.add((self.function_id(fv, service), self.function_id(callback, service),
                                                 line_of(call)))
                    queue.append((callback, [*via, {"file": fv.file.rel, "line": line_of(call)}],
                                  *self._bound_invocation(callback, call, ctx, [db]), conditional))
                for indicator in (() if compiler_proof else self._health_indicators(fn, call, value, ctx)):
                    self.result.graph_edges.add((self.function_id(fv, service), self.function_id(indicator, service),
                                                 line_of(call)))
                    queue.append((indicator, [*via, {"file": fv.file.rel, "line": line_of(call)}],
                                  self._ctx(indicator), (fv.file.rel, call.start_byte, signature[:2]), conditional))
                site = (fv.file.rel, call.start_byte)
                sink = None if compiler_proof else self.sink(call, value, ctx)
                where, said = (fv.file.rel, line_of(call)), text(fn, fv.file.src)[:120]
                if sink is not None:
                    call_probe.note("node", "sink", *where, said)
                    self.result.sites.add(site)
                    sink.conditional = conditional
                    creator = getattr(sink, "connection_creator", None)
                    connection = self.ev.sig(creator) if creator is not None else None
                    occurrence = (site, sink.library, sink.method, sink.url, sink.table, sink.operation,
                                  connection, conditional, signature[:2])
                    if occurrence in emitted:
                        continue
                    emitted.add(occurrence)
                    self.result.edges.append((entry, sink, {"file": fv.file.rel, "line": line_of(call)}, via, service))
                    continue
                clients.track(call, fn, value, ctx, via)
                target = self.ev.deref(value) if value is not None and not isinstance(value, (MemberV, CallV)) else value
                if isinstance(target, FuncV) and target.node is not None and target.node.type in FUNCTION_TYPES:
                    if target.file.rel.startswith("node_modules/"):
                        call_probe.note("node", "library", *where, said)
                        continue
                    call_probe.note("node", "followed", *where, said)
                    link = (self.function_id(fv, service), self.function_id(target, service), line_of(call))
                    self.result.graph_edges.add(link)
                    site_ref = {"file": fv.file.rel, "line": line_of(call)}
                    if compiler_proof:
                        self.compiler_calls.applied.setdefault(link, {})[call.start_byte] = compiler_proof
                        site_ref["handler"] = target.name
                    queue.append((target, [*via, site_ref],
                                  *self._invocation(target, call, ctx), conditional))
                elif isinstance(target, ClassV) or call.type == "new_expression" and isinstance(target, (ClassV, FuncV)):
                    call_probe.note("node", "followed", *where, said)
                    continue                       # a constructor of a class in source (an error type, a value object)
                elif self.library_root(value) is not None:
                    call_probe.note("node", "library", *where, said)
                    continue                       # a library object (ConfigService, JwtService …) that is not a sink
                elif (providers := self.providers.implementations(value, fv)) is not None:
                    implementations, selected_by_condition = providers
                    call_probe.note("node", "several" if len(implementations) > 1 else "followed" if implementations
                                    else "unresolved", *where, said)
                    several = len(implementations) > 1
                    for target in implementations:          # several providers: each may be the one, all followed
                        self.result.graph_edges.add((self.function_id(fv, service), self.function_id(target, service),
                                                     line_of(call)))
                        # several providers or one chosen by a condition: what each reaches is a candidate
                        queue.append((target, [*via, {"file": fv.file.rel, "line": line_of(call)}],
                                      *self._invocation(target, call, ctx), conditional or several or selected_by_condition))
                    if len(implementations) != 1:
                        self.result.issues.append({
                            "code": "CALL_TARGET_SEVERAL" if implementations else "CALL_TARGET_UNRESOLVED", "at": "/edges",
                            "detail": (f"{len(implementations)} providers implement {text(fn, fv.file.src)[:80]} at "
                                       f"{fv.file.rel}:{line_of(call)}; every one is followed") if implementations else
                                      f"No provider implements {text(fn, fv.file.src)[:80]} at {fv.file.rel}:{line_of(call)}"})
                elif methods := self.injected.candidates(fn, ctx):
                    call_probe.note("node", "followed", *where, said)
                    for target, allocation in methods:
                        self.result.graph_edges.add((self.function_id(fv, service), self.function_id(target, service),
                                                     line_of(call)))
                        queue.append((target, [*via, {"file": fv.file.rel, "line": line_of(call)}, allocation],
                                      *self._invocation(target, call, ctx), True))
                elif self._own_call(fn, fv):
                    call_probe.note("node", "unresolved", *where, said)
                    self.result.issues.append({"code": "CALL_TARGET_UNRESOLVED", "at": "/edges",
                                               "detail": f"No matching function at {fv.file.rel}:{line_of(call)} "
                                                         f"({text(fn, fv.file.src)[:80]})"})
                elif fv.node in entry_nodes and _framework_param(value, fv):
                    call_probe.note("node", "library", *where, said)   # res.json() / next(): the framework's objects
                else:
                    call_probe.note("node", "type_unknown", *where, said)   # a built-in or a value the evaluator does not know

        for site, evidence, via in clients.deferred_calls():
            self.result.sites.add(site)
            sink = Sink("http", "contentful", method="GET", conditional=True, unresolved="SDK client selected at request time")
            self.result.edges.append((entry, sink, evidence, via, service))

    def _absent_param_guard(self, node, handler, absent):
        while node is not None and node.type == "parenthesized_expression":
            node = node.named_children[0]
        if node is None or node.type != "member_expression":
            return None
        params = node.child_by_field_name("object")
        prop = node.child_by_field_name("property")
        if params is None or params.type != "member_expression" or text(prop, handler.file.src) not in absent:
            return None
        receiver = params.child_by_field_name("object")
        if receiver.type != "identifier" or text(params.child_by_field_name("property"), handler.file.src) != "params":
            return None
        first = next(iter(param_patterns(handler.node)), None)
        if first is None or first[1] is None or first[1].text != receiver.text:
            return None
        binding = self.ix.lookup(handler.file, receiver, text(receiver, handler.file.src))
        return False if binding and binding.kind == "param" and binding.node == handler.node else None

        for site, evidence, via in clients.deferred_calls():
            self.result.sites.add(site)
            sink = Sink("http", "contentful", method="GET", conditional=True, unresolved="SDK client selected at request time")
            self.result.edges.append((entry, sink, evidence, via, service))

    def _absent_param_guard(self, node, handler, absent):
        while node is not None and node.type == "parenthesized_expression":
            node = node.named_children[0]
        if node is None or node.type != "member_expression":
            return None
        params = node.child_by_field_name("object")
        prop = node.child_by_field_name("property")
        if params is None or params.type != "member_expression" or text(prop, handler.file.src) not in absent:
            return None
        receiver = params.child_by_field_name("object")
        if receiver.type != "identifier" or text(params.child_by_field_name("property"), handler.file.src) != "params":
            return None
        first = next(iter(param_patterns(handler.node)), None)
        if first is None or first[1] is None or first[1].text != receiver.text:
            return None
        binding = self.ix.lookup(handler.file, receiver, text(receiver, handler.file.src))
        return False if binding and binding.kind == "param" and binding.node == handler.node else None

    def _own_call(self, fn, fv: FuncV) -> bool:
        """The code calls something of its own: this.x.y() / this.y() or an identifier imported from a local file."""
        src = fv.file.src
        raw = text(fn, src)
        if raw.rsplit(".", 1)[-1] in BUILTIN_METHODS:
            return False
        if raw.startswith("this.") and raw.count(".") >= 1:
            return isinstance(fv.this, InstV) and not raw.split(".")[1] in ("constructor",)
        root = raw.split(".", 1)[0].split("(", 1)[0]
        if root in BUILTIN_ROOTS or not re.fullmatch(r"[A-Za-z_$][\w$]*", root):
            return False
        binding = fv.file.imports.get(root)
        return binding is not None and bool(binding.spec) and binding.spec.startswith((".", "/", "@/", "~/", "src/"))

    def orphan_sites(self, files: dict, service_of) -> None:
        """6-7: HTTP / database calls no API reaches (schedulers, consumers). Tooling folders the service does not run
        (scripts/, seeds, migrations, fixtures, tools/) are left out: a package.json script runs them by hand."""
        background_files = {rel for rel, _ in self.background}
        next_roots = self.a.config.get("next_app_roots", ())
        for rel in sorted(self.ix.files):
            tooling = TOOLING.search("/" + rel)
            if tooling and rel not in background_files:
                continue
            f = self.ix.files[rel]
            # A Next package includes browser entry points and their shared modules. Only
            # the handler traversal or an identified background trigger proves server use.
            next_package = self.ix.package_of(rel) in next_roots
            if rel in self._client_modules or (next_package and rel not in background_files):
                continue
            stack = [f.root]
            while stack:
                node = stack.pop()
                stack.extend(node.named_children)
                if node.type not in FUNCTION_TYPES:
                    continue
                origin = self.background.get((rel, node.start_byte))
                if (tooling or next_package) and not origin:
                    continue
                fv = self._function_value(node, f)
                if fv is None:
                    continue
                self.ev.begin_unit()
                ctx = self._ctx(fv)
                body = node.child_by_field_name("body")
                if body is None:
                    continue
                for call in _calls(body, nested=False):
                    site = (rel, call.start_byte)
                    if site in self.result.sites and not origin:
                        continue
                    fn = call.child_by_field_name("function") or call.child_by_field_name("constructor")
                    sink = self.sink(call, self._value(fn, ctx), ctx) if fn is not None else None
                    if sink is not None:
                        self.result.sites.add(site)
                        sink.entry_origin = origin
                        self.result.edges.append((None, sink, {"file": rel, "line": line_of(call)},
                                                  [_ref(fv)], service_of(rel)))

    def _function_value(self, node, f):
        owner = node.parent
        while owner is not None and owner.type not in ("class_declaration", "class", "abstract_class_declaration"):
            owner = owner.parent
        this = None
        if owner is not None:
            name = owner.child_by_field_name("name")
            this = InstV(ClassV(owner, f, {}, text(name, f.src) if name is not None else ""), owner, typed=True)
        name = node.child_by_field_name("name")
        return FuncV(node, f, {}, this, text(name, f.src) if name is not None else "", this.cls if this else None)


def _stable_subject(subject, func, src) -> bool:
    """Whether a switch subject (x, x.k) holds the invocation's value: x is a parameter or a const of this function and
    the function never writes it (x = …, x += …, x++, x.k = …). The evaluator keeps a binding's first value, so a
    rewritten, let / var or outer binding is not decided."""
    root = subject
    while root is not None and root.type in ("parenthesized_expression", "member_expression"):
        root = root.child_by_field_name("object") if root.type == "member_expression" else \
            (root.named_children[0] if root.named_children else None)
    if root is None or root.type != "identifier":
        return False
    name = text(root, src)
    bound = any(n == name for _, pattern, *_ in param_patterns(func) for n, *_ in pattern_names(pattern, src))
    stack = [func.child_by_field_name("body")]
    while stack:
        node = stack.pop()
        if node is None:
            continue
        if node.type == "lexical_declaration" and node.children and node.children[0].type == "const":
            for declarator in node.named_children:
                if declarator.type == "variable_declarator" and any(
                        n == name for n, *_ in pattern_names(declarator.child_by_field_name("name"), src)):
                    bound = True
        elif node.type in ("assignment_expression", "augmented_assignment_expression", "update_expression"):
            target = node.child_by_field_name("argument" if node.type == "update_expression" else "left")
            while target is not None and target.type in ("member_expression", "subscript_expression",
                                                         "parenthesized_expression", "non_null_expression"):
                target = target.child_by_field_name("object") if target.type in ("member_expression", "subscript_expression") \
                    else (target.named_children[0] if target.named_children else None)
            if target is not None and any(n == name for n, *_ in pattern_names(target, src)):
                return False
        stack.extend(node.named_children)
    return bound


def chain_continues(call, src) -> bool:
    """A builder call another call follows (db.selectFrom(t).where(…)): only the chain's last call is the sink. A
    Promise continuation (.then / .catch / .finally) is not part of the chain: the call before it is that last call."""
    parent = call.parent
    if parent is None or parent.type != "member_expression" or parent.parent is None \
            or parent.parent.type != "call_expression":
        return False
    return text(parent.child_by_field_name("property"), src) not in ("then", "catch", "finally")


def _in_branch(node, body, certain=()):
    """Whether reaching this expression requires selecting a branch in the current function. certain: spans of switch
    cases the known subject surely runs."""
    while node != body and node.parent is not None:
        parent = node.parent
        if parent.type in ("switch_case", "switch_default") and _span(parent) not in certain:
            value = parent.child_by_field_name("value")
            if value is None or _span(node) != _span(value):
                return True
        if parent.type in ("if_statement", "ternary_expression"):
            if node != parent.child_by_field_name("condition"):
                return True
        if parent.type == "binary_expression" and node == parent.child_by_field_name("right"):
            operator = parent.child_by_field_name("operator")
            if operator is not None and operator.type in ("&&", "||", "??"):
                return True
        node = parent
    return False


def _inline_callback(node):
    # Function declarations and callbacks assigned to local variables are followed at their call sites.
    # Keep inline callbacks for common collection, promise and transaction operations.
    args = node.parent
    if args is None or args.type != "arguments" or args.parent is None:
        return False
    fn = args.parent.child_by_field_name("function")
    prop = fn.child_by_field_name("property") if fn is not None else None
    return prop is not None and prop.text in {
        b"then", b"catch", b"finally", b"forEach", b"map", b"flatMap", b"reduce", b"filter",
        b"some", b"every", b"find", b"transaction", b"$transaction",
    }


def _calls(body, nested: bool = True, skip=()):
    stack = [body]
    while stack:
        node = stack.pop()
        if node.id in skip:
            continue
        if node.type in ("call_expression", "new_expression"):
            yield node
        if node.type in FUNCTION_TYPES and (not nested or not _inline_callback(node)):
            continue
        stack.extend(reversed(node.named_children))


def _decided_calls(body, truth, same, nested=True, certain=None):
    """_calls, skipping the branch of an if / ternary / && / || that a known condition rules out, and the cases of a
    switch on a known value that do not match. An unknown condition keeps every branch."""
    stack = [body]
    while stack:
        node = stack.pop()
        if node.type in FUNCTION_TYPES and (not nested or not _inline_callback(node)):
            continue
        if node.type in ("call_expression", "new_expression"):
            yield node
        children = list(node.named_children)
        if node.type in ("if_statement", "ternary_expression"):
            condition = node.child_by_field_name("condition")
            known = truth(condition) if condition is not None else None
            skip = node.child_by_field_name("alternative" if known else "consequence") if known is not None else None
            if skip is not None:            # tree-sitter hands out a new node object per access: compare spans
                children = [child for child in children if (child.start_byte, child.end_byte, child.type)
                            != (skip.start_byte, skip.end_byte, skip.type)]
        elif node.type == "binary_expression" and node.child_by_field_name("operator") is not None                 and node.child_by_field_name("operator").type in ("&&", "||"):
            known = truth(node.child_by_field_name("left"))
            if known is not None and known == (node.child_by_field_name("operator").type == "||"):
                children = [node.child_by_field_name("left")]
        elif node.type == "switch_statement":
            subject = node.child_by_field_name("value")
            cases = node.child_by_field_name("body")
            if subject is not None and cases is not None:
                kept, sure = _switch_cases(subject, cases.named_children, same)
                if certain is not None:
                    certain.update(_span(case) for case in sure)
                children = [subject, *kept]
        stack.extend(reversed(children))


def _span(node):
    return node.start_byte, node.end_byte, node.type


def _switch_cases(subject, cases, same):
    """The cases of a switch that may run, and those that surely run. Execution enters at the first case whose value
    matches, at any earlier case that may match, at default when no case surely matches, and falls through each case
    that does not end in break / return / throw / continue."""
    cases = [case for case in cases if case.type in ("switch_case", "switch_default")]
    matches = [None if case.type == "switch_default" else same(subject, case.child_by_field_name("value"))
               for case in cases]
    entries, sure_entry = [], None
    for index, match in enumerate(matches):
        if cases[index].type == "switch_default" or match is False:
            continue
        entries.append(index)
        if match is True:
            sure_entry = index if len(entries) == 1 else None
            break
    else:
        default = next((i for i, case in enumerate(cases) if case.type == "switch_default"), None)
        if default is not None:
            entries.append(default)
            if not entries[:-1]:
                sure_entry = default        # every case value surely differs
    kept, sure = set(), set()
    for entry in entries:
        for index in range(entry, len(cases)):
            kept.add(index)
            if entry == sure_entry:
                sure.add(index)
            if _case_ends(cases[index]):
                break
    return [cases[i] for i in sorted(kept)], [cases[i] for i in sorted(sure)]


def _case_ends(case):
    """Whether a switch case's statements end in a jump, so execution does not fall into the next case."""
    value = case.child_by_field_name("value")
    statements = [child for child in case.named_children if child.type != "comment"
                  and (value is None or _span(child) != _span(value))]
    while statements and statements[-1].type == "statement_block":
        statements = [child for child in statements[-1].named_children if child.type != "comment"]
    return bool(statements) and statements[-1].type in (
        "break_statement", "return_statement", "throw_statement", "continue_statement")


def _ref(fv: FuncV) -> dict:
    return {"file": fv.file.rel, "line": line_of(fv.node)}


def _class_of(value):
    node = value
    while isinstance(node, MemberV):
        node = node.base
    if isinstance(node, ClassV):
        return node
    if isinstance(node, InstV) and isinstance(node.cls, ClassV):
        return node.cls
    return None


def _decorated_table(cls: ClassV) -> str | None:
    """@Entity('orders') / @Entity({ name: 'orders' }) / @Table({ tableName: 'orders' }) on the class."""
    source = cls.file.src[max(0, cls.node.start_byte - 400):cls.node.start_byte].decode("utf-8", "replace")
    match = re.search(r"@(?:Entity|Table)\(\s*(?:['\"]([\w.]+)['\"]|\{[^}]*?(?:name|tableName)\s*:\s*['\"]([\w.]+)['\"])", source)
    return (match.group(1) or match.group(2)) if match else None


def _template(node, ctx) -> str | None:
    if node is None:
        return None
    raw = text(node, ctx.file.src)
    if node.type == "string":
        return raw[1:-1]
    if node.type == "template_string" and "${" not in raw:
        return raw[1:-1]
    if node.type == "template_string":
        return re.sub(r"\$\{[^}]*\}", "?", raw[1:-1])           # Prisma.sql / tagged values become placeholders
    if node.type == "call_expression" or node.type == "template_literal_type":
        return None
    return None


def http_target(url: str | None):
    """(scheme, host, port, path) of an absolute http(s) URL; path alone for a relative one."""
    if not url:
        return None, None, None, None
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return None, None, None, None
    if parsed.scheme in ("http", "https") and parsed.hostname:
        return parsed.scheme, parsed.hostname, port, parsed.path or "/"
    if url.startswith("/"):
        return None, None, None, url.split("?", 1)[0]
    return None, None, None, None


def _framework_param(value, fv: FuncV) -> bool:
    """A member or call of the response / next parameter (2nd and later) of a function the framework calls with its own
    objects (route handler, middleware, hook): res.json(), reply.send(), next(). Only for counting call outcomes."""
    while isinstance(value, (MemberV, CallV)):
        value = value.base if isinstance(value, MemberV) else value.callee
    if not isinstance(value, Unknown) or not str(value.reason).startswith("param "):
        return False
    names = [text(pattern, fv.file.src) if pattern is not None and pattern.type == "identifier" else None
             for _, pattern, *_ in param_patterns(fv.node)]
    return str(value.reason)[6:] in names[1:]
