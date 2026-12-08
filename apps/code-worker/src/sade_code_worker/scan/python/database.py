"""FastAPI database accesses: PostgreSQL (asyncpg, psycopg 2 / 3, SQLAlchemy Core / ORM, SQLModel) and Redis
(redis-py), written as database_access edges (clients_db.md B, C).

The calls module (calls.py) finds the client a call is made on; this one reads what the call does: the SQL statement
(the shared SQL analyzer) or the ORM statement and its model's table, or the Redis command, and the address the client
was created with. Only the database type, host, port, database name, operation, command and table are kept: no
user, password, Redis key or value (ir/sanitize), and the contract's operation is read | write | read_write | null, so
delete / expire / publish are written as write and the exact command stays in execution.method_name.
"""

import re
from dataclasses import dataclass, field

from sade_code_worker.scan.ir.facts import Literal, Unknown
from sade_code_worker.scan.ir.sanitize import dsn_parts, safe_text
from sade_code_worker.scan.ir.values import resolve
from sade_code_worker.scan.python.source import Module, arguments, call_name, string_value, walk

SQL_METHODS = {"fetch", "fetchrow", "fetchval", "fetchmany", "execute", "executemany", "exec_driver_sql"}
DB_SCHEMES = {"postgresql": "postgresql", "postgres": "postgresql", "mysql": "mysql", "mariadb": "mariadb",
              "sqlite": "sqlite"}
SQL_START = re.compile(r"\s*(select|insert|update|delete|with|merge|upsert|copy|truncate|table|values)\b", re.I)
_LEADING_COMMENTS = re.compile(r"^(?:\s*(?:--[^\n]*(?:\n|$)|/\*.*?\*/))*\s*", re.S)


def uncommented(sql: str) -> str:
    """The statement without its leading SQL comments (`/* audit */ INSERT ...`, `-- note`)."""
    return _LEADING_COMMENTS.sub("", sql, count=1)


COPY = re.compile(r"(?is)^\s*copy\s+(\(.*\)|[\w.\"]+)(?:\s*\([^)]*\))?\s+(from|to)\b")

# D-RD-10. read_write: the command reads and changes the data (getdel, lpop ...). Other commands (ping, eval) and
# a dynamic execute_command keep a null operation.
REDIS_READ = {"get", "mget", "getrange", "strlen", "exists", "type", "ttl", "pttl", "expiretime", "hget", "hmget",
              "hgetall", "hkeys", "hvals", "hlen", "hexists", "hscan", "hscan_iter", "lrange", "lindex", "llen",
              "smembers", "sismember", "smismember", "scard", "srandmember", "sscan", "sscan_iter", "sinter",
              "sunion", "sdiff", "zrange", "zrangebyscore", "zrevrange", "zscore", "zrank", "zcard", "zcount", "zscan",
              "zscan_iter", "xrange", "xrevrange", "xread", "xlen", "pfcount", "getbit", "bitcount", "keys", "scan",
              "scan_iter", "dbsize", "geopos", "geodist", "geosearch", "getex",
              "subscribe", "psubscribe", "ssubscribe", "get_message", "listen"}
REDIS_WRITE = {"set", "setnx", "mset", "msetnx", "append", "incr", "incrby", "incrbyfloat", "decr", "decrby", "hset",
               "hsetnx", "hmset", "hincrby", "hincrbyfloat", "lpush", "rpush", "lpushx", "rpushx", "linsert", "lset",
               "sadd", "smove", "zadd", "zincrby", "xadd", "pfadd", "setbit", "setrange", "rename", "renamenx",
               "copy", "geoadd", "sinterstore", "sunionstore", "zunionstore", "xgroup_create", "xack",
               # delete, expire and publish: write in the contract
               "delete", "unlink", "hdel", "lrem", "ltrim", "srem", "zrem", "zremrangebyscore", "zremrangebyrank",
               "xdel", "xtrim", "flushdb", "flushall", "expire", "pexpire", "expireat", "pexpireat", "persist",
               "setex", "psetex", "publish", "spublish"}
REDIS_READ_WRITE = {"getset", "lpop", "rpop", "lmove", "blpop", "brpop", "brpoplpush", "rpoplpush", "spop", "zpopmin",
                    "zpopmax", "xreadgroup", "xclaim", "hgetdel", "getdel"}
REDIS_OTHER = {"ping", "info", "config_get", "config_set", "select", "eval", "evalsha", "fcall", "script_load",
               "execute_command", "echo", "time", "lastsave"}
REDIS_COMMANDS = REDIS_READ | REDIS_WRITE | REDIS_READ_WRITE | REDIS_OTHER
REDIS_NOT_SENT = {"subscribe", "psubscribe", "ssubscribe", "get_message", "listen"}   # pub/sub: no await needed
EXPIRY = ("ex", "px", "exat", "pxat", "persist")

ORM_READ_TERMINALS = {"all", "first", "one", "one_or_none", "scalar", "count", "get", "exists", "__iter__"}


def redis_operation(module: Module, node, verb: str) -> str | None:
    """The contract operation of a Redis command call (D-RD-10, D-RD-11)."""
    positional, keywords = arguments(node)
    if verb == "execute_command":
        command = (string_value(module, positional[0]) or "").lower() if positional else ""
        return redis_operation(module, node, command) if command in REDIS_COMMANDS - {"execute_command"} else None
    if verb == "set" and "get" in keywords and module.text(keywords["get"]) == "True":
        return "read_write"
    if verb == "getex" and any(key in keywords for key in EXPIRY):
        return "read_write"
    if verb in REDIS_READ:
        return "read"
    if verb in REDIS_WRITE:
        return "write"
    if verb in REDIS_READ_WRITE:
        return "read_write"
    return None


@dataclass
class Model:
    """A mapped class: its tables (None: a model whose table name is not read, `reason` says why)."""
    tables: list | None
    reason: str | None = None
    rule: str | None = None          # declared_attr __tablename__ every subclass computes: "lower" | "unknown"
    schema: str | None = None        # MetaData(schema=) / __table_args__ schema subclasses inherit
    mapped: bool = False             # has a table (not only a declarative base)


@dataclass
class Tables:
    """ORM / Core table index of one project (D-PG-30..35, D-PG-40), filled on demand."""
    values: object
    models: dict = field(default_factory=dict)

    def model(self, module: Module, cls, depth: int = 0) -> Model | None:
        key = (module.path, cls.start_byte)
        if key not in self.models:
            self.models[key] = None                       # a cycle reads as "not a model"
            self.models[key] = self._read(module, cls, depth)
        return self.models[key]

    def _read(self, module: Module, cls, depth: int) -> Model | None:
        name = module.text(cls.child_by_field_name("name"))
        own, schema, rule, table_kw, sqlmodel = None, None, None, False, False
        parents: list[Model] = []
        superclasses = cls.child_by_field_name("superclasses")
        for item in superclasses.named_children if superclasses is not None else []:
            if item.type == "keyword_argument":
                table_kw |= module.text(item.child_by_field_name("name")) == "table" and \
                    module.text(item.child_by_field_name("value")) == "True"
                continue
            external = self.values.external(module, item) or ""
            sqlmodel |= external.startswith("sqlmodel")
            found = self.values.resolve(module, item) if item.type in ("identifier", "attribute") else None
            if found and found[0] == "class" and depth < 8:
                parent = self.model(found[1], found[2], depth + 1)
                if parent is not None:
                    parents.append(parent)
            elif found and found[0] == "assign":             # Base = declarative_base(metadata=MetaData(schema=))
                metadata = arguments(found[2])[1].get("metadata") if found[2].type == "call" else None
                schema = schema or _metadata_schema(self.values, found[1], metadata)
        for statement in (cls.child_by_field_name("body") or cls).named_children:
            definition = statement.child_by_field_name("definition") if statement.type == "decorated_definition" \
                else statement
            if definition is not None and definition.type == "function_definition" and \
                    module.text(definition.child_by_field_name("name")) == "__tablename__":
                body = re.sub(r"\s+", "", module.text(definition.child_by_field_name("body")))
                rule = "lower" if body in ("returncls.__name__.lower()",) else "unknown"
                continue
            assignment = statement.named_children[0] if statement.type == "expression_statement" and \
                statement.named_children else None
            if assignment is None or assignment.type != "assignment":
                continue
            left, right = module.text(assignment.child_by_field_name("left")), assignment.child_by_field_name("right")
            if left == "__tablename__":
                text = string_value(module, right)
                own = (text, None) if text else (None, "__tablename__ is not a literal")
            elif left == "__table__":
                table = self.core_table(module, right)
                own = (table, None) if table else (None, "__table__ is not a literal Table()")
            elif left == "__table_args__":
                options = right if right is not None and right.type == "dictionary" else \
                    (right.named_children[-1] if right is not None and right.type == "tuple" and right.named_children
                     and right.named_children[-1].type == "dictionary" else None)
                for pair in options.named_children if options is not None else []:
                    if pair.type == "pair" and string_value(module, pair.child_by_field_name("key")) == "schema":
                        schema = string_value(module, pair.child_by_field_name("value")) or schema
            elif left == "metadata":
                schema = _metadata_schema(self.values, module, right) or schema
        inherited_schema = schema or next((parent.schema for parent in parents if parent.schema), None)
        inherited_rule = rule or next((parent.rule for parent in parents if parent.rule), None)
        mapped_parents = [parent for parent in parents if parent.mapped]
        if own is None and sqlmodel and table_kw:
            own = (name.lower(), None)                       # SQLModel names the table after the class
        if own is None and mapped_parents:                   # single-table inheritance: the parent's table
            first = mapped_parents[0]
            return Model(first.tables, first.reason, inherited_rule, inherited_schema, True)
        if own is None and inherited_rule and parents:
            own = (name.lower(), None) if inherited_rule == "lower" else \
                (None, "tablename computed by declared_attr")
        if own is None:
            return Model([], None, inherited_rule, inherited_schema) if (inherited_rule or inherited_schema) else None
        text, reason = own
        if text is None:
            return Model(None, reason, inherited_rule, inherited_schema, True)
        table = text if isinstance(text, dict) else _table(text, inherited_schema)
        tables = [table] + [item for parent in mapped_parents for item in parent.tables or []]   # joined inheritance
        return Model(tables, None, inherited_rule, inherited_schema, True)

    def core_table(self, module: Module, node) -> dict | None:
        """Table("users", metadata, schema=) -> {"name", "schema"}."""
        if node is None or node.type != "call" or \
                (self.values.external(module, node.child_by_field_name("function")) or "").rsplit(".", 1)[-1] != "Table":
            return None
        positional, keywords = arguments(node)
        name = string_value(module, positional[0]) if positional else None
        if not name:
            return None
        schema = string_value(module, keywords.get("schema")) if "schema" in keywords else None
        if schema is None and len(positional) > 1 and positional[1].type == "identifier":
            found = self.values.resolve(module, positional[1])
            if found and found[0] == "assign":
                schema = _metadata_schema(self.values, found[1], found[2])
        return _table(name, schema)

    def of(self, module: Module, node) -> tuple[list | None, str | None, str | None] | None:
        """(tables, entity class name, reason) an expression names: a mapped class, one of its columns (User.id),
        a Core Table; None when it names none of those."""
        if node is None:
            return None
        if node.type == "attribute":                         # User.id -> User; users.c.id -> users
            found = self.of(module, node.child_by_field_name("object"))
            if found is not None:
                return found
        if node.type not in ("identifier", "attribute"):
            return None
        found = self.values.resolve(module, node)
        if found and found[0] == "class":
            model = self.model(found[1], found[2])
            if model is not None and model.mapped:
                return model.tables, found[1].text(found[2].child_by_field_name("name")), model.reason
        if found and found[0] == "assign":
            table = self.core_table(found[1], found[2])
            if table is not None:
                return [table], None, None
        return None


def _table(name: str, schema: str | None) -> dict:
    if schema is None and "." in name:
        schema, name = name.split(".", 1)
    return {"name": name, **({"schema": schema} if schema else {})}


def _metadata_schema(values, module: Module, node) -> str | None:
    if node is None or node.type != "call" or \
            (values.external(module, node.child_by_field_name("function")) or "").rsplit(".", 1)[-1] != "MetaData":
        return None
    keywords = arguments(node)[1]
    return string_value(module, keywords.get("schema")) if "schema" in keywords else None


def orm_statement(tables: Tables, module: Module, node, scope: dict, depth: int = 0):
    """(operation, tables, entity, reason, root verb) of a SQLAlchemy statement expression (select(User).where(..),
    insert(User), users.update(), pg_insert(User)); None when the expression is not one."""
    if node is None or depth > 8:
        return None
    if node.type == "identifier" and scope.get(module.text(node)) is not None:
        name = module.text(node)
        return orm_statement(tables, module, scope[name], scope | {name: None}, depth + 1)
    if node.type == "identifier" and module.text(node) in scope:
        return _reassigned(tables, module, node, scope, depth)
    joined = []
    current = node
    while current is not None and current.type == "call":
        function = current.child_by_field_name("function")
        external = tables.values.external(module, function) or ""
        if external.startswith(("sqlalchemy", "sqlmodel")):
            verb = external.rsplit(".", 1)[-1]
            if verb not in ("select", "insert", "update", "delete"):
                return None
            positional, _ = arguments(current)
            return _statement_tables(tables, module, verb, positional + joined)
        if function is None or function.type != "attribute":
            return None
        verb = module.text(function.child_by_field_name("attribute"))
        target = function.child_by_field_name("object")
        core = tables.of(module, target) if verb in ("select", "insert", "update", "delete") else None
        if core is not None:
            return _statement_tables(tables, module, verb, [target] + joined)
        if verb in ("join", "outerjoin", "select_from", "join_from"):
            joined += arguments(current)[0][:2 if verb == "join_from" else 1]
        current = target
    return None


# clauses that narrow a statement without naming another table: q = q.limit(n) keeps what q reads (D-PG-20)
NARROWING = {"where", "filter", "filter_by", "order_by", "limit", "offset", "slice", "options", "distinct", "group_by",
             "having", "execution_options", "params", "with_for_update", "values", "returning", "fetch"}


def _reassigned(tables: Tables, module: Module, node, scope: dict, depth: int):
    """A statement variable the function assigns more than once (q = select(Item); q = q.limit(n)): the statement
    when every assignment that does not build on the variable itself gives the same one and the ones that do only
    narrow it; None otherwise (an augmented assignment, a join added later, different statements by branch)."""
    name = module.text(node)
    function = node.parent
    while function is not None and function.type not in ("function_definition", "module"):
        function = function.parent
    if function is None:
        return None
    rest = {key: value for key, value in scope.items() if key != name}
    found, stack = [], list((function.child_by_field_name("body") or function).named_children)
    while stack:
        item = stack.pop()
        if item.type in ("function_definition", "lambda", "class_definition"):
            continue
        stack.extend(item.named_children)
        bound = item.child_by_field_name("left") if item.type in ("for_statement", "for_in_clause") else \
            item.child_by_field_name("name") if item.type == "named_expression" else \
            item.child_by_field_name("alias") if item.type == "as_pattern" else None
        left = item.child_by_field_name("left") if item.type in ("assignment", "augmented_assignment") else None
        if left is not None and left.type != "identifier":
            bound = left                           # q, n = ...: an unpacking
        if bound is not None and any(node.type == "identifier" and module.text(node) == name
                                     for node in [bound, *walk(bound)]):
            return None                            # a loop variable, an unpacking, :=, with .. as q: not one value
        if left is None or left.type != "identifier" or module.text(left) != name:
            continue
        right = item.child_by_field_name("right")
        if item.type == "augmented_assignment" or right is None:
            return None
        root, verbs = right, set()
        while root.type == "call" and root.child_by_field_name("function").type == "attribute":
            verbs.add(module.text(root.child_by_field_name("function").child_by_field_name("attribute")))
            root = root.child_by_field_name("function").child_by_field_name("object")
        if root.type == "identifier" and module.text(root) == name:
            if not verbs or not verbs <= NARROWING:
                return None
            continue
        found.append(orm_statement(tables, module, right, rest, depth + 1))
    return found[0] if found and found[0] is not None and all(item == found[0] for item in found) else None


def _statement_tables(tables: Tables, module: Module, verb: str, items: list):
    found, entity, reasons = [], None, []
    for item in items:
        read = tables.of(module, item)
        if read is None:
            continue
        names, name, reason = read
        entity = entity or name
        if names is None:
            reasons.append(reason or "table not known")
        else:
            found += [table for table in names if table not in found]
    operation = "read" if verb == "select" else "write"
    if reasons or not found:
        return operation, None, entity, "; ".join(reasons) or "no mapped class or table in the statement", verb
    return operation, found, entity, None, verb


def query_terminal(module: Module, node) -> tuple[object, str] | None:
    """session.query(User).filter(..).first(): (the outermost call, terminal method) of a legacy Query chain; None
    when the Query is not run in the expression (it may be returned and run elsewhere)."""
    current, terminal = node, None
    while current.parent is not None and current.parent.type == "attribute" and \
            current.parent.parent is not None and current.parent.parent.type == "call":
        current = current.parent.parent
        terminal = module.text(current.child_by_field_name("function").child_by_field_name("attribute"))
    if terminal in ORM_READ_TERMINALS or terminal in ("update", "delete"):
        return current, terminal
    return None


def sql_text(values, module: Module, node, scope: dict, params: set):
    """(SQL text or None, technology or None, reason) of a statement argument: a literal, text("..."), a module
    constant, psycopg sql.SQL("..").format(sql.Identifier("t")); a statement built at run time gives the static
    leading part only as the reason's evidence."""
    technology = None
    if node is not None and node.type == "call" and \
            (values.external(module, node.child_by_field_name("function")) or call_name(module, node)) in \
            ("sqlalchemy.text", "sqlalchemy.sql.text", "sqlalchemy.sql.expression.text", "sqlmodel.text", "text",
             "sa.text"):
        technology = "sqlalchemy"
        node = (arguments(node)[0] or [None])[0]
    composed = _composed(values, module, node)
    if composed is not None:
        return composed[0], "psycopg", composed[1]
    fragments = values.fragments(module, node, scope, params) if node is not None else [Unknown("no statement")]
    if all(isinstance(item, Literal) for item in fragments):
        return "".join(item.text for item in fragments), technology, None
    head = fragments[0].text if fragments and isinstance(fragments[0], Literal) else ""
    interpolated = [getattr(item, "name", None) or getattr(item, "reason", "") for item in fragments
                    if not hasattr(item, "text")]
    reason = "SQL is built at run time" + (f": {safe_text(', '.join(map(str, interpolated)))[:200]}"
                                           if interpolated else "")
    return (head if SQL_START.match(head) else None), technology, reason


def _composed(values, module: Module, node):
    """psycopg.sql / psycopg2.sql composition: (text, reason) or None when node is not one."""
    if node is None or node.type != "call":
        return None
    function = node.child_by_field_name("function")
    name = values.external(module, function) or ""
    if name.endswith("sql.SQL"):
        text = string_value(module, (arguments(node)[0] or [None])[0])
        return (text, None) if text is not None else (None, "sql.SQL() of a value built at run time")
    if function is None or function.type != "attribute" or module.text(function.child_by_field_name("attribute")) \
            != "format":
        return None
    inner = _composed(values, module, function.child_by_field_name("object"))
    if inner is None or inner[0] is None:
        return inner
    parts = []
    for item in arguments(node)[0]:
        kind = (values.external(module, item.child_by_field_name("function")) or "") if item.type == "call" else ""
        argument = string_value(module, (arguments(item)[0] or [None])[0]) if item.type == "call" else None
        if kind.endswith("sql.Identifier") and argument is not None:
            parts.append('"' + argument.replace('"', '""') + '"')
        elif kind.endswith(("sql.Literal", "sql.Placeholder")):
            parts.append("%s")
        else:
            return None, "table name interpolated into sql.SQL(): " + safe_text(module.text(item))[:80]
    try:
        return inner[0].format(*parts), None
    except (IndexError, KeyError, ValueError):
        return None, "sql.SQL() fields could not be filled"


def copy_access(sql: str):
    """(operation, table text or inner query) of a COPY statement (D-PG-52)."""
    match = COPY.match(sql)
    if match is None:
        return None
    target, direction = match.group(1), match.group(2).lower()
    return ("write" if direction == "from" else "read"), target


def address(values, client, env: dict) -> tuple[dict | None, str | None, str | None]:
    """(database node, reason, id part) of a client's address: a URL / DSN argument, else host= / port= / db=
    keywords. The id part is the database name, or the Redis index (kept as the name, as the Node.js adapter does, so
    the Mapper's node id stays the same between scans)."""
    if client.address is None:
        return None, client.reason or "the connection this client uses is not known", None
    module, node = client.module, client.address
    positional, keywords = arguments(node)
    url_node = positional[0] if positional else next((keywords[key] for key in ("url", "dsn", "conninfo")
                                                      if key in keywords), None)
    if url_node is not None and client.kind == "redis" and "from_url" not in call_name(module, node):
        url_node = None                                   # redis.Redis("host") is a host, not a URL
    if url_node is not None:
        value = resolve(values.fragments(module, url_node), env)
        if value.text is None:
            return None, "; ".join(value.reasons) or "the address is not static", None
        parts = dsn_parts(value.text) if "://" in value.text else _conninfo(value.text) if value.text.strip() else \
            EMPTY_DSN if client.kind == "db" else None
        if parts is None:
            return None, "the address is not a URL with a host", None
        system = "redis" if parts["scheme"] in ("redis", "rediss") else DB_SCHEMES.get(parts["scheme"])
        if system is None:
            return None, f"{parts['scheme']} is not a database the scan knows", None
        if system == "postgresql":
            parts, reason = _libpq(parts, env)
            if parts is None:
                return None, reason, None
        elif not parts["host"]:
            return None, "the address is not a URL with a host", None
        return _node(system, parts["host"], parts["port"], parts["database"], client), None, parts["database"]
    if client.kind == "redis":
        host = _text(values, module, keywords.get("host"), env) if "host" in keywords else "localhost"
        port_text = _text(values, module, keywords.get("port"), env) if "port" in keywords else "6379"
        name = _text(values, module, keywords["db"], env) if "db" in keywords else None
        if host is None:
            return None, "the database host is not static", None
        port = int(port_text) if port_text and str(port_text).isdecimal() else None
        return _node("redis", host, port, name, client), None, name
    if any(key in keywords for key in ("host", "port", "dbname", "database")) or client.library in LIBPQ_DRIVERS:
        # PostgreSQL keywords, or a driver connect() with none: what is left out comes from the libpq environment
        texts = {key: _text(values, module, keywords[name], env) for key, names in
                 (("host", ("host",)), ("port", ("port",)), ("database", ("dbname", "database")))
                 for name in names if name in keywords}
        if any(value is None for value in texts.values()):
            return None, "the database address is not static", None
        port = texts.get("port")
        parts, reason = _libpq({"scheme": "postgresql", "host": texts.get("host"),
                                "port": int(port) if port and str(port).isdecimal() else None,
                                "database": texts.get("database")}, env)
        if parts is None:
            return None, reason, None
        return _node("postgresql", parts["host"], parts["port"], parts["database"], client), None, parts["database"]
    return None, "the connection has no address argument", None


EMPTY_DSN = {"scheme": "postgresql", "host": None, "port": None, "database": None}
LIBPQ_DRIVERS = ("asyncpg", "psycopg")


def _libpq(parts: dict, env: dict) -> tuple[dict | None, str | None]:
    """D-PG-12: what a PostgreSQL connection leaves out, libpq and asyncpg take from PGHOST / PGPORT (5432) /
    PGDATABASE. PGUSER and PGPASSWORD are never read. A host given in the code keeps its port as written."""
    filled = dict(parts)
    if not filled["host"]:
        host = env.get("env:PGHOST")
        if not host:
            return None, "the connection leaves the host to PGHOST, which is not set for this service"
        port = filled["port"] or env.get("env:PGPORT") or "5432"
        if not str(port).isdecimal():
            return None, "PGPORT is not a port number"
        filled.update(host=host, port=int(port))
    if not filled["database"] and env.get("env:PGDATABASE"):
        filled["database"] = env["env:PGDATABASE"]
    return filled, None


def _text(values, module: Module, node, env: dict) -> str | None:
    if node is not None and node.type == "integer":
        return module.text(node)
    return resolve(values.fragments(module, node), env).text


def _node(system, host, port, name, client) -> dict:
    return {"kind": "database", "system": system, "name": name, "host": host,
            "port": port, "evidence": [client.site]}


def _conninfo(text: str) -> dict | None:
    """libpq key=value connection string -> {scheme, host, port, database} (never the user or password)."""
    pairs = dict(re.findall(r"(\w+)\s*=\s*'?([^'\s]*)'?", text))
    if not pairs:
        return None
    port = pairs.get("port")
    return {"scheme": "postgresql", "host": pairs.get("host"), "port": int(port) if port and port.isdecimal() else None,
            "database": pairs.get("dbname")}
