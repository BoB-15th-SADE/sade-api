"""FastAPI calls: from each route handler (and the dependencies, background tasks and project functions it reaches),
the HTTP requests it sends (Call facts, linked by the shared IR, ir/output.py) and its database accesses
(database_access edges, database.py), per clients_db.md A, B, C.

One call model for every HTTP library (A.0): a client is created (with a base_url, default params and a transport),
a method and a URL are read from the call, and the call must be a send (an awaited / entered coroutine for the async
clients, C-05; .send() for a built request). The client a call is made on is followed through locals, module globals,
`global` assignments in a startup function, app.state / lifespan state, Depends() dependencies, function arguments and
service class attributes. URLs stay fragment lists (the calculator joins the base): httpx's join appends; aiohttp's is
RFC 3986 (Call.join), so a base read from the environment is joined right too.
Calls in middleware are recorded without an API (no evidence ties a middleware to one API); lifespan / startup code
only creates clients and engines (C-04), and is not walked.
"""

import re
from dataclasses import dataclass, field, replace

from sade_code_worker.pyrs_sources import PYTHON_DB_IMPORTS, PYTHON_HTTP_IMPORTS, unsupported_dependencies
from sade_code_worker.scan.ir.facts import PARTIAL, UNRESOLVED, Call, ConfigRef, Literal, Location, Param, Status, \
    Unknown
from sade_code_worker.scan.ir.sanitize import REDACTED, safe_env, safe_text
from sade_code_worker.scan.python import database as db
from sade_code_worker.scan.python.access import callable_target, dependency_sites, project_function
from sade_code_worker.scan.python.source import Module, Values, arguments, local_scope, parameters, string_value, walk

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "options", "head", "trace")
# client classes: (library, async)
HTTP_CLIENTS = {"httpx.AsyncClient": ("httpx", True), "httpx.Client": ("httpx", False),
                "requests.Session": ("requests", False), "requests.session": ("requests", False),
                "requests.sessions.Session": ("requests", False), "aiohttp.ClientSession": ("aiohttp", True),
                "urllib.request.build_opener": ("urllib", False)}
HTTP_FUNCTIONS = {"httpx": {*HTTP_METHODS, "request", "stream"}, "requests": {*HTTP_METHODS, "request"},
                  "aiohttp": {"request"}, "urllib.request": {"urlopen"}}
CLIENT_VERBS = {"httpx": {*HTTP_METHODS, "request", "stream", "send"}, "requests": {*HTTP_METHODS, "request", "send"},
                "aiohttp": {*HTTP_METHODS, "request"}, "urllib": {"open"}}
IN_PROCESS = ("ASGITransport", "WSGITransport", "MockTransport")
# clients_db.md D-PG-01: statements that make no record, and DDL
SQL_CONTROL = {"BEGIN", "START", "COMMIT", "END", "ROLLBACK", "ABORT", "SAVEPOINT", "RELEASE", "SET", "RESET", "SHOW",
               "LISTEN", "UNLISTEN", "NOTIFY", "LOCK", "VACUUM", "ANALYZE", "DISCARD"}
SQL_DDL = {"CREATE", "ALTER", "DROP", "COMMENT"}
SENSITIVE_QUERY = re.compile(r"(?i)token|key|secret|passw(or)?d|pwd|auth|signature|sig|session|credential")
# getattr(requests, verb)(url) / getattr(client, method)(...): the request is sent, its method is not known
# the library modules by name; a client variable is told by its type (_call)
DYNAMIC_VERB = re.compile(r"\bgetattr\(\s*(httpx|requests|aiohttp)\s*,")
TEST_FILE = re.compile(r"(test_.*|.*_test\.py|conftest\.py)$")

REDIS_FACTORIES = {"redis.Redis", "redis.StrictRedis", "redis.from_url", "redis.Redis.from_url",
                   "redis.StrictRedis.from_url", "redis.client.Redis", "redis.asyncio.Redis",
                   "redis.asyncio.from_url", "redis.asyncio.Redis.from_url", "redis.asyncio.StrictRedis",
                   "redis.asyncio.client.Redis", "aioredis.from_url", "aioredis.Redis", "aioredis.Redis.from_url"}
REDIS_POOLS = {"redis.ConnectionPool", "redis.ConnectionPool.from_url", "redis.BlockingConnectionPool",
               "redis.asyncio.ConnectionPool", "redis.asyncio.ConnectionPool.from_url",
               "redis.asyncio.BlockingConnectionPool"}
REDIS_UNREAD = {"redis.Sentinel": "Redis Sentinel", "redis.sentinel.Sentinel": "Redis Sentinel",
                "redis.asyncio.Sentinel": "Redis Sentinel", "redis.asyncio.sentinel.Sentinel": "Redis Sentinel",
                "redis.RedisCluster": "Redis Cluster", "redis.cluster.RedisCluster": "Redis Cluster",
                "redis.asyncio.RedisCluster": "Redis Cluster", "redis.asyncio.cluster.RedisCluster": "Redis Cluster"}
DB_FACTORIES = {"sqlalchemy.create_engine": "sqlalchemy", "sqlalchemy.engine.create_engine": "sqlalchemy",
                "sqlalchemy.ext.asyncio.create_async_engine": "sqlalchemy", "sqlmodel.create_engine": "sqlmodel",
                "asyncpg.create_pool": "asyncpg", "asyncpg.connect": "asyncpg", "psycopg.connect": "psycopg",
                "psycopg.AsyncConnection.connect": "psycopg", "psycopg.Connection.connect": "psycopg",
                "psycopg_pool.ConnectionPool": "psycopg", "psycopg_pool.AsyncConnectionPool": "psycopg",
                "psycopg2.connect": "psycopg", "psycopg2.pool.SimpleConnectionPool": "psycopg",
                "psycopg2.pool.ThreadedConnectionPool": "psycopg"}
# the object a factory returns, written as execution.type_name
DB_CLASSES = {"asyncpg.connect": "asyncpg.Connection", "asyncpg.create_pool": "asyncpg.Pool",
              "sqlalchemy.create_engine": "sqlalchemy.engine.Engine", "sqlmodel.create_engine": "sqlalchemy.engine.Engine",
              "sqlalchemy.engine.create_engine": "sqlalchemy.engine.Engine",
              "sqlalchemy.ext.asyncio.create_async_engine": "sqlalchemy.ext.asyncio.AsyncEngine",
              "psycopg.connect": "psycopg.Connection", "psycopg.AsyncConnection.connect": "psycopg.AsyncConnection",
              "psycopg2.connect": "psycopg2.extensions.connection"}
ASYNC_DB = {"asyncpg.connect", "asyncpg.create_pool", "sqlalchemy.ext.asyncio.create_async_engine",
            "psycopg.AsyncConnection.connect", "psycopg_pool.AsyncConnectionPool"}
SESSIONS = {"sqlalchemy.orm.sessionmaker": ("sqlalchemy", "sqlalchemy.orm.Session", False),
            "sqlalchemy.orm.Session": ("sqlalchemy", "sqlalchemy.orm.Session", False),
            "sqlalchemy.orm.scoped_session": ("sqlalchemy", "sqlalchemy.orm.Session", False),
            "sqlalchemy.ext.asyncio.async_sessionmaker": ("sqlalchemy", "sqlalchemy.ext.asyncio.AsyncSession", True),
            "sqlalchemy.ext.asyncio.AsyncSession": ("sqlalchemy", "sqlalchemy.ext.asyncio.AsyncSession", True),
            "sqlmodel.Session": ("sqlmodel", "sqlmodel.Session", False),
            "sqlmodel.ext.asyncio.session.AsyncSession": ("sqlmodel", "sqlmodel.ext.asyncio.session.AsyncSession",
                                                          True)}
# a parameter annotated with one of these is that kind of client, its address unknown when nothing binds it
TYPED = {**{name: ("http", library, is_async) for name, (library, is_async) in HTTP_CLIENTS.items()},
         "redis.Redis": ("redis", "redis", False), "redis.asyncio.Redis": ("redis", "redis", True),
         "redis.asyncio.client.Redis": ("redis", "redis", True), "redis.client.Redis": ("redis", "redis", False),
         "asyncpg.Connection": ("db", "asyncpg", True), "asyncpg.Pool": ("db", "asyncpg", True),
         "asyncpg.pool.Pool": ("db", "asyncpg", True), "psycopg.Connection": ("db", "psycopg", False),
         "psycopg.AsyncConnection": ("db", "psycopg", True),
         **{name: ("db", library, is_async) for name, (library, _, is_async) in SESSIONS.items()}}
DERIVED = {"begin", "connect", "acquire", "cursor", "begin_nested", "get_connection", "getconn", "connection"}
# the library names the tables above document: a name imported from a submodule maps to one of these (E-10)
KNOWN = {*HTTP_CLIENTS, *(f"{library}.{verb}" for library, verbs in HTTP_FUNCTIONS.items() for verb in verbs),
         *REDIS_FACTORIES, *REDIS_POOLS, *REDIS_UNREAD, *DB_FACTORIES, *SESSIONS, *TYPED, "urllib.request.Request",
         "httpx.Request", "requests.Request", "psycopg2.extras.execute_values", "psycopg2.extras.execute_batch"}
WRAPPERS = ("Optional", "Union", "Annotated")     # annotations whose first argument is the type (not containers)
ORM_METHODS = {"get", "query", "add", "add_all", "delete", "merge", "scalars", "scalar", "exec", "stream",
               "stream_scalars", "run_sync"}
COPY_METHODS = {"copy_from": "write", "copy_to": "read", "copy_expert": None, "copy": None,
                "copy_from_table": "read", "copy_from_query": "read", "copy_to_table": "write",
                "copy_records_to_table": "write"}
CALL_DEPTH = 4   # project functions followed from a route handler


def _external(values: Values, module: Module, node) -> str | None:
    """values.external, a library name imported from a submodule (redis.asyncio.client.Redis, httpx._client.Client)
    read as the name the library documents (redis.asyncio.Redis): clients_db.md E-10. An asyncio segment is never
    dropped (it makes the async client)."""
    name = values.external(module, node)
    if name is None or name in KNOWN:
        return name
    parts = name.split(".")
    for position in range(1, len(parts) - 1):
        shorter = ".".join(parts[:position] + parts[position + 1:])
        if parts[position] != "asyncio" and shorter in KNOWN:
            return shorter
    return name


@dataclass
class Client:
    kind: str                  # http | redis | db
    library: str               # httpx | requests | aiohttp | urllib | redis | the DB technology
    type_name: str             # the client class, as written in the import
    base: list | None = None   # base_url fragments (HTTP)
    params: list = field(default_factory=list)   # default query fragments (HTTP)
    address: object = None     # the creation call the address is read from (Redis, DB); None: not known
    module: Module | None = None
    site: dict | None = None
    is_async: bool = False
    internal: bool = False     # an in-process transport (ASGITransport ...): no network request
    mode: str | None = None    # redis: pipeline | pubsub
    executed: bool = False     # a pipeline run by Redis.transaction()
    reason: str | None = None  # why the address is not known


@dataclass
class Instance:
    """An object of a project class: its creation call, when known, binds the __init__ arguments."""
    module: Module
    cls: object
    creation: tuple | None = None          # (module, call node, scope, bound)


@dataclass
class Frame:
    module: Module
    function: object
    scope: dict
    params: set
    bound: dict                             # parameter -> Client | Instance
    instance: Instance | None = None
    via: list = field(default_factory=list)
    seen: frozenset = frozenset()
    depth: int = 0
    args: dict = field(default_factory=dict)  # parameter -> (module, argument node, caller scope) of the call site


@dataclass
class Index:
    """Project-wide lookups, built once per project."""
    state: dict = field(default_factory=dict)        # app.state / lifespan state name -> [(module, expr, function)]
    globals: dict = field(default_factory=dict)      # (module path, name) set under `global` -> [(module, expr, fn)]
    middleware: list = field(default_factory=list)   # (module, function)
    engines: list = field(default_factory=list)      # every DB engine / pool / connection created
    tables: object = None
    walked: bool = False                             # middleware visited, unsupported libraries reported
    sinks: dict = field(default_factory=dict)        # (file, call start byte) -> what the call sends to (privacy.py)
    reached: set = field(default_factory=set)        # (file, start byte) of every function a walk visited
    limited: list = field(default_factory=list)      # (module, function) a walk did not enter: past CALL_DEPTH
    startup: set = field(default_factory=set)        # (file, start byte) of lifespan / startup / shutdown functions


@dataclass
class Ctx:
    values: Values
    project: object
    settings: object
    ledger: object
    nodes: dict
    edges: list
    issues: list
    env: dict
    service_id: str
    entry: dict | None
    index: Index
    recorded: set = field(default_factory=set)
    startup: bool = False                            # walking lifespan / startup code (C-04): no API, said so


def flows(handler, settings, service_id, ledger, nodes, edges, issues, values: Values, dependencies=()) -> None:
    """dependencies: (module, Depends call) of the route's routers, includes and application (their dependencies=);
    the decorator's own list is read here."""
    api, project, module, function = handler
    index = _index(project, values)
    env = safe_env(settings.env)
    _first_walk(project, settings, service_id, ledger, nodes, edges, issues, values, index)
    entry = {"method": api["method"], "path": api["path"]} if api["method"] and api["path"] else None
    ctx = Ctx(values, project, settings, ledger, nodes, edges, issues, env, service_id, entry, index)
    frame = _frame(ctx, module, function)
    parent = function.parent
    if parent is not None and parent.type == "decorated_definition":       # @router.get(..., dependencies=[...])
        for decorator in parent.named_children:
            call = decorator.named_children[0] if decorator.type == "decorator" and decorator.named_children else None
            listed = arguments(call)[1].get("dependencies") if call is not None and call.type == "call" else None
            for owner, depends in dependency_sites(values, module, listed, []):
                _dependency(ctx, frame, owner, depends)
    for owner, depends in dependencies:
        _dependency(ctx, frame, owner, depends)
    _visit(ctx, frame)


def _first_walk(project, settings, service_id, ledger, nodes, edges, issues, values: Values, index) -> None:
    """Once per project: the libraries it uses that are not read, and its middleware's calls."""
    if index.walked:
        return
    index.walked = True
    issues.extend(_unsupported(project, values))
    for owner, middleware in index.middleware:
        ctx = Ctx(values, project, settings, ledger, nodes, edges, issues, safe_env(settings.env), service_id, None,
                  index)
        _visit(ctx, _frame(ctx, owner, middleware))


def unreached(project, settings, service_id, ledger, nodes, edges, issues, values: Values, failed) -> None:
    """C-02: the calls of project functions no route, dependency or middleware walk reached are recorded without an
    API (ENTRY_API_UNRESOLVED, as a middleware's). Startup code (lifespan, on_startup / on_event functions) is
    walked first, apart (C-04): what it and the helpers it calls send is recorded without an API and said to run at
    startup; a client it creates is only configuration. Functions that set app.state or a `global` and test files
    are not walked. Run after every route of the scan was walked. failed(where, error) is the issue of one function
    that fails."""
    index = _index(project, values)
    # a project none of whose routes was walked (none listed) still says what it does not read (review of #165)
    _first_walk(project, settings, service_id, ledger, nodes, edges, issues, values, index)
    ctx = Ctx(values, project, settings, ledger, nodes, edges, issues, safe_env(settings.env), service_id, None, index)
    startup = set(index.startup) | {(module.path, function.start_byte) for entries in
                                    [*index.state.values(), *index.globals.values()]
                                    for module, _, function in entries if function is not None}
    # a function a route reaches past CALL_DEPTH, and what it calls, is reached (said by CALL_LIMIT), not unreached
    stack = list(index.limited)
    while stack:
        module, function = stack.pop()
        if (module.path, function.start_byte) in index.reached:
            continue
        index.reached.add((module.path, function.start_byte))
        for node in walk(function.child_by_field_name("body") or function):
            callee = node.child_by_field_name("function") if node.type == "call" else None
            found = values.resolve(module, callee) if (callee is not None and
                                                       callee.type in ("identifier", "attribute")) else None
            if found and found[0] == "function":
                stack.append((found[1], found[2]))
    modules = [module for module in sorted(set(project.modules.values()), key=lambda item: item.path)
               if not re.match(r"(test_.*|.*_test\.py|conftest\.py)$", module.path.rsplit("/", 1)[-1])]
    tops = [(module, function) for module in modules for function in walk(module.root)
            if function.type == "function_definition" and _enclosing(function.parent) is None]
    for walking_startup in (True, False):         # startup first: a helper only it calls runs at startup
        here = replace(ctx, startup=walking_startup)
        for module, function in tops:
            key = (module.path, function.start_byte)
            if key in index.reached or (key in index.startup) != walking_startup or \
                    not walking_startup and key in startup:
                continue
            try:                                      # one function that fails loses only its own calls
                _visit(here, _frame(here, module, function))
            except Exception as error:                # noqa: BLE001
                issues.append(failed(f"calls of {module.path}:{module.line(function)} outside the routes", error))


def _unsupported(project, values: Values) -> list[dict]:
    """H-PY-90: HTTP libraries the scan does not read, declared by the project's manifests or imported by its code."""
    found, issues = set(), []
    for item in unsupported_dependencies(values.files, None, "python-http"):
        if project.directory == "." or item["manifest"].startswith(project.directory + "/"):
            found.add(item["name"])
            issues.append({"code": "FRAMEWORK_UNSUPPORTED", "at": "/edges",
                           "detail": f"{item['name']} is a dependency of {item['manifest']} ({item['manifest']}:"
                                     f"{item['line']}); its HTTP calls are not listed"})
    pattern = re.compile(r"^\s*(?:from|import)\s+(" + "|".join(map(re.escape, PYTHON_HTTP_IMPORTS)) + r")(?!\w)",
                         re.M)
    for module in sorted(set(project.modules.values()), key=lambda item: item.path):
        text = module.source.decode("utf-8", "replace")
        for match in pattern.finditer(text):
            name = PYTHON_HTTP_IMPORTS[match.group(1)]
            if name not in found:
                found.add(name)
                line = text.count("\n", 0, match.start()) + 1
                issues.append({"code": "FRAMEWORK_UNSUPPORTED", "at": "/edges",
                               "detail": f"{name} is imported at {module.path}:{line}; its HTTP calls are not listed"})
    for module in sorted(set(project.modules.values()), key=lambda item: item.path):
        text = module.source.decode("utf-8", "replace")
        for match in DYNAMIC_VERB.finditer(text) if not TEST_FILE.match(module.path.rsplit("/", 1)[-1]) else ():
            line = text.count("\n", 0, match.start()) + 1
            issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": "/edges",
                           "detail": f"{module.path}:{line} picks the HTTP method of {match.group(1)} at run time "
                                     "(getattr); that request is not read"})
    for module in sorted(set(project.modules.values()), key=lambda item: item.path):
        if TEST_FILE.match(module.path.rsplit("/", 1)[-1]):
            continue
        for node in walk(module.root):          # executor.map(requests.get, urls), functools.partial(requests.post)
            if node.type not in ("identifier", "attribute") or node.parent is None or \
                    node.parent.type != "argument_list":
                continue
            library, _, verb = (_external(values, module, node) or "").rpartition(".")
            if library in HTTP_FUNCTIONS and verb in HTTP_FUNCTIONS[library]:
                issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": "/edges",
                               "detail": f"{module.path}:{module.line(node)} passes {library}.{verb} on as a function; "
                                         "the request it makes is not read"})
    databases = re.compile(r"^\s*(?:from|import)\s+(" + "|".join(map(re.escape, PYTHON_DB_IMPORTS)) + r")(?!\w)",
                           re.M)
    for module in sorted(set(project.modules.values()), key=lambda item: item.path):
        text = module.source.decode("utf-8", "replace")
        for match in databases.finditer(text):
            name = PYTHON_DB_IMPORTS[match.group(1)]
            if match.group(1).split(".")[0] in project.modules:
                continue                              # the project's own module of that name
            if name not in found:
                found.add(name)
                line = text.count("\n", 0, match.start()) + 1
                issues.append({"code": "FRAMEWORK_UNSUPPORTED", "at": "/edges", "detail":
                               f"{name} is imported at {module.path}:{line}; its database calls are not listed"})
    return issues


def _index(project, values: Values) -> Index:
    index = getattr(project, "_calls_index", None)
    if index is not None:
        return index
    index = Index(tables=db.Tables(values))
    project._calls_index = index
    for module in sorted(set(project.modules.values()), key=lambda item: item.path):
        for node in walk(module.root):
            if node.type == "function_definition":
                names = {module.text(item) for statement in walk(node.child_by_field_name("body") or node)
                         if statement.type == "global_statement" for item in statement.named_children}
                for statement in walk(node.child_by_field_name("body") or node) if names else ():
                    # `client = None` (a shutdown hook's reset) is not a value calls go through
                    if statement.type == "assignment" and module.text(statement.child_by_field_name("left")) in names \
                            and getattr(statement.child_by_field_name("right"), "type", "none") != "none":
                        index.globals.setdefault((module.path, module.text(statement.child_by_field_name("left"))),
                                                 []).append((module, statement.child_by_field_name("right"), node))
            elif node.type == "assignment":
                left = node.child_by_field_name("left")
                if left is not None and left.type == "attribute" and \
                        module.text(left.child_by_field_name("object")).endswith("state"):
                    index.state.setdefault(module.text(left.child_by_field_name("attribute")), []).append(
                        (module, node.child_by_field_name("right"), _enclosing(node)))
            elif node.type == "yield" and node.named_children and node.named_children[0].type == "dictionary":
                for pair in node.named_children[0].named_children:      # lifespan state: yield {"http": client}
                    key = string_value(module, pair.child_by_field_name("key")) if pair.type == "pair" else None
                    if key:
                        index.state.setdefault(key, []).append((module, pair.child_by_field_name("value"),
                                                                _enclosing(node)))
            elif node.type == "decorated_definition":
                definition = node.child_by_field_name("definition")
                for decorator in node.named_children:
                    call = decorator.named_children[0] if decorator.type == "decorator" and decorator.named_children \
                        else None
                    if call is not None and call.type == "call" and \
                            module.text(call.child_by_field_name("function")).endswith(".middleware"):
                        index.middleware.append((module, definition))
                    elif call is not None and call.type == "call" and \
                            module.text(call.child_by_field_name("function")).endswith(".on_event"):
                        index.startup.add((module.path, definition.start_byte))
            elif node.type == "call":
                function = node.child_by_field_name("function")
                keywords = arguments(node)[1]
                for key in ("lifespan", "on_startup", "on_shutdown"):    # FastAPI(lifespan=...) / APIRouter(...)
                    value = keywords.get(key)
                    for item in (value.named_children if value is not None and value.type == "list" else [value]):
                        found = values.resolve(module, item) if item is not None and \
                            item.type in ("identifier", "attribute") else None
                        if found and found[0] == "function":
                            index.startup.add((found[1].path, found[2].start_byte))
                if function is not None and (function.type == "attribute" and module.text(
                        function.child_by_field_name("attribute")) == "add_middleware" or _external(values,
                        module, function) in ("starlette.middleware.Middleware", "fastapi.middleware.Middleware")):
                    # app.add_middleware(Cls) / Middleware(Cls) in FastAPI(middleware=[...]), and a project backend of
                    # AuthenticationMiddleware(backend=...)
                    positional, keywords = arguments(node)
                    for kind, target in (("class", positional[0] if positional else None),
                                         ("backend", keywords.get("backend"))):
                        found = project_function(values, kind, module, target)
                        if found is not None and found not in index.middleware:
                            index.middleware.append(found)
                elif (_external(values, module, function) or "") in DB_FACTORIES:
                    index.engines.append(_db_client(values, module, node))
    return index


def _enclosing(node):
    while node is not None and node.type != "function_definition":
        node = node.parent
    return node


def _class_of(function):
    node = function.parent
    while node is not None and node.type in ("decorated_definition", "block"):
        node = node.parent
    return node if node is not None and node.type == "class_definition" else None


def _method_of(module: Module, cls, name: str):
    for statement in (cls.child_by_field_name("body") or cls).named_children:
        definition = statement.child_by_field_name("definition") if statement.type == "decorated_definition" \
            else statement
        if definition is not None and definition.type == "function_definition" and \
                module.text(definition.child_by_field_name("name")) == name:
            return definition
    return None


def _lineage(ctx: Ctx, module: Module, cls, depth: int = 0, seen: tuple = ()) -> list:
    """[(module, class)] of a project class and its project base classes in Python's method resolution order (C3:
    a diamond's shared base after both sides), `Base[Model]` as Base; a cycle stops at the class seen before."""
    bases = []
    superclasses = cls.child_by_field_name("superclasses")
    for item in superclasses.named_children if superclasses is not None and depth < 8 and cls not in seen else ():
        item = item.child_by_field_name("value") if item.type == "subscript" else item
        base = ctx.values.resolve(module, item) if item is not None and item.type in ("identifier", "attribute") \
            else None
        if base and base[0] == "class" and (base[1], base[2]) not in bases:
            bases.append((base[1], base[2]))
    lists = [_lineage(ctx, owner, klass, depth + 1, (*seen, cls)) for owner, klass in bases] + [list(bases)]
    found = [(module, cls)]
    while any(lists):
        heads = [items[0] for items in lists if items]
        # the first head in no other list's tail; an order C3 cannot make (Python refuses the class) takes it anyway
        head = next((pair for pair in heads if not any(pair in items[1:] for items in lists)), heads[0])
        if head not in found:
            found.append(head)
        lists = [[pair for pair in items if pair != head] for items in lists]
    return found


def _inherited(ctx: Ctx, module: Module, cls, name: str):
    """(module, method) of obj.name on an object of cls: its own or a project base class's method (C-02)."""
    for owner, klass in _lineage(ctx, module, cls):
        method = _method_of(owner, klass, name)
        if method is not None:
            return owner, method
    return None


# ---------- frames, parameters and dependencies ----------

def _frame(ctx: Ctx, module: Module, function, bound=None, instance=None, via=(), seen=frozenset(), depth=0,
           args=None) -> Frame:
    frame = Frame(module, function, local_scope(module, function), {name for name, _, _ in parameters(module, function)},
                  dict(bound or {}), instance, list(via), seen, depth, dict(args or {}))
    _bind_parameters(ctx, frame)
    return frame


def _annotated(ctx: Ctx, module: Module, annotation):
    """(module, node) of a parameter's annotation, through an Annotated alias (ClientDep = Annotated[...])."""
    if annotation is not None and annotation.type == "type" and annotation.named_children:
        annotation = annotation.named_children[0]
    if annotation is not None and annotation.type == "identifier":
        found = ctx.values.resolve(module, annotation)
        if found and found[0] == "assign":
            return found[1], found[2]
    return module, annotation


def _bind_parameters(ctx: Ctx, frame: Frame) -> None:
    """Depends(dep) parameters -> what dep returns or yields; a parameter typed as a client class -> that client with
    an unknown address; a settings class (Depends(get_settings)) -> scope, read by Values.settings_field."""
    module = frame.module
    for name, annotation, default in parameters(module, frame.function):
        if name in frame.bound:
            continue
        owner, value = _annotated(ctx, module, annotation)
        depends = [*dependency_sites(ctx.values, module, default), *dependency_sites(ctx.values, owner, value)]
        for depends_module, call in depends[:1]:
            positional, keywords = arguments(call)
            target = positional[0] if positional else keywords.get("dependency")
            if target is None:                       # Depends(): the annotated class itself
                target_module, target = owner, _type_name(owner, value)
            else:
                target_module = depends_module
            if target is None:
                continue
            if ctx.values.settings_class(target_module, target):
                if target_module is module:
                    frame.scope[name] = target
                continue
            found = ctx.values.resolve(target_module, target) if target.type in ("identifier", "attribute") else None
            method = _bound_method(ctx, frame, target_module, target) if not found else None
            if found and found[0] == "function" and frame.depth <= CALL_DEPTH:
                resolved, ambiguous = _given(ctx, found[1], found[2], frame.depth + 1)
                if resolved is not None:
                    frame.bound[name] = resolved
                elif ambiguous:
                    break
            elif method is not None and frame.depth <= CALL_DEPTH:   # Depends(provider.get_svc): a bound method
                resolved, ambiguous = _given(ctx, method[0], method[1], frame.depth + 1, method[2])
                if resolved is not None:
                    frame.bound[name] = resolved
                elif ambiguous:
                    break
            elif found and found[0] == "class":
                frame.bound[name] = Instance(found[1], found[2])
        else:
            if name in frame.bound:
                continue
            # E-9 (b): nothing followed gives the value, an annotation naming a client class does (also after a
            # provider that returns nothing known); a provider returning different clients is said, not typed
            typed = _type_name(owner, value)
            client = _typed(ctx, owner, typed, name, module)
            if client is not None:
                frame.bound[name] = client
                continue
            if depends:
                continue
            if typed is not None and ctx.values.settings_class(owner, typed):
                if owner is module:
                    frame.scope[name] = typed
            elif typed is not None:
                found = ctx.values.resolve(owner, typed)
                if found and found[0] == "class":
                    frame.bound[name] = Instance(found[1], found[2])


def _typed(ctx: Ctx, owner: Module, typed, name: str, module: Module, what: str = "a parameter") -> Client | None:
    """E-9 (b): a parameter, variable or attribute annotated with a client class this scan reads is that client, its
    address unknown."""
    external = _external(ctx.values, owner, typed) if typed is not None else None
    if external not in TYPED:
        return None
    kind, library, is_async = TYPED[external]
    return Client(kind, library, external, base=[Unknown(f"client base_url unresolved: {name}")], module=module,
                  is_async=is_async, reason=f"the client {name} is {what} whose creation is not known")


def _bound_method(ctx: Ctx, frame: Frame, module: Module, target):
    """(module, method, instance) of obj.method where obj is an object of a project class (Depends(provider.get_svc),
    Depends(Provider().get_svc)), else None."""
    if target is None or target.type != "attribute":
        return None
    holder = _resolve(ctx, frame, target.child_by_field_name("object"), module)
    if not isinstance(holder, Instance):
        return None
    method = _method_of(holder.module, holder.cls, module.text(target.child_by_field_name("attribute")))
    return (holder.module, method, holder) if method is not None else None


def _parameter_depends(ctx: Ctx, module: Module, function):
    """(module, Depends call, (module, annotated class)) of a function's parameters (also through an Annotated
    alias); the annotated class is what a bare Depends() makes."""
    for _, annotation, default in parameters(module, function):
        owner, value = _annotated(ctx, module, annotation)
        typed = (owner, _type_name(owner, value))
        yield from ((holder, call, typed) for holder, call in dependency_sites(ctx.values, module, default))
        yield from ((holder, call, typed) for holder, call in dependency_sites(ctx.values, owner, value))


def _type_name(module: Module, annotation):
    """The class node of an annotation: X, Optional[X], Annotated[X, ...]."""
    if annotation is None:
        return None
    if annotation.type == "type" and annotation.named_children:
        annotation = annotation.named_children[0]
    if annotation.type == "binary_operator" and module.text(annotation.child_by_field_name("operator")) == "|":
        sides = [side for side in (annotation.child_by_field_name("left"), annotation.child_by_field_name("right"))
                 if side is not None and module.text(side) != "None"]        # X | None
        return _type_name(module, sides[0]) if len(sides) == 1 else None
    if annotation.type in ("generic_type", "subscript"):
        head = annotation.named_children[0] if annotation.named_children else None
        if head is None or module.text(head).rsplit(".", 1)[-1] not in WRAPPERS:
            return None                                     # list[Redis], ContextVar[Redis]: a container (E-9 (b))
        inner = [child for child in annotation.named_children if child.type in ("type_parameter", "type")]
        args = inner[0].named_children if inner else annotation.named_children[1:]
        return _type_name(module, args[0]) if args else None
    return annotation if annotation.type in ("identifier", "attribute") else None


def _dependency(ctx: Ctx, frame: Frame, module: Module, call, typed=None) -> None:
    """A Depends(dep) of the route: dep runs on every request of the API, so its calls are the API's (C-02).
    typed: (module, class node) of the parameter's annotation, which a bare Depends() makes."""
    positional, keywords = arguments(call)
    target = positional[0] if positional else keywords.get("dependency")
    if target is None and typed is not None and typed[1] is not None:
        module, target = typed
    found = ctx.values.resolve(module, target) if target is not None and \
        target.type in ("identifier", "attribute") else None
    if found and found[0] == "function":
        _follow(ctx, frame, found[1], found[2], module.site(call))
        return
    if found and found[0] == "class":                 # Depends(Cls): Cls.__init__ runs
        init = _method_of(found[1], found[2], "__init__")
        if init is not None:
            _follow(ctx, frame, found[1], init, module.site(call), instance=Instance(found[1], found[2]))
        return
    method = _bound_method(ctx, frame, module, target) if not found else None
    if method is not None:                            # Depends(provider.get_svc): the method runs with its object
        _follow(ctx, frame, method[0], method[1], module.site(call), instance=method[2])
        return
    if target is not None and target.type == "call":  # E-12: Depends(Checker("x")) / Depends(make_dep(...))
        callee = target.child_by_field_name("function")
        made = ctx.values.resolve(module, callee) if callee.type in ("identifier", "attribute") else None
        made = ("class", made[1], made[2], True) if made and made[0] == "class" else \
            callable_target(ctx.values, module, target)
        entry = None if made is None else made[2] if made[0] == "function" else \
            _method_of(made[1], made[2], "__call__" if made[3] else "__init__")
        if entry is not None:
            _follow(ctx, frame, made[1], entry, module.site(call),
                    instance=Instance(made[1], made[2]) if made[0] == "class" else None)
            return
    if target is None or target.type in ("identifier", "attribute") and \
            _external(ctx.values, module, target) is not None:
        return                                        # Depends() on the annotation, a library's dependency
    if found and found[0] == "assign" and found[2].type == "call" and \
            _external(ctx.values, found[1], found[2].child_by_field_name("function")) is not None:
        return                                        # a library object: a security scheme, a limiter
    if ctx.entry:
        # the API's calls are partial: say which dependency is not followed rather than skip it quietly
        site = module.site(call)
        ctx.issues.append({"code": "CALL_TARGET_UNRESOLVED", "at": "/edges",
                           "detail": f"Dependency {safe_text(module.text(target))[:80]} of {ctx.entry['method']} "
                                     f"{ctx.entry['path']} at {site['file']}:{site['line']} is not followed: "
                                     f"calls in it are not listed"})


def _returned(ctx: Ctx, module: Module, function, depth: int, instance=None):
    """The client / instance a function returns or yields (a Depends() provider, a get_client() helper)."""
    return _given(ctx, module, function, depth, instance)[0]


def _given(ctx: Ctx, module: Module, function, depth: int, instance=None) -> tuple:
    """(what _returned gives, whether the function returns different clients: said, not chosen). instance: the
    object of a method."""
    if depth > CALL_DEPTH:
        return None, False
    frame = _frame(ctx, module, function, instance=instance, depth=depth)
    given = {}
    stack = list((function.child_by_field_name("body") or function).named_children)
    while stack:
        node = stack.pop()
        if node.type in ("function_definition", "lambda", "class_definition"):
            continue                                     # a nested function's return is not this one's
        stack.extend(node.named_children)
        if node.type in ("return_statement", "yield") and node.named_children:
            found = _resolve(ctx, frame, node.named_children[0])
            if found is not None:
                given.setdefault(_identity(found), (found, node))
    if len(given) > 1:                                   # one client per branch: which one a request gets is not known
        lines = sorted(module.line(node) for _, node in given.values())
        issue = {"code": "CALL_TARGET_UNRESOLVED", "at": "/edges",
                 "detail": f"{module.text(function.child_by_field_name('name'))} at {module.path}:"
                           f"{module.line(function)} returns different clients (lines "
                           f"{', '.join(map(str, lines))}); calls through it are not listed"}
        if issue not in ctx.issues:
            ctx.issues.append(issue)
        return None, True
    return (next(iter(given.values()))[0] if given else None), False


def _identity(found) -> tuple:
    """What tells two resolved clients / objects apart."""
    if isinstance(found, Instance):
        return "instance", found.module.path, found.cls.start_byte
    address = (found.module.path if found.module else None, getattr(found.address, "start_byte", None))
    return ("client", found.kind, found.library, found.type_name, repr(found.base), repr(found.params), address,
            found.mode, found.reason)


# ---------- clients ----------

def _db_client(values: Values, module: Module, node) -> Client:
    callee = _external(values, module, node.child_by_field_name("function")) or ""
    return Client("db", DB_FACTORIES[callee], DB_CLASSES.get(callee, callee), address=node, module=module,
                  site=module.site(node), is_async=callee in ASYNC_DB)


def _create(ctx: Ctx, frame: Frame, module: Module, node, depth: int):
    """The client a creation call makes: httpx.AsyncClient(base_url=...), redis.asyncio.from_url(...), an engine, a
    session (bound to its engine)."""
    values = ctx.values
    callee = _external(values, module, node.child_by_field_name("function")) or ""
    positional, keywords = arguments(node)
    if callee in HTTP_CLIENTS:
        library, is_async = HTTP_CLIENTS[callee]
        base = keywords.get("base_url")
        _, transport = _definition(frame, keywords.get("transport"), module)
        transport_name = _external(values, module, transport.child_by_field_name("function")) or "" \
            if transport is not None and transport.type == "call" else ""
        return Client("http", library, callee,
                      values.fragments(module, base, frame.scope if module is frame.module else None)
                      if base is not None else None,
                      _query(ctx, frame, module, keywords.get("params")), module=module, site=module.site(node),
                      is_async=is_async, internal=transport_name.endswith(IN_PROCESS) or "app" in keywords)
    if callee in REDIS_FACTORIES:           # the client class: redis.asyncio.from_url -> redis.asyncio.Redis
        type_name = callee.removesuffix(".from_url")
        type_name = type_name if type_name.rsplit(".", 1)[-1] in ("Redis", "StrictRedis") else type_name + ".Redis"
        is_async = "asyncio" in callee or callee.startswith("aioredis")
        pool = keywords.get("connection_pool")
        if pool is not None:
            found = _resolve(ctx, frame, pool, module, depth + 1)
            if isinstance(found, Client):
                return Client("redis", "redis", type_name, address=found.address, module=found.module,
                              site=found.site, is_async=is_async, reason=found.reason)
        return Client("redis", "redis", type_name, address=node, module=module, site=module.site(node),
                      is_async=is_async)
    if callee in REDIS_POOLS:
        return Client("redis", "redis", callee, address=node, module=module, site=module.site(node),
                      is_async="asyncio" in callee)
    if callee.endswith(".from_pool") and callee.startswith("redis"):
        found = _resolve(ctx, frame, positional[0], module, depth + 1) if positional else None
        if isinstance(found, Client):
            return Client("redis", "redis", callee.removesuffix(".from_pool"), address=found.address,
                          module=found.module, site=found.site, is_async="asyncio" in callee, reason=found.reason)
    if callee in REDIS_UNREAD:
        return Client("redis", "redis", callee, module=module, site=module.site(node), is_async="asyncio" in callee,
                      reason=f"{REDIS_UNREAD[callee]} addresses are not read")
    if callee in DB_FACTORIES:
        return _db_client(values, module, node)
    if callee in SESSIONS:
        library, type_name, is_async = SESSIONS[callee]
        bind = keywords.get("bind") or (positional[0] if positional else None)
        engine = _resolve(ctx, frame, bind, module, depth + 1) if bind is not None else None
        if isinstance(engine, Client) and engine.kind == "db":
            return Client("db", library, type_name, address=engine.address, module=engine.module, site=engine.site,
                          is_async=is_async, reason=engine.reason)
        return Client("db", library, type_name, module=module, site=module.site(node), is_async=is_async,
                      reason="the engine this session is bound to is not known")
    return None


def _resolve(ctx: Ctx, frame: Frame, node, module: Module | None = None, depth: int = 0):
    """The Client or Instance an expression gives, or None. module: where node is written (frame.module by
    default); the frame's scope and bindings apply only there."""
    module = module or frame.module
    local = module is frame.module
    if node is None or depth > 12:
        return None
    if node.type in ("await", "parenthesized_expression") and node.named_children:
        return _resolve(ctx, frame, node.named_children[-1], module, depth + 1)
    if node.type == "call":
        function = node.child_by_field_name("function")
        created = _create(ctx, frame, module, node, depth)
        if created is not None:
            return created
        if function is not None and function.type == "attribute":
            verb = module.text(function.child_by_field_name("attribute"))
            receiver = _resolve(ctx, frame, function.child_by_field_name("object"), module, depth + 1)
            if isinstance(receiver, Client):
                if receiver.kind == "redis" and verb in ("pipeline", "pubsub", "json", "master_for", "slave_for"):
                    mode = {"pipeline": "pipeline", "pubsub": "pubsub"}.get(verb, receiver.mode)
                    prefix = "redis.asyncio.client." if receiver.is_async else "redis.client."
                    type_name = {"pipeline": prefix + "Pipeline", "pubsub": prefix + "PubSub"}.get(
                        verb, receiver.type_name)
                    return Client(**{**receiver.__dict__, "mode": mode, "type_name": type_name})
                if receiver.mode == "pipeline":                # pipe.incr(k).expire(k): the pipeline again
                    return receiver
                if receiver.kind == "db" and verb in DERIVED:
                    return receiver
                if receiver.kind == "http" and verb == "build_opener":
                    return receiver
                return None
            if isinstance(receiver, Instance):             # svc.make_client(): what the method returns
                found = _inherited(ctx, receiver.module, receiver.cls, verb)
                return _returned(ctx, found[0], found[1], frame.depth + 1, receiver) if found is not None else None
        found = ctx.values.resolve(module, function) if function is not None and \
            function.type in ("identifier", "attribute") else None
        if not found and function is not None and function.type == "attribute":
            owner = ctx.values.resolve(module, function.child_by_field_name("object"))
            method = _method_of(owner[1], owner[2], module.text(function.child_by_field_name("attribute"))) \
                if owner and owner[0] == "class" else None
            if method is not None:                         # Api.session(): a classmethod / staticmethod factory
                return _returned(ctx, owner[1], method, frame.depth + 1)
        if found and found[0] == "assign":                 # SessionLocal() where SessionLocal = sessionmaker(...)
            return _resolve(ctx, frame, found[2], found[1], depth + 1)
        if found and found[0] == "function":
            return _returned(ctx, found[1], found[2], frame.depth + 1)
        if found and found[0] == "class":
            scope = frame.scope if local else {}
            return Instance(found[1], found[2], (module, node, scope, frame.bound if local else {}))
        return None
    if node.type == "identifier":
        name = module.text(node)
        if local and name in frame.bound:
            return frame.bound[name]
        if local and frame.scope.get(name) is not None:
            value = frame.scope[name]
            inner = Frame(**{**frame.__dict__, "scope": frame.scope | {name: None}})
            found = _resolve(ctx, inner, value, module, depth + 1)
            return found if found is not None else _annotated_local(ctx, frame, name)
        if local and name == "self" and frame.instance is not None:
            return frame.instance
        if local and name in frame.scope:                  # assigned more than once: only an annotation says
            return _annotated_local(ctx, frame, name)
        found = ctx.values.resolve_name(module, name)
        if found and found[0] == "assign":
            if found[2].type == "none" and (found[1].path, name) in ctx.index.globals:   # set by a startup function
                return _global(ctx, frame, found[1], name, node, depth)
            return _resolve(ctx, frame, found[2], found[1], depth + 1)
        if not found and (module.path, name) in ctx.index.globals:
            return _global(ctx, frame, module, name, node, depth)
        return None
    if node.type == "attribute":
        target = node.child_by_field_name("object")
        attribute = module.text(node.child_by_field_name("attribute"))
        if re.search(r"(^|\.)state$", module.text(target)) and attribute in ctx.index.state:
            # app.state.http / request.app.state.http / request.state.http (lifespan state)
            entries = ctx.index.state[attribute]
            if len({(owner.path, owner.text(value)) for owner, value, _ in entries}) > 1:
                # several differing assignments: which one a request sees is not known, so none is chosen
                issue = {"code": "CALL_TARGET_UNRESOLVED", "at": "/edges",
                         "detail": f"state.{attribute} at {module.path}:{module.line(node)} is assigned in "
                                   + ", ".join(f"{owner.path}:{owner.line(value)}" for owner, value, _ in entries)
                                   + " with different values; calls through it are not listed"}
                if issue not in ctx.issues:
                    ctx.issues.append(issue)
                return None
            owner, value, function = entries[0]
            scope_frame = _frame(ctx, owner, function, depth=frame.depth) if function is not None else \
                Frame(owner, owner.root, {}, set(), {})
            return _resolve(ctx, scope_frame, value, owner, depth + 1)
        if local and module.text(target) == "self":
            return _self_attribute(ctx, frame, attribute, depth)
        holder = _resolve(ctx, frame, target, module, depth + 1) if target.type in ("identifier", "attribute") else None
        if isinstance(holder, Instance):
            return _instance_attribute(ctx, frame, holder, attribute, depth)
        found = ctx.values.resolve(module, node)
        if found and found[0] == "assign":
            if found[2].type == "none" and (found[1].path, attribute) in ctx.index.globals:   # other.client
                return _global(ctx, frame, found[1], attribute, node, depth)
            return _resolve(ctx, frame, found[2], found[1], depth + 1)
    return None


def _annotated_local(ctx: Ctx, frame: Frame, name: str):
    """E-9 (b): `name: AsyncSession = ...` in the function: the client the annotation names."""
    module = frame.module
    for node in walk(frame.function.child_by_field_name("body") or frame.function):
        left = node.child_by_field_name("left") if node.type == "assignment" else None
        if left is not None and left.type == "identifier" and module.text(left) == name and \
                node.child_by_field_name("type") is not None:
            return _typed(ctx, module, _type_name(module, node.child_by_field_name("type")), name, module,
                          "a variable")
    return None


def _global(ctx: Ctx, frame: Frame, owner: Module, name: str, node, depth: int):
    """A module global of `owner` set by `global name` in a function (a startup hook); None, said, when functions
    assign it different values."""
    entries = ctx.index.globals[(owner.path, name)]
    if len({(module.path, module.text(value)) for module, value, _ in entries}) > 1:
        issue = {"code": "CALL_TARGET_UNRESOLVED", "at": "/edges",
                 "detail": f"{name} used at {frame.module.path}:{frame.module.line(node)} is set by `global` in "
                           + ", ".join(f"{module.path}:{module.line(value)}" for module, value, _ in entries)
                           + " with different values; calls through it are not listed"}
        if issue not in ctx.issues:
            ctx.issues.append(issue)
        return None
    module, value, function = entries[0]
    return _resolve(ctx, _frame(ctx, module, function, depth=frame.depth), value, module, depth + 1)


def _self_attribute(ctx: Ctx, frame: Frame, attribute: str, depth: int):
    instance = frame.instance
    if instance is None:
        cls = _class_of(frame.function)
        if cls is None:
            return None
        instance = Instance(frame.module, cls)
    return _instance_attribute(ctx, frame, instance, attribute, depth)


def _instance_attribute(ctx: Ctx, frame: Frame, instance: Instance, attribute: str, depth: int):
    """self.<attribute> of an object: assigned in a method (from an __init__ argument, followed to the creation call
    when known) or in the class body."""
    typed = None
    for module, cls in _lineage(ctx, instance.module, instance.cls):    # a base class's __init__ too (C-02)
        found, annotated = _class_attribute(ctx, frame, instance, attribute, depth, module, cls)
        if found is not None:
            return found
        typed = typed or annotated
    return typed


def _class_attribute(ctx: Ctx, frame: Frame, instance: Instance, attribute: str, depth: int, module: Module, cls):
    """_instance_attribute in one class body: (what an assignment gives, the client an annotation names)."""
    typed = None
    for node in walk(cls.child_by_field_name("body") or cls):
        if node.type != "assignment":
            continue
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        pairs = [(left, right)]
        if left is not None and right is not None and left.type in ("pattern_list", "tuple_pattern") and \
                right.type in ("expression_list", "tuple") and \
                len(left.named_children) == len(right.named_children):       # self.kind, self.db = kind, db
            pairs = list(zip(left.named_children, right.named_children))
        found = next(((item, value) for item, value in pairs
                      if module.text(item) in (f"self.{attribute}", attribute)), None)
        if found is None:
            continue
        left, right = found
        text = module.text(left)
        method = _enclosing(node)
        if typed is None and node.child_by_field_name("type") is not None and len(pairs) == 1 and \
                (method is not None) == (text == f"self.{attribute}"):    # self.db: AsyncSession / db: AsyncSession
            typed = _typed(ctx, module, _type_name(module, node.child_by_field_name("type")), f"self.{attribute}",
                           module, "an attribute")
        if right is None:
            continue
        if text == f"self.{attribute}" and method is not None:
            parameter = module.text(right) if right is not None and right.type == "identifier" else None
            names = [name for name, _, _ in parameters(module, method)]
            if parameter in names and instance.creation is not None:
                owner, call, scope, bound = instance.creation
                positional, keywords = arguments(call)
                position = names.index(parameter)
                argument = keywords.get(parameter) or (positional[position] if position < len(positional) else None)
                if argument is not None:
                    caller = Frame(owner, owner.root, dict(scope), set(), dict(bound), depth=frame.depth)
                    found = _resolve(ctx, caller, argument, owner, depth + 1)
                    if found is not None:
                        return found, typed
            method_frame = _frame(ctx, module, method, instance=instance, depth=frame.depth)
            found = _resolve(ctx, method_frame, right, module, depth + 1)
            if found is not None:
                if isinstance(found, Client) and parameter in names and found.base and \
                        isinstance(found.base[0], Unknown):
                    found.base = [Unknown(f"client base_url unresolved: self.{attribute}")]
                return found, typed
        elif text == attribute and _class_of(node) is None and method is None:
            found = _resolve(ctx, frame, right, module, depth + 1)
            if found is not None:
                return found, typed
    return None, typed


# ---------- the walk ----------

def _visit(ctx: Ctx, frame: Frame) -> None:
    module, function = frame.module, frame.function
    if (module.path, function.start_byte) in frame.seen:
        return
    if frame.depth > CALL_DEPTH:
        # calls past the depth are not followed: say so, and the result is partial
        issue = {"code": "CALL_LIMIT", "at": "/edges",
                 "detail": f"Calls deeper than {CALL_DEPTH} functions are not followed: {module.path}:"
                           f"{module.line(function)}"}
        if issue not in ctx.issues:
            ctx.issues.append(issue)
        ctx.index.limited.append((module, function))
        return
    frame.seen = frame.seen | {(module.path, function.start_byte)}
    ctx.index.reached.add((module.path, function.start_byte))
    for owner, call, typed in _parameter_depends(ctx, module, function):
        _dependency(ctx, frame, owner, call, typed)
    for node in walk(function.child_by_field_name("body") or function):
        if node.type != "call":
            continue
        callee = node.child_by_field_name("function")
        if callee is None:
            continue
        try:
            _call(ctx, frame, node, callee)
        except Exception as error:                     # noqa: BLE001 - one call site, the others stay
            ctx.issues.append({"code": "PYTHON_ANALYSIS_FAILED", "at": "/edges",
                               "detail": f"Call at {module.path}:{module.line(node)} could not be analyzed: "
                                         f"{type(error).__name__}"})


def _call(ctx: Ctx, frame: Frame, node, callee) -> None:
    module, values = frame.module, ctx.values
    if callee.type == "call" and module.text(callee.child_by_field_name("function")) == "getattr" and \
            not DYNAMIC_VERB.search(module.text(callee)):          # getattr(c, verb)(url) on a client variable
        positional, _ = arguments(callee)
        client = _resolve(ctx, frame, positional[0]) if positional else None
        if isinstance(client, Client) and client.kind == "http":
            issue = {"code": "HTTP_CLIENT_UNRESOLVED", "at": "/edges",
                     "detail": f"{module.path}:{module.line(node)} picks the HTTP method of "
                               f"{safe_text(module.text(positional[0]))[:80]} at run time (getattr); that request is "
                               "not read"}
            if issue not in ctx.issues:
                ctx.issues.append(issue)
        return
    direct = _external(values, module, callee) if callee.type in ("identifier", "attribute") else None
    library, _, verb = (direct or "").rpartition(".")
    if library in HTTP_FUNCTIONS and verb in HTTP_FUNCTIONS[library]:
        is_async = library == "aiohttp"
        if _sent(module, node, frame.function, is_async, verb == "stream"):
            _http(ctx, frame, node, verb, "urllib" if library == "urllib.request" else library, None)
        return
    if callee.type in ("identifier", "parenthesized_expression") and _picked_request(ctx, frame, node, callee):
        return
    if direct in ("psycopg2.extras.execute_values", "psycopg2.extras.execute_batch"):
        positional, _ = arguments(node)
        cursor = _resolve(ctx, frame, positional[0]) if positional else None
        if isinstance(cursor, Client) and cursor.kind == "db":
            _sql(ctx, frame, node, verb, cursor, positional[1:2])
        else:
            _unproven(ctx, frame, node, verb, positional[0] if positional else None, positional[1:2])
        return
    if direct and direct.endswith("BackgroundTask"):               # Response(background=BackgroundTask(fn))
        positional, keywords = arguments(node)
        _background(ctx, frame, node, positional[0] if positional else keywords.get("func"))
        return
    if callee.type == "attribute":
        verb = module.text(callee.child_by_field_name("attribute"))
        receiver = callee.child_by_field_name("object")
        client = _resolve(ctx, frame, receiver)
        if isinstance(client, Client):
            _client_call(ctx, frame, node, verb, client)
            return
        if isinstance(client, Instance):
            if _subclass_call(ctx, frame, node, verb, client):
                return
            found = _inherited(ctx, client.module, client.cls, verb)
            if found is not None:
                _follow(ctx, frame, found[0], found[1], module.site(node), node, client)
            return
        if verb in db.SQL_METHODS or verb in ("scalars", "scalar", "exec"):
            _unproven(ctx, frame, node, verb, receiver)
            return
        if verb == "add_task":
            positional, keywords = arguments(node)
            _background(ctx, frame, node, positional[0] if positional else keywords.get("func"))
            return
        if verb in REFERENCES:
            positional, keywords = arguments(node)
            at = REFERENCES[verb]
            if len(positional) > at and _referenced(ctx, frame, node, positional[at], positional[at + 1:], keywords):
                return
    target = values.resolve(module, callee) if callee.type in ("identifier", "attribute") else None
    if target and target[0] == "function":
        _follow(ctx, frame, target[1], target[2], module.site(node), node)


def _client_class(ctx: Ctx, instance: Instance):
    """(client class, [(module, class)] from the object's class up) when a project class derives from an HTTP client
    class (requests.Session, httpx.Client ...), else None."""
    chain, module, cls = [], instance.module, instance.cls
    while cls is not None and len(chain) < 8:
        chain.append((module, cls))
        bases = cls.child_by_field_name("superclasses")
        following = None
        for base in bases.named_children if bases is not None else []:
            if base.type not in ("identifier", "attribute"):
                continue
            name = _external(ctx.values, module, base)
            if name in HTTP_CLIENTS and HTTP_CLIENTS[name][0] != "urllib":
                return name, chain
            found = ctx.values.resolve(module, base)
            if found and found[0] == "class" and following is None:
                following = found[1], found[2]
        module, cls = following if following is not None else (None, None)
    return None


def _subclass_call(ctx: Ctx, frame: Frame, node, verb: str, instance: Instance) -> bool:
    """H-PY-33: a request on an object of a project subclass of an HTTP client. Without an override of the verb or
    of request / send it is the base client's request; with one, the override is followed (other calls in it count)
    and the request is recorded with an unresolved URL ("custom Session subclass")."""
    found = _client_class(ctx, instance)
    if found is None:
        return False
    type_name, chain = found
    library, is_async = HTTP_CLIENTS[type_name]
    if verb not in CLIENT_VERBS[library]:
        return False
    module = frame.module
    override = next(((owner, method, name) for name in (verb, "request", "send") for owner, cls in chain
                     if (method := _method_of(owner, cls, name)) is not None), None)
    if override is None:
        base = None
        if instance.creation is not None and library == "httpx":
            owner, call, scope, _ = instance.creation
            base_node = arguments(call)[1].get("base_url")
            base = ctx.values.fragments(owner, base_node, scope) if base_node is not None else None
        _client_call(ctx, frame, node, verb, Client("http", library, type_name, base, module=module,
                                                    site=module.site(node), is_async=is_async))
        return True
    owner, method, name = override
    _follow(ctx, frame, owner, method, module.site(node), node, instance)
    if not _sent(module, node, frame.function, is_async):
        return True
    positional, keywords = arguments(node)
    http_method = verb.upper() if verb in HTTP_METHODS else \
        _method(frame, module, positional[0] if positional else keywords.get("method")) if verb == "request" else None
    cls_name = chain[0][0].text(chain[0][1].child_by_field_name("name"))
    _record_call(ctx, frame, node, http_method,
                 [Unknown(f"custom Session subclass: {cls_name}.{name} overrides {type_name}.{name}")],
                 library, None, [])
    return True


def _follow(ctx: Ctx, frame: Frame, module: Module, function, site: dict, call=None, instance=None) -> None:
    """A project function the walk reaches: its arguments that are clients bind its parameters."""
    bound, args = {}, {}
    if call is not None:
        positional, keywords = arguments(call)
        names = [name for name, _, _ in parameters(module, function)]
        for position, name in enumerate(names):
            argument = keywords.get(name) or (positional[position] if position < len(positional) else None)
            found = _resolve(ctx, frame, argument) if argument is not None else None
            if found is not None:
                bound[name] = found
            elif argument is not None:
                args[name] = (frame.module, argument, frame.scope)
    if instance is None and call is not None and _class_of(function) is not None and frame.instance is not None:
        instance = frame.instance                                  # self.helper() keeps the object
    _visit(ctx, _frame(ctx, module, function, bound, instance, frame.via + [site], frame.seen, frame.depth + 1, args))


def _background(ctx: Ctx, frame: Frame, node, task) -> None:
    """BackgroundTasks.add_task(fn) / BackgroundTask(fn): fn runs after the API answered (G5), from a handler or one
    of its dependencies alike; without the API no mark."""
    module = frame.module
    calls, first = set(ctx.ledger.calls), len(ctx.edges)
    positional, keywords = arguments(node)
    rest = positional[1:] if positional and positional[0].start_byte == getattr(task, "start_byte", None) else positional
    if not _referenced(ctx, frame, node, task, rest, {key: value for key, value in keywords.items() if key != "func"}):
        found = ctx.values.resolve(module, task) if task is not None and task.type in ("identifier", "attribute")             else None
        if not (found and found[0] == "function"):
            return
        _follow(ctx, frame, found[1], found[2], module.site(node))
    if ctx.entry:
        for edge in ctx.edges[first:]:
            edge["after_response"] = True
        for key in ctx.ledger.calls.keys() - calls:
            ctx.ledger.calls[key].after_response = True


# a coroutine handed to these runs (C-05); a request passed by reference with its arguments runs too (REFERENCES:
# the position of the function argument)
GATHER = ("gather", "create_task", "ensure_future", "wait_for", "shield", "wait", "as_completed", "start_soon", "run",
          "run_until_complete", "run_coroutine_threadsafe")
REFERENCES = {"start_soon": 0, "to_thread": 0, "run_in_executor": 1, "run_sync": 0}


def _referenced(ctx: Ctx, frame: Frame, node, ref, positional: list, keywords: dict) -> bool:
    """An HTTP request passed by reference with its arguments (add_task(client.post, url), tg.start_soon(c.get, u),
    asyncio.to_thread(requests.get, u), loop.run_in_executor(None, requests.get, u)): it runs, so it is recorded at
    the scheduling call. A Redis or database method passed so is not read: the scan says so (CALL_TARGET_UNRESOLVED)."""
    if ref is None or ref.type not in ("identifier", "attribute"):
        return False
    module = frame.module
    library, _, verb = (_external(ctx.values, module, ref) or "").rpartition(".")
    if library in HTTP_FUNCTIONS and verb in HTTP_FUNCTIONS[library] and verb != "stream":
        _http(ctx, frame, node, verb, "urllib" if library == "urllib.request" else library, None, (positional, keywords))
        return True
    if ref.type == "attribute":
        verb = module.text(ref.child_by_field_name("attribute"))
        client = _resolve(ctx, frame, ref.child_by_field_name("object"))
        if isinstance(client, Client) and client.kind == "http" and not client.internal and verb != "stream" and \
                verb in CLIENT_VERBS.get(client.library, ()):
            _http(ctx, frame, node, verb, client.library, client, (positional, keywords))
            return True
        if isinstance(client, Client) and client.kind != "http":
            ctx.issues.append({"code": "CALL_TARGET_UNRESOLVED", "at": "/edges",
                               "detail": f"{client.library} method {verb} passed by reference at "
                                         f"{module.path}:{module.line(node)} is not read; its access is not listed"})
            return True
    return False


def _sent(module: Module, node, function, is_async: bool, context_manager: bool = False) -> bool:
    """C-05: an async client's call sends only when awaited, entered (async with), returned to the caller or handed
    to asyncio.gather / create_task; a stream() sends when its context is entered."""
    if not is_async and not context_manager:
        return True
    parent = node.parent
    while parent is not None and parent.type == "parenthesized_expression":
        parent = parent.parent
    if parent is None:
        return False
    in_with = parent.type == "with_item" or (parent.type == "as_pattern" and parent.parent is not None
                                             and parent.parent.type == "with_item")
    if context_manager:
        return in_with
    if in_with or parent.type in ("await", "return_statement", "yield", "list", "tuple", "list_comprehension",
                                  "generator_expression", "list_splat"):
        return True
    if parent.type == "keyword_argument":                   # asyncio.create_task(coro=client.get(u))
        parent = parent.parent
    if parent.type == "argument_list":
        name = module.text(parent.parent.child_by_field_name("function")) if parent.parent is not None else ""
        # tasks.append(client.get(u)) ... gather(*tasks): collected to be run, like a list of them
        return name.rsplit(".", 1)[-1] in GATHER or name.rsplit(".", 1)[-1] in ("append", "extend", "insert", "add")
    if parent.type == "assignment" and parent.child_by_field_name("left") is not None and \
            parent.child_by_field_name("left").type == "identifier":
        name = module.text(parent.child_by_field_name("left"))
        for item in walk(function.child_by_field_name("body") or function):
            if item.type == "identifier" and module.text(item) == name and item.parent is not None and \
                    item.parent.type in ("await", "return_statement", "list", "tuple", "argument_list"):
                return True
    return False


def _client_call(ctx: Ctx, frame: Frame, node, verb: str, client: Client) -> None:
    module = frame.module
    if client.kind == "http":
        if client.internal or verb not in CLIENT_VERBS.get(client.library, ()):
            return
        if _sent(module, node, frame.function, client.is_async, verb == "stream"):
            _http(ctx, frame, node, verb, client.library, client)
        return
    if client.kind == "redis":
        if verb == "transaction" and client.mode is None:     # r.transaction(func, *watches): func runs a pipeline
            positional, _ = arguments(node)
            found = ctx.values.resolve(module, positional[0]) if positional and \
                positional[0].type in ("identifier", "attribute") else None
            if found and found[0] == "function":
                names = [name for name, _, _ in parameters(found[1], found[2])]
                pipe = Client(**{**client.__dict__, "mode": "pipeline", "executed": True,
                                 "type_name": ("redis.asyncio.client." if client.is_async else "redis.client.")
                                 + "Pipeline"})
                _visit(ctx, _frame(ctx, found[1], found[2], {names[0]: pipe} if names else {},
                                   via=frame.via + [module.site(node)], seen=frame.seen, depth=frame.depth + 1))
            return
        if verb not in db.REDIS_COMMANDS:
            return
        if client.mode == "pipeline":
            # buffered commands count only when the pipeline is executed in the same function (D-RD-20)
            if not client.executed and not _executed(module, node, frame.function):
                return
        elif not (verb in db.REDIS_NOT_SENT or verb.endswith("_iter")) and \
                not _sent(module, node, frame.function, client.is_async):
            return
        detail = {"technology": "redis", "operation": db.redis_operation(module, node, verb), "tables": [],
                  "execution": {"type_name": client.type_name, "method_name": verb}}
        _database(ctx, frame, node, detail, client)
        return
    # db
    if verb in db.SQL_METHODS or verb in ORM_METHODS or verb in COPY_METHODS:
        if not _sent(module, node, frame.function, client.is_async) and verb not in ("add", "add_all", "query"):
            return
    if verb in COPY_METHODS:
        _copy(ctx, frame, node, verb, client)
    elif verb == "run_sync":
        positional, _ = arguments(node)
        found = ctx.values.resolve(module, positional[0]) if positional and \
            positional[0].type in ("identifier", "attribute") else None
        if found and found[0] == "function":
            names = [name for name, _, _ in parameters(found[1], found[2])]
            sync = Client(**{**client.__dict__, "is_async": False})
            _visit(ctx, _frame(ctx, found[1], found[2], {names[0]: sync} if names else {},
                               via=frame.via + [module.site(node)], seen=frame.seen, depth=frame.depth + 1))
    elif verb in db.SQL_METHODS or verb in ("scalars", "scalar", "exec", "stream", "stream_scalars"):
        statement = (arguments(node)[0] or [None])[0]
        orm = db.orm_statement(ctx.index.tables, module, statement, frame.scope)
        passed = frame.args.get(module.text(statement)) if (orm is None and statement is not None and
                                                            statement.type == "identifier" and
                                                            frame.scope.get(module.text(statement)) is None) else None
        if passed is not None:                       # first(db, select(Item)): the caller's statement
            orm = db.orm_statement(ctx.index.tables, passed[0], passed[1], passed[2] if passed[0] is module else {})
        if orm is not None:
            _orm_record(ctx, frame, node, verb, client, orm)
        elif verb in db.SQL_METHODS:
            _sql(ctx, frame, node, verb, client)
        elif statement is not None:                  # D-PG-02: run on a session, the statement not known
            _sql(ctx, frame, node, verb, client)
    elif client.library in ("sqlalchemy", "sqlmodel") and verb in ORM_METHODS:
        _orm(ctx, frame, node, verb, client)


def _executed(module: Module, node, function) -> bool:
    """Is the pipeline this command is buffered on executed in the function (pipe.execute(), or .execute() ending
    the command's own chain)?"""
    receiver = node.child_by_field_name("function").child_by_field_name("object")
    while receiver.type == "call" and receiver.child_by_field_name("function").type == "attribute" and \
            module.text(receiver.child_by_field_name("function").child_by_field_name("attribute")) != "pipeline":
        receiver = receiver.child_by_field_name("function").child_by_field_name("object")
    anchor = module.text(receiver)
    for item in walk(function.child_by_field_name("body") or function):
        if item.type == "call" and item.child_by_field_name("function") is not None and \
                item.child_by_field_name("function").type == "attribute" and \
                module.text(item.child_by_field_name("function").child_by_field_name("attribute")) == "execute":
            text = module.text(item.child_by_field_name("function").child_by_field_name("object"))
            if text == anchor or text.startswith(anchor + ".") or text.startswith(anchor + "("):
                return True
    return False


# ---------- HTTP ----------

def _http(ctx: Ctx, frame: Frame, node, verb: str, library: str, client: Client | None, args=None,
          picked: str | None = None) -> None:
    """args: (positional, keywords) of a request passed by reference (add_task(client.post, url)), else the call's.
    picked: why the request function, so its method, is chosen at run time (fn = c.get if x else c.post)."""
    module = frame.module
    positional, keywords = args if args is not None else arguments(node)
    base = client.base if client is not None else None
    query = list(client.params) if client is not None else []
    reasons = []
    request_module, request_scope = module, frame.scope
    if verb in ("request", "stream"):
        method = _method(frame, module, positional[0] if positional else keywords.get("method"))
        url_node = positional[1] if len(positional) > 1 else keywords.get("url")
        query += _query(ctx, frame, module, keywords.get("params"))
    elif verb in ("urlopen", "open"):
        method, url_node, reason = _urllib(ctx, frame, positional, keywords)
        reasons += [reason] if reason else []
    elif verb == "send":
        built = _built(ctx, frame, positional[0] if positional else keywords.get("request"))
        if built is None:
            method, url_node, base = None, None, None
            reasons.append("the request object sent is not static")
        else:
            method, url_node, base_client, params_node = built
            base = base_client.base if base_client is not None else None
            query = (list(base_client.params) if base_client is not None else []) + \
                _query(ctx, frame, module, params_node)
    else:
        method = verb.upper()
        url_node = positional[0] if positional else keywords.get("url")
        query += _query(ctx, frame, module, keywords.get("params"))
    if picked:
        method = None
        reasons.append(picked)
    if method is None:
        # the call stays listed without its method (nothing guessed); the scan says so and the call is partial
        if not reasons:
            reasons.append("the HTTP method is a run-time value")
        issue = {"code": "HTTP_CLIENT_UNRESOLVED", "at": "/edges",
                 "detail": safe_text(f"{module.path}:{module.line(node)}: the HTTP method of this request is not "
                                     f"known ({reasons[-1]}); the call is listed without it")}
        if issue not in ctx.issues:
            ctx.issues.append(issue)
    url = ctx.values.fragments(request_module, url_node, request_scope, frame.params) if url_node is not None \
        else [Unknown("no URL")]
    reasons += [value for key, value in query if key is None]
    query = [(key, value) for key, value in query if key is not None]
    if query:
        joiner = "&" if any(isinstance(part, Literal) and "?" in part.text for part in url) else "?"
        for position, (key, value) in enumerate(query):
            url += [Literal(("&" if position else joiner) + key + "="), value]
    _record_call(ctx, frame, node, method, url, library, base, reasons,
                 "rfc3986" if library == "aiohttp" else "append")


def _request_function(ctx: Ctx, frame: Frame, module: Module, node):
    """(library, verb, client) a request function named as a value stands for: requests.post, client.get."""
    if node is None or node.type not in ("identifier", "attribute"):
        return None
    library, _, verb = (_external(ctx.values, module, node) or "").rpartition(".")
    if library in HTTP_FUNCTIONS and verb in HTTP_FUNCTIONS[library] and verb != "stream":
        return "urllib" if library == "urllib.request" else library, verb, None
    if node.type == "attribute" and module is frame.module:
        verb = module.text(node.child_by_field_name("attribute"))
        client = _resolve(ctx, frame, node.child_by_field_name("object"))
        if isinstance(client, Client) and client.kind == "http" and not client.internal and verb != "stream" and \
                verb in CLIENT_VERBS.get(client.library, ()):
            return client.library, verb, client
    return None


def _picked_request(ctx: Ctx, frame: Frame, node, callee) -> bool:
    """fn(url) where fn is a request function kept in a name (fn = client.get) or picked by a conditional expression
    (client.get if x else client.post): one function is read as that request; several leave the call listed with
    its method unknown and the reason (never one of them guessed)."""
    module, value = _definition(frame, callee)
    branches, pending = [], [value]
    while pending and len(branches) < 16:
        item = pending.pop()
        while item is not None and item.type == "parenthesized_expression" and item.named_children:
            item = item.named_children[0]
        if item is not None and item.type == "conditional_expression" and len(item.named_children) == 3:
            pending += [item.named_children[2], item.named_children[0]]
        else:
            branches.append(item)
    if value is None or (value is callee and callee.type == "identifier"):
        return False
    found = [_request_function(ctx, frame, module, item) for item in branches]
    requests_ = [item for item in found if item]
    if not requests_:
        return False
    library, verb, client = requests_[0]
    picked = None
    if len(requests_) < len(found) or any(item != requests_[0] for item in requests_):
        picked = f"{module.path}:{module.line(value)} picks the request function at run time"
        if any(item[2] != client for item in requests_):
            client = None                              # one branch's base address is no address of the others
        if len({item[1] in HTTP_METHODS for item in requests_}) > 1:
            picked += "; its URL argument differs by function"
    is_async = any(item[0] == "aiohttp" or (item[2] is not None and item[2].is_async) for item in requests_)
    if _sent(frame.module, node, frame.function, is_async):
        _http(ctx, frame, node, verb, library, client, picked=picked)
    return True


def _method(frame: Frame, module: Module, node) -> str | None:
    """A method argument: a literal, or a local assigned one literal (H-PY-01); None for a runtime value."""
    text = string_value(module, node)
    if text is None and node is not None and node.type == "identifier" and module is frame.module:
        text = string_value(module, frame.scope.get(module.text(node)))
    return text.upper() if text else None


def _definition(frame: Frame, node, module: Module | None = None, depth: int = 0):
    """(module, value expression) a name stands for, through locals and module globals."""
    module = module or frame.module
    while node is not None and node.type == "identifier" and depth < 8:
        name = module.text(node)
        if module is frame.module and frame.scope.get(name) is not None:
            node = frame.scope[name]
        elif name in module.assigns:
            node = module.assigns[name]
        else:
            break
        depth += 1
    if node is not None and node.type == "await" and node.named_children:
        node = node.named_children[-1]
    return module, node


def _urllib(ctx: Ctx, frame: Frame, positional, keywords):
    """urlopen(url | Request, data=) (H-PY-50..52): (method, url node, reason)."""
    target = positional[0] if positional else keywords.get("url")
    data = positional[1] if len(positional) > 1 else keywords.get("data")
    module, value = _definition(frame, target)
    explicit = None
    if value is not None and value.type == "call" and \
            (_external(ctx.values, module, value.child_by_field_name("function")) or "") == "urllib.request.Request":
        request_positional, request_keywords = arguments(value)
        target = request_positional[0] if request_positional else request_keywords.get("url")
        data = request_positional[1] if len(request_positional) > 1 else request_keywords.get("data", data)
        explicit = _method(frame, module, request_keywords.get("method"))
    if explicit:
        return explicit, target, None
    if data is None or data.type == "none":
        return "GET", target, None
    if data.type in ("identifier", "attribute"):
        return None, target, f"method depends on data being None: {safe_text(module.text(data))[:80]}"
    return "POST", target, None


def _built(ctx: Ctx, frame: Frame, node, depth: int = 0):
    """The request a .send() sends (H-PY-15, H-PY-32): (method, url node, client whose base applies, params node)."""
    module, value = _definition(frame, node)
    if value is None or value.type != "call" or depth > 4:
        return None
    function = value.child_by_field_name("function")
    positional, keywords = arguments(value)
    external = _external(ctx.values, module, function) or ""
    if external in ("httpx.Request", "requests.Request", "requests.models.Request"):
        return (_method(frame, module, positional[0] if positional else keywords.get("method")),
                positional[1] if len(positional) > 1 else keywords.get("url"), None, keywords.get("params"))
    if function is not None and function.type == "attribute":
        verb = module.text(function.child_by_field_name("attribute"))
        if verb == "build_request":
            client = _resolve(ctx, frame, function.child_by_field_name("object"))
            return (_method(frame, module, positional[0] if positional else keywords.get("method")),
                    positional[1] if len(positional) > 1 else keywords.get("url"),
                    client if isinstance(client, Client) else None, keywords.get("params"))
        if verb == "prepare_request" and positional:
            return _built(ctx, frame, positional[0], depth + 1)
        if verb == "prepare":
            return _built(ctx, frame, function.child_by_field_name("object"), depth + 1)
    return None


def _query(ctx: Ctx, frame: Frame, module: Module, node) -> list:
    """params={"k": v} -> [(key, fragment)]: a sensitive key's value is never kept (C-03), a request-time value is a
    template variable, a literal passes through ir/sanitize."""
    if node is not None and node.type == "identifier":
        module, node = _definition(frame, node, module)
    if node is None:
        return []
    if node.type == "dictionary":
        pairs = [(pair.child_by_field_name("key"), pair.child_by_field_name("value")) for pair in node.named_children
                 if pair.type == "pair"]
    elif node.type in ("list", "tuple") and all(item.type == "tuple" and len(item.named_children) == 2
                                               for item in node.named_children):
        pairs = [tuple(item.named_children) for item in node.named_children]      # params=[("k", v), ...]
    else:
        # (None, reason) entries: the caller says the query is not read
        return [(None, f"params= at {module.path}:{module.line(node)} is not a literal dict or list of pairs; its "
                       "query keys are not listed")]
    found = []
    for key_node, value in pairs:
        key = string_value(module, key_node)
        if not key:
            found.append((None, f"a params= key at {module.path}:{module.line(key_node)} is not a literal; it is "
                                "not listed"))
            continue
        literal = string_value(module, value) if value is not None else None
        if value is not None and literal is None and value.type in ("integer", "float"):
            literal = module.text(value)
        if SENSITIVE_QUERY.search(key):
            found.append((key, Literal(REDACTED)))
        elif literal is not None:
            found.append((key, Literal(safe_text(literal))))
        else:
            found.append((key, Param(key)))
    return found


def _record_call(ctx: Ctx, frame: Frame, node, method, url, library, base, reasons, join: str = "append") -> None:
    module, settings = frame.module, ctx.settings
    for fragment in [*url, *(base or [])]:
        if isinstance(fragment, ConfigRef) and fragment.default is not None:
            # a value read from a configuration file in the repository: a setting of this service
            if fragment.key not in ctx.ledger.settings(settings.name):
                ctx.ledger.config(settings.name, fragment.key, fragment.default,
                                  Location(fragment.key.split(":", 1)[0], None))
    where = Location(module.path, module.line(node), node.start_byte)
    ctx.index.sinks[(module.path, node.start_byte)] = {"kind": "http", "method": method, "library": library}
    label = f"{ctx.entry['method']} {ctx.entry['path']}" if ctx.entry else "-"
    unknown = next((part for part in url if isinstance(part, Unknown)), None)
    status = Status(UNRESOLVED, unknown.reason) if unknown else \
        Status(PARTIAL, "; ".join(reasons)) if reasons else Status()
    ctx.ledger.call(Call(f"{settings.name}:{module.path}:{node.start_byte}:{label}", settings.name, "fastapi", where,
                         method, url, library, base=base, status=status, entry_api=ctx.entry, via=list(frame.via),
                         join=join))


# ---------- databases ----------

def _engine(ctx: Ctx, client: Client | None) -> tuple[Client | None, str | None]:
    """The client whose address applies: its own; else none, with why. The project's only engine is not taken for
    a connection not shown to come from it (a sqlite3 connection next to a PostgreSQL engine is not PostgreSQL)."""
    if client is not None and client.address is not None:
        return client, None
    engines = ctx.index.engines
    reason = client.reason if client is not None and client.reason else "the engine of this connection is not known"
    if len(engines) == 1:
        reason += f"; the project's only engine ({engines[0].site['file']}:{engines[0].site['line']}) is not shown " \
                  "to be the one it uses"
    return None, reason


def _unproven(ctx: Ctx, frame: Frame, node, verb: str, receiver, statement_nodes=None) -> None:
    """.execute() / .fetch() ... on an object not shown to be a database client: a SQL or ORM statement there is
    said (an issue), not recorded as a database access."""
    module = frame.module
    positional, _ = arguments(node)
    statement = (statement_nodes if statement_nodes is not None else positional[:1] or [None])[0]
    if statement is None:
        return
    sql, _, _ = db.sql_text(ctx.values, module, statement, frame.scope, frame.params)
    if not (sql is not None and db.SQL_START.match(db.uncommented(sql)) or
            db.orm_statement(ctx.index.tables, module, statement, frame.scope) is not None):
        return
    site = module.site(node)
    ctx.issues.append({"code": "DATABASE_UNRESOLVED", "at": "/edges",
                       "detail": f"{site['file']}:{site['line']}: .{verb}() runs a SQL or ORM statement on "
                                 f"{safe_text(module.text(receiver))[:80] if receiver is not None else 'an object'}, "
                                 "which is not shown to be a database client; it is not listed as a database access"})


def _database(ctx: Ctx, frame: Frame, node, detail: dict, client: Client | None, reason_issue: str | None = None):
    module = frame.module
    key = (module.path, node.start_byte, str(ctx.entry), detail["execution"]["method_name"],
           str(detail.get("tables")))
    if key in ctx.recorded:
        return
    ctx.recorded.add(key)
    site = module.site(node)
    edge = {"from": ctx.service_id, "evidence": [site], **({"via": list(frame.via)} if frame.via else {})}
    if ctx.entry:
        edge["entry_api"] = ctx.entry
    engine, reason = (client, None) if client is not None and client.kind == "redis" else _engine(ctx, client)
    used, address_reason, ident = db.address(ctx.values, engine, ctx.env) if engine is not None else \
        (None, reason, None)
    sink = {"kind": "database", "operation": detail.get("operation"),
            "repository": detail["execution"]["type_name"], "table": (detail.get("tables") or [{}])[0].get("name"),
            "system": used["system"] if used else "redis" if detail.get("technology") == "redis" else None,
            "database": (used["name"] or used["host"]) if used else None}
    ctx.index.sinks[(module.path, node.start_byte)] = {key: value for key, value in sink.items() if value is not None}
    if used is None:
        ctx.edges.append({**edge, "to": None, "kind": "database_access", "resolution": "unresolved",
                          "database": detail})
        ctx.issues.append({"code": "DATABASE_UNRESOLVED", "at": f"/edges/{len(ctx.edges) - 1}",
                           "detail": f"Database address of {ctx.settings.name} is not statically known at "
                                     f"{site['file']}:{site['line']}: {safe_text(address_reason)}"})
    else:
        target = "database_" + re.sub(r"[^A-Za-z0-9_]+", "_", f"{ctx.settings.directory}_{used['system']}_"
                                      f"{used['host'] or ''}_{ident or ''}").strip("_")
        ctx.nodes.setdefault(target, used)
        ctx.edges.append({**edge, "to": target, "kind": "database_access", "resolution": "resolved",
                          "basis": "configured_address", "evidence": [site, used["evidence"][0]],
                          "database": detail})
    if reason_issue:
        ctx.issues.append({"code": "QUERY_UNRESOLVED", "at": f"/edges/{len(ctx.edges) - 1}/database",
                           "detail": f"{site['file']}:{site['line']}: {safe_text(reason_issue)}"})
    if ctx.entry is None:
        ctx.issues.append({"code": "ENTRY_API_UNRESOLVED", "at": f"/edges/{len(ctx.edges) - 1}",
                           "detail": f"No API path confirmed for call at {site['file']}:{site['line']}"
                                     + (": it runs at application startup or shutdown (lifespan or a startup / "
                                        "shutdown hook), not in a request"
                                        if ctx.startup else "")})


def _technology(client: Client | None, fallback: str | None) -> str | None:
    if client is not None:
        return client.library
    return fallback


def _type_name_of(ctx: Ctx, client: Client | None) -> str:
    return client.type_name if client is not None else "connection"


def _sql(ctx: Ctx, frame: Frame, node, verb: str, client: Client | None, statement_nodes=None) -> None:
    from sade_code_worker.scan.spring_boot.sql_statements import analyze_sql, operation_of_statements, physical_tables
    module = frame.module
    positional, _ = arguments(node)
    statement_nodes = positional[:1] if statement_nodes is None else statement_nodes
    if not statement_nodes:
        return
    sql, technology, reason = db.sql_text(ctx.values, module, statement_nodes[0], frame.scope, frame.params)
    engine = client if client is not None else _engine(ctx, None)[0]
    technology = technology or _technology(engine, None)
    execution = {"type_name": _type_name_of(ctx, client), "method_name": verb}
    head = (db.uncommented(sql).split() or [""])[0].upper().rstrip(";") if reason is None and sql else ""
    if head in SQL_CONTROL:
        return                                         # D-PG-01: transaction / session control makes no record
    if reason is None and sql is not None and (db.SQL_START.match(db.uncommented(sql)) or head in SQL_DDL):
        sql = db.uncommented(sql)
        copy = db.copy_access(sql)
        if copy is not None:
            _copy_record(ctx, frame, node, verb, client, copy[0], copy[1], technology)
            return
        statements = analyze_sql(sql, "postgres")
        # DDL (D-PG-01 "ddl") is recorded as the shared SQL reading gives it (write on its table): the code_flow
        # contract's operation has no "ddl"; DDL it cannot read falls to the unread statement below
        operation = operation_of_statements(statements)
        if operation is not None or head not in SQL_DDL:
            detail = {"technology": technology, "operation": operation,
                      "tables": physical_tables(statements), "execution": execution,
                      "query": {"language": "sql", "statement": safe_text(sql)[:4000]}}
            _database(ctx, frame, node, detail, client)
            return
    if reason is None and sql is not None and client is not None and client.kind == "db":
        # a static statement the scan does not read (CALL proc(), SET ...): the access, its operation not known
        detail = {"technology": technology, "operation": None, "tables": None, "execution": execution,
                  "query": {"language": "sql", "statement": safe_text(sql)[:4000]}}
        _database(ctx, frame, node, detail, client,
                  f"statement {safe_text((db.uncommented(sql).split() or ['(empty)'])[0])[:40]} is not read; its "
                  "operation and tables are not known")
        return
    if reason is None:
        return
    if sql is None and (client is None or client.kind != "db"):
        return                                         # a run-time statement on an object not known as a database
    # D-PG-02: a statement built at run time: the operation its leading keyword gives, tables unknown
    keyword = db.SQL_START.match(db.uncommented(sql or ""))
    operation = {"select": "read", "table": "read", "values": "read", "insert": "write", "update": "write",
                 "delete": "write", "merge": "write", "upsert": "write", "truncate": "write"}.get(
        keyword.group(1).lower() if keyword else "")
    detail = {"technology": technology, "operation": operation, "tables": None, "execution": execution}
    _database(ctx, frame, node, detail, client, reason)


def _copy(ctx: Ctx, frame: Frame, node, verb: str, client: Client) -> None:
    """COPY by method (D-PG-52, D-PG-61): copy_from(f, "events"), copy_to_table("events", schema_name=), copy("COPY
    ..."), copy_expert("COPY ...", f), copy_from_query("SELECT ...")."""
    module = frame.module
    positional, keywords = arguments(node)
    if verb in ("copy", "copy_expert"):
        _sql(ctx, frame, node, verb, client)
        return
    if verb == "copy_from_query":
        from sade_code_worker.scan.spring_boot.sql_statements import analyze_sql, physical_tables
        sql = string_value(module, positional[0]) if positional else None
        tables = physical_tables(analyze_sql(sql, "postgres")) if sql else None
        detail = {"technology": client.library, "operation": "read", "tables": tables,
                  "execution": {"type_name": client.type_name, "method_name": verb}}
        _database(ctx, frame, node, detail, client, None if sql else "COPY query built at run time")
        return
    table_node = positional[1] if verb in ("copy_from", "copy_to") and len(positional) > 1 else \
        (positional[0] if positional and verb not in ("copy_from", "copy_to") else keywords.get("table"))
    table = string_value(module, table_node)
    schema = string_value(module, keywords.get("schema_name")) if "schema_name" in keywords else None
    _copy_record(ctx, frame, node, verb, client, COPY_METHODS[verb], table, client.library, schema)


def _copy_record(ctx, frame, node, verb, client, operation, target, technology, schema=None) -> None:
    from sade_code_worker.scan.spring_boot.sql_statements import analyze_sql, physical_tables
    if target and target.startswith("("):
        tables = physical_tables(analyze_sql(target[1:-1], "postgres"))
    elif target:
        name = target.replace('"', "")
        tables = [{"name": name.split(".", 1)[1], "schema": name.split(".", 1)[0]} if "." in name and not schema
                  else {"name": name, **({"schema": schema} if schema else {})}]
    else:
        tables = None
    detail = {"technology": technology, "operation": operation, "tables": tables,
              "execution": {"type_name": _type_name_of(ctx, client), "method_name": verb}}
    _database(ctx, frame, node, detail, client, None if target else "COPY table is not static")


def _orm(ctx: Ctx, frame: Frame, node, verb: str, client: Client) -> None:
    """Session methods (D-PG-21..25): get(Model, id), query(Model)...terminal, add / add_all / delete / merge(obj)."""
    module = frame.module
    positional, _ = arguments(node)
    if verb == "get" and positional:
        found = ctx.index.tables.of(module, positional[0])
        if found is not None:
            _orm_record(ctx, frame, node, verb, client, ("read", found[0], found[1], found[2], "get"))
        return
    if verb == "query":
        terminal = db.query_terminal(module, node)
        if terminal is None:
            return                                        # the Query is not run here
        outer, method = terminal
        if not _sent(module, outer, frame.function, client.is_async):
            return
        found = [ctx.index.tables.of(module, item) for item in positional]
        found = [item for item in found if item is not None]
        tables = None if not found or any(item[0] is None for item in found) else \
            [table for item in found for table in item[0]]
        operation = "read" if method in db.ORM_READ_TERMINALS else "write"
        _orm_record(ctx, frame, outer, f"query.{method}", client,
                    (operation, tables, found[0][1] if found else None,
                     None if tables is not None else "the queried class's table is not known", "query"))
        return
    if verb == "add_all":
        items = positional[0].named_children if positional and positional[0].type in ("list", "tuple") else []
        kinds = {}
        for item in items:
            found = _object_model(ctx, frame, item)
            kinds.setdefault(found[1] if found else None, found)
        for found in kinds.values() or [None]:
            _orm_object(ctx, frame, node, verb, client, found)
        if not kinds:
            _orm_object(ctx, frame, node, verb, client, None)
        return
    if verb in ("add", "delete", "merge") and positional:
        _orm_object(ctx, frame, node, verb, client, _object_model(ctx, frame, positional[0]))


def _object_model(ctx: Ctx, frame: Frame, node):
    """(tables, class name, reason) of the mapped object an expression gives: User(...), a local assigned one, a
    parameter annotated with the class."""
    module, value = _definition(frame, node)
    if value is not None and value.type == "call":
        return ctx.index.tables.of(module, value.child_by_field_name("function"))
    if node is not None and node.type == "identifier" and module is frame.module:
        for name, annotation, _ in parameters(module, frame.function):
            if name == module.text(node):
                typed = _type_name(module, annotation)
                return ctx.index.tables.of(module, typed) if typed is not None else None
    return None


def _orm_object(ctx, frame, node, verb, client, found) -> None:
    tables, entity, reason = found if found is not None else (None, None, "object type unknown")
    _orm_record(ctx, frame, node, verb, client, ("write", tables, entity, reason, verb))


def _orm_record(ctx: Ctx, frame: Frame, node, verb: str, client: Client | None, orm) -> None:
    operation, tables, entity, reason, _ = orm
    detail = {"technology": client.library if client is not None else "sqlalchemy", "operation": operation,
              "tables": tables, "execution": {"type_name": _type_name_of(ctx, client), "method_name": verb}}
    if entity:
        detail["entity_type"] = entity
    _database(ctx, frame, node, detail, client, reason)
