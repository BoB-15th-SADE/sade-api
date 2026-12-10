"""Where a Node.js service's database is: the connection each client library is configured with.

  Prisma      schema.prisma `datasource { provider, url = env("X") | "…" }`
  TypeORM     TypeOrmModule.forRoot({ type, url | host, port, database }), new DataSource({…}), createConnection({…})
  Mongoose    mongoose.connect(uri), MongooseModule.forRoot(uri)
  Sequelize   new Sequelize(url) | new Sequelize(db, user, pass, { host, port, dialect })
  Knex        knex({ client, connection: url | { host, port, database } })
  pg          new Pool / new Client({ connectionString | host, port, database })
  mysql2      createPool / createConnection({ host, port, database } | url)
Values go through the evaluator, so process.env.X is the deployment value (Compose, Dockerfile, .env the code
loads). A configuration that is not static (forRootAsync factories, ConfigService.get) is not guessed: the edge
stays unresolved with DATABASE_UNRESOLVED.
"""

import posixpath
import re
from dataclasses import dataclass, replace
from urllib.parse import urlparse

from sade_code_worker.scan.database_deployments import _host
from sade_code_worker.scan.node.engine.node_eval import ROOT_MARK, CallV, Const, Ctx, EnvDefault, EnvValue, ExtV, MemberV, ObjV
from sade_code_worker.scan.node.engine.node_index import PRISMA_CONFIG_EXTENSIONS, line_of, text

SCHEMES = {"postgres": "postgresql", "postgresql": "postgresql", "mysql": "mysql", "mariadb": "mariadb",
           "mongodb": "mongodb", "mongodb+srv": "mongodb", "sqlserver": "sqlserver", "mssql": "sqlserver",
           "sqlite": "sqlite", "file": "sqlite", "redis": "redis", "cockroachdb": "cockroachdb"}
TYPEORM_TYPES = {"postgres": "postgresql", "mysql": "mysql", "mariadb": "mariadb", "mongodb": "mongodb",
                 "sqlite": "sqlite", "better-sqlite3": "sqlite", "mssql": "sqlserver", "oracle": "oracle",
                 "cockroachdb": "cockroachdb"}
KNEX_CLIENTS = {"pg": "postgresql", "postgres": "postgresql", "postgresql": "postgresql", "mysql": "mysql",
                "mysql2": "mysql", "sqlite3": "sqlite", "better-sqlite3": "sqlite", "mssql": "sqlserver",
                "oracledb": "oracle"}
CLIENTS = {"mongoose": ("mongoose", "mongodb"), "@nestjs/mongoose": ("mongoose", "mongodb"), "mongodb": ("mongodb", "mongodb"),
           "typeorm": ("typeorm", None), "@nestjs/typeorm": ("typeorm", None),
           "sequelize": ("sequelize", None), "sequelize-typescript": ("sequelize", None),
           "@nestjs/sequelize": ("sequelize", None),
           "knex": ("knex", None), "pg": ("pg", "postgresql"), "mysql2": ("mysql2", "mysql"),
           "mysql2/promise": ("mysql2", "mysql"), "mysql": ("mysql2", "mysql"),
           "postgres": ("postgres", "postgresql"), "ioredis": ("redis", "redis"), "redis": ("redis", "redis")}
CONNECTION_MODULES = frozenset(CLIENTS)
PRISMA_CONFIG_MODULES = {"prisma/config", "@prisma/config"}
# drizzle-orm entry points that fix the database kind: the driver adapters (drizzle-orm/postgres-js ...) and, as a
# fallback when no adapter is imported, the dialect modules the tables and types come from (drizzle-orm/pg-core ...).
# Other subpaths (drizzle-orm/sql, /relations, /migrator ...) say nothing about the kind and are ignored.
DRIZZLE_DRIVERS = {**dict.fromkeys(("postgres-js", "node-postgres", "pglite", "neon-http", "neon-serverless",
                                    "vercel-postgres", "xata-http", "pg-proxy", "aws-data-api/pg"), "postgresql"),
                   **dict.fromkeys(("mysql2", "planetscale-serverless", "tidb-serverless", "mysql-proxy"), "mysql"),
                   **dict.fromkeys(("better-sqlite3", "bun-sqlite", "libsql", "d1", "expo-sqlite", "op-sqlite",
                                    "sql-js", "sqlite-proxy", "durable-sqlite"), "sqlite"),
                   "singlestore": "singlestore", "gel": "gel"}
DRIZZLE_DIALECTS = {"pg-core": "postgresql", "mysql-core": "mysql", "sqlite-core": "sqlite",
                    "singlestore-core": "singlestore", "gel-core": "gel"}
DRIZZLE_IMPORT = re.compile(rb"""["'`]drizzle-orm/(aws-data-api/[\w-]+|[\w-]+)""")
CONSTRUCTORS = {"connect", "forRoot", "DataSource", "createConnection", "Sequelize", "knex", "Knex", "Pool",
                "Client", "createPool", "initialize", "postgres", "sql", "Redis", "createClient", "MongoClient"}


@dataclass
class Database:
    library: str                 # the client family that uses it (prisma / typeorm / mongoose / sequelize / knex / pg / mysql2)
    node: dict | None            # code_flow database node, or None when the connection is not static
    evidence: dict
    problem: str | None = None
    connection_id: str | None = None
    partial: bool = False


def _from_url(url: str, system: str | None = None) -> tuple[str | None, str | None, int | None, str | None]:
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return system, None, None, None
    scheme = SCHEMES.get(parsed.scheme.lower())
    if scheme is None and system != "sqlite":
        return system, None, None, None
    scheme = scheme or system
    name = parsed.path.lstrip("/").split("?")[0] or None
    if scheme == "sqlite":
        return scheme, None, None, (parsed.path or url).split("/")[-1] or None
    return scheme, parsed.hostname, port, name


def _node(system, host, port, name, evidence) -> dict | None:
    host = host if _host(host) else None
    name = name if isinstance(name, str) and re.fullmatch(r"[\w.-]{1,128}", name) else None
    if isinstance(port, str) and re.fullmatch(r"[0-9]{1,5}", port):
        port = int(port)
    if not host and not name:
        return None
    return {"kind": "database", "system": system, "name": name or None, "host": host or None,
            "port": port if type(port) is int and 1 <= port <= 65535 else None, "evidence": [evidence]}


class DatabaseFinder:
    def __init__(self, adapter, files: dict[str, str], env: dict):
        self.a, self.ev, self.files, self.env = adapter, adapter.ev, files, env
        self._drizzle: dict[tuple, set[str]] = {}

    def _const(self, value):
        value = self.ev.deref(value) if value is not None else None
        if isinstance(value, Const) and not isinstance(value, EnvDefault) and type(value.value) in (str, int):
            return value.value
        return None

    def _get(self, obj, key):
        if isinstance(obj, ObjV):
            return self._const(self.ev.obj_get(obj, key))
        return None

    @staticmethod
    def _owner(directory: str, others: tuple[str, ...]):
        nested = tuple(other for other in others if other != directory and (directory == "." or
                                                                             other.startswith(directory + "/")))

        def owned(path: str) -> bool:
            return (directory == "." or path.startswith(directory + "/")) and \
                not any(path.startswith(other + "/") for other in nested)
        return owned

    def drizzle_systems(self, directory: str, others: tuple[str, ...] = (), extra: tuple[str, ...] = ()) -> set[str]:
        """The database kinds the drizzle-orm driver adapters imported in the service package `directory` (and in the
        `extra` files, where its connections are made) stand for; the dialect modules' kinds when no adapter is
        imported. Two kinds (postgres-js in one branch, better-sqlite3 in the other) leave the kind open."""
        key = (directory, others, extra)
        if key in self._drizzle:
            return self._drizzle[key]
        owned = self._owner(directory, others)
        drivers: set[str] = set()
        dialects: set[str] = set()
        for rel, f in sorted(self.a.ix.files.items()):
            if not owned(rel) and rel not in extra:
                continue
            for match in DRIZZLE_IMPORT.finditer(f.src):
                name = match.group(1).decode()
                if name in DRIZZLE_DRIVERS:
                    drivers.add(DRIZZLE_DRIVERS[name])
                elif name in DRIZZLE_DIALECTS:
                    dialects.add(DRIZZLE_DIALECTS[name])
        self._drizzle[key] = drivers or dialects
        return self._drizzle[key]

    def find(self, directory: str, others: tuple[str, ...] = ()) -> list[Database]:
        """Connections configured in the service package `directory`; `others` are the folders of the scan's other
        service packages, whose connections belong to those services even when nested inside this one (a repository
        root package with sample apps below it)."""
        owned = self._owner(directory, others)
        found: list[Database] = []
        for path, content in sorted(self.files.items()):
            if not owned(path):
                continue
            if path.endswith(".prisma"):
                found.extend(self._prisma(path, content))
        for rel, f in sorted(self.a.ix.files.items()):
            if not owned(rel):
                continue
            if not re.search(rb"connect|forRoot|DataSource|createConnection|Sequelize|knex|Pool|Client|createPool|"
                             rb"postgres|Redis|createClient", f.src):
                continue
            stack = [f.root]
            while stack:
                node = stack.pop()
                stack.extend(node.named_children)
                if node.type in ("call_expression", "new_expression"):
                    contexts = self.ev.connection_calls.get((f.rel, node.id), [])
                    if len(contexts) > 32:
                        contexts = []  # More invocation contexts than the bounded evaluator retains.
                    candidates = [self._call(node, f, call.ctx, call.callee) for call in contexts] or [self._call(node, f)]
                    for database in candidates:
                        if database is not None and database not in found:
                            found.append(database)
        return found

    def _prisma(self, path: str, content: str) -> list[Database]:
        # Ignore line comments without stripping // inside quoted connection URLs. Keep source offsets.
        content = re.sub(r'"(?:\\.|[^"\\])*"|//[^\n]*',
                         lambda token: " " * len(token[0]) if token[0].startswith("//") else token[0], content)
        match = re.search(r"(?m)^[ \t]*(datasource)\s+\w+\s*\{([^}]*)\}", content)
        if not match:
            return []
        line = content.count("\n", 0, match.start()) + 1
        column = match.start(1) - content.rfind("\n", 0, match.start(1))
        connection_id = f"{path}:{line}:{column}"
        evidence = {"file": path, "line": line}
        provider = re.search(r'\bprovider\s*=\s*"([^"]+)"', match.group(2))
        system = SCHEMES.get(provider.group(1), provider.group(1)) if provider else None
        url = re.search(r'\burl\s*=\s*(?:env\(\s*"([^"]+)"\s*\)|"([^"]+)")', match.group(2))
        keys = [url.group(1)] if url and url.group(1) else []
        value = url.group(2) if url else None
        problem = "Prisma datasource URL is missing or cannot be resolved from its schema or config"
        if url is None and not re.search(r'\burl\s*=', match.group(2)):
            config = self._prisma_config(path)
            if config:
                value, keys, evidence = config
        if keys:
            key = next((key for key in keys if key in self.env), None)
            value, source = self.env.get(key, (None, None))
            if isinstance(source, dict) and source.get("file"):
                evidence = {"file": source["file"], "line": source.get("line")}
            references = " ?? ".join(f'env("{name}")' for name in keys)
            problem = f"Prisma datasource url {references} is unresolved in the deployment configuration"
        if not isinstance(value, str):
            return [Database("prisma", None, evidence, problem, connection_id)]
        scheme, host, port, name = _from_url(value, system)
        return [Database("prisma", _node(scheme or system, host, port, name, evidence), evidence,
                         connection_id=connection_id)]

    def _prisma_config(self, schema_path):
        directory = self.a.ix.package_of(schema_path)
        configs = [posixpath.normpath(posixpath.join(directory, stem + "." + ext))
                   for stem in ("prisma.config", ".config/prisma") for ext in PRISMA_CONFIG_EXTENSIONS]
        paths = [path for path in configs if path in self.a.ix.files]
        if len(paths) != 1:
            return None
        config = self.ev.export_value(paths[0], "default")
        options = config
        if (isinstance(config, CallV) and isinstance(config.callee, ExtV)
                and config.callee.module in PRISMA_CONFIG_MODULES and config.callee.path == ("defineConfig",)
                and config.args):
            options = self.ev.ev(config.args[0], config.ctx)
        if not isinstance(options, ObjV) or not options.complete or options.spreads:
            return None
        if "schema" in options.props:
            selected = self._get(options, "schema")
            if not isinstance(selected, str):
                return None
            if selected.startswith(ROOT_MARK + "/"):
                target = selected[len(ROOT_MARK) + 1:]
            else:
                target = posixpath.normpath(posixpath.join(posixpath.dirname(paths[0]), selected))
            if schema_path != target and not schema_path.startswith(target + "/"):
                return None
        elif posixpath.relpath(schema_path, directory) not in {"prisma/schema.prisma", "schema.prisma"}:
            return None
        datasource = self.ev.obj_get(options, "datasource")
        if not isinstance(datasource, ObjV) or datasource.spreads or "url" not in datasource.props:
            return None
        expression = datasource.props["url"]
        evidence = {"file": datasource.file.rel, "line": line_of(expression)}
        ctx = datasource.ctx or self.ev.top_ctx(datasource.file)
        keys = self._prisma_env_chain(expression, ctx)
        if keys:
            return None, keys, evidence
        value = self.ev.obj_get(datasource, "url")
        if (isinstance(value, CallV) and isinstance(value.callee, ExtV)
                and value.callee.module in PRISMA_CONFIG_MODULES and value.callee.path == ("env",) and value.args):
            key = self._const(self.ev.ev(value.args[0], value.ctx))
            return None, [key] if isinstance(key, str) else [], evidence
        return self._const(value), [], evidence

    def _prisma_env_chain(self, expression, ctx):
        """Only combine env reads when a nullish check explicitly links them."""
        if expression.type == "binary_expression" and text(
                expression.child_by_field_name("operator"), ctx.file.src) == "??":
            left = self._prisma_env_chain(expression.child_by_field_name("left"), ctx)
            right = self._prisma_env_chain(expression.child_by_field_name("right"), ctx)
            return left + right if left and right else []
        value = self.ev.ev(expression, ctx)
        if isinstance(value, EnvValue):
            return [value.env_name]
        if (isinstance(value, ExtV) and value.module == "global" and len(value.path) == 3
                and value.path[:2] == ("process", "env")):
            return [value.path[2]]
        return []

    def for_creator(self, creator, depth=0) -> Database | None:
        if depth >= 12:
            return None
        if isinstance(creator, MemberV):
            return self.for_creator(creator.base, depth+1)
        if not isinstance(creator, CallV):
            return None
        callee = self.ev.deref(creator.callee)
        if isinstance(callee, MemberV):
            return self.for_creator(callee.base, depth+1)
        if (isinstance(callee, ExtV) and callee.module == "@prisma/client"
                and callee.path == ("PrismaClient",) and creator.args):
            options = self.ev.ev(creator.args[0], creator.ctx)
            if isinstance(options, ObjV) and "adapter" in options.props:
                adapter = self.ev.obj_get(options, "adapter")
                if not (isinstance(adapter, CallV) and adapter.new and isinstance(adapter.callee, ExtV)
                        and adapter.callee.module == "@prisma/adapter-pg" and adapter.callee.path == ("PrismaPg",)
                        and adapter.args):
                    return None  # Use the available schema/config evidence for other adapters.
                options = self.ev.ev(adapter.args[0], adapter.ctx)
                evidence = {"file": adapter.file.rel, "line": line_of(adapter.node)}
                connection_id = f"{adapter.file.rel}:{line_of(adapter.node)}:{adapter.node.start_point.column + 1}"
                if isinstance(options, CallV):
                    pool = self.for_creator(options, depth + 1)
                    if pool and pool.library == "pg":
                        return replace(pool, library="prisma", connection_id=connection_id)
                url = self._get(options, "connectionString")
                node = _node(*_from_url(url, "postgresql"), evidence) if isinstance(url, str) else None
                return Database("prisma", node, evidence, None if node else "Prisma client adapter destination is unresolved",
                                connection_id)
        if isinstance(callee, ExtV) and callee.module.startswith("drizzle-orm/"):
            if callee.module == "drizzle-orm/pglite":
                return Database("drizzle", None, {"file": creator.file.rel, "line": line_of(creator.node)},
                                "Embedded PGlite destination is not a network database")
            try:
                client = self.ev.deref(self.ev.ev(creator.args[0], creator.ctx)) if creator.args else None
                if isinstance(client, ObjV):
                    client = self.ev.deref(self.ev.obj_get(client, "client"))
            except Exception:
                client = None
            return self.for_creator(client, depth+1)
        if (isinstance(callee, ExtV) and callee.module == "kysely"
                and callee.path == ("Kysely",) and creator.args):
            options = self.ev.ev(creator.args[0], creator.ctx)
            dialect = self.ev.obj_get(options, "dialect") if isinstance(options, ObjV) else None
            if (isinstance(dialect, CallV) and isinstance(dialect.callee, ExtV) and dialect.callee.module == "kysely"
                    and dialect.callee.path in {("PostgresDialect",), ("MysqlDialect",)} and dialect.args):
                config = self.ev.ev(dialect.args[0], dialect.ctx)
                if isinstance(config, ObjV):
                    return self.for_creator(self.ev.obj_get(config, "pool"), depth+1)
        return self._call(creator.node, creator.file, creator.ctx, callee)

    def _call(self, node, f, ctx=None, target=None) -> Database | None:
        fn = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        if fn is None:
            return None
        callee = text(fn, f.src).replace(" ", "")
        syntax_name = callee.rsplit(".", 1)[-1]
        if target is None and syntax_name not in CONSTRUCTORS:
            return None
        ctx = ctx or Ctx(f, {})
        try:
            target = target if target is not None else self.ev.deref(self.ev.ev(fn, ctx))
        except Exception:
            return None
        module = target.module if isinstance(target, ExtV) else None
        if module not in CLIENTS:
            return None
        last = target.path[-1] if target.path and target.path[-1] != "default" else syntax_name
        if last not in CONSTRUCTORS and not (
                module == "postgres" and tuple(target.path) in ((), ("default",))):
            return None
        args = self.ev.args_of(node)
        evidence = {"file": f.rel, "line": line_of(node)}
        connection_id = f"{f.rel}:{line_of(node)}:{node.start_point.column + 1}"
        try:
            first = self.ev.deref(self.ev.ev(args[0], ctx)) if args else None
        except Exception:
            first = None
        library, system = CLIENTS[module]
        if library == "mongodb" and last != "MongoClient":
            return None
        if library == "mongoose" and last not in ("connect", "forRoot", "createConnection"):
            return None
        if library == "typeorm" and last not in ("forRoot", "DataSource", "createConnection"):
            return None
        if library in ("pg",) and last not in ("Pool", "Client"):
            return None
        if library == "mysql2" and last not in ("createPool", "createConnection"):
            return None
        url = self._const(first) if isinstance(self.ev.deref(first) if first is not None else None, Const) else None
        if isinstance(first, ObjV):
            url = url or self._get(first, "url") or self._get(first, "uri") or self._get(first, "connectionString")
            connection = self.ev.deref(self.ev.obj_get(first, "connection")) if "connection" in first.props else None
            if library == "knex":
                system = KNEX_CLIENTS.get(str(self._get(first, "client")), system)
                if isinstance(connection, Const):
                    url = self._const(connection)
                elif isinstance(connection, ObjV):
                    first = connection
                    url = url or self._get(first, "connectionString")
            if library == "typeorm":
                system = TYPEORM_TYPES.get(str(self._get(first, "type")), system)
            if library == "sequelize":
                system = SCHEMES.get(str(self._get(first, "dialect")), system)
        if library == "sequelize" and len(args) >= 3 and not url:
            try:
                options = self.ev.deref(self.ev.ev(args[3], ctx)) if len(args) > 3 else None
            except Exception:
                options = None
            name = self._const(first)
            host = self._get(options, "host") if isinstance(options, ObjV) else None
            system = SCHEMES.get(str(self._get(options, "dialect")), system) if isinstance(options, ObjV) else system
            node_value = _node(system, host, self._get(options, "port") if isinstance(options, ObjV) else None,
                               name, evidence)
            return Database(library, node_value, evidence, None if node_value else "Sequelize connection is not static", connection_id)
        if url:
            scheme, host, port, name = _from_url(str(url), system)
            node_value = _node(scheme or system, host, port, name, evidence)
        elif isinstance(first, ObjV):
            node_value = _node(system, self._get(first, "host"), self._get(first, "port"),
                               self._get(first, "database") or self._get(first, "dbName"), evidence)
        else:
            node_value = None
        problem = None if node_value else f"Connection settings are not statically known for {connection_id}"
        return Database(library, node_value, evidence, problem, connection_id)
