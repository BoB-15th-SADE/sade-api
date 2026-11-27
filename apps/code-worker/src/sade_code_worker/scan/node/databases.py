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

import re
from dataclasses import dataclass
from urllib.parse import urlparse

from sade_code_worker.scan.node.engine.node_eval import ArrV, Const, Ctx, ExtV, ObjV
from sade_code_worker.scan.node.engine.node_index import line_of, text

SCHEMES = {"postgres": "postgresql", "postgresql": "postgresql", "mysql": "mysql", "mariadb": "mariadb",
           "mongodb": "mongodb", "mongodb+srv": "mongodb", "sqlserver": "sqlserver", "mssql": "sqlserver",
           "sqlite": "sqlite", "file": "sqlite", "redis": "redis", "cockroachdb": "cockroachdb"}
TYPEORM_TYPES = {"postgres": "postgresql", "mysql": "mysql", "mariadb": "mariadb", "mongodb": "mongodb",
                 "sqlite": "sqlite", "better-sqlite3": "sqlite", "mssql": "sqlserver", "oracle": "oracle",
                 "cockroachdb": "cockroachdb"}
KNEX_CLIENTS = {"pg": "postgresql", "postgres": "postgresql", "postgresql": "postgresql", "mysql": "mysql",
                "mysql2": "mysql", "sqlite3": "sqlite", "better-sqlite3": "sqlite", "mssql": "sqlserver",
                "oracledb": "oracle"}


@dataclass
class Database:
    library: str                 # the client family that uses it (prisma / typeorm / mongoose / sequelize / knex / pg / mysql2)
    node: dict | None            # code_flow database node, or None when the connection is not static
    evidence: dict
    problem: str | None = None


def _from_url(url: str, system: str | None = None) -> tuple[str | None, str | None, int | None, str | None]:
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return system, None, None, None
    scheme = SCHEMES.get(parsed.scheme.lower(), system)
    name = parsed.path.lstrip("/").split("?")[0] or None
    if scheme == "sqlite":
        return scheme, None, None, (parsed.path or url).split("/")[-1] or None
    return scheme, parsed.hostname, port, name


def _node(system, host, port, name, evidence) -> dict | None:
    if not host and not name:
        return None
    return {"kind": "database", "system": system, "name": name or None, "host": host or None,
            "port": port if isinstance(port, int) and 1 <= port <= 65535 else None, "evidence": [evidence]}


class DatabaseFinder:
    def __init__(self, adapter, files: dict[str, str], env: dict):
        self.a, self.ev, self.files, self.env = adapter, adapter.ev, files, env

    def _const(self, value):
        value = self.ev.deref(value) if value is not None else None
        if isinstance(value, Const) and isinstance(value.value, (str, int)):
            return value.value
        return None

    def _get(self, obj, key):
        if isinstance(obj, ObjV) and key in obj.props:
            return self._const(self.ev.obj_get(obj, key))
        return None

    def find(self, directory: str) -> list[Database]:
        found: list[Database] = []
        for path, content in sorted(self.files.items()):
            if not (directory == "." or path.startswith(directory + "/")):
                continue
            if path.endswith(".prisma"):
                found.extend(self._prisma(path, content))
        for rel, f in sorted(self.a.ix.files.items()):
            if not (directory == "." or rel.startswith(directory + "/")):
                continue
            if not re.search(rb"connect|forRoot|DataSource|createConnection|Sequelize|knex|Pool|Client|createPool|"
                             rb"postgres|Redis|createClient", f.src):
                continue
            stack = [f.root]
            while stack:
                node = stack.pop()
                stack.extend(node.named_children)
                if node.type in ("call_expression", "new_expression"):
                    database = self._call(node, f)
                    if database is not None:
                        found.append(database)
        return found

    def _prisma(self, path: str, content: str) -> list[Database]:
        match = re.search(r"datasource\s+\w+\s*\{([^}]*)\}", content)
        if not match:
            return []
        line = content.count("\n", 0, match.start()) + 1
        evidence = {"file": path, "line": line}
        provider = re.search(r'provider\s*=\s*"([^"]+)"', match.group(1))
        system = SCHEMES.get(provider.group(1), provider.group(1)) if provider else None
        url = re.search(r'url\s*=\s*(?:env\(\s*"([^"]+)"\s*\)|"([^"]+)")', match.group(1))
        value = None
        if url and url.group(2):
            value = url.group(2)
        elif url and url.group(1) in self.env:
            value, source = self.env[url.group(1)]
            if isinstance(source, dict) and source.get("file"):
                evidence = {"file": source["file"], "line": source.get("line")}
        if value is None:
            return [Database("prisma", None, evidence, f"Prisma datasource url env(\"{url.group(1) if url else '?'}\") "
                                                       f"is not set in the deployment configuration")]
        scheme, host, port, name = _from_url(value, system)
        return [Database("prisma", _node(scheme or system, host, port, name, evidence), evidence)]

    def _call(self, node, f) -> Database | None:
        fn = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        if fn is None:
            return None
        callee = text(fn, f.src).replace(" ", "")
        last = callee.rsplit(".", 1)[-1]
        if last not in {"connect", "forRoot", "DataSource", "createConnection", "Sequelize", "knex", "Knex", "Pool",
                        "Client", "createPool", "initialize", "postgres", "sql", "Redis", "createClient"}:
            return None
        try:
            target = self.ev.deref(self.ev.ev(fn, Ctx(f, {})))
        except Exception:
            return None
        module = target.module if isinstance(target, ExtV) else None
        if module is None:
            return None
        args = self.ev.args_of(node)
        evidence = {"file": f.rel, "line": line_of(node)}
        try:
            first = self.ev.deref(self.ev.ev(args[0], Ctx(f, {}))) if args else None
        except Exception:
            first = None
        library, system = {"mongoose": ("mongoose", "mongodb"), "@nestjs/mongoose": ("mongoose", "mongodb"),
                           "typeorm": ("typeorm", None), "@nestjs/typeorm": ("typeorm", None),
                           "sequelize": ("sequelize", None), "sequelize-typescript": ("sequelize", None),
                           "knex": ("knex", None), "pg": ("pg", "postgresql"), "mysql2": ("mysql2", "mysql"),
                           "mysql2/promise": ("mysql2", "mysql"), "mysql": ("mysql2", "mysql"),
                           "postgres": ("postgres", "postgresql"), "ioredis": ("redis", "redis"),
                           "redis": ("redis", "redis")}.get(module, (None, None))
        if library is None:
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
                options = self.ev.deref(self.ev.ev(args[3], Ctx(f, {}))) if len(args) > 3 else None
            except Exception:
                options = None
            name = self._const(first)
            host = self._get(options, "host") if isinstance(options, ObjV) else None
            system = SCHEMES.get(str(self._get(options, "dialect")), system) if isinstance(options, ObjV) else system
            node_value = _node(system, host, self._get(options, "port") if isinstance(options, ObjV) else None,
                               name, evidence)
            return Database(library, node_value, evidence, None if node_value else "Sequelize connection is not static")
        if url:
            scheme, host, port, name = _from_url(str(url), system)
            node_value = _node(scheme or system, host, port, name, evidence)
        elif isinstance(first, ObjV):
            node_value = _node(system, self._get(first, "host"), self._get(first, "port"),
                               self._get(first, "database") or self._get(first, "dbName"), evidence)
        else:
            node_value = None
        problem = None if node_value else (f"{callee}(…) at {f.rel}:{line_of(node)}: connection settings are not "
                                           f"statically known")
        return Database(library, node_value, evidence, problem)
