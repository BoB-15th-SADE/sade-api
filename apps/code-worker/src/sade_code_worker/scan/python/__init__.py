"""FastAPI (Python, behind SADE_LANG_PYTHON): the Python side of CodeScan, producing the same Analysis as the other
languages, with its routes and calls written as shared-IR facts (stage 2 of the FastAPI / Rust work).

Per scan: projects whose manifest names fastapi -> service names and deployment environment (Compose, Dockerfile, the
project's .env when the code loads it) -> FastAPI() / APIRouter() objects, route decorators and include_router (Mount
and Route facts; the shared path calculator joins them) -> API rows -> from each handler, and the project functions it
calls, HTTP requests (Call facts: the shared IR links them, ir/output.py) and PostgreSQL / Redis accesses
(database_access edges).
Every value passes through ir/sanitize before it is recorded: no user name, password, token, query value or Redis key
is kept. A route or a handler whose analysis raises is reported (PYTHON_ANALYSIS_FAILED) and the others are kept.
Stage 3 adds add_api_route / add_route, app.mount, Starlette Route / Mount, registration functions and loops, the
FastAPI version rules for late includes, the access judgement (access.py), request and response fields (fields.py)
and the privacy flow engine (privacy.py). WebSocket endpoints are reported, not listed.
"""

import posixpath
import re
import tomllib
from dataclasses import dataclass, field

import yaml

from sade_code_worker.pyrs_sources import FASTAPI, PYTHON_EXCLUDED, python_manifest, unsupported_dependencies
from sade_code_worker.scan.ir import paths
from sade_code_worker.scan.python import access, fields
from sade_code_worker.scan.ir.facts import (EnvRef, Ledger, Literal, Location, Mount, Route, Unknown, Call, Status,
                                            UNRESOLVED)
from sade_code_worker.scan.ir.sanitize import dsn_parts, safe_env, safe_text
from sade_code_worker.scan.ir.values import resolve
from sade_code_worker.scan.model import Analysis
from sade_code_worker.scan.node.detect import NodePackage
from sade_code_worker.scan.node.settings import _parse_env, resolve_services
from sade_code_worker.scan.python.source import (PATH_CONVERTER, Module, Values, arguments, call_name, local_scope,
                                                 module_names, parameters, parse, string_value, walk)

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "options", "head", "trace")
HTTP_LIBRARIES = {"httpx": ("httpx.AsyncClient", "httpx.Client"), "requests": ("requests.Session",)}
SQL_METHODS = {"fetch", "fetchrow", "fetchval", "execute", "executemany", "exec_driver_sql"}
REDIS_FACTORIES = {"redis.Redis", "redis.StrictRedis", "redis.from_url", "redis.Redis.from_url",
                   "redis.asyncio.Redis", "redis.asyncio.from_url", "redis.asyncio.Redis.from_url",
                   "redis.asyncio.StrictRedis", "aioredis.from_url", "aioredis.Redis"}
REDIS_READ = {"get", "mget", "exists", "ttl", "pttl", "hget", "hgetall", "hmget", "hkeys", "hvals", "hexists",
              "lrange", "llen", "lindex", "smembers", "sismember", "scard", "zrange", "zrangebyscore", "zscore",
              "zcard", "keys", "scan", "type", "strlen", "getrange", "xrange", "xread"}
REDIS_WRITE = {"set", "setex", "psetex", "setnx", "mset", "delete", "unlink", "expire", "pexpire", "expireat",
               "persist", "incr", "incrby", "decr", "decrby", "hset", "hmset", "hdel", "hincrby", "lpush", "rpush",
               "lpop", "rpop", "lrem", "ltrim", "sadd", "srem", "zadd", "zrem", "zincrby", "publish", "xadd", "getset",
               "getdel", "append", "rename", "flushdb", "flushall"}
DB_FACTORIES = {"sqlalchemy.create_engine": "sqlalchemy", "sqlalchemy.ext.asyncio.create_async_engine": "sqlalchemy",
                "sqlmodel.create_engine": "sqlmodel", "asyncpg.create_pool": "asyncpg", "asyncpg.connect": "asyncpg",
                "psycopg.connect": "psycopg", "psycopg.AsyncConnection.connect": "psycopg",
                "psycopg_pool.ConnectionPool": "psycopg", "psycopg_pool.AsyncConnectionPool": "psycopg",
                "psycopg2.connect": "psycopg"}
# the object a factory returns, written as execution.type_name
DB_CLASSES = {"asyncpg.connect": "asyncpg.Connection", "asyncpg.create_pool": "asyncpg.Pool",
              "sqlalchemy.create_engine": "sqlalchemy.engine.Engine", "sqlmodel.create_engine": "sqlalchemy.engine.Engine",
              "sqlalchemy.ext.asyncio.create_async_engine": "sqlalchemy.ext.asyncio.AsyncEngine",
              "psycopg.connect": "psycopg.Connection", "psycopg.AsyncConnection.connect": "psycopg.AsyncConnection",
              "psycopg2.connect": "psycopg2.extensions.connection"}
DB_SCHEMES = {"postgresql": "postgresql", "postgres": "postgresql", "mysql": "mysql", "mariadb": "mariadb",
              "sqlite": "sqlite"}
SERVER_PORT = re.compile(r"(?:uvicorn|fastapi\s+(?:run|dev)|hypercorn)\b[^\n]*?--port[ =]+(\d{2,5})|"
                         r"gunicorn\b[^\n]*?(?:-b|--bind)[ =]+['\"]?[^\s:'\"]*:(\d{2,5})")
SERVER = re.compile(r"\b(?:uvicorn|fastapi\s+(?:run|dev)|gunicorn|hypercorn)\b")
ROOT_PATH = re.compile(r"(?:uvicorn|fastapi\s+(?:run|dev))\b[^\n]*?--root-path[ =]+['\"]?([^\s'\"]+)")
DEFAULT_PORT = 8000                        # uvicorn and `fastapi run` listen on 8000 unless told otherwise


@dataclass
class Project:
    directory: str
    manifest: str
    name: str | None = None
    modules: dict[str, Module] = field(default_factory=dict)
    objects: dict = field(default_factory=dict)                 # key -> _Obj (FastAPI() / APIRouter())
    route_dependencies: dict = field(default_factory=dict)      # route id -> (module, decorator dependencies=)
    include_dependencies: dict = field(default_factory=dict)    # router key -> [(module, include_router dependencies=)]
    middleware: list = field(default_factory=list)              # ("function" | "class", module, node, site)
    route_calls: dict = field(default_factory=dict)             # route id -> (module, decorator / registering call)
    route_decorators: dict = field(default_factory=dict)        # route id -> [(module, other decorator of the handler)]
    starlette: set = field(default_factory=set)                 # route ids of Starlette Route / add_route registrations
    version_dependent: dict = field(default_factory=dict)       # route id / router key -> "file:line" (F-API-07 / 08)
    broken: set = field(default_factory=set)                    # router keys whose prefix FastAPI refuses


def fastapi_projects(files: dict[str, str], scan_root: str | None) -> list[Project]:
    """Folders whose manifest (pyproject.toml, requirements*.txt, Pipfile, setup.cfg, setup.py) names fastapi; a folder
    inside another one's is part of it."""
    found: dict[str, Project] = {}
    for path, text in sorted(files.items()):
        if not python_manifest(path) or not FASTAPI.search(text):
            continue
        if scan_root and not path.startswith(scan_root.rstrip("/") + "/"):
            continue
        if any(part in PYTHON_EXCLUDED for part in path.split("/")[:-1]):
            continue
        directory = posixpath.dirname(path) or "."
        project = found.setdefault(directory, Project(directory, path))
        if path.endswith("pyproject.toml"):
            project.manifest = path
            try:
                data = tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                data = {}
            name = (data.get("project") or {}).get("name") or ((data.get("tool") or {}).get("poetry") or {}).get("name")
            project.name = name if isinstance(name, str) and name.strip() else None
    ordered = sorted(found.values(), key=lambda project: project.directory.count("/"))
    kept: list[Project] = []
    for project in ordered:
        if not any(outer.directory == "." or project.directory.startswith(outer.directory + "/") for outer in kept):
            kept.append(project)
    return kept


def _modules(project: Project, files: dict[str, str], issues: list[dict]) -> None:
    for path, text in sorted(files.items()):
        if not path.endswith(".py") or not (project.directory == "." or path.startswith(project.directory + "/")):
            continue
        if any(part in PYTHON_EXCLUDED for part in path.split("/")[:-1]):
            continue
        names = module_names(path, project.directory)
        if not names:
            continue
        module = parse(path, text, names[0])
        if module.root.has_error:
            issues.append({"code": "PYTHON_PARSE", "at": "/apis",
                           "detail": f"{path} has syntax the parser could not read in part; routes in it may be missing"})
        for name in names:
            project.modules.setdefault(name, module)


def _server_commands(project: Project, settings, files: dict[str, str]) -> list[tuple[str, dict]]:
    """(command text, source) of the Compose command and the Dockerfile CMD / ENTRYPOINT that start the server."""
    texts = []
    service = settings.compose
    if service is not None:
        try:
            document = yaml.safe_load(files.get(service.file, "")) or {}
            command = ((document.get("services") or {}).get(service.key) or {}).get("command")
        except yaml.YAMLError:
            command = None
        if command:
            texts.append((" ".join(map(str, command)) if isinstance(command, list) else str(command),
                          {"file": service.file, "line": service.line}))
        dockerfile = service.dockerfile_path or (posixpath.join(service.build_context, "Dockerfile")
                                                 if service.build_context else None)
    else:
        dockerfile = posixpath.join(project.directory, "Dockerfile") if project.directory != "." else "Dockerfile"
    dockerfile = posixpath.normpath(dockerfile) if dockerfile else None
    if dockerfile in files:
        for number, line in enumerate(files[dockerfile].splitlines(), 1):
            if re.match(r"\s*(CMD|ENTRYPOINT)\b", line):
                texts.append((line.replace('", "', " ").replace('","', " "), {"file": dockerfile, "line": number}))
    return texts


def _server_port(project: Project, settings, files: dict[str, str]) -> tuple[int | None, bool, dict | None]:
    """(port, evidence?, source) the server listens on: --port / --bind of the Compose command or the Dockerfile CMD,
    else uvicorn.run(port=) in code; (8000, False, None) when only the server's default is known."""
    for text, source in _server_commands(project, settings, files):
        match = SERVER_PORT.search(text)
        if match:
            return int(match.group(1) or match.group(2)), True, source
    for module in project.modules.values():
        for node in walk(module.root):
            if node.type == "call" and call_name(module, node) in ("uvicorn.run", "run"):
                _, keywords = arguments(node)
                port = keywords.get("port")
                if port is not None and port.type == "integer":
                    return int(module.text(port)), True, module.site(node)
    return DEFAULT_PORT, False, None


@dataclass
class _Obj:
    key: str
    kind: str                  # app | router
    module: Module
    node: object
    prefix: list = field(default_factory=list)
    root_path: list | None = None          # FastAPI(root_path=)
    dependencies: object = None            # the dependencies= list node


def analyze_fastapi(files: dict[str, str], compose, *, scan_root: str | None = None,
                    taken_names: set[str] | frozenset = frozenset(), compose_issues: bool = True,
                    sensitive_rules: dict | None = None) -> Analysis:
    from sade_code_worker.scan.python.privacy import PythonPrivacy
    privacy = PythonPrivacy(sensitive_rules)
    projects = fastapi_projects(files, scan_root)
    inventory_issues: list[dict] = [
        {"code": "FRAMEWORK_UNSUPPORTED", "at": "/apis",
         "detail": f"{found['name']} is a dependency of {found['manifest']} ({found['manifest']}:{found['line']}); "
                   f"its APIs are not listed"} for found in unsupported_dependencies(files, scan_root, "python")]
    flow_issues: list[dict] = list(compose.issues) if compose_issues else []
    for project in projects:
        _modules(project, files, inventory_issues)
    packages = [NodePackage(project.directory, project.manifest, {"name": project.name} if project.name else {})
                for project in projects]
    services = resolve_services(packages, files, compose, None, scan_root, taken_names, suffix="-python")
    for project in projects:
        settings = services[project.directory]
        dotenv = posixpath.join(project.directory, ".env") if project.directory != "." else ".env"
        loads = any(re.search(r"\bload_dotenv\b|\benv_file\b", module.source.decode("utf-8", "replace"))
                    for module in project.modules.values())
        if loads and dotenv in files:                      # python-dotenv / pydantic-settings env_file
            for key, item in _parse_env(dotenv, files[dotenv]).items():
                settings.env.setdefault(key, item)
    ledger = Ledger()
    schemas = fields.Schemas()
    apis: list[dict] = []
    metas, eligible = [], []
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    handlers: list[tuple] = []
    for project in projects:
        settings = services[project.directory]
        _record_service(ledger, settings, project, files)
        try:
            handlers += _routes(project, settings.name, ledger, inventory_issues, files)
        except Exception as error:                     # noqa: BLE001 - one project's reader bug, the others stay
            inventory_issues.append(_failed("routes of " + project.directory, error))
    by_route = {route_id: item for route_id, *item in handlers}
    for computed in paths.compute(ledger):
        route = computed.route
        if route.framework != "fastapi" or not computed.listed or route.id not in by_route:
            continue
        project, module, function = by_route[route.id]
        index = len(apis)
        try:
            api, required, issues = _row(project, services[project.directory].name, route, computed, module,
                                         function, index, schemas)
        except Exception as error:                     # noqa: BLE001
            inventory_issues.append(_failed(f"{route.location.file}:{route.location.line}", error))
            continue
        _registration_notes(project, route, computed, api, index, issues)
        apis.append(api)
        metas.append({"parameters_required": required if route.id not in project.starlette else []})
        eligible.append(api["path"] is not None)
        inventory_issues.extend(issues)
        handlers_of = api, project, module, function
        try:
            _flows(handlers_of, services, ledger, nodes, edges, flow_issues, Values(project.modules))
        except Exception as error:                     # noqa: BLE001
            flow_issues.append(_failed(f"calls of {route.location.file}:{route.location.line}", error))
        try:                                           # personal request values (python/privacy.py)
            api["code"]["privacy_taint"] = privacy.run(api, project, services[project.directory], module, function,
                                                       Values(project.modules))
        except Exception:                              # noqa: BLE001 - a reader bug: this API is partial
            api["code"]["privacy_taint"] = {"status": "partial", "findings": [],
                                            "unresolved": ["handler_body_unresolved"]}
    reached = {computed.route.id for computed in paths.compute(ledger) if computed.listed}
    for route_id, (project, module, function) in by_route.items():
        if route_id not in reached:
            route = ledger.routes[route_id]
            inventory_issues.append({"code": "CONTROLLER_NOT_IN_APPLICATION", "at": "/apis",
                                     "detail": f"{route.location.file}:{route.location.line}: the router of this route "
                                               "is not included in a FastAPI application the scan read"})
    _duplicates(apis, inventory_issues)
    for project in projects:
        settings = services[project.directory]
        rows = [api for api in apis if api["service"]["name"] == settings.name]
        if not rows:
            continue
        evidence = [settings.name_source] if settings.name_source and settings.name_source.get("file") else \
            [{"file": rows[0]["code"]["file"], "line": rows[0]["code"]["line"]}]
        node = nodes.setdefault(service_node_id(project.directory, settings.name),
                                {"kind": "service", "name": settings.name, "evidence": evidence})
        if settings.other_names:
            node.setdefault("aliases", settings.other_names)
        if settings.name_taken is not None:
            inventory_issues.append({"code": "SERVICE_NAME_FALLBACK", "at": "/apis",
                                     "detail": f"Another service of the scan is already named {settings.name_taken}; "
                                               f"using the folder path {settings.name} for the service in "
                                               f"{project.directory}"})
        elif settings.name_source is None:
            inventory_issues.append({"code": "SERVICE_NAME_FALLBACK", "at": "/apis",
                                     "detail": f"Using folder name for service in {project.directory}"})
    analysis = Analysis(apis, schemas.definitions, nodes, edges, inventory_issues, flow_issues, openapi_meta=metas,
                        api_history_eligible=eligible, definition_sources=schemas.sources)
    analysis.ir_ledger = ledger
    if apis:
        analysis.privacy_flows = privacy.output()
    return analysis


def _failed(where: str, error: Exception) -> dict:
    return {"code": "PYTHON_ANALYSIS_FAILED", "at": "/apis",
            "detail": f"Python analysis of {where} failed and its results are missing: {type(error).__name__}: "
                      f"{safe_text(str(error).splitlines()[0][:200]) if str(error) else ''}"}


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", value).strip("_")


def service_node_id(directory: str, name: str) -> str:
    return "service_" + _slug(directory + "_" + name)


def _record_service(ledger: Ledger, settings, project: Project, files: dict[str, str]) -> None:
    """Config facts of one service, every value cleaned (ir/sanitize) before it is kept."""
    name = settings.name
    ledger.config(name, "name", name)
    ledger.config(name, "language", "python")
    ledger.config(name, "directory", project.directory)
    if settings.compose is not None:
        ledger.config(name, "host", settings.compose.key)
    for port in settings.ports or []:
        ledger.config(name, "port", port)
    port, known, source = _server_port(project, settings, files)
    if known:
        ledger.config(name, "uvicorn.port", port,
                      Location(source["file"], source["line"]) if source else None)
    for text, source in _server_commands(project, settings, files):
        match = ROOT_PATH.search(text)
        if match:          # the server's root_path: every app it runs (runtime_checks.md: served only behind a proxy)
            ledger.mount(Mount(f"root-path:cli:{name}", name, None, "", [Literal(match.group(1))],
                               Location(source["file"], source["line"]), kind="root-path", syntax="fastapi",
                               source="cli"))
            break
    for key, value in safe_env(settings.env).items():
        ledger.config(name, key, value)


APP_CLASSES = {"fastapi.FastAPI": "app", "fastapi.applications.FastAPI": "app", "fastapi.APIRouter": "router",
               "fastapi.routing.APIRouter": "router", "starlette.applications.Starlette": "app"}
STARLETTE_ROUTE = {"starlette.routing.Route", "fastapi.routing.APIRoute"}
STARLETTE_MOUNT = {"starlette.routing.Mount"}
PINNED = re.compile(r"""(?im)^[\s"']*fastapi(?:\[[^\]]*\])?\s*==\s*(\d+\.\d+\.\d+)\b""")
POETRY_PINNED = re.compile(r"""(?im)^\s*fastapi\s*=\s*["']=?=?(\d+\.\d+\.\d+)["']""")
LATE_INCLUDE = (0, 137, 0)     # from 0.137.0 include_router keeps the router: later routes and includes are served


def _objects(project: Project, values: Values) -> dict[str, _Obj]:
    """FastAPI() / Starlette() / APIRouter() objects assigned to a name anywhere in a module (an app factory's local
    too)."""
    found = {}
    for module in set(project.modules.values()):
        for node in walk(module.root):
            if node.type != "assignment":
                continue
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is None or left.type != "identifier" or right is None or right.type != "call":
                continue
            kind = APP_CLASSES.get(values.external(module, right.child_by_field_name("function")) or "")
            if kind is None:
                continue
            key = f"{module.name}:{module.text(left)}"
            _, keywords = arguments(right)
            prefix = [Literal("")]
            if "prefix" in keywords:
                text = string_value(module, keywords["prefix"])
                prefix = [Literal(text)] if text is not None else values.fragments(module, keywords["prefix"])
            root_path = None
            if kind == "app" and "root_path" in keywords:
                text = string_value(module, keywords["root_path"])
                root_path = [Literal(text)] if text is not None else values.fragments(module, keywords["root_path"])
            found.setdefault(key, _Obj(key, kind, module, right, prefix, root_path, keywords.get("dependencies")))
    return found


def _object_of(project: Project, values: Values, objects: dict, module: Module, node) -> _Obj | None:
    if node is None:
        return None
    if node.type == "identifier" and f"{module.name}:{module.text(node)}" in objects:
        return objects[f"{module.name}:{module.text(node)}"]
    found = values.resolve(module, node)
    if found and found[0] == "assign":
        return objects.get(f"{found[1].name}:{found[1].text(found[2].parent.child_by_field_name('left'))}") \
            if found[2].parent is not None and found[2].parent.type == "assignment" else None
    return None


def _objects_of(project: Project, values: Values, objects: dict, module: Module, node, depth: int = 0) -> list[_Obj]:
    """The objects an expression names: a name, a loop variable over a literal list of them, or a parameter of a
    registration function (`def register(app): app.include_router(...)`) bound at each of its call sites."""
    obj = _object_of(project, values, objects, module, node)
    if obj is not None or node is None or node.type != "identifier" or depth > 3:
        return [obj] if obj is not None else []
    name, out = module.text(node), []
    current = node.parent
    while current is not None and current.type != "function_definition":
        if current.type == "for_statement" and module.text(current.child_by_field_name("left")) == name:
            items = current.child_by_field_name("right")
            for item in items.named_children if items is not None and items.type in ("list", "tuple") else ():
                out += _objects_of(project, values, objects, module, item, depth + 1)
            return out
        current = current.parent
    if current is None:
        return []
    names = [item[0] for item in parameters(module, current)]
    if name not in names:
        return []
    position = names.index(name)
    for caller, call in _callers(project, values, module, current):
        positional, keywords = arguments(call)
        argument = positional[position] if position < len(positional) else keywords.get(name)
        out += _objects_of(project, values, objects, caller, argument, depth + 1)
    return out


def _callers(project: Project, values: Values, module: Module, function) -> list[tuple]:
    """(module, call) of the project's calls to one function (indexed once per project)."""
    index = getattr(project, "_call_index", None)
    if index is None:
        index = project._call_index = {}
        for owner in set(project.modules.values()):
            for node in walk(owner.root):
                callee = node.child_by_field_name("function") if node.type == "call" else None
                if callee is not None and callee.type in ("identifier", "attribute"):
                    target = values.resolve(owner, callee)
                    if target and target[0] == "function":
                        index.setdefault((target[1].path, target[2].start_byte), []).append((owner, node))
    return index.get((module.path, function.start_byte), [])


def fastapi_version(project: Project, files: dict[str, str]) -> tuple[int, ...] | None:
    """The FastAPI version the project pins exactly (a lock file, or ==): None when only a range is known."""
    base = "" if project.directory == "." else project.directory + "/"
    for name in ("uv.lock", "poetry.lock", "pdm.lock"):
        match = re.search(r'name = "fastapi"\s*\nversion = "([\d.]+)"', files.get(base + name, ""))
        if match:
            return tuple(int(part) for part in match.group(1).split(".")[:3])
    for path, text in sorted(files.items()):
        if path.startswith(base) and "/" not in path[len(base):] and python_manifest(path):
            match = PINNED.search(text) or POETRY_PINNED.search(text)
            if match:
                return tuple(int(part) for part in match.group(1).split(".")[:3])
    return None


def _routes(project: Project, service: str, ledger: Ledger, issues: list[dict],
            files: dict[str, str] | None = None) -> list[tuple]:
    """Mount and Route facts of one project; returns (route id, project, module, handler function)."""
    values = Values(project.modules)
    objects = project.objects = _objects(project, values)
    ledger.frameworks.add("fastapi")
    pending: list[tuple] = []         # (Route, module, function, owner key) in source order
    includes: list[tuple] = []        # (module, start byte, parent key, Mount)
    mounted: set[str] = set()
    for obj in objects.values():
        bad = _bad_prefix(obj.prefix)
        if bad:
            issues.append(_prefix_error(obj.module, obj.node, bad))
            project.broken.add(obj.key)
        _, keywords = arguments(obj.node)
        if obj.kind == "app" and keywords.get("routes") is not None and keywords["routes"].type == "list":
            for item in keywords["routes"].named_children:
                _starlette(project, values, objects, obj.module, item, obj.key, service, ledger, pending, mounted,
                           issues, 0)
    for module in sorted(set(project.modules.values()), key=lambda item: item.path):
        for node in walk(module.root):
            if node.type == "call" and (node.child_by_field_name("function") or node).type == "attribute":
                _registration(project, values, objects, module, node, service, ledger, pending, includes, mounted,
                              issues)
            if node.type == "decorated_definition":
                _decorated(project, values, objects, module, node, pending)
    for obj in objects.values():
        if obj.kind == "app" and obj.key not in mounted:
            ledger.mount(Mount("root:" + obj.key, service, None, obj.key, [], Location(obj.module.path,
                                                                                    obj.module.line(obj.node)),
                               kind="root", syntax="fastapi"))
            if obj.root_path:
                ledger.mount(Mount("root-path:code:" + obj.key, service, None, obj.key, obj.root_path,
                                   Location(obj.module.path, obj.module.line(obj.node)), kind="root-path",
                                   syntax="fastapi", source="code"))
    version = fastapi_version(project, files or {})
    late = version is not None and version < LATE_INCLUDE
    for module, start, parent, mount in includes:
        # F-API-08: the parent was already included before this include ran (same module, earlier statement)
        earlier = [item for item in includes if item[3].child == parent]
        if earlier and all(item[0] is module and item[1] < start for item in earlier):
            if late:
                issues.append({"code": "CONTROLLER_NOT_IN_APPLICATION", "at": "/apis",
                               "detail": f"{module.path}:{mount.location.line}: FastAPI {_dotted(version)} copies a "
                                         "router's routes when it is included; this include runs after its parent "
                                         "router was included, so its routes are not served (FastAPI < 0.137.0)"})
                continue
            if version is None:
                project.version_dependent[mount.child] = f"{module.path}:{mount.location.line}"
        ledger.mount(mount)
    broken = project.broken
    handlers = []
    for route, module, function, owner in pending:
        if owner in broken:
            continue
        mine = [item for item in includes if item[3].child == owner]
        if mine and all(item[0] is module and item[1] < route.location.start_byte for item in mine):
            # F-API-07: the route is added after every include of its router
            if late:
                issues.append({"code": "CONTROLLER_NOT_IN_APPLICATION", "at": "/apis",
                               "detail": f"{route.location.file}:{route.location.line}: the route is added after its "
                                         f"router was included; FastAPI {_dotted(version)} does not serve it "
                                         "(FastAPI < 0.137.0)"})
                continue
            if version is None:
                project.version_dependent[route.id] = f"{route.location.file}:{route.location.line}"
        if _empty_path(route, objects.get(owner), mine):
            issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                           "detail": f"{route.location.file}:{route.location.line}: the route path and every prefix "
                                     "above it are empty; FastAPI refuses to start with it (FastAPIError)"})
            continue
        ledger.route(route)
        handlers.append((route.id, project, module, function))
    return handlers


def _dotted(version) -> str:
    return ".".join(map(str, version))


def _bad_prefix(prefix: list) -> str | None:
    """A literal prefix FastAPI's assert refuses: not starting with "/" or ending with "/"."""
    text = prefix[0].text if len(prefix) == 1 and isinstance(prefix[0], Literal) else None
    return text if text and (not text.startswith("/") or text.endswith("/")) else None


def _prefix_error(module: Module, node, prefix: str) -> dict:
    return {"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
            "detail": f"{module.path}:{module.line(node)}: prefix {safe_text(prefix)[:80]} must start with '/' and not "
                      "end with '/'; FastAPI refuses it (AssertionError), its routes are not listed"}


def _empty_path(route: Route, owner: _Obj | None, includes: list) -> bool:
    """F-API-09a: an empty route path whose router prefix and include prefixes are all empty."""
    path = route.path
    if not (len(path) == 2 and all(isinstance(part, Literal) and part.text == "" for part in path)):
        return False
    if owner is None or owner.kind == "app":
        return owner is not None
    return all(len(item[3].path) == 1 and isinstance(item[3].path[0], Literal) and item[3].path[0].text == ""
               for item in includes)


def _record(project, module, call, owner: _Obj, methods, raw, function, location, pending) -> None:
    text = string_value(module, raw)
    path = [*owner.prefix, Literal(PATH_CONVERTER.sub(r"{\1}", text))] if text is not None else \
        [Unknown(f"route path {module.text(raw)[:80]} is not static")]
    for method in methods:
        route = Route(f"{module.path}:{module.line(call)}:{method}:{text}@{owner.key}", "fastapi", owner.key, method,
                      path, location, syntax="fastapi")
        project.route_calls[route.id] = (module, call)
        pending.append((route, function[0], function[1], owner.key))


def _methods(module: Module, listed, default: list[str]) -> list[str]:
    if listed is None:
        return default
    if listed.type in ("list", "set", "tuple"):
        return sorted({(string_value(module, item) or "").upper() for item in listed.named_children} - {""})
    return [None]


def _decorated(project, values, objects, module, node, pending) -> None:
    """@app.get(...) / @router.api_route(...) / @app.route(...) on a function, and @app.middleware("http")."""
    definition = node.child_by_field_name("definition")
    if definition is None or definition.type != "function_definition":
        return
    for decorator in node.named_children:
        if decorator.type != "decorator" or not decorator.named_children:
            continue
        call = decorator.named_children[0]
        function = call.child_by_field_name("function") if call.type == "call" else None
        if function is None or function.type != "attribute":
            continue
        verb = module.text(function.child_by_field_name("attribute"))
        if verb == "middleware":                       # @app.middleware("http"): reads every request
            project.middleware.append(("function", module, definition, module.site(decorator)))
        if verb not in HTTP_METHODS and verb not in ("api_route", "route"):
            continue
        owner = _object_of(project, values, objects, module, function.child_by_field_name("object"))
        if owner is None:
            continue
        positional, keywords = arguments(call)
        raw = positional[0] if positional else keywords.get("path")
        methods = [verb.upper()] if verb in HTTP_METHODS else _methods(module, keywords.get("methods"), ["GET"])
        before = len(pending)
        _record(project, module, call, owner, methods, raw, (module, definition),
                Location(module.path, module.line(decorator), decorator.start_byte), pending)
        for route, *_ in pending[before:]:
            if verb == "route":
                project.starlette.add(route.id)
            elif keywords.get("dependencies") is not None:
                project.route_dependencies[route.id] = (module, keywords["dependencies"])
            project.route_decorators[route.id] = [(module, item) for item in node.named_children
                                                  if item.type == "decorator" and item is not decorator]


def _endpoint(values: Values, module: Module, node) -> tuple | None:
    found = values.resolve(module, node) if node is not None and node.type in ("identifier", "attribute") else None
    return (found[1], found[2]) if found and found[0] == "function" else None


def _registration(project, values, objects, module, node, service, ledger, pending, includes, mounted,
                  issues) -> None:
    """include_router, add_api_route, add_route, mount, routes.append(Route / Mount), add_middleware, websocket."""
    function = node.child_by_field_name("function")
    verb = module.text(function.child_by_field_name("attribute"))
    receiver = function.child_by_field_name("object")
    positional, keywords = arguments(node)
    if verb == "include_router":
        children = _objects_of(project, values, objects, module, positional[0] if positional else keywords.get("router"))
        for parent in _objects_of(project, values, objects, module, receiver):
            for child in children:
                _include(project, values, module, node, parent, child, keywords, service, includes, issues)
    elif verb in ("add_api_route", "add_route"):
        endpoint = _endpoint(values, module, positional[1] if len(positional) > 1 else keywords.get("endpoint"))
        for owner in _objects_of(project, values, objects, module, receiver):
            if endpoint is None:
                issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                               "detail": f"{module.path}:{module.line(node)}: the endpoint of {verb} is not a function "
                                         "the scan read (lambda, functools.partial or outside the project)"})
                continue
            before = len(pending)
            _record(project, module, node, owner, _methods(module, keywords.get("methods"), ["GET"]),
                    positional[0] if positional else keywords.get("path"), endpoint,
                    Location(module.path, module.line(node), node.start_byte), pending)
            for route, *_ in pending[before:]:
                if verb == "add_route":
                    project.starlette.add(route.id)
                elif keywords.get("dependencies") is not None:
                    project.route_dependencies[route.id] = (module, keywords["dependencies"])
    elif verb == "mount":
        child_node = positional[1] if len(positional) > 1 else keywords.get("app")
        for parent in _objects_of(project, values, objects, module, receiver):
            for child in _objects_of(project, values, objects, module, child_node):
                _sub(module, node, parent, child, positional[0] if positional else keywords.get("path"), service,
                     ledger, mounted, values)
    elif verb == "append" and receiver is not None and module.text(receiver).endswith("routes"):
        # app.router.routes.append(Route(...)) / app.routes.append(...): the list FastAPI matches
        owner_node = receiver.child_by_field_name("object")
        if owner_node is not None and owner_node.type == "attribute" and \
                module.text(owner_node.child_by_field_name("attribute")) == "router":
            owner_node = owner_node.child_by_field_name("object")
        for owner in _objects_of(project, values, objects, module, owner_node):
            for item in positional:
                _starlette(project, values, objects, module, item, owner.key, service, ledger, pending, mounted,
                           issues, 0)
    elif verb == "add_middleware":
        name = values.external(module, positional[0]) if positional else None
        if (name or "").rsplit(".", 1)[-1] not in PLAIN_MIDDLEWARE:
            project.middleware.append(("class", module, positional[0] if positional else None, module.site(node)))
    elif verb in ("websocket", "websocket_route", "add_api_websocket_route", "add_websocket_route"):
        if _object_of(project, values, objects, module, receiver) is not None:
            issues.append({"code": "FRAMEWORK_UNSUPPORTED", "at": "/apis",
                           "detail": f"{module.path}:{module.line(node)}: WebSocket endpoint; WebSocket "
                                     "endpoints are not listed as HTTP APIs"})


def _include(project, values, module, node, parent, child, keywords, service, includes, issues) -> None:
    if keywords.get("dependencies") is not None:
        # shortcut: applies to every chain through the child router, as one include_router per router is the norm
        project.include_dependencies.setdefault(child.key, []).append((module, keywords["dependencies"]))
    prefix = keywords.get("prefix")
    text = string_value(module, prefix) if prefix is not None else ""
    path = [Literal(text)] if text is not None else values.fragments(module, prefix)
    if _bad_prefix(path):
        issues.append(_prefix_error(module, node, _bad_prefix(path)))
        return
    includes.append((module, node.start_byte, parent.key, Mount(
        f"{parent.key}>{child.key}@{module.path}:{node.start_byte}", service, parent.key, child.key, path,
        Location(module.path, module.line(node), node.start_byte), syntax="fastapi")))


def _sub(module, node, parent, child, raw, service, ledger, mounted, values) -> None:
    """app.mount("/sub", subapp): the sub-application's routes under the mount path (F-API-13)."""
    text = string_value(module, raw)
    path = [Literal(text)] if text is not None else values.fragments(module, raw)
    mounted.add(child.key)
    ledger.mount(Mount(f"{parent.key}>{child.key}@mount:{module.path}:{node.start_byte}", service, parent.key,
                       child.key, path, Location(module.path, module.line(node), node.start_byte), syntax="fastapi"))


def _starlette(project, values, objects, module, node, owner, service, ledger, pending, mounted, issues,
               depth) -> None:
    """A Starlette Route(...) / Mount(...) in a routes list (F-API-14): no FastAPI dependency or field reading."""
    if node is None or node.type != "call" or depth > 4:
        return
    callee = values.external(module, node.child_by_field_name("function")) or ""
    positional, keywords = arguments(node)
    raw = positional[0] if positional else keywords.get("path")
    if callee in STARLETTE_ROUTE:
        endpoint = _endpoint(values, module, positional[1] if len(positional) > 1 else keywords.get("endpoint"))
        if endpoint is None:
            issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                           "detail": f"{module.path}:{module.line(node)}: the endpoint of a Route is not a function "
                                     "the scan read"})
            return
        holder = _Obj(owner, "router", module, node, [Literal("")])
        before = len(pending)
        _record(project, module, node, holder, _methods(module, keywords.get("methods"), ["GET"]), raw, endpoint,
                Location(module.path, module.line(node), node.start_byte), pending)
        project.starlette.update(route.id for route, *_ in pending[before:])
    elif callee in STARLETTE_MOUNT:
        text = string_value(module, raw)
        path = [Literal(text)] if text is not None else values.fragments(module, raw)
        inner = keywords.get("routes")
        if inner is not None and inner.type == "list":
            key = f"{module.name}:Mount@{node.start_byte}"
            ledger.mount(Mount(f"{owner}>{key}", service, owner, key, path,
                               Location(module.path, module.line(node), node.start_byte), syntax="fastapi"))
            for item in inner.named_children:
                _starlette(project, values, objects, module, item, key, service, ledger, pending, mounted, issues,
                           depth + 1)
        app = keywords.get("app") or (positional[1] if len(positional) > 1 else None)
        for child in _objects_of(project, values, objects, module, app):
            parent = objects.get(owner) or _Obj(owner, "router", module, node)
            _sub(module, node, parent, child, raw, service, ledger, mounted, values)


def _row(project, service, route, computed, module, function, index, schemas) -> tuple[dict, list[bool], list[dict]]:
    issues = []
    path = computed.raw
    method = route.method
    where = f"{module.path}:{module.line(function)}"
    dependencies = [project.route_dependencies[route.id]] if route.id in project.route_dependencies else []
    for key in computed.routers:
        obj = project.objects.get(key)
        if obj is not None and obj.dependencies is not None:
            dependencies.append((obj.module, obj.dependencies))
        dependencies += project.include_dependencies.get(key, [])
    reader = fields.Reader(Values(project.modules), schemas)
    try:
        parameters_, required, body = reader.request(module, function, re.findall(r"\{(\w+)\}", path or ""),
                                                     dependencies)
        responses, evidence = reader.responses(module, function, fields.route_call(project, route, function))
        issues += fields.issues(reader, index, where, body, responses)
    except Exception as error:                         # noqa: BLE001 - one route's fields; the route stays
        parameters_, required, body, responses, evidence = None, [], {"state": "unresolved"}, None, []
        issues.append({**_failed(f"the fields of {where}", error), "at": f"/apis/{index}/fields"})
    access, declarations, auth_evidence, access_issues = _access(project, route, computed, module, function, index)
    issues += access_issues
    if path is None:
        issues.append({"code": "API_MAPPING_UNRESOLVED", "at": f"/apis/{index}",
                       "detail": f"Mapping unresolved at {route.location.file}:{route.location.line}: "
                                 + "; ".join(computed.reasons or ["the path is not static"])})
    api = {"service": {"name": service}, "method": method, "path": path,
           "fields": {"request": {"parameters": parameters_, "body": body}, "responses": responses,
                      **({"response_evidence": evidence} if evidence else {})},
           "code": {"file": module.path, "line": module.line(function),
                    "handler": module.text(function.child_by_field_name("name")), "access": access,
                    "access_declarations": {"schema_version": "code-access-declarations-v1", "items": declarations},
                    **({"auth_evidence": auth_evidence} if auth_evidence else {}),
                    "language": "python", "framework": "fastapi"}}
    return api, required, issues


PLAIN_MIDDLEWARE = {"CORSMiddleware", "GZipMiddleware", "TrustedHostMiddleware", "HTTPSRedirectMiddleware"}


def _registration_notes(project, route, computed, api, index, issues) -> None:
    """What the registration itself says about a row: a Starlette route (no FastAPI field reading), a route whose
    serving depends on the FastAPI version (F-API-07 / 08, version not pinned)."""
    if route.id in project.starlette:
        api["fields"]["request"] = {"parameters": None, "body": {"state": "unresolved"}}
        issues.append({"code": "REQUEST_BODY_UNRESOLVED", "at": f"/apis/{index}/fields/request",
                       "detail": f"{route.location.file}:{route.location.line} is a Starlette route: its endpoint reads "
                                 "the Request itself, so its parameters and body are not declared"})
    where = project.version_dependent.get(route.id) or next(
        (project.version_dependent[key] for key in computed.routers if key in project.version_dependent), None)
    if where:
        issues.append({"code": "API_CONDITIONAL", "at": f"/apis/{index}",
                       "detail": f"Served only by FastAPI 0.137.0 and later: the route or its router is added after "
                                 f"the include at {where}, and the project does not pin its FastAPI version"})


def _access(project, route, computed, module, function, index):
    """The route's access: the security schemes its dependencies reach, its other decorators, the middleware and the
    handler's own checks (python/access.py)."""
    values = Values(project.modules)
    found = access.Found()
    sites = [(owner, call, "handler_method") for owner, call, _ in access.handler_dependencies(values, module, function)]
    if route.id in project.route_dependencies:
        owner, node = project.route_dependencies[route.id]
        sites += [(owner, call, "route_method") for call in access.dependency_calls(values, owner, node)]
    routers = list(computed.routers)
    apps = [position for position, key in enumerate(routers) if getattr(project.objects.get(key), "kind", "") == "app"]
    # a mounted sub-application does not inherit the parent's dependencies (F-API-13); Starlette routes take none
    for key in [] if route.id in project.starlette else routers[apps[-1] if apps else 0:]:
        obj = project.objects.get(key)
        lists = ([(obj.module, obj.dependencies)] if obj is not None and obj.dependencies is not None else []) \
            + project.include_dependencies.get(key, [])
        sites += [(owner, call, "route_class") for owner, node in lists
                  for call in access.dependency_calls(values, owner, node)]
    for owner, call, scope in sites:
        access.follow(values, owner, call, scope, found)
    for owner, decorator in project.route_decorators.get(route.id, []):
        access.decorator(values, owner, decorator, found)
    access.handler_checks(values, module, function, found)
    middleware = [access.middleware(values, *item) for item in project.middleware]
    return access.judgement(found, middleware, computed.raw, f"{module.path}:{module.line(function)}", index)


def _duplicates(apis: list[dict], issues: list[dict]) -> None:
    seen: dict = {}
    for position, api in enumerate(apis):
        if api["method"] is None or api["path"] is None:
            continue
        identity = (api["service"]["name"], api["method"], api["path"])
        if identity in seen:
            issues.append({"code": "API_DUPLICATE", "at": f"/apis/{position}",
                           "detail": f"{api['code']['file']}:{api['code']['line']} conflicts with /apis/{seen[identity]}"})
        else:
            seen[identity] = position


# ---------- calls and database accesses ----------

@dataclass
class _Client:
    kind: str                  # http | redis | db
    library: str               # httpx | requests | the DB technology
    type_name: str             # the client class, as written in the import
    base: list | None = None   # base_url fragments (HTTP)
    address: object = None     # the expression the address is read from (Redis, DB)
    module: Module | None = None
    site: dict | None = None


def _client(values: Values, module: Module, node) -> _Client | None:
    """The client an expression creates: httpx.AsyncClient(base_url=...), redis.asyncio.from_url(...), an engine."""
    if node is None:
        return None
    if node.type == "await" and node.named_children:
        node = node.named_children[-1]
    if node.type != "call":
        return None
    callee = values.external(module, node.child_by_field_name("function")) or ""
    positional, keywords = arguments(node)
    for library, classes in HTTP_LIBRARIES.items():
        if callee in classes:
            base = keywords.get("base_url")
            return _Client("http", library, callee, values.fragments(module, base) if base is not None else None,
                           module=module, site=module.site(node))
    if callee in REDIS_FACTORIES:           # the client class: redis.asyncio.from_url -> redis.asyncio.Redis
        type_name = callee.removesuffix(".from_url")
        type_name = type_name if type_name.rsplit(".", 1)[-1] in ("Redis", "StrictRedis") else type_name + ".Redis"
        return _Client("redis", "redis", type_name, address=node, module=module, site=module.site(node))
    if callee in DB_FACTORIES:
        return _Client("db", DB_FACTORIES[callee], DB_CLASSES.get(callee, callee), address=node, module=module,
                       site=module.site(node))
    return None


def _receiver(values: Values, module: Module, node, scope: dict) -> _Client | None:
    """The client a call's receiver names: a local, a module-level name, or an imported one."""
    if node is None:
        return None
    if node.type == "identifier":
        name = module.text(node)
        if name in scope and scope[name] is not None:
            return _client(values, module, scope[name])
        found = values.resolve_name(module, name)
        if found and found[0] == "assign":
            return _client(values, found[1], found[2])
    elif node.type == "attribute":
        found = values.resolve(module, node)
        if found and found[0] == "assign":
            return _client(values, found[1], found[2])
    return None


CALL_DEPTH = 4   # project functions followed from a route handler


def _flows(handler, services, ledger, nodes, edges, issues, values: Values) -> None:
    api, project, module, function = handler
    settings = services[project.directory]
    entry = {"method": api["method"], "path": api["path"]} if api["method"] and api["path"] else None
    service_id = service_node_id(project.directory, settings.name)
    env = safe_env(settings.env)
    _visit(values, project, settings, module, function, [], set(), entry, service_id, ledger, nodes, edges, issues,
           env, 0)


def _visit(values, project, settings, module, function, via, seen, entry, service_id, ledger, nodes, edges, issues,
           env, depth) -> None:
    if (module.path, function.start_byte) in seen:
        return
    if depth > CALL_DEPTH:
        # calls past the depth are not followed: say so, and the result is partial
        issue = {"code": "CALL_LIMIT", "at": "/edges",
                 "detail": f"Calls deeper than {CALL_DEPTH} functions are not followed: {module.path}:"
                           f"{module.line(function)}"}
        if issue not in issues:
            issues.append(issue)
        return
    seen = seen | {(module.path, function.start_byte)}
    scope = local_scope(module, function)
    params = {name for name, _, _ in parameters(module, function)}
    for node in walk(function.child_by_field_name("body") or function):
        if node.type != "call":
            continue
        callee = node.child_by_field_name("function")
        if callee is None:
            continue
        try:
            if callee.type == "attribute":
                verb = module.text(callee.child_by_field_name("attribute"))
                receiver = callee.child_by_field_name("object")
                direct = values.external(module, callee)
                client = _receiver(values, module, receiver, scope)
                if direct and direct.split(".", 1)[0] in HTTP_LIBRARIES and verb in (*HTTP_METHODS, "request"):
                    _http(values, module, node, verb, direct.split(".", 1)[0], None, scope, params, via, entry,
                          settings, ledger)
                    continue
                if client is not None and client.kind == "http" and verb in (*HTTP_METHODS, "request"):
                    _http(values, module, node, verb, client.library, client.base, scope, params, via, entry,
                          settings, ledger)
                    continue
                if client is not None and client.kind == "redis" and verb in REDIS_READ | REDIS_WRITE:
                    _redis(values, module, node, verb, client, via, entry, service_id, nodes, edges, issues, env,
                           settings)
                    continue
                if verb in SQL_METHODS:
                    _sql(values, project, module, node, verb, client, via, entry, service_id, nodes, edges, issues,
                         env, settings)
                    continue
                positional, _ = arguments(node)
                task = values.resolve(module, positional[0]) if verb == "add_task" and positional and \
                    positional[0].type in ("identifier", "attribute") else None
                if task and task[0] == "function":
                    # BackgroundTasks.add_task: the function runs after the API answered (G5); without the API no mark
                    calls, first = set(ledger.calls), len(edges)
                    _visit(values, project, settings, task[1], task[2], via + [module.site(node)], seen, entry,
                           service_id, ledger, nodes, edges, issues, env, depth + 1)
                    if entry:
                        for edge in edges[first:]:
                            edge["after_response"] = True
                        for key in ledger.calls.keys() - calls:
                            ledger.calls[key].after_response = True
                    continue
            target = values.resolve(module, callee) if callee.type in ("identifier", "attribute") else None
            if target and target[0] == "function":
                _visit(values, project, settings, target[1], target[2], via + [module.site(node)], seen, entry,
                       service_id, ledger, nodes, edges, issues, env, depth + 1)
        except Exception as error:                     # noqa: BLE001 - one call site, the others stay
            issues.append({"code": "PYTHON_ANALYSIS_FAILED", "at": "/edges",
                           "detail": f"Call at {module.path}:{module.line(node)} could not be analyzed: "
                                     f"{type(error).__name__}"})


def _http(values, module, node, verb, library, base, scope, params, via, entry, settings, ledger) -> None:
    positional, keywords = arguments(node)
    if verb == "request":
        method = (string_value(module, positional[0]) if positional else None)
        url_node = positional[1] if len(positional) > 1 else keywords.get("url")
        method = method.upper() if method else None
    else:
        method = verb.upper()
        url_node = positional[0] if positional else keywords.get("url")
    url = values.fragments(module, url_node, scope, params) if url_node is not None else [Unknown("no URL")]
    where = Location(module.path, module.line(node), node.start_byte)
    label = f"{entry['method']} {entry['path']}" if entry else "-"
    unknown = next((part for part in url if isinstance(part, Unknown)), None)
    ledger.call(Call(f"{settings.name}:{module.path}:{node.start_byte}:{label}", settings.name, "fastapi", where,
                     method, url, library, base=base,
                     status=Status(UNRESOLVED, unknown.reason) if unknown else Status(),
                     entry_api=entry, via=list(via)))


def _address(values: Values, client: _Client, env: dict) -> tuple[dict | None, str | None]:
    """(database node, reason) of a client's address: a URL / DSN argument, else host= / port= / db= keywords."""
    module, node = client.module, client.address
    positional, keywords = arguments(node)
    url_node = positional[0] if positional else next((keywords[key] for key in ("url", "dsn") if key in keywords), None)
    if url_node is not None and client.kind == "redis" and not client.type_name.endswith("from_url") and \
            "from_url" not in call_name(module, node):
        url_node = None                                   # redis.Redis("host") is a host, not a URL
    if url_node is not None:
        value = resolve(values.fragments(module, url_node), env)
        if value.text is None:
            return None, "; ".join(value.reasons) or "the address is not static"
        parts = dsn_parts(value.text)
        if parts is None or not parts["host"]:
            return None, "the address is not a URL with a host"
        system = "redis" if parts["scheme"] in ("redis", "rediss") else DB_SCHEMES.get(parts["scheme"])
        if system is None:
            return None, f"{parts['scheme']} is not a database the scan knows"
        name = parts["database"]
        return {"kind": "database", "system": system, "name": name, "host": parts["host"], "port": parts["port"],
                "evidence": [client.site]}, None
    if client.kind == "redis":
        host = resolve(values.fragments(module, keywords["host"]), env).text if "host" in keywords else "localhost"
        port_text = resolve(values.fragments(module, keywords["port"]), env).text if "port" in keywords else "6379"
        if host is None:
            return None, "the Redis host is not static"
        return {"kind": "database", "system": "redis", "name": None, "host": host,
                "port": int(port_text) if port_text and port_text.isdecimal() else None,
                "evidence": [client.site]}, None
    return None, "the connection has no address argument"


def _project_engine(values: Values, project: Project) -> _Client | None:
    """The project's one SQL engine or pool (shortcut: the first one found; several engines -> stage 3)."""
    for module in sorted(set(project.modules.values()), key=lambda item: item.path):
        for node in walk(module.root):
            if node.type == "call":
                client = _client(values, module, node)
                if client is not None and client.kind == "db":
                    return client
    return None


def _database_edge(nodes, edges, issues, base, detail, used, reason, settings, site) -> None:
    if used is None:
        edges.append({**base, "to": None, "kind": "database_access", "resolution": "unresolved", "database": detail})
        issues.append({"code": "DATABASE_UNRESOLVED", "at": f"/edges/{len(edges) - 1}",
                       "detail": f"Database address of {settings.name} is not statically known at "
                                 f"{site['file']}:{site['line']}: {reason}"})
        return
    target = "database_" + _slug(f"{settings.directory}_{used['system']}_{used['host'] or ''}_{used['name'] or ''}")
    nodes.setdefault(target, used)
    edges.append({**base, "to": target, "kind": "database_access", "resolution": "resolved",
                  "basis": "configured_address", "evidence": [site, used["evidence"][0]], "database": detail})


def _base(service_id, site, via, entry) -> dict:
    base = {"from": service_id, "evidence": [site], **({"via": via} if via else {})}
    if entry:
        base["entry_api"] = entry
    return base


def _redis(values, module, node, verb, client, via, entry, service_id, nodes, edges, issues, env, settings) -> None:
    site = module.site(node)
    detail = {"technology": "redis", "operation": "read" if verb in REDIS_READ else "write", "tables": [],
              "execution": {"type_name": client.type_name, "method_name": verb}}
    used, reason = _address(values, client, env)
    _database_edge(nodes, edges, issues, _base(service_id, site, via, entry), detail, used, reason, settings, site)
    _unattributed(edges, issues, entry, site)


def _sql(values, project, module, node, verb, client, via, entry, service_id, nodes, edges, issues, env,
         settings) -> None:
    from sade_code_worker.scan.spring_boot.sql_statements import analyze_sql, operation_of_statements, physical_tables
    positional, _ = arguments(node)
    if not positional:
        return
    statement = positional[0]
    technology = None
    if statement.type == "call" and call_name(module, statement) in ("text", "sqlalchemy.text", "sa.text"):
        technology = "sqlalchemy"
        statement = (arguments(statement)[0] or [None])[0]
    sql = string_value(module, statement)
    if sql is None or not re.match(r"\s*(select|insert|update|delete|with|merge|upsert)\b", sql, re.IGNORECASE):
        return                                         # not a SQL statement the scan can read (or not SQL at all)
    engine = client if client is not None and client.kind == "db" else _project_engine(values, project)
    technology = technology or (engine.library if engine is not None else None)
    statements = analyze_sql(sql, "postgres")
    detail = {"technology": technology, "operation": operation_of_statements(statements),
              "tables": physical_tables(statements),
              "execution": {"type_name": engine.type_name if engine is not None else "connection",
                            "method_name": verb},
              "query": {"language": "sql", "statement": sql[:4000]}}
    site = module.site(node)
    used, reason = _address(values, engine, env) if engine is not None else (None, "no engine or pool was found")
    _database_edge(nodes, edges, issues, _base(service_id, site, via, entry), detail, used, reason, settings, site)
    _unattributed(edges, issues, entry, site)


def _unattributed(edges, issues, entry, site) -> None:
    if entry is None:
        issues.append({"code": "ENTRY_API_UNRESOLVED", "at": f"/edges/{len(edges) - 1}",
                       "detail": f"No API path confirmed for call at {site['file']}:{site['line']}"})
