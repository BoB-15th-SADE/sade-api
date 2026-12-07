"""FastAPI (Python, behind SADE_LANG_PYTHON): the Python side of CodeScan, producing the same Analysis as the other
languages, with its routes and calls written as shared-IR facts (stage 2 of the FastAPI / Rust work).

Per scan: projects whose manifest names fastapi -> service names and deployment environment (Compose, Dockerfile, the
project's .env when the code loads it) -> FastAPI() / APIRouter() objects, route decorators and include_router (Mount
and Route facts; the shared path calculator joins them) -> API rows -> from each handler, and the project functions it
calls, HTTP requests (Call facts: the shared IR links them, ir/output.py) and PostgreSQL / Redis accesses
(database_access edges).
Every value passes through ir/sanitize before it is recorded: no user name, password, token, query value or Redis key
is kept. A route or a handler whose analysis raises is reported (PYTHON_ANALYSIS_FAILED) and the others are kept.
Not yet read (stage 3): access dependencies, request and response models, app factories returned from functions,
root_path, add_api_route, mounted sub-applications.
"""

import posixpath
import re
import tomllib
from dataclasses import dataclass, field

import yaml

from sade_code_worker.pyrs_sources import FASTAPI, PYTHON_EXCLUDED, python_manifest, unsupported_dependencies
from sade_code_worker.scan.ir import paths
from sade_code_worker.scan.python import access
from sade_code_worker.scan.python.calls import flows
from sade_code_worker.scan.ir.facts import Ledger, Literal, Location, Mount, Route, Unknown
from sade_code_worker.scan.ir.sanitize import safe_env, safe_text
from sade_code_worker.scan.model import Analysis
from sade_code_worker.scan.node.detect import NodePackage
from sade_code_worker.scan.node.settings import _parse_env, resolve_services
from sade_code_worker.scan.python.source import (PATH_CONVERTER, Module, Values, arguments, call_name, module_names,
                                                 parameters, parse, string_value, walk)

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "options", "head", "trace")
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
    middleware: list = field(default_factory=list)              # middleware that may decide access, "file:line"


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
                    taken_names: set[str] | frozenset = frozenset(), compose_issues: bool = True) -> Analysis:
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
    apis: list[dict] = []
    metas, eligible = [], []
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    handlers: list[tuple] = []
    for project in projects:
        settings = services[project.directory]
        _record_service(ledger, settings, project, files)
        try:
            handlers += _routes(project, settings.name, ledger, inventory_issues)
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
                                         function, index)
        except Exception as error:                     # noqa: BLE001
            inventory_issues.append(_failed(f"{route.location.file}:{route.location.line}", error))
            continue
        apis.append(api)
        metas.append({"parameters_required": required})
        eligible.append(api["path"] is not None)
        inventory_issues.extend(issues)
        handlers_of = api, project, module, function
        try:
            _flows(handlers_of, services, ledger, nodes, edges, flow_issues, Values(project.modules, files))
        except Exception as error:                     # noqa: BLE001
            flow_issues.append(_failed(f"calls of {route.location.file}:{route.location.line}", error))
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
    analysis = Analysis(apis, {}, nodes, edges, inventory_issues, flow_issues, openapi_meta=metas,
                        api_history_eligible=eligible)
    analysis.ir_ledger = ledger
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


def _objects(project: Project, values: Values) -> dict[str, _Obj]:
    """FastAPI() and APIRouter() objects assigned to a name anywhere in a module (an app factory's local too)."""
    found = {}
    for module in set(project.modules.values()):
        for node in walk(module.root):
            if node.type != "assignment":
                continue
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is None or left.type != "identifier" or right is None or right.type != "call":
                continue
            callee = values.external(module, right.child_by_field_name("function")) or ""
            kind = {"fastapi.FastAPI": "app", "fastapi.applications.FastAPI": "app", "fastapi.APIRouter": "router",
                    "fastapi.routing.APIRouter": "router"}.get(callee)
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


def _routes(project: Project, service: str, ledger: Ledger, issues: list[dict]) -> list[tuple]:
    """Mount and Route facts of one project; returns (route id, project, module, handler function)."""
    values = Values(project.modules)
    objects = project.objects = _objects(project, values)
    ledger.frameworks.add("fastapi")
    for obj in objects.values():
        if obj.kind == "app":
            ledger.mount(Mount("root:" + obj.key, service, None, obj.key, [], Location(obj.module.path,
                                                                                    obj.module.line(obj.node)),
                               kind="root", syntax="fastapi"))
            if obj.root_path:
                ledger.mount(Mount("root-path:code:" + obj.key, service, None, obj.key, obj.root_path,
                                   Location(obj.module.path, obj.module.line(obj.node)), kind="root-path",
                                   syntax="fastapi", source="code"))
    handlers = []
    for module in sorted(set(project.modules.values()), key=lambda item: item.path):
        for node in walk(module.root):
            if node.type == "call" and (node.child_by_field_name("function") or node).type == "attribute":
                function = node.child_by_field_name("function")
                verb = module.text(function.child_by_field_name("attribute"))
                if verb == "include_router":
                    _include(project, values, objects, module, node, service, ledger)
                elif verb == "add_middleware":
                    positional, _ = arguments(node)
                    name = values.external(module, positional[0]) if positional else None
                    if (name or "").rsplit(".", 1)[-1] not in PLAIN_MIDDLEWARE:
                        project.middleware.append(f"{module.path}:{module.line(node)}")
                elif verb in ("websocket", "websocket_route", "add_api_websocket_route", "add_websocket_route"):
                    owner = _object_of(project, values, objects, module, function.child_by_field_name("object"))
                    if owner is not None:
                        issues.append({"code": "FRAMEWORK_UNSUPPORTED", "at": "/apis",
                                       "detail": f"{module.path}:{module.line(node)}: WebSocket endpoint; WebSocket "
                                                 "endpoints are not listed as HTTP APIs"})
            if node.type != "decorated_definition":
                continue
            definition = node.child_by_field_name("definition")
            if definition is None or definition.type != "function_definition":
                continue
            for decorator in node.named_children:
                if decorator.type != "decorator" or not decorator.named_children:
                    continue
                call = decorator.named_children[0]
                function = call.child_by_field_name("function") if call.type == "call" else None
                if function is None or function.type != "attribute":
                    continue
                verb = module.text(function.child_by_field_name("attribute"))
                if verb == "middleware":                       # @app.middleware("http"): reads every request
                    project.middleware.append(f"{module.path}:{module.line(decorator)}")
                if verb not in HTTP_METHODS and verb != "api_route":
                    continue
                owner = _object_of(project, values, objects, module, function.child_by_field_name("object"))
                if owner is None:
                    continue
                positional, keywords = arguments(call)
                raw = positional[0] if positional else keywords.get("path")
                text = string_value(module, raw)
                methods = [verb.upper()]
                if verb == "api_route":
                    listed = keywords.get("methods")
                    methods = sorted({(string_value(module, item) or "").upper() for item in listed.named_children}
                                     - {""}) if listed is not None and listed.type in ("list", "set", "tuple") \
                        else ["GET"]
                path = [*owner.prefix, Literal(PATH_CONVERTER.sub(r"{\1}", text))] if text is not None else \
                    [Unknown(f"route path {module.text(raw)[:80]} is not static")]
                for method in methods:
                    route = Route(f"{module.path}:{module.line(call)}:{method}:{text}@{owner.key}", "fastapi",
                                  owner.key, method, path, Location(module.path, module.line(decorator),
                                                                    decorator.start_byte), syntax="fastapi")
                    ledger.route(route)
                    handlers.append((route.id, project, module, definition))
                    if keywords.get("dependencies") is not None:
                        project.route_dependencies[route.id] = (module, keywords["dependencies"])
    return handlers


def _include(project, values, objects, module, node, service, ledger) -> None:
    function = node.child_by_field_name("function")
    parent = _object_of(project, values, objects, module, function.child_by_field_name("object"))
    positional, keywords = arguments(node)
    child = _object_of(project, values, objects, module, positional[0] if positional else keywords.get("router"))
    if parent is None or child is None:
        return
    if keywords.get("dependencies") is not None:
        # shortcut: applies to every chain through the child router, as one include_router per router is the norm
        project.include_dependencies.setdefault(child.key, []).append((module, keywords["dependencies"]))
    prefix = keywords.get("prefix")
    text = string_value(module, prefix) if prefix is not None else ""
    path = [Literal(text)] if text is not None else values.fragments(module, prefix)
    ledger.mount(Mount(f"{parent.key}>{child.key}@{module.path}:{node.start_byte}", service, parent.key, child.key,
                       path, Location(module.path, module.line(node), node.start_byte), syntax="fastapi"))


SIMPLE = {"str": "string", "int": "integer", "float": "number", "bool": "boolean", "UUID": "string",
          "uuid.UUID": "string", "datetime": "string", "date": "string", "Decimal": "number"}
INJECTED = {"Request", "Response", "BackgroundTasks", "WebSocket", "HTTPConnection", "Session", "AsyncSession"}


def _row(project, service, route, computed, module, function, index) -> tuple[dict, list[bool], list[dict]]:
    issues = []
    path = computed.raw
    method = route.method
    variables = set(re.findall(r"\{(\w+)\}", path or ""))
    parameters_, required, body = [], [], {"state": "absent"}
    for name, annotation, default in parameters(module, function):
        typ = module.text(annotation).removeprefix("Optional[").removesuffix("]") if annotation is not None else ""
        default_text = module.text(default) if default is not None else ""
        if typ in INJECTED or re.match(r"(Depends|Security)\(", default_text) or "Depends(" in typ:
            continue
        if name in variables:
            parameters_.append({"in": "path", "name": name, "schema": {"type": SIMPLE[typ]} if typ in SIMPLE
                                else {"type": "string", "state": "unresolved"}})
            required.append(True)
        elif typ in SIMPLE or typ == "" and not default_text.startswith("Body("):
            parameters_.append({"in": "query", "name": name, "schema": {"type": SIMPLE[typ]} if typ in SIMPLE
                                else {"type": "string", "state": "unresolved"}})
            required.append(default is None)
        else:
            body = {"state": "unresolved"}
    if body["state"] == "unresolved":
        issues.append({"code": "REQUEST_BODY_UNRESOLVED", "at": f"/apis/{index}/fields/request/body",
                       "detail": f"Request body model of {module.path}:{module.line(function)} is not read yet"})
    issues.append({"code": "RESPONSES_UNRESOLVED", "at": f"/apis/{index}/fields/responses",
                   "detail": f"No response the handler sends could be read at {module.path}:{module.line(function)}"})
    access, declarations, auth_evidence, access_issues = _access(project, route, computed, module, function, index)
    issues += access_issues
    if path is None:
        issues.append({"code": "API_MAPPING_UNRESOLVED", "at": f"/apis/{index}",
                       "detail": f"Mapping unresolved at {route.location.file}:{route.location.line}: "
                                 + "; ".join(computed.reasons or ["the path is not static"])})
    api = {"service": {"name": service}, "method": method, "path": path,
           "fields": {"request": {"parameters": parameters_, "body": body}, "responses": None},
           "code": {"file": module.path, "line": module.line(function),
                    "handler": module.text(function.child_by_field_name("name")), "access": access,
                    "access_declarations": {"schema_version": "code-access-declarations-v1", "items": declarations},
                    **({"auth_evidence": auth_evidence} if auth_evidence else {}),
                    "language": "python", "framework": "fastapi"}}
    return api, required, issues


PLAIN_MIDDLEWARE = {"CORSMiddleware", "GZipMiddleware", "TrustedHostMiddleware", "HTTPSRedirectMiddleware"}


def _access(project, route, computed, module, function, index):
    """The security schemes the route's dependencies reach (python/access.py)."""
    values = Values(project.modules)
    found = access.Found()
    sites = [(owner, call, "handler_method") for owner, call, _ in access.handler_dependencies(values, module, function)]
    if route.id in project.route_dependencies:
        owner, node = project.route_dependencies[route.id]
        sites += [(owner, call, "route_method") for call in access.dependency_calls(values, owner, node)]
    for key in computed.routers:
        obj = project.objects.get(key)
        lists = ([(obj.module, obj.dependencies)] if obj is not None and obj.dependencies is not None else []) \
            + project.include_dependencies.get(key, [])
        sites += [(owner, call, "route_class") for owner, node in lists
                  for call in access.dependency_calls(values, owner, node)]
    for owner, call, scope in sites:
        access.follow(values, owner, call, scope, found)
    return access.judgement(found, project.middleware, f"{module.path}:{module.line(function)}", index)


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


# ---------- calls and database accesses (calls.py, database.py) ----------

def _flows(handler, services, ledger, nodes, edges, issues, values: Values) -> None:
    api, project, module, function = handler
    settings = services[project.directory]
    flows(handler, settings, service_node_id(project.directory, settings.name), ledger, nodes, edges, issues, values)
