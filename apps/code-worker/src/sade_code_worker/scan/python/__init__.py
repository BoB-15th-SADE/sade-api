"""FastAPI (Python, behind SADE_LANG_PYTHON): the Python side of CodeScan, producing the same Analysis as the other
languages, with its routes and calls written as shared-IR facts (stage 2 of the FastAPI / Rust work).

Per scan: projects identified by manifest or source -> service names and deployment environment (Compose, Dockerfile, the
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

import json
import posixpath
import re
import tomllib
from collections import Counter
from dataclasses import dataclass, field, replace

import yaml

from sade_code_worker.pyrs_sources import (FASTAPI, development_manifest, fastapi_imports, fastapi_servers,
                                           fastapi_sources, python_folder, python_manifest, python_source,
                                           unsupported_dependencies)
from sade_code_worker.scan.ir import paths
from sade_code_worker.scan.python import access, fields
from sade_code_worker.scan.python.registrations import Ref, Registrations
from sade_code_worker.scan.python.access import project_function
from sade_code_worker.scan.python.calls import flows, unreached
from sade_code_worker.scan.ir.facts import Ledger, Literal, Location, Mount, Route, Unknown
from sade_code_worker.scan.ir.sanitize import clean_analysis, safe_env, safe_text
from sade_code_worker.scan.model import Analysis
from sade_code_worker.scan.node.detect import NodePackage
from sade_code_worker.scan.node.settings import _parse_env, resolve_services
from sade_code_worker.scan.python.source import (PATH_CONVERTER, Module, Values, arguments, local_scope,
                                                 module_names, parameters, parse, string_value, walk)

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
    roots: list[str] = field(default_factory=list)              # folders inside it with their own manifest
    image: dict[str, str] = field(default_factory=dict)         # repository .py path -> its path in the image (WORKDIR)
    compose_key: str | None = None                              # the Compose service that builds the image
    modules: dict[str, Module] = field(default_factory=dict)
    expansion: Registrations | None = None
    instances: dict = field(default_factory=dict)
    objects: dict = field(default_factory=dict)                 # key -> _Obj (FastAPI() / APIRouter())
    route_dependencies: dict = field(default_factory=dict)      # route id -> (module, decorator dependencies=)
    include_dependencies: dict = field(default_factory=dict)    # (parent, child key) -> [(module, dependencies= | None)]
    middleware: list = field(default_factory=list)              # ("function" | "class", module, node, site)
    static_mounts: dict = field(default_factory=dict)  # app key -> directly registered static mount paths
    non_api_routes: list = field(default_factory=list)
    route_calls: dict = field(default_factory=dict)             # route id -> (module, decorator / registering call)
    route_decorators: dict = field(default_factory=dict)        # route id -> [(module, other decorator of the handler)]
    starlette: set = field(default_factory=set)                 # route ids of Starlette Route / add_route registrations
    version_dependent: dict = field(default_factory=dict)       # route id / router key -> "file:line" (F-API-07 / 08)
    broken: set = field(default_factory=set)                    # router keys whose prefix FastAPI refuses
    dependency_changes: list | None = None                      # _dependency_changes, read once


def _auxiliary_source(path, root):
    # Explicit scan roots and projects with a manifest keep their existing source selection.
    relative = posixpath.relpath(path, root or ".")
    return bool({"examples", "scripts", "docs_src"}.intersection(relative.split("/")[:-1]))


def _source_apps(sources, scan_root, config):
    """Infer import roots from ASGI module names or packages, not entry file naming."""
    entry_roots = {}
    for path, text in config.items():
        if path.endswith(".py") or not SERVER.search(text):
            continue
        for target in re.findall(r"\b(\w+(?:\.\w+)+):\w+\b", text):
            suffix = target.replace(".", "/") + ".py"
            for base in dict.fromkeys((posixpath.dirname(path), scan_root or "")):
                candidate = posixpath.join(base, suffix)
                if candidate in sources:
                    entry_roots[candidate] = base or "."
    groups = {}
    for path, text in sources.items():
        if _auxiliary_source(path, scan_root) and path not in entry_roots:
            continue
        directory = posixpath.dirname(path)
        while directory and directory != scan_root and (
                directory + "/__init__.py" in sources or posixpath.basename(directory) == "src"):
            directory = posixpath.dirname(directory)
        groups.setdefault(entry_roots.get(path, directory or "."), {})[path] = text
    for directory, files in groups.items():
        if not fastapi_imports(files, scan_root):
            continue
        modules = {}
        for path, text in files.items():
            names = module_names(path, directory) or [posixpath.basename(path)[:-3]]
            module = parse(path, text, names[0])
            for name in names:
                modules.setdefault(name, module)
        values = Values(modules)
        for module in sorted(set(modules.values()), key=lambda m: m.path):
            if any(n.type == "call" and n.child_by_field_name("function") is not None
                   and values.external(module, n.child_by_field_name("function")) in
                   ("fastapi.FastAPI", "fastapi.applications.FastAPI") for n in walk(module.root)):
                yield directory, module.path
                break


def fastapi_projects(files: dict[str, str], scan_root: str | None) -> list[Project]:
    """Source-derived projects plus folders whose run-time manifest (pyproject.toml, requirements*.txt, requirements/*.txt, Pipfile, setup.cfg,
    setup.py; not requirements-dev.txt) names fastapi, or whose Dockerfile installs it; a folder inside another one's is
    part of it, and its files are also imported by names from that folder (backend/requirements.txt: open_webui.main)."""
    found: dict[str, Project] = {}
    for path in fastapi_sources(files, scan_root):
        text = files[path]
        directory = python_folder(path) if python_manifest(path) else posixpath.dirname(path) or "."
        project = found.setdefault(directory, Project(directory, path))
        if path.endswith("pyproject.toml"):
            project.manifest = path
            try:
                data = tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                data = {}
            name = (data.get("project") or {}).get("name") or ((data.get("tool") or {}).get("poetry") or {}).get("name")
            project.name = name if isinstance(name, str) and name.strip() else None
    # Do not infer services from APIRouter imports. Resolve the actual app constructor,
    # including imports through a package re-export, before creating a project.
    uncovered = {p: text for p, text in files.items() if python_source(p, scan_root)
                 and not any(root == "." or p.startswith(root + "/") for root in found)}
    if fastapi_imports(uncovered, scan_root):
        for directory, origin in _source_apps(uncovered, scan_root, files):
            found.setdefault(directory, Project(directory, origin))
    ordered = sorted(found.values(), key=lambda project: -1 if project.directory == "." else
                     project.directory.count("/"))           # "." before "backend": both have no "/"
    kept: list[Project] = []
    for project in ordered:
        outer = next((outer for outer in kept
                      if outer.directory == "." or project.directory.startswith(outer.directory + "/")), None)
        if outer is None:
            kept.append(project)
        else:
            outer.roots.append(project.directory)
    return kept


DOCKER_VARIABLE = re.compile(r"\$\{(\w+)(?::?-([^}]*))?\}|\$(\w+)")


def image_projects(files: dict[str, str], compose, scan_root: str | None) -> list[Project]:
    """FastAPI services built from one shared Dockerfile by Compose build args (`args: {APP: fleet-api}` with
    `COPY services/${APP}/app ./app`): the files COPY puts in the image, named by their path from the WORKDIR the
    server starts in. Only a Dockerfile with ARG values given by Compose, whose COPY brings a manifest naming fastapi."""
    manifests = set(fastapi_sources(files, scan_root))
    found = []
    for service in sorted(compose.services.values(), key=lambda item: item.key):
        context = posixpath.normpath(service.build_context or ".")
        dockerfile = posixpath.normpath(service.dockerfile_path or posixpath.join(context, "Dockerfile"))
        if not service.build_args or dockerfile not in files:
            continue
        values, workdir, copies = {}, "/", []
        for line in re.sub(r"\\\r?\n", " ", files[dockerfile]).splitlines():
            words = line.split()
            if not words:
                continue
            instruction = words[0].upper()
            if instruction == "ARG" and len(words) > 1:
                name, _, default = words[1].partition("=")
                values[name] = service.build_args.get(name, default.strip("\"'"))
            elif instruction == "WORKDIR" and len(words) > 1:
                workdir = posixpath.normpath(posixpath.join(workdir, _substitute(words[1], values) or "."))
            elif instruction in ("COPY", "ADD") and not any(word.startswith("--from") for word in words[1:]):
                parts = [word for word in words[1:] if not word.startswith("--")]
                parts = [_substitute(word.strip("[],\"'"), values) for word in parts]
                if len(parts) >= 2 and None not in parts:
                    copies.append((parts[:-1], parts[-1], workdir))
        image: dict[str, str] = {}
        manifest = None
        for sources, target, at in copies:
            target = target if target.startswith("/") else posixpath.join(at, target)
            for source in sources:
                source = posixpath.normpath(posixpath.join(context, source))
                inside = [path for path in files if path == source or path.startswith(source + "/")]
                for path in inside:
                    if path == source:
                        placed = posixpath.join(target, posixpath.basename(path)) if target.endswith("/") or \
                            len(sources) > 1 else target
                    else:
                        placed = posixpath.join(target, path[len(source) + 1:])
                    if path in manifests:
                        manifest = manifest or path
                    if path.endswith(".py") and (placed + "/").startswith(workdir.rstrip("/") + "/"):
                        image[path] = posixpath.relpath(posixpath.normpath(placed), workdir)
        if manifest is None or not image:
            continue
        folders = Counter(posixpath.dirname(path) for path in image)
        directory = posixpath.dirname(max(folders, key=lambda folder: (folders[folder], folder))) or "."
        found.append(Project(directory, manifest, image=image, compose_key=service.key))
    return found


def _substitute(text: str, values: dict) -> str | None:
    """$NAME / ${NAME} / ${NAME:-default} from the Dockerfile ARG values; None when one is not known."""
    missing = []

    def one(match):
        name = match.group(1) or match.group(3)
        value = values.get(name) or match.group(2)
        if value is None:
            missing.append(name)
        return value or ""
    result = DOCKER_VARIABLE.sub(one, text)
    return None if missing else result


def _servers_without_project(files: dict[str, str], scan_root: str | None, projects: list[Project]) -> list[dict]:
    """A Dockerfile starting a FastAPI server in a folder no FastAPI project covers: why its APIs are missing."""
    def covered(folder: str) -> bool:
        return any(folder == "." or project.directory == "." or folder == project.directory
                   or folder.startswith(project.directory + "/") or project.directory.startswith(folder + "/")
                   for project in projects)
    issues = []
    for server in fastapi_servers(files, scan_root):
        if covered(server["folder"]):
            continue
        base = "" if server["folder"] == "." else server["folder"] + "/"
        dev = [path for path, text in sorted(files.items()) if path.startswith(base) and development_manifest(path)
               and python_manifest(path) and FASTAPI.search(text)]
        issues.append({"code": "FASTAPI_MANIFEST_MISSING", "at": "/apis", "detail": (
            f"{server['file']}:{server['line']} starts a FastAPI server, but no run-time manifest of "
            f"{server['folder']} names fastapi (pyproject.toml, requirements*.txt, requirements/*.txt, Pipfile, "
            f"setup.cfg, setup.py) and its Dockerfile does not install it"
            + (f"; {', '.join(dev)} names it only for development" if dev else "")
            + "; its APIs are not listed")})
    return issues


# a folder no import can name, read only when it is not an example, a test or a tool (examples/basic-app, load-test)
# whole words of a folder name (load-test, examples), not parts of one (upload-service, subscription-api)
NOT_SERVICE_FOLDER = re.compile(r"(?:^|[/_.-])(?:examples?|samples?|demos?|tests?|testing|bench(?:marks?)?|load|"
                                r"loadtests?|locust|scripts?|docs?|tools?)(?=$|[/_.-])")


def _modules(project: Project, files: dict[str, str], issues: list[dict]) -> None:
    for path, placed in sorted(project.image.items()):            # a shared Dockerfile's image: names from WORKDIR
        names = module_names(placed, ".")
        if names:
            module = parse(path, files[path], names[0])
            if module.root.has_error:
                issues.append({"code": "PYTHON_PARSE", "at": "/apis",
                               "detail": f"{path} has syntax the parser could not read in part; routes in it may be "
                                         "missing"})
            for name in names:
                project.modules.setdefault(name, module)
    for path, text in sorted(files.items()) if not project.image else ():
        if not python_source(path, project.directory if project.directory != "." else None):
            continue
        # a file under a folder no import can name (user-service/main.py) is still read: run as a script or with
        # --app-dir, its routes are served
        relative = path if project.directory == "." else path[len(project.directory) + 1:]
        names = module_names(path, project.directory)
        names += [name for root in project.roots if path.startswith(root + "/")
                  for name in module_names(path, root) if name not in names]
        if not names and not NOT_SERVICE_FOLDER.search(relative.rsplit("/", 1)[0].lower()):
            names = [relative.removesuffix(".py").replace("/", ".")]
        if not names:
            continue
        module = parse(path, text, names[0])
        if module.root.has_error:
            issues.append({"code": "PYTHON_PARSE", "at": "/apis",
                           "detail": f"{path} has syntax the parser could not read in part; routes in it may be missing"})
        for name in names:
            project.modules.setdefault(name, module)


def _server_commands(project: Project, settings, files: dict[str, str]) -> list[tuple[str, dict]]:
    """(command text, source) of the Compose entrypoint / command, or without one the Dockerfile CMD / ENTRYPOINT,
    that start the server."""
    texts = []
    service = settings.compose
    if service is not None:
        try:
            document = yaml.safe_load(files.get(service.file, "")) or {}
            entry = (document.get("services") or {}).get(service.key) or {}
        except yaml.YAMLError:
            entry = {}
        for key in ("entrypoint", "command"):
            command = entry.get(key) if isinstance(entry, dict) else None
            if command:
                texts.append((" ".join(map(str, command)) if isinstance(command, list) else str(command),
                              {"file": service.file, "line": service.line}))
        # a Compose command / entrypoint replaces what the image starts: the Dockerfile CMD / ENTRYPOINT is not run
        dockerfile = None if texts else service.dockerfile_path or (
            posixpath.join(service.build_context, "Dockerfile") if service.build_context else None)
    else:
        dockerfile = posixpath.join(project.directory, "Dockerfile") if project.directory != "." else "Dockerfile"
    dockerfile = posixpath.normpath(dockerfile) if dockerfile else None
    if dockerfile in files:
        for number, line in enumerate(files[dockerfile].splitlines(), 1):
            if re.match(r"\s*(CMD|ENTRYPOINT)\b", line):
                texts.append((line.replace('", "', " ").replace('","', " "), {"file": dockerfile, "line": number}))
    return texts


def _server_port(project: Project, settings, files: dict[str, str]) -> tuple[int | None, bool, dict | None]:
    """(port, evidence?, source) the server listens on: --port / --bind of the Compose command or the Dockerfile CMD;
    a server command without one listens on the server's default (8000, False, None) whatever the code says; only
    with no server command, uvicorn.run(port=) in code (imported from uvicorn, also by an import inside the
    `if __name__ == "__main__":` block; a project name `run` / `uvicorn` is not it)."""
    commands = _server_commands(project, settings, files)
    for text, source in commands:
        match = SERVER_PORT.search(text)
        if match:
            return int(match.group(1) or match.group(2)), True, source
    if any(SERVER.search(text) for text, _ in commands):
        return DEFAULT_PORT, False, None
    values = Values(project.modules)
    for module in sorted(set(project.modules.values()), key=lambda item: item.path):
        for node in walk(module.root):
            callee = node.child_by_field_name("function") if node.type == "call" else None
            if callee is not None and (values.external(module, callee) == "uvicorn.run" or module.text(callee) ==
                                       "uvicorn.run" and values.resolve_name(module, "uvicorn") is None):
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
    route_class: object = None             # APIRouter(route_class=) node, or the value of `x.route_class = C`
    route_class_module: object = None      # the module of an assigned route_class (None: the object's own)
    dependencies_module: object = None     # the module of dependencies= given in a subclass __init__ (None: own)


def analyze_fastapi(files: dict[str, str], compose, *, scan_root: str | None = None,
                    taken_names: set[str] | frozenset = frozenset(), compose_issues: bool = True,
                    sensitive_rules: dict | None = None) -> Analysis:
    from sade_code_worker.scan.python.privacy import PythonPrivacy
    files = dict(sorted(files.items()))                # the same repository gives the same output, whatever reader
    privacy = PythonPrivacy(sensitive_rules)
    projects = manifest_projects = fastapi_projects(files, scan_root)
    images = image_projects(files, compose, scan_root)
    if images:                         # a manifest folder whose files only a shared Dockerfile's images use
        used = {project.manifest for project in images}
        imaged = {item for image in images for item in image.image}
        # an app found from source alone whose file an image already copies is that image's service, named by Compose
        projects = [project for project in projects if not (project.manifest in used and not any(
            path.endswith(".py") and (project.directory == "." or path.startswith(project.directory + "/")) and
            path not in imaged for path in files)) and not (
            project.manifest in imaged and not python_manifest(project.manifest))] + images
    inventory_issues: list[dict] = [
        {"code": "FRAMEWORK_UNSUPPORTED", "at": "/apis",
         "detail": f"{found['name']} is a dependency of {found['manifest']} ({found['manifest']}:{found['line']}); "
                   f"its APIs are not listed"} for found in unsupported_dependencies(files, scan_root, "python")]
    for project in projects:
        if project.manifest.endswith(".py") and not python_manifest(project.manifest):
            inventory_issues.append({"code": "FASTAPI_MANIFEST_MISSING", "at": "/apis",
                                     "detail": f"{project.manifest}: FastAPI detected from source; no runtime "
                                               "manifest confirms the project boundary or FastAPI version"})
    inventory_issues += _servers_without_project(files, scan_root, manifest_projects)
    flow_issues: list[dict] = list(compose.issues) if compose_issues else []
    for project in projects:
        _modules(project, files, inventory_issues)
    packages = [NodePackage(project.directory, project.manifest, {"name": project.name} if project.name else {},
                            compose_key=project.compose_key) for project in projects]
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
    emitted: dict[str, tuple[set, set]] = {}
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
        dependencies = _route_dependencies(project, route, computed, Values(project.modules))
        unknown_includes = [] if route.id in project.starlette else _includes(project, list(computed.routers))[1]
        middleware = applied_middleware(project, computed)

        def privacy_taint(row):                        # personal request values (python/privacy.py), after the flows
            try:
                taint = privacy.run(row, project, services[project.directory], module, function,
                                    Values(project.modules), [(owner, call) for owner, call, _ in dependencies],
                                    fields.route_call(project, route, function), middleware)
            except Exception:                          # noqa: BLE001 - a reader bug: this API is partial
                taint = {"status": "partial", "findings": [], "unresolved": ["handler_body_unresolved"]}
            if unknown_includes:
                taint["status"] = "partial"
                taint["unresolved"] = sorted({*taint.get("unresolved", []), "call_target_unresolved"})
            return taint

        # F-API-20: one route reached through two apps of a service is one API when its row, notes, dependencies (so
        # its flows) and unknown includes are the same and, where the apps' middleware differs, so is the privacy
        # result; any difference keeps both rows and API_DUPLICATE tells it
        same = json.dumps([api, [{**issue, "at": issue["at"].replace(f"/apis/{index}", "/apis/-")} for issue in issues],
                           [(owner.path, owner.text(call), scope) for owner, call, scope in dependencies],
                           unknown_includes], sort_keys=True, default=str)
        placed = json.dumps([[(kind, site) for kind, _, _, site in group] for group in middleware], default=str)
        if same in emitted:
            seen_middleware, seen_rows = emitted[same]
            if placed in seen_middleware:
                continue
            trial, recorded = json.loads(json.dumps(api)), len(privacy.flows)
            trial["code"]["privacy_taint"] = privacy_taint(trial)
            del privacy.flows[recorded:]               # a trial leaves no privacy flow behind
            if json.dumps(trial, sort_keys=True) in seen_rows:
                continue
        apis.append(api)
        metas.append({"parameters_required": required if route.id not in project.starlette else []})
        eligible.append(api["path"] is not None)
        inventory_issues.extend(issues)
        handlers_of = api, project, module, function
        try:
            _flows(handlers_of, services, ledger, nodes, edges, flow_issues, Values(project.modules, files),
                   [(owner, call) for owner, call, scope in dependencies if scope == "route_class"])
        except Exception as error:                     # noqa: BLE001
            flow_issues.append(_failed(f"calls of {route.location.file}:{route.location.line}", error))
        api["code"]["privacy_taint"] = privacy_taint(api)
        for reason in unknown_includes:
            flow_issues.append({"code": "CALL_TARGET_UNRESOLVED", "at": "/edges",
                                "detail": f"{api['method']} {api['path']}: {reason}; calls in them are not listed"})
        seen_middleware, seen_rows = emitted.setdefault(same, (set(), set()))
        seen_middleware.add(placed)
        seen_rows.add(json.dumps(api, sort_keys=True))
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
            # a FastAPI project of which no route was read: no service and no calls, said so (review of #165)
            inventory_issues.append({"code": "FASTAPI_NO_ROUTES", "at": "/apis",
                                     "detail": f"{project.manifest} names fastapi, but no route of {project.directory} "
                                               "was read; its APIs and calls are not listed"})
            continue
        evidence = [settings.name_source] if settings.name_source and settings.name_source.get("file") else \
            [{"file": rows[0]["code"]["file"], "line": rows[0]["code"]["line"]}]
        node = nodes.setdefault(service_node_id(project.directory, settings.name),
                                {"kind": "service", "name": settings.name, "evidence": evidence})
        if project.non_api_routes:
            node["non_api_routes"] = project.non_api_routes
        if settings.other_names:
            node.setdefault("aliases", settings.other_names)
        try:                                           # C-02: calls no route reaches, without an API
            unreached(project, settings, service_node_id(project.directory, settings.name), ledger, nodes, edges,
                      flow_issues, Values(project.modules, files), _failed)
        except Exception as error:                     # noqa: BLE001
            flow_issues.append(_failed(f"calls outside the routes of {project.directory}", error))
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
    clean_analysis(analysis, files)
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
               "fastapi.routing.APIRouter": "router", "starlette.applications.Starlette": "app",
               # Cadwyn (API versioning for FastAPI): subclasses that serve their routes at the same paths, the version
               # in a header
               "cadwyn.Cadwyn": "app", "cadwyn.VersionedAPIRouter": "router"}
# Cadwyn's app.generate_and_include_versioned_routers(*routers): include_router of each, at its own path
VERSIONED_INCLUDE = "generate_and_include_versioned_routers"
STARLETTE_ROUTE = {"starlette.routing.Route", "fastapi.routing.APIRoute"}
STARLETTE_MOUNT = {"starlette.routing.Mount"}
PINNED = re.compile(r"""(?im)^[\s"']*fastapi(?:\[[^\]]*\])?\s*==\s*(\d+\.\d+\.\d+)\b""")
POETRY_PINNED = re.compile(r"""(?im)^\s*fastapi\s*=\s*["']=?=?(\d+\.\d+\.\d+)["']""")
LATE_INCLUDE = (0, 137, 0)     # from 0.137.0 include_router keeps the router: later routes and includes are served


def _objects(project: Project, values: Values) -> dict[str, _Obj]:
    """FastAPI() / Starlette() / APIRouter() objects assigned to a name anywhere in a module (an app factory's local
    too)."""
    found = {}
    for module in sorted(set(project.modules.values()), key=lambda item: item.path):   # not memory order
        for node in walk(module.root):
            if node.type != "assignment":
                continue
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is None or left.type != "identifier" or right is None or right.type != "call":
                continue
            kind, overridden = _app_class(values, module, right.child_by_field_name("function"))
            if kind is None:
                continue
            if (kind == "app" and project.manifest.endswith(".py") and not python_manifest(project.manifest)
                    and module.path != project.manifest and _auxiliary_source(module.path, project.directory)):
                continue
            key = f"{module.path}:{module.text(left)}"
            fn = _enclosing_def(node)
            if fn:
                key = f"{key}:{fn.start_byte}"
            _, keywords = arguments(right)
            prefix = [Literal("")]
            if "prefix" in keywords:
                text = string_value(module, keywords["prefix"])
                prefix = [Literal(text)] if text is not None else \
                    values.fragments(module, keywords["prefix"], _scope(module, node))
            root_path = None
            if kind == "app" and "root_path" in keywords:
                text = string_value(module, keywords["root_path"])
                root_path = [Literal(text)] if text is not None else \
                    values.fragments(module, keywords["root_path"], _scope(module, node))
            dependencies, dependencies_module = keywords.get("dependencies"), None
            if overridden:                 # a project subclass with its own __init__: what it hands to super().__init__
                passed = _init_passes(values, module, right, overridden, _scope(module, node))
                if passed is None:
                    prefix = [Unknown(f"{overridden} overrides __init__; the prefix it gives is not read")]
                else:
                    prefix, given = passed
                    if given is not None:
                        dependencies_module, dependencies = given
            found.setdefault(key, _Obj(key, kind, module, right, prefix, root_path, dependencies,
                                       keywords.get("route_class"), dependencies_module=dependencies_module))
    return found


def _init_passes(values: Values, module: Module, call, overridden: str, scope) -> tuple[list, tuple | None] | None:
    """(prefix, (module, dependencies= node) | None) a router subclass's own __init__ hands to super().__init__
    (`def __init__(self, prefix="", **kw): super().__init__(prefix=prefix, dependencies=[...], **kw)`); None when
    the class that overrides __init__ is not the one called, or what it hands on is not read."""
    found = _class_of(values, module, call.child_by_field_name("function"))
    if not (found and found[1].text(found[2].child_by_field_name("name")) == overridden):
        return None
    owner, init = found[1], access._method(found[1], found[2], "__init__")
    if init is None:
        return None
    supers = [item for item in walk(init) if item.type == "call" and re.fullmatch(
        r"super\(\s*(?:\w+\s*,\s*self\s*)?\)\.__init__", owner.text(item.child_by_field_name("function")))]
    if len(supers) != 1:
        return None
    names, defaults, splat = [], {}, False
    for item in (init.child_by_field_name("parameters") or init).named_children:
        name = item.child_by_field_name("name") if item.type in ("default_parameter", "typed_default_parameter") \
            else item.named_children[0] if item.type == "typed_parameter" else item
        if item.type == "dictionary_splat_pattern" or name is not None and name.type == "dictionary_splat_pattern":
            splat = True                                   # **kwargs, or **kwargs: Any
        elif name is not None and name.type == "identifier":
            names.append(owner.text(name))
            if item.child_by_field_name("value") is not None:
                defaults[owner.text(name)] = item.child_by_field_name("value")
    positional, keywords = arguments(call)
    given = {**dict(zip(names[1:], positional)), **keywords}           # names[0] is self
    passed_positional, passed = arguments(supers[0])
    if passed_positional:
        return None
    forwards = any(child.type == "dictionary_splat"
                   for child in supers[0].child_by_field_name("arguments").named_children)

    def value(key: str):
        """(module, node) the keyword `key` of super().__init__ comes from; None: not given."""
        node = passed.get(key)
        if node is None:
            return (module, given[key]) if forwards and splat and key in given and key not in names else None
        if node.type == "identifier" and owner.text(node) in names:
            name = owner.text(node)
            return (module, given[name]) if name in given else (owner, defaults[name]) if name in defaults else None
        return owner, node
    source = value("prefix")
    if source is None:
        prefix = [Literal("")]
    else:
        text = string_value(source[0], source[1])
        prefix = [Literal(text)] if text is not None else \
            values.fragments(source[0], source[1], scope if source[0] is module else None)
    dependencies = value("dependencies")
    if dependencies is not None and dependencies[1].type == "none":
        dependencies = None
    return prefix, dependencies


def _class_of(values: Values, module: Module, callee):
    """("class", module, class_definition) a callee names: a project class, or the class a project factory defines
    in its body and returns (`APIRouter = make_router_class(Route)`); None otherwise."""
    found = values.resolve(module, callee) if callee is not None and callee.type in ("identifier", "attribute") \
        else None
    if found and found[0] == "assign" and found[2].type == "call" and \
            found[2].child_by_field_name("function").type in ("identifier", "attribute"):
        factory = values.resolve(found[1], found[2].child_by_field_name("function"))
        body = factory[2].child_by_field_name("body") if factory and factory[0] == "function" else None
        if body is not None:
            owner = factory[1]
            classes = {owner.text(item.child_by_field_name("name")): item for item in body.named_children
                       if item.type == "class_definition"}
            returns = [item for item in walk(body) if item.type == "return_statement" and
                       _enclosing_def(item) == factory[2]]
            if len(returns) == 1 and returns[0].named_children and \
                    owner.text(returns[0].named_children[0]) in classes:
                return "class", owner, classes[owner.text(returns[0].named_children[0])]
    return found if found and found[0] == "class" else None


def _app_class(values: Values, module: Module, callee, depth: int = 0) -> tuple[str | None, str | None]:
    """(app | router, a project class on the way that defines __init__) for FastAPI() / APIRouter() / Starlette()
    or a project subclass of one (any depth); (None, None) otherwise."""
    kind = APP_CLASSES.get(values.external(module, callee) or "") if callee is not None else None
    if kind is not None or callee is None or callee.type not in ("identifier", "attribute") or depth > 6:
        return kind, None
    found = _class_of(values, module, callee)
    if found is None:
        return None, None
    owner, cls = found[1], found[2]
    bases = cls.child_by_field_name("superclasses")
    for base in bases.named_children if bases is not None else ():
        kind, overridden = _app_class(values, owner, base, depth + 1)
        if kind is not None:
            own = any(item.type == "function_definition" and owner.text(item.child_by_field_name("name")) == "__init__"
                      for item in (cls.child_by_field_name("body") or cls).named_children)
            return kind, overridden or (owner.text(cls.child_by_field_name("name")) if own else None)
    return None, None


def _object_of(project: Project, values: Values, objects: dict, module: Module, node, depth: int = 0) -> _Obj | None:
    if node is None or depth > 4:
        return None
    local = values.local_import(module, node) if node.type == "identifier" else None
    if local is False:                                   # imported in the function body, from more than one place
        return None
    if node.type == "identifier" and (fn := _enclosing_def(node)) is not None:
        obj = objects.get(f"{module.path}:{module.text(node)}:{fn.start_byte}")
        if obj and local is None:
            return obj
    if local is None and node.type == "identifier" and f"{module.path}:{module.text(node)}" in objects:
        return objects[f"{module.path}:{module.text(node)}"]
    callee = node.child_by_field_name("function") if node.type == "call" else None
    if callee is not None and callee.type in ("identifier", "attribute"):
        # F-API-17 single call chain: `app.include_router(get_router())`, the function's one return gives the object
        found = values.resolve(module, callee)
        returns = [item for item in walk(found[2].child_by_field_name("body") or found[2])
                   if item.type == "return_statement" and _enclosing_def(item) == found[2]] \
            if found and found[0] == "function" else []
        return _object_of(project, values, objects, found[1], returns[0].named_children[0], depth + 1) \
            if len(returns) == 1 and returns[0].named_children else None
    found = values.resolve(module, node) if node.type in ("identifier", "attribute") else None
    if found and found[0] == "assign":
        return objects.get(f"{found[1].path}:{found[1].text(found[2].parent.child_by_field_name('left'))}") \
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
            items, owner = current.child_by_field_name("right"), module
            if items is not None and items.type in ("identifier", "attribute"):
                # `for router in ROUTERS:` over a module constant ROUTERS = (a.router, b.router)
                found = values.resolve(module, items)
                if found and found[0] == "assign" and found[2].type in ("list", "tuple"):
                    owner, items = found[1], found[2]
            for item in items.named_children if items is not None and items.type in ("list", "tuple") else ():
                out += _objects_of(project, values, objects, owner, item, depth + 1)
            return out
        current = current.parent
    if current is None:
        return []
    listed = parameters(module, current)
    names = [item[0] for item in listed]
    if name not in names:
        # a local given once: `sub = create_sub(); app.mount("/sub", sub)`, the value it is given
        given = [item.child_by_field_name("right") for item in walk(current.child_by_field_name("body") or current)
                 if item.type == "assignment" and _enclosing_def(item) == current and
                 module.text(item.child_by_field_name("left")) == name]
        return _objects_of(project, values, objects, module, given[0], depth + 1) \
            if len(given) == 1 and given[0] is not None else []
    position = names.index(name)
    default = listed[position][2]                      # def create_app(router: APIRouter = api_router)
    for caller, call in _callers(project, values, module, current):
        positional, keywords = arguments(call)
        argument = positional[position] if position < len(positional) else keywords.get(name)
        if argument is None and default is not None:
            out += _objects_of(project, values, objects, module, default, depth + 1)
        else:
            out += _objects_of(project, values, objects, caller, argument, depth + 1)
    return out


def _callers(project: Project, values: Values, module: Module, function) -> list[tuple]:
    """(module, call) of the project's calls to one function (indexed once per project)."""
    index = getattr(project, "_call_index", None)
    if index is None:
        index = project._call_index = {}
        for owner in sorted(set(project.modules.values()), key=lambda item: item.path):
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
        if python_manifest(path) and (python_folder(path) == project.directory or path == project.manifest):
            match = PINNED.search(text) or POETRY_PINNED.search(text)
            if match:
                return tuple(int(part) for part in match.group(1).split(".")[:3])
    return None


def _inline_factories(project, values, objects, expansion):
    # An object returned directly has no assignment to index in _objects.
    for module in sorted(set(project.modules.values()), key=lambda m: m.path):
        for fn in module.functions.values():
            body = fn.child_by_field_name("body")
            if not body or len(body.named_children) != 1:
                continue
            ret = body.named_children[0]
            if ret.type != "return_statement" or not ret.named_children:
                continue
            constructor = ret.named_children[0]
            if constructor.type != "call":
                continue
            kind, overridden = _app_class(values, module, constructor.child_by_field_name("function"))
            if not kind or overridden:
                continue
            options = arguments(constructor)[1]
            for frame in expansion.contexts(module, ret):
                if None not in frame:
                    continue
                caller, call = frame[None]
                prefix = expansion.value(module, options.get("prefix"), frame) if "prefix" in options else ""
                if not isinstance(prefix, str):
                    expansion.unknown(module, ret, "factory prefix is unresolved")
                    continue
                iteration = frame.get("!iteration", ())
                key = f"{module.path}:{ret.start_byte}@{caller.path}:{call.start_byte}:{iteration}"
                instance = _Obj(key, kind, module, constructor, [Literal(prefix)],
                                dependencies=options.get("dependencies"), route_class=options.get("route_class"))
                objects[key] = project.instances[caller, call.start_byte, iteration] = instance


def _factory_objects(project, values, objects, expansion):
    """Keep each invocation of a router/app factory separate, including its prefix."""
    for key, obj in list(objects.items()):
        fn = _enclosing_def(obj.node)
        if not fn:
            continue
        name = obj.module.text(obj.node.parent.child_by_field_name("left"))
        returns = [n for n in walk(fn) if n.type == "return_statement" and _enclosing_def(n) == fn]
        if len(returns) != 1 or not returns[0].named_children or obj.module.text(returns[0].named_children[0]) != name:
            if not _callers(project, values, obj.module, fn) and (obj.module, fn.start_byte) not in expansion.factories:
                del objects[key]
            continue
        sites = _callers(project, values, obj.module, fn)
        if not sites:
            if (obj.module, fn.start_byte) not in expansion.factories:
                del objects[key]
                expansion.unknown(obj.module, obj.node, "factory has no resolved application entry point")
            continue
        del objects[key]
        for scope in expansion.contexts(obj.module, returns[0]):
            caller, call = scope[None]
            prefix = expansion.value(obj.module, arguments(obj.node)[1].get("prefix"), scope)
            iteration = scope.get("!iteration", ())
            instance = replace(obj, key=f"{key}@{caller.path}:{call.start_byte}:{iteration}")
            if isinstance(prefix, str):
                instance.prefix = [Literal(prefix)]
            objects[instance.key] = instance
            project.instances[caller, call.start_byte, iteration] = instance
            expansion.instances[obj.module, obj.node.start_byte, caller, call.start_byte, iteration] = Ref(caller, call)


def _bound_objects(project, values, objects, module, node, scope):
    """Resolve the receiver and the child in the same invocation, never a cross product of callers."""
    if node is None:
        return []
    bound = project.expansion.value(module, node, scope)
    if isinstance(bound, Ref):
        module, node = bound.module, bound.node
    elif node.type == "identifier" and module.text(node) in scope:
        return []
    iteration = scope.get("!iteration", ())

    def instance_at(owner, expr):
        # An outer instance can be passed into an inner loop.
        for length in range(len(iteration), -1, -1):
            instance = project.instances.get((owner, expr.start_byte, iteration[:length]))
            if instance:
                return instance
        return None

    if node.type == "call" and (instance := instance_at(module, node)):
        return [instance]
    if node.type == "call" and node.parent and node.parent.type == "assignment":
        left = node.parent.child_by_field_name("left")
        if left is not None:
            node = left
    if node.type == "identifier":
        key = f"{module.path}:{module.text(node)}"
        owner_fn = _enclosing_def(node)
        if owner_fn:
            local = f"{key}:{owner_fn.start_byte}"
            if None in scope:
                caller, call = scope[None]
                instance = objects.get(f"{local}@{caller.path}:{call.start_byte}:{iteration}")
                if instance:
                    return [instance]
            if local in objects:
                return [objects[local]]
        if key in objects and not values.local_import(module, node):
            return [objects[key]]
    resolved = values.resolve(module, node) if node.type in ("identifier", "attribute") else None
    target = (resolved[1], resolved[2]) if resolved and resolved[0] == "assign" else (module, node)
    instance = instance_at(*target)
    if instance:
        return [instance]
    return _objects_of(project, values, objects, module, node)


def _bound_methods(project, values, module, listed, scope):
    methods = project.expansion.value(module, listed, scope)
    if isinstance(methods, tuple) and methods and all(isinstance(m, str) and m for m in methods):
        return sorted({m.upper() for m in methods})
    return _methods(values, module, listed, ["GET"])


def _uvicorn_factories(project, values):
    """Resolve an imported uvicorn.run call, including aliases and a module:factory string."""
    expansion = project.expansion
    for module in sorted(set(project.modules.values()), key=lambda m: m.path):
        if b"factory" not in module.source:
            continue
        for call in walk(module.root):
            if call.type != "call":
                continue
            callee = call.child_by_field_name("function")
            if callee is None or values.external(module, callee) not in ("uvicorn.run", "uvicorn.main.run"):
                continue
            args, kwargs = arguments(call)
            target = args[0] if args else kwargs.get("app")
            if target is None or "factory" not in kwargs:
                continue
            for scope in expansion.contexts(module, call):
                if expansion.value(module, kwargs["factory"], scope) is not True:
                    continue
                app = expansion.value(module, target, scope)
                if isinstance(app, str):
                    path, _, name = app.partition(":")
                    owner = project.modules.get(path)
                    found = values.resolve_name(owner, name) if owner and name else None
                    if found and found[0] == "function":
                        yield found[1], found[2].start_byte
                elif isinstance(app, Ref) and app.node.type == "function_definition":
                    yield app.module, app.node.start_byte


def _routes(project: Project, service: str, ledger: Ledger, issues: list[dict],
            files: dict[str, str] | None = None) -> list[tuple]:
    """Mount and Route facts of one project; returns (route id, project, module, handler function)."""
    values = Values(project.modules)
    objects = project.objects = _objects(project, values)
    factories = set()
    for path, text in (files or {}).items():
        if ("--factory" in text and not path.endswith(".py") and SERVER.search(text)
                and (project.directory == "." or path.startswith(project.directory + "/")
                     or posixpath.dirname(path) == "")):
            for target, name in re.findall(r"([\w.]+):(\w+)", text):
                mod = project.modules.get(target)
                if mod and name in mod.functions:
                    factories.add((mod, mod.functions[name].start_byte))
    project.expansion = Registrations(values, lambda m, fn: _callers(project, values, m, fn), issues, factories)
    factories.update(_uvicorn_factories(project, values))
    _factory_objects(project, values, objects, project.expansion)
    _inline_factories(project, values, objects, project.expansion)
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
        if obj.kind == "app" and keywords.get("middleware") is not None:      # FastAPI(middleware=[Middleware(..)])
            module, listed = obj.module, keywords["middleware"]
            found = values.resolve(module, listed) if listed.type == "identifier" else None
            if found and found[0] == "assign" and not _changed(found[1], found[2]):   # m = [...]; FastAPI(middleware=m)
                module, listed = found[1], found[2]
            returned = _returned_list(values, module, listed) if listed.type == "call" else None
            if returned:                                                       # FastAPI(middleware=build_mw())
                module, listed = returned
            for item in (listed.named_children if listed.type in ("list", "tuple") else [listed]):
                if item.type == "comment":
                    continue
                if item.type == "call" and \
                        values.external(module, item.child_by_field_name("function")) in MIDDLEWARE_WRAPPERS:
                    wrapped, options = arguments(item)
                    _middleware(project, values, module, item, wrapped[0] if wrapped else None, options, [obj.key])
                else:      # A8: a middleware list not read is no proof that nothing guards the app (access unknown)
                    project.middleware.append(("class", module, item, _registered_at(module, item), obj.key))
        if obj.kind == "app" and keywords.get("routes") is not None and keywords["routes"].type == "list":
            for item in keywords["routes"].named_children:
                _starlette(project, values, objects, obj.module, item, obj.key, service, ledger, pending, mounted,
                           issues, 0)
    for module in sorted(set(project.modules.values()), key=lambda item: item.path):
        for node in walk(module.root):
            if node.type == "call" and (node.child_by_field_name("function") or node).type == "attribute":
                fn = node.child_by_field_name("function")
                verb = module.text(fn.child_by_field_name("attribute"))
                if verb in ("include_router", VERSIONED_INCLUDE, "add_route", "add_api_route", "mount"):
                    start = len(issues)
                    visited = False
                    for scope in project.expansion.contexts(module, node):
                        visited = True
                        _registration(project, values, objects, module, node, service, ledger, pending, includes,
                                      mounted, issues, scope)
                    if not visited and verb == "mount" and _enclosing_def(node) is None:
                        # A disabled mount must not turn its sub-application into a new root at "/".
                        args, kwargs = arguments(node)
                        child = args[1] if len(args) > 1 else kwargs.get("app")
                        receiver = fn.child_by_field_name("object")
                        if _bound_objects(project, values, objects, module, receiver, {}):
                            mounted.update(obj.key for obj in _bound_objects(project, values, objects, module, child, {}))
                    if verb == "include_router" and any("registration iterable" in i["detail"] for i in issues[start:]):
                        args, kwargs = arguments(node)
                        child = args[0] if args else kwargs.get("router")
                        _runtime_router(project, values, objects, module, node, fn.child_by_field_name("object"),
                                        child, verb, issues)
                else:
                    _registration(project, values, objects, module, node, service, ledger, pending, includes, mounted,
                                  issues, {})
            if node.type == "decorated_definition":
                for scope in project.expansion.contexts(module, node):
                    _decorated(project, values, objects, module, node, pending, issues, scope)
            if node.type == "assignment":
                _assigned(project, values, objects, module, node)
            if node.type == "call":
                _wrapper(project, values, objects, module, node)
    roots = [obj for obj in objects.values() if obj.kind == "app" and obj.key not in mounted]
    if len(roots) > 1 and project.manifest.endswith(".py") and not python_manifest(project.manifest):
        for root in roots:
            project.expansion.unknown(root.module, root.node, "multiple application roots; deployment target unknown")
    if len(roots) == 1 and not roots[0].root_path:
        root = roots[0]
        project.non_api_routes.extend(project.static_mounts.get(root.key, []))
        factory = values.external(root.module, root.node.child_by_field_name("function"))
        if factory in ("fastapi.FastAPI", "fastapi.applications.FastAPI"):
            _, options = arguments(root.node)
            args = root.node.child_by_field_name("arguments")
            if not any(arg.type == "dictionary_splat" for arg in args.named_children):
                schema = string_value(root.module, options["openapi_url"]) if "openapi_url" in options else "/openapi.json"
                if schema and schema.startswith("/"):
                    for key, default in (("openapi_url", schema), ("docs_url", "/docs"), ("redoc_url", "/redoc")):
                        path = string_value(root.module, options[key]) if key in options else default
                        if path and path.startswith("/"):
                            project.non_api_routes.append({"kind": "framework_doc", "path": path,
                                                           "source": root.module.site(root.node)})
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
    snapshots = {}
    handlers = []
    for route, module, function, owner in pending:
        if owner in broken:
            continue
        mine = [item for item in includes if item[3].child == owner]
        site, order = project.expansion.order.get(route.id, (module, (route.location.start_byte,)))
        earlier = [item for item in mine if item[0] is site and item[1] < order]
        if earlier and len(earlier) == len(mine):
            # F-API-07: the route is added after every include of its router
            if late:
                issues.append({"code": "CONTROLLER_NOT_IN_APPLICATION", "at": "/apis",
                               "detail": f"{route.location.file}:{route.location.line}: the route is added after its "
                                         f"router was included; FastAPI {_dotted(version)} does not serve it "
                                         "(FastAPI < 0.137.0)"})
                continue
            if version is None:
                project.version_dependent[route.id] = f"{route.location.file}:{route.location.line}"
        elif earlier and late:
            # A pre-0.137 router is copied at each include. Give routes added between
            # copies a separate IR owner, reachable only via the remaining includes.
            mine = [item for item in mine if item not in earlier]
            key = owner, tuple(item[3].id for item in mine)
            if key not in snapshots:
                alias = snapshots[key] = f"{owner}#snapshot-{len(snapshots)}"
                objects[alias] = replace(objects[owner], key=alias)
                for _, _, parent, mount in mine:
                    ledger.mount(replace(mount, child=alias, id=f"{mount.id}@{alias}"))
                    project.include_dependencies[parent, alias] = project.include_dependencies.get((parent, owner), [])
            route = replace(route, router=snapshots[key])
        elif earlier and version is None:
            project.expansion.unknown(*project.route_calls.get(route.id, (module, function)),
                                      "registration between router copies depends on the FastAPI version")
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


def _returned_list(values: Values, module: Module, call):
    """(module, list) a project function called without branches gives back: its one `return [...]` (or a local
    list it returns, never changed in the function). None for anything else (several returns, a changed list)."""
    found = values.resolve(module, call.child_by_field_name("function"))
    if not found or found[0] != "function":
        return None
    owner, function = found[1], found[2]
    returns = [node for node in walk(function.child_by_field_name("body") or function)
               if node.type == "return_statement" and _enclosing_def(node) == function]
    if len(returns) != 1 or not returns[0].named_children:
        return None
    value = returns[0].named_children[0]
    if value.type == "identifier":
        name, scope = owner.text(value), local_scope(owner, function)
        changed = any(node.type in ("attribute", "subscript") and owner.text(node.child_by_field_name(
            "object" if node.type == "attribute" else "value")) == name for node in walk(function))
        value = scope.get(name) if not changed else None
    return (owner, value) if value is not None and value.type in ("list", "tuple") else None


def _enclosing_def(node):
    node = node.parent
    while node is not None and node.type not in ("function_definition", "lambda"):
        node = node.parent
    return node


def _scope(module: Module, node) -> dict | None:
    """The local names of the function a registration is written in (an app factory: cfg = get_cfg())."""
    while node is not None and node.type != "function_definition":
        node = node.parent
    return local_scope(module, node) if node is not None else None


def _changed(module: Module, value) -> bool:
    """Whether the list assigned by `name = value` may hold other items when it is used: the name is reassigned
    (also +=), or an attribute or item of it is used (append, extend, insert, m[0] = ..)."""
    left = value.parent.child_by_field_name("left") if value.parent is not None else None
    if left is None or left.type != "identifier":
        return True
    name = module.text(left)
    # shortcut: only the module that assigns it is read; a change from a module that imports it is missed, upgrade
    # when one is seen
    return name in module.reassigned or any(
        node.type in ("attribute", "subscript") and
        module.text(node.child_by_field_name("object" if node.type == "attribute" else "value")) == name
        for node in walk(module.root))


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


def _record(project, values, module, call, owner: _Obj, methods, raw, function, location, pending, scope=None) -> None:
    text = project.expansion.value(module, raw, scope or {})
    text = text if isinstance(text, str) else string_value(module, raw)
    found = [Literal(text)] if text is not None else \
        values.fragments(module, raw, _scope(module, call)) if raw is not None else []
    # a constant or a join of constants (API_V1 + "/users", f"{PREFIX}/{{id}}") is read like a router prefix
    path = [*owner.prefix, *(Literal(PATH_CONVERTER.sub(r"{\1}", item.text)) if isinstance(item, Literal) else item
                             for item in found)] \
        if found and not any(isinstance(item, Unknown) for item in found) else \
        [Unknown(f"route path {safe_text(module.text(raw))[:80]} is not static")]
    for method in methods:
        route = Route(f"{module.path}:{call.start_byte}:{method}:{len(pending)}@{owner.key}", "fastapi", owner.key, method,
                      path, location, syntax="fastapi", conditions=Registrations.conditions(scope, "declaration"))
        project.route_calls[route.id] = (module, call)
        project.expansion.order[route.id] = project.expansion.position(module, call, scope or {})
        pending.append((route, function[0], function[1], owner.key))


def _methods(values, module: Module, listed, default: list[str]) -> list[str]:
    if listed is None:
        return default
    if listed.type in ("identifier", "attribute"):     # methods=PROXY_METHODS: a constant list
        found = values.resolve(module, listed)
        if found and found[0] == "assign" and found[2].type in ("list", "set", "tuple") \
                and not _changed(found[1], found[2]):
            module, listed = found[1], found[2]
    if listed.type in ("list", "set", "tuple"):
        found, unread = set(), False
        for item in listed.named_children:
            text = string_value(module, item)
            if text is None and item.type == "attribute":            # HTTPMethod.GET
                text = module.text(item.child_by_field_name("attribute"))
                text = text if text.lower() in HTTP_METHODS else None
            if text is None:
                unread = unread or item.type != "comment"
            elif text:
                found.add(text.upper())
        # a method the scan cannot read is a route of an unknown method, not no route
        return sorted(found) + ([None] if unread else [])
    return [None]


def _decorated(project, values, objects, module, node, pending, issues, scope) -> None:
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
        receiver = function.child_by_field_name("object")
        if verb == "middleware":                       # @app.middleware("http"): reads every request of that app
            for app in _apps(project, values, objects, module, receiver):
                project.middleware.append(("function", module, definition, _registered_at(module, decorator), app))
        if verb not in HTTP_METHODS and verb not in ("api_route", "route"):
            continue
        owners = _bound_objects(project, values, objects, module, receiver, scope)
        if not owners:
            positional, keywords = arguments(call)
            first = positional[0] if positional else keywords.get("path")
            # an app or router imported from outside the project (`from shared_pkg import app`) is said too; a
            # library decorator of the same name (@mock.patch("pkg.x")) takes no "/..." path
            if not values.external(module, receiver) or (string_value(module, first) or "").startswith("/"):
                issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                               "detail": f"{module.path}:{module.line(decorator)}: the router "
                                         f"{safe_text(module.text(receiver))[:80]} of this route is not a FastAPI() / "
                                         "APIRouter() object the scan resolved (a factory's result or one from "
                                         "outside the project, for one); the route is not listed"})
            continue
        positional, keywords = arguments(call)
        raw = positional[0] if positional else keywords.get("path")
        methods = ([verb.upper()] if verb in HTTP_METHODS else
                   _bound_methods(project, values, module, keywords.get("methods"), scope))
        before = len(pending)
        for owner in owners:
            _record(project, values, module, call, owner, methods, raw, (module, definition),
                    Location(module.path, module.line(decorator), decorator.start_byte), pending, scope)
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


def _made_endpoint(values: Values, module: Module, node) -> tuple | None:
    """The handler a factory call registers (add_api_route(path, make(name))): the def make defines in its own body
    and returns by name as its only return, read as if it were registered directly. functools.partial is left
    unread: its bound arguments are not request parameters, and the field reader would list them as such."""
    if node is None or node.type != "call":
        return None
    callee = node.child_by_field_name("function")
    found = values.resolve(module, callee) if callee is not None and callee.type in ("identifier", "attribute") else None
    if not found or found[0] != "function":
        return None
    owner, factory = found[1], found[2]
    returns = [item for item in walk(factory.child_by_field_name("body") or factory)
               if item.type == "return_statement" and _enclosing_def(item) == factory]
    value = returns[0].named_children[0] if len(returns) == 1 and returns[0].named_children else None
    if value is None or value.type != "identifier":
        return None
    name = owner.text(value)
    defined = [item for item in (factory.child_by_field_name("body") or factory).named_children
               if item.type == "function_definition" and owner.text(item.child_by_field_name("name")) == name]
    return (owner, defined[0]) if len(defined) == 1 else None


def _registration(project, values, objects, module, node, service, ledger, pending, includes, mounted,
                  issues, scope) -> None:
    """include_router, add_api_route, add_route, mount, routes.append(Route / Mount), add_middleware, websocket."""
    function = node.child_by_field_name("function")
    verb = module.text(function.child_by_field_name("attribute"))
    receiver = function.child_by_field_name("object")
    positional, keywords = arguments(node)
    if verb in ("include_router", VERSIONED_INCLUDE):
        given = positional if verb == VERSIONED_INCLUDE else [positional[0] if positional else keywords.get("router")]
        for child_node in given:
            children = _bound_objects(project, values, objects, module, child_node, scope)
            if not children:
                _runtime_router(project, values, objects, module, node, receiver, child_node, verb, issues)
            for parent in _bound_objects(project, values, objects, module, receiver, scope):
                for child in children:
                    _include(project, values, module, node, parent, child,
                             keywords if verb == "include_router" else {}, service, includes, issues, scope)
    elif verb in ("add_api_route", "add_route"):
        target = positional[1] if len(positional) > 1 else keywords.get("endpoint")
        bound = project.expansion.value(module, target, scope)
        endpoint = ((bound.module, bound.node) if isinstance(bound, Ref)
                    and bound.node.type == "function_definition" else _made_endpoint(values, module, target))
        for owner in _bound_objects(project, values, objects, module, receiver, scope):
            if endpoint is None:
                issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                               "detail": f"{module.path}:{module.line(node)}: the endpoint of {verb} is not a function "
                                         "the scan read (lambda, functools.partial or outside the project)"})
                continue
            before = len(pending)
            _record(project, values, module, node, owner, _bound_methods(project, values, module, keywords.get("methods"), scope),
                    positional[0] if positional else keywords.get("path"), endpoint,
                    Location(module.path, module.line(node), node.start_byte), pending, scope)
            for route, *_ in pending[before:]:
                if verb == "add_route":
                    project.starlette.add(route.id)
                elif keywords.get("dependencies") is not None:
                    project.route_dependencies[route.id] = (module, keywords["dependencies"])
    elif verb == "mount":
        child_node = positional[1] if len(positional) > 1 else keywords.get("app")
        if not _bound_objects(project, values, objects, module, child_node, scope):
            _runtime_router(project, values, objects, module, node, receiver, child_node, verb, issues)
        for parent in _bound_objects(project, values, objects, module, receiver, scope):
            if (child_node is not None and child_node.type == "call" and node.parent.type == "expression_statement"
                    and node.parent.parent.type == "module" and values.external(module, child_node.child_by_field_name("function"))
                    in ("fastapi.staticfiles.StaticFiles", "starlette.staticfiles.StaticFiles")):
                path = string_value(module, positional[0] if positional else keywords.get("path"))
                if path and path.startswith("/"):
                    project.static_mounts.setdefault(parent.key, []).append(
                        {"kind": "static_mount", "path": path, "source": module.site(node)})
            for child in _bound_objects(project, values, objects, module, child_node, scope):
                raw = positional[0] if positional else keywords.get("path")
                _sub(module, node, parent, child, raw, service, ledger, mounted, values,
                     project.expansion.value(module, raw, scope), scope)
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
    elif verb == "middleware" and node.parent is not None and node.parent.type == "call" and \
            node.parent.child_by_field_name("function") is not None and \
            node.parent.child_by_field_name("function").start_byte == node.start_byte:
        # app.middleware("http")(auth): the decorator called by hand
        outer = arguments(node.parent)[0]
        target = _endpoint(values, module, outer[0] if outer else None)
        for app in _apps(project, values, objects, module, receiver):
            project.middleware.append(("function", *target, _registered_at(module, node), app) if target else
                                      ("class", module, outer[0] if outer else None, _registered_at(module, node), app))
    elif verb == "add_middleware":
        _middleware(project, values, module, node, positional[0] if positional else None, keywords,
                    _apps(project, values, objects, module, receiver))
    elif verb in ("websocket", "websocket_route", "add_api_websocket_route", "add_websocket_route"):
        if _object_of(project, values, objects, module, receiver) is not None:
            issues.append({"code": "FRAMEWORK_UNSUPPORTED", "at": "/apis",
                           "detail": f"{module.path}:{module.line(node)}: WebSocket endpoint; WebSocket "
                                     "endpoints are not listed as HTTP APIs"})


DYNAMIC_IMPORT = re.compile(r"\b(?:import_module|__import__)\s*\(")
DISCOVERY = re.compile(r"\b(?:iter_modules|walk_packages|listdir|scandir|walk|glob|iglob|rglob|iterdir|entry_points)"
                       r"\s*\(")


def _shown(module, node) -> str:
    """A router expression for an issue: a call without its arguments (a literal there may be a secret)."""
    callee = node.child_by_field_name("function") if node.type == "call" else None
    return safe_text(module.text(callee))[:80] + "(...)" if callee is not None else safe_text(module.text(node))[:80]


def _runtime_router(project, values, objects, module, node, receiver, child_node, verb, issues) -> None:
    """Spec 7: a router found at run time (a file or package walk, a module imported by a name string) is not read;
    say so, so the scan is partial rather than silently short of those routes. Its routes are not looked for."""
    if child_node is None or not _objects_of(project, values, objects, module, receiver):
        return
    # StaticFiles(directory=d): a library app mounted
    if child_node.type == "call" and verb not in ("include_router", VERSIONED_INCLUDE):
        callee = values.external(module, child_node.child_by_field_name("function"))
        # importlib / pkgutil (import_module, resolve_name, ...) is the run-time lookup itself, not a library app
        if callee is not None and callee.split(".", 1)[0] not in ("importlib", "pkgutil"):
            return
    names = {module.text(item) for item in walk(child_node) if item.type == "identifier"}
    dynamic = bool(DYNAMIC_IMPORT.search(module.text(child_node)))
    scope = child_node.parent
    while not dynamic and scope is not None:
        if scope.type == "for_statement" and names & {module.text(item) for item in
                                                      walk(scope.child_by_field_name("left")) if item.type == "identifier"} and \
                DISCOVERY.search(module.text(scope.child_by_field_name("right"))):
            dynamic = True
        for item in scope.named_children if scope.type in ("block", "module") else ():
            target = item.named_children[0] if item.type == "expression_statement" and item.named_children else None
            right = target.child_by_field_name("right") if target is not None and target.type == "assignment" \
                else None
            if right is not None and module.text(target.child_by_field_name("left")) in names and \
                    DYNAMIC_IMPORT.search(module.text(right)):
                dynamic = True
        if scope.type == "function_definition":
            break
        scope = scope.parent
    if dynamic:
        project.expansion.unknown(module, node, f"unsupported router registration: {verb} takes a router found at "
                                  "run time (module imported by a name string, or a file or package walk); "
                                  "the routes of that router are not listed")
    elif verb in ("include_router", VERSIONED_INCLUDE):  # a library's router (fastapi_users.get_auth_router())
        issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                       "detail": f"{module.path}:{module.line(node)}: {verb} takes "
                                 f"{_shown(module, child_node)}, a router the scan did not read (from a "
                                 "library or outside the project, or a factory's result); its routes are not listed"})
    elif verb == "mount" and _made_at_run_time(values, module, child_node):
        # `if sub := manager.get_fastapi_app(): app.mount("/auth", sub)`: an app a run-time object makes
        issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                       "detail": f"{module.path}:{module.line(node)}: mount takes {_shown(module, child_node)}, an "
                                 "app the scan did not read (a method of an object chosen at run time); its routes "
                                 "are not listed under this path, and may be listed without it"})


def _made_at_run_time(values, module, node) -> bool:
    """Whether a mounted app is the result of a call the scan does not follow: a method of a local object, not a
    library's app (StaticFiles(...)) and not a project function."""
    if node.type == "identifier":
        scope = node.parent
        while scope is not None and scope.type not in ("function_definition", "module"):
            scope = scope.parent
        given = [item.child_by_field_name("value") if item.type == "named_expression" else
                 item.child_by_field_name("right") for item in walk(scope) if
                 item.type in ("assignment", "named_expression") and
                 module.text(item.child_by_field_name("name" if item.type == "named_expression" else "left")) ==
                 module.text(node)] if scope is not None else []
        node = given[0] if len(given) == 1 and given[0] is not None else node
    if node.type != "call":
        return False
    callee = node.child_by_field_name("function")
    return callee is not None and callee.type == "attribute" and values.external(module, callee) is None and         not values.resolve(module, callee)


def _include(project, values, module, node, parent, child, keywords, service, includes, issues, scope) -> None:
    project.include_dependencies.setdefault((parent.key, child.key), []).append((module, keywords.get("dependencies")))
    prefix = keywords.get("prefix")
    text = project.expansion.value(module, prefix, scope) if prefix is not None else ""
    text = text if isinstance(text, str) else None
    path = [Literal(text)] if text is not None else values.fragments(module, prefix, _scope(module, node))
    if _bad_prefix(path):
        issues.append(_prefix_error(module, node, _bad_prefix(path)))
        return
    if parent.kind == "router":        # APIRouter.include_router adds the routes through add_api_route: under its own
        path = [*parent.prefix, *path]  # constructor prefix too (APIRouter(prefix="/v1") including a router)
    includes.append((*project.expansion.position(module, node, scope), parent.key, Mount(
        f"{parent.key}>{child.key}@{module.path}:{node.start_byte}:{len(includes)}", service, parent.key, child.key, path,
        Location(module.path, module.line(node), node.start_byte), syntax="fastapi",
        conditions=Registrations.conditions(scope, "mount"))))


def _sub(module, node, parent, child, raw, service, ledger, mounted, values, text=None, scope=None) -> None:
    """app.mount("/sub", subapp): the sub-application's routes under the mount path (F-API-13)."""
    text = text if isinstance(text, str) else string_value(module, raw)
    path = [Literal(text)] if text is not None else values.fragments(module, raw)
    mounted.add(child.key)
    ledger.mount(Mount(f"{parent.key}>{child.key}@mount:{module.path}:{node.start_byte}:{len(ledger.mounts)}", service, parent.key,
                       child.key, path, Location(module.path, module.line(node), node.start_byte), syntax="fastapi",
                       conditions=Registrations.conditions(scope, "mount")))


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
        _record(project, values, module, node, holder, _methods(values, module, keywords.get("methods"), ["GET"]), raw,
                endpoint,
                Location(module.path, module.line(node), node.start_byte), pending)
        project.starlette.update(route.id for route, *_ in pending[before:])
    elif callee in STARLETTE_MOUNT:
        text = string_value(module, raw)
        path = [Literal(text)] if text is not None else values.fragments(module, raw)
        inner = keywords.get("routes")
        if inner is not None and inner.type == "list":
            key = f"{module.path}:Mount@{node.start_byte}"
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
    if path is None and computed.shown is not None:    # F-API-18: `{?NAME}/items`, given the contract's leading "/"
        path = computed.shown if computed.shown.startswith("/") else "/" + computed.shown
    method = route.method
    where = f"{module.path}:{module.line(function)}"
    dependencies = [project.route_dependencies[route.id]] if route.id in project.route_dependencies else []
    routers = list(computed.routers)
    for position, key in enumerate(routers):
        obj = project.objects.get(key)
        if obj is not None and obj.dependencies is not None:
            dependencies.append((obj.dependencies_module or obj.module, obj.dependencies))
        dependencies += _includes(project, routers[position - 1:position + 1] if position else [])[0]
    unknown = _includes(project, routers)[1]
    issues += [{"code": "PARAMETERS_PARTIAL", "at": f"/apis/{index}/fields/request/parameters", "detail": reason}
               for reason in unknown]
    values = Values(project.modules)
    reader = fields.Reader(values, schemas)
    middleware = []
    applied, unplaced = applied_middleware(project, computed)
    for kind, owner, node, site in unplaced:
        issues.append({"code": "PARAMETERS_PARTIAL", "at": f"/apis/{index}/fields/request/parameters",
                       "detail": f"Middleware at {site['file']}:{site['line']} is added to an app the scan did not "
                                 "resolve; whether it runs on this API and the headers it reads are not known"})
    for kind, owner, node, site in applied:
        found = project_function(values, kind, owner, node)
        if found is None:
            target = node.child_by_field_name("function") if kind == "backend" and node is not None and \
                node.type == "call" else node
            if target is None or not values.external(owner, target):       # a project middleware not read
                issues.append({"code": "PARAMETERS_PARTIAL", "at": f"/apis/{index}/fields/request/parameters",
                               "detail": f"Middleware at {site['file']}:{site['line']} is not read (no dispatch / "
                                         "__call__ found); the headers it reads are not listed"})
            continue
        names = [name for name, _, _ in parameters(*found) if name != "self"]
        if found[1].child_by_field_name("name") is not None and \
                found[0].text(found[1].child_by_field_name("name")) == "__call__":
            if "headers" in found[0].text(found[1]) or "query_string" in found[0].text(found[1]):
                issues.append({"code": "PARAMETERS_PARTIAL", "at": f"/apis/{index}/fields/request/parameters",
                               "detail": f"Middleware at {site['file']}:{site['line']} reads the request through "
                                         "the ASGI scope; the headers and query keys it reads are not listed"})
        elif names:
            middleware.append((found[0], found[1], names[0]))
    try:
        parameters_, required, body = reader.request(module, function, re.findall(r"\{(\w+)\}", path or ""),
                                                     dependencies, middleware)
        responses, evidence = reader.responses(module, function, fields.route_call(project, route, function))
        issues += fields.issues(reader, index, where, body, responses)
    except Exception as error:                         # noqa: BLE001 - one route's fields; the route stays
        parameters_, required, body, responses, evidence = None, [], {"state": "unresolved"}, None, []
        issues.append({**_failed(f"the fields of {where}", error), "at": f"/apis/{index}/fields"})
    access, declarations, auth_evidence, access_issues = _access(project, route, computed, module, function, index)
    issues += access_issues
    if computed.raw is None:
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
MIDDLEWARE_WRAPPERS = {"starlette.middleware.Middleware", "fastapi.middleware.Middleware"}


def _middleware(project, values, module, node, cls, keywords, apps) -> None:
    """app.add_middleware(Cls, ...) / Middleware(Cls, ...) in FastAPI(middleware=[...]): the middleware, and the
    project backend of an AuthenticationMiddleware(backend=...) (fastapi.md F-REQ-13 E-4), for each app it is added
    to (None: the app is not known)."""
    name = (values.external(module, cls) if cls is not None else None) or ""
    # BaseHTTPMiddleware(dispatch=f) runs f per request, as @app.middleware("http") does
    dispatch = _endpoint(values, module, keywords.get("dispatch")) \
        if name.rsplit(".", 1)[-1] == "BaseHTTPMiddleware" else None
    for app in apps:
        if dispatch is not None:
            project.middleware.append(("function", *dispatch, _registered_at(module, node), app))
        elif name.rsplit(".", 1)[-1] not in PLAIN_MIDDLEWARE:
            project.middleware.append(("class", module, cls, _registered_at(module, node), app))
        if name.rsplit(".", 1)[-1] == "AuthenticationMiddleware" and keywords.get("backend") is not None:
            project.middleware.append(("backend", module, keywords["backend"], _registered_at(module, node), app))


# callables an app is handed to that are no middleware: serverless adapters and test clients
# a call taking the app that does not wrap it (sqladmin Admin(app, engine), clients and runners of tests)
NOT_WRAPPERS = {"Mangum", "TestClient", "AsyncClient", "ASGITransport", "LifespanManager", "Admin", "FastAPI",
                "APIRouter", "Starlette", "Mount", "Host", "Config", "Server"}   # uvicorn.Config(app), Server(config)


def _assigned(project, values, objects, module, node) -> None:
    """A registration written as an assignment (review of #165: it may not leave a route anonymous):
    `app.router.route_class = C` / `router.route_class = C`, the route class of that app's or router's routes (an
    ASGI wrapper, `app = Wrapper(app)`, is read by _wrapper)."""
    left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
    if left is None or right is None:
        return
    if left.type == "attribute" and module.text(left.child_by_field_name("attribute")) == "route_class":
        owner = left.child_by_field_name("object")
        if owner.type == "attribute" and module.text(owner.child_by_field_name("attribute")) == "router":
            owner = owner.child_by_field_name("object")
        for obj in _objects_of(project, values, objects, module, owner):
            obj.route_class, obj.route_class_module = right, module


def _wrapper(project, values, objects, module, node) -> None:
    """`Wrapper(app)` anywhere (app = Wrapper(app), application = Wrapper(app), uvicorn.run(Wrapper(app))): an ASGI
    middleware wrapping the app by hand, whatever name the result is served under (review of #165); a class not read
    is an unread middleware."""
    if TEST_FILE.search(module.path):
        return
    callee = node.child_by_field_name("function")
    if callee is None or callee.type not in ("identifier", "attribute"):
        return
    positional, keywords = arguments(node)
    wrapped = positional[0] if positional else keywords.get("app")
    name = (values.external(module, callee) or module.text(callee)).rsplit(".", 1)[-1]
    if wrapped is None or not name[:1].isupper() or name in PLAIN_MIDDLEWARE | NOT_WRAPPERS:
        return
    if node.parent is not None and node.parent.type == "attribute":
        return                                         # StandaloneApplication(app, options).run(): a runner
    found = values.resolve(module, callee)
    if found and found[0] == "class" and access._method(found[1], found[2], "__call__") is None and \
            re.search(r"\bBaseApplication\b", found[1].text(found[2].child_by_field_name("superclasses"))):
        return                                         # a gunicorn application runs the app, it wraps nothing
    if found and found[0] == "class" and access._method(found[1], found[2], "__call__") is None and \
            found[1].text(found[2].child_by_field_name("superclasses")).strip("() ") in ("", "object"):
        return                                         # OAuthManager(app): no __call__, so no ASGI app; it wraps nothing
    for obj in _objects_of(project, values, objects, module, wrapped):
        if obj.kind == "app":
            project.middleware.append(("class", module, callee, _registered_at(module, node), obj.key))


def _apps(project, values, objects, module, receiver) -> list:
    """Keys of the app objects a middleware is registered on; [None] when none is resolved."""
    return [obj.key for obj in _objects_of(project, values, objects, module, receiver)] or [None]


def _registered_at(module, node) -> dict:
    """The site of a middleware registration; "when" holds the condition of an if-statement it is added under
    (`if settings.AUTH: app.add_middleware(...)`): it runs only in some configurations."""
    site, current = module.site(node), node.parent
    while current is not None and current.type not in ("function_definition", "class_definition", "module"):
        if current.type == "if_statement":
            site["when"] = safe_text(module.text(current.child_by_field_name("condition")))[:80]
            break
        current = current.parent
    return site


def applied_middleware(project, computed) -> tuple[list, list]:
    """(kind, module, node, site) of the project middleware that run on a route: those registered on an app of its
    router chain (fastapi.md E-4: the app's routes; a parent app's middleware also wraps a mounted sub-app); and
    those whose app is not known, which the caller reports instead of applying."""
    chain = set(computed.routers)
    return ([item[:4] for item in project.middleware if item[4] in chain],
            [item[:4] for item in project.middleware if item[4] is None])


def _registration_notes(project, route, computed, api, index, issues) -> None:
    """What the registration itself says about a row: a Starlette route (no FastAPI field reading), a route whose
    serving depends on the FastAPI version (F-API-07 / 08, version not pinned)."""
    if computed.conditions:
        api["code"]["registration_chain"] = computed.conditions
        sites = ", ".join(f"{s['file']}:{s['line']}" for s in computed.conditions)
        issues.append({"code": "API_CONDITIONAL", "at": f"/apis/{index}",
                       "detail": f"Registration depends on unresolved branch conditions at {sites}"})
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
    sites += _route_dependencies(project, route, computed, values, found.unread)
    for owner, call, scope in sites:
        access.follow(values, owner, call, scope, found)
    for owner, decorator in project.route_decorators.get(route.id, []):
        access.decorator(values, owner, decorator, found)
    access.handler_checks(values, module, function, found)
    found.touched += _dependency_changes(project)
    if route.id not in project.starlette:
        found.unread += _includes(project, list(computed.routers))[1]
    applied, unplaced = applied_middleware(project, computed)
    declaring = project.objects.get(route.router)
    holder = (declaring.route_class_module or declaring.module) if declaring is not None else None
    wrapped = access.route_class(values, holder, declaring.route_class, holder.site(declaring.route_class)) \
        if declaring is not None and declaring.route_class is not None and route.id not in project.starlette else None
    read = [access.middleware(values, *item) for item in applied]
    for item, (*_, site) in zip(read, applied):
        # added only under `if <setting>:`: whether it checks the route depends on the deployment's configuration
        if site.get("when") and (item.everywhere or item.when or item.authentication):
            reason = f"middleware {item.name} at {site['file']}:{site['line']} is added only when {site['when']}, " \
                "a configuration the scan does not know"
            item.unknown = f"{reason}; {item.unknown}" if item.unknown else reason
            item.everywhere, item.when, item.authentication = None, [], False
    middleware = ([wrapped] if wrapped is not None else []) + read + \
        [access.Middleware(site, "?", unknown=f"middleware at {site['file']}:{site['line']} is added to an app the "
                                             "scan did not resolve") for _, _, _, site in unplaced]
    return access.judgement(found, middleware, computed.raw, f"{module.path}:{module.line(function)}", index)


TEST_FILE = re.compile(r"(?:^|/)(?:tests?/|test_[^/]*\.py$|[^/]*_test\.py$|conftest\.py$)")
REGISTERING = {"FastAPI", "APIRouter", "Starlette", "include_router", VERSIONED_INCLUDE, "add_api_route", "api_route", "get", "post", "put",
               "patch", "delete", "head", "options", "trace", "route", "add_route", "mount"}


def _dependency_changes(project) -> list[str]:
    """Where the project changes what runs for its routes in a way the scan does not follow to a route (review of
    #165): a dependencies list changed after it is made (router.dependencies.append(Depends(x)), += , = , setattr, a
    list of Depends() appended to), dependencies passed through **kwargs to a registration, app.dependency_overrides,
    the app's middleware list or stack changed (user_middleware, middleware_stack, a build_middleware_stack override).
    None of the project's routes is then anonymous."""
    if project.dependency_changes is None:
        project.dependency_changes = []
        values = Values(project.modules)
        for module in sorted(set(project.modules.values()), key=lambda item: item.path):
            if TEST_FILE.search(module.path):
                continue                               # app.dependency_overrides in a test changes no served route
            for node in walk(module.root):
                what = _change(project, values, module, node)
                if what:
                    project.dependency_changes.append(f"{module.path}:{module.line(node)}: {what}")
    return project.dependency_changes[:1]


# a receiver that may be an app or a router when the scan does not resolve it to one
ROUTER_NAME = re.compile(r"(?i)app|application|api|router|\w*_router|router_\w*|bp|blueprint")
ROUTER_BASE = re.compile(r"\b(?:APIRouter|FastAPI|Starlette|APIRoute|Router)\b")


def _routerish(project, values, module, receiver) -> bool:
    """An app or a router: resolved to one, named like one, or self in a class deriving from one (fourth review of
    #165: requests.post(url, **kw) and a model's self.dependencies are neither)."""
    if receiver is None:
        return False
    if _objects_of(project, values, project.objects, module, receiver):
        return True
    text = module.text(receiver)
    if text == "self":
        cls = receiver.parent
        while cls is not None and cls.type != "class_definition":
            cls = cls.parent
        return cls is not None and bool(ROUTER_BASE.search(module.text(cls.child_by_field_name("superclasses"))))
    return bool(ROUTER_NAME.fullmatch(text.rsplit(".", 1)[-1]))


def _change(project, values, module, node) -> str | None:
    if node.type in ("assignment", "augmented_assignment"):
        left_node = node.child_by_field_name("left")
        left, right = module.text(left_node), module.text(node.child_by_field_name("right"))
        if re.search(r"\.(?:middleware_stack|user_middleware)$|\.dependency_overrides\b", left) or \
                left_node is not None and left_node.type == "attribute" and left.endswith(".dependencies") and \
                _routerish(project, values, module, left_node.child_by_field_name("object")):
            return f"{left[:60]} is changed here"
        if node.type == "augmented_assignment" and re.search(r"\b(?:Depends|Security)\s*\(", right):
            return f"a list of dependencies ({left[:40]}) is added to here"
        return None
    if node.type == "function_definition":
        name = module.text(node.child_by_field_name("name"))
        return "build_middleware_stack is overridden here" if name == "build_middleware_stack" else None
    if node.type != "call":
        return None
    callee_node = node.child_by_field_name("function")
    callee = module.text(callee_node)
    receiver = callee_node.child_by_field_name("object") if callee_node is not None and \
        callee_node.type == "attribute" else None
    owner = receiver.child_by_field_name("object") if receiver is not None and receiver.type == "attribute" else None
    if re.search(r"\.(?:user_middleware|dependency_overrides)\.\w+$", callee) or \
            re.search(r"\.dependencies\.\w+$", callee) and _routerish(project, values, module, owner) or \
            callee == "setattr" and re.match(r"""setattr\s*\([^,]+,\s*["'](?:dependencies|middleware_stack)["']""",
                                             module.text(node)):
        return f"{callee[:60]} changes what runs for the routes"
    if re.search(r"\.(?:append|extend|insert)$", callee) and re.search(r"\b(?:Depends|Security)\s*\(",
                                                                         module.text(node)):
        return f"a list of dependencies is added to here ({callee[:40]})"
    arguments_node = node.child_by_field_name("arguments")
    if callee.rsplit(".", 1)[-1] in REGISTERING and arguments_node is not None and \
            any(item.type == "dictionary_splat" for item in arguments_node.named_children) and \
            (receiver is None or _routerish(project, values, module, receiver)):
        return f"{callee[:40]} takes its options through **, which may carry dependencies"
    return None


def _route_dependencies(project, route, computed, values, unread: list | None = None) -> list:
    """(module, Depends call, scope) of the route's dependencies= lists: its decorator ("route_method"), then its
    routers, includes and application ("route_class"). They run on every request of the API. An item of a list not
    read is said in unread."""
    unread = [] if unread is None else unread
    sites = []
    if route.id in project.route_dependencies:
        owner, node = project.route_dependencies[route.id]
        sites += [(holder, call, "route_method")
                  for holder, call in access.dependency_sites(values, owner, node, unread)]
    routers = list(computed.routers)
    apps = [position for position, key in enumerate(routers) if getattr(project.objects.get(key), "kind", "") == "app"]
    # a mounted sub-application does not inherit the parent's dependencies (F-API-13); Starlette routes take none
    chain = [] if route.id in project.starlette else routers[apps[-1] if apps else 0:]
    for position, key in enumerate(chain):
        obj = project.objects.get(key)
        lists = ([(obj.dependencies_module or obj.module, obj.dependencies)]
                 if obj is not None and obj.dependencies is not None else []) \
            + _includes(project, chain[position - 1:position + 1] if position else [])[0]
        sites += [(holder, call, "route_class") for owner, node in lists if node is not None
                  for holder, call in access.dependency_sites(values, owner, node, unread)]
    return sites


def _includes(project, routers) -> tuple[list, list[str]]:
    """(module, dependencies=) of the include_router calls on a router chain, and why some are not known: a router
    included twice under the same parent with different dependencies= (which include this path came through is not
    told apart, so neither list is applied)."""
    found, unknown = [], []
    for parent, child in zip(routers, routers[1:]):
        entries = project.include_dependencies.get((parent, child), [])
        texts = {owner.text(node) if node is not None else None for owner, node in entries}
        if len(texts) > 1:
            unknown.append(f"router {child} is included {len(entries)} times in {parent} with different "
                           "dependencies=; which of them run on this API is not known")
        elif entries and entries[0][1] is not None:
            found.append(entries[0])
    return found, unknown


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

def _flows(handler, services, ledger, nodes, edges, issues, values: Values, dependencies=()) -> None:
    api, project, module, function = handler
    settings = services[project.directory]
    flows(handler, settings, service_node_id(project.directory, settings.name), ledger, nodes, edges, issues, values,
          dependencies)
