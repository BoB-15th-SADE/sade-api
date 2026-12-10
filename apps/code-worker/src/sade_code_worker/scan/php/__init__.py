"""PHP (Laravel, Symfony, Slim 4): the PHP side of CodeScan, producing the same Analysis as Spring and Node.js.

Pipeline per scan: Composer projects and their frameworks -> service names and environment (compose, Dockerfile,
the project's .env) -> route registrations (scan/php/routes.py) -> API rows with the fields the handler declares
(scan/php/handlers.py) -> database and HTTP calls from the handler and the application methods it calls, as
code_flow edges.
The shared IR links the calls (scan/ir/output.py) once the scan's languages are in. Personal request values are followed to
logs, responses, databases and HTTP calls (scan/php/privacy.py). Not read (reported, never guessed): responses of a
shape the scan does not know.
"""

import json
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from urllib.parse import urlparse

from sade_code_worker.scan.compose_config import ComposeIndex
from sade_code_worker.scan.node.detect import NodePackage
from sade_code_worker.scan.node.settings import _parse_env, resolve_services
from sade_code_worker.scan.php import handlers, routes
from sade_code_worker.scan.php.source import Index, argument, array_items, arguments, string_value, walk
from sade_code_worker.scan.model import Analysis

SUPPORTED = {"laravel/framework": "laravel", "symfony/framework-bundle": "symfony", "slim/slim": "slim"}
UNSUPPORTED = {
    "laravel/lumen-framework": "Lumen", "codeigniter4/framework": "CodeIgniter", "codeigniter/framework": "CodeIgniter",
    "yiisoft/yii2": "Yii", "cakephp/cakephp": "CakePHP", "laminas/laminas-mvc": "Laminas MVC",
    "mezzio/mezzio": "Mezzio", "api-platform/core": "API Platform resources", "nuwave/lighthouse": "GraphQL (Lighthouse)",
    "rebing/graphql-laravel": "GraphQL (rebing/graphql-laravel)",
}
SKELETONS = {"laravel/laravel", "symfony/skeleton", "symfony/website-skeleton", "slim/slim-skeleton"}
ACCESS = {"auth", "auth.basic", "can", "IsGranted", "abilities", "ability"}
ACCESS_CLASSES = {"Illuminate\\Auth\\Middleware\\Authenticate", "Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth",
                  "Illuminate\\Auth\\Middleware\\Authorize"}
DB_SYSTEMS = {"mysql": "mysql", "mariadb": "mariadb", "pgsql": "postgresql", "postgres": "postgresql",
              "postgresql": "postgresql", "sqlite": "sqlite", "sqlsrv": "sqlserver", "mongodb": "mongodb",
              "pdo-mysql": "mysql", "pdo-pgsql": "postgresql", "pdo-sqlite": "sqlite"}


@dataclass
class PhpProject:
    directory: str
    manifest_file: str
    frameworks: dict[str, dict] = field(default_factory=dict)
    unsupported: dict[str, dict] = field(default_factory=dict)


def php_projects(files: dict[str, str], scan_root: str | None) -> list[PhpProject]:
    projects = []
    for path, text in sorted(files.items()):
        if PurePosixPath(path).name != "composer.json" or "vendor" in PurePosixPath(path).parts:
            continue
        if scan_root and not (path.startswith(scan_root.rstrip("/") + "/")):
            continue
        try:
            data = json.loads(text)
        except ValueError:
            continue
        require = data.get("require") if isinstance(data, dict) and isinstance(data.get("require"), dict) else {}
        project = PhpProject(posixpath.dirname(path) or ".", path)
        for dependency in sorted(require):
            index = text.find(f'"{dependency}"')
            evidence = {"file": path, "line": text.count("\n", 0, index) + 1 if index >= 0 else 1}
            if dependency in SUPPORTED:
                project.frameworks.setdefault(SUPPORTED[dependency], evidence)
            elif UNSUPPORTED.get(dependency):
                project.unsupported.setdefault(UNSUPPORTED[dependency], evidence)
        projects.append(project)
    return projects


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", value).strip("_")


def service_node_id(directory: str, name: str) -> str:
    return "service_" + _slug(directory + "_" + name)


def _services(projects, files, compose, requested_profiles, scan_root, taken=frozenset()):
    """Service settings per project, named like Node.js packages (compose service, else composer name)."""
    packages = []
    for project in projects:
        manifest = json.loads(files[project.manifest_file])
        name = manifest.get("name") if isinstance(manifest, dict) else None
        # vendor/name -> name, as @scope/name is for npm; a framework skeleton's own name says nothing
        packages.append(NodePackage(project.directory, project.manifest_file,
                                    {"name": "@" + name} if isinstance(name, str) and name not in SKELETONS else {}))
    services = resolve_services(packages, files, compose, requested_profiles, scan_root, taken, suffix="-php")
    for directory, settings in services.items():
        dotenv = posixpath.join(directory, ".env") if directory != "." else ".env"
        if dotenv in files:                      # Laravel and Symfony load the project's .env themselves
            for key, item in _parse_env(dotenv, files[dotenv]).items():
                settings.env.setdefault(key, item)
    return services


def _database(env: dict) -> dict | None:
    """The default connection: DB_URL / DATABASE_URL, else Laravel DB_CONNECTION + DB_HOST / DB_PORT / DB_DATABASE."""
    for key in ("DB_URL", "DATABASE_URL"):
        if key in env and env[key][0]:
            value, source = env[key]
            try:
                parsed = urlparse(value)
                port = parsed.port
            except ValueError:
                return None
            system = DB_SYSTEMS.get(parsed.scheme.split("+")[0].lower())
            name = parsed.path.lstrip("/").split("?")[0] or None
            if system == "sqlite":
                return _node(system, None, None, name.rsplit("/", 1)[-1] if name else None, [source])
            return _node(system, parsed.hostname, port, name, [source])
    if "DB_CONNECTION" not in env:
        return None
    system = DB_SYSTEMS.get(env["DB_CONNECTION"][0].lower())
    host = env.get("DB_HOST", (None, None))[0] or None
    port = env.get("DB_PORT", (None, None))[0]
    name = env.get("DB_DATABASE", (None, None))[0] or None
    sources = [env[key][1] for key in ("DB_CONNECTION", "DB_HOST", "DB_PORT", "DB_DATABASE") if key in env]
    return _node(system, host, int(port) if port and port.isdecimal() else None,
                 name.rsplit("/", 1)[-1] if system == "sqlite" and name else name, sources)


def _node(system, host, port, name, sources) -> dict | None:
    sources = [source for source in sources if isinstance(source, dict) and source.get("file")]
    if not (host or name) or not sources:
        return None
    return {"kind": "database", "system": system, "name": name, "host": host,
            "port": port if isinstance(port, int) and 1 <= port <= 65535 else None, "evidence": sources[:1]}


def _named_database(index: Index, directory: str, connection: str, env: dict) -> dict | None:
    """A named connection (DB::connection('x'), a model's $connection) from `connections.x` of the project's
    config/database.php: literal values, or env('KEY') when the deployment sets KEY. env()'s default is not used:
    the deployment may set KEY where the scan does not see it."""
    file = index.files.get(posixpath.normpath(posixpath.join(directory, "config", "database.php")))
    if file is None:
        return None
    settings = None
    for node in walk(file.root):
        for key, value in array_items(node) or []:
            if key is not None and string_value(file, key) == "connections":
                settings = next((setting for name, setting in array_items(value) or []
                                 if name is not None and string_value(file, name) == connection), settings)
    items = {string_value(file, key): value for key, value in array_items(settings) or [] if key is not None}

    def read(key):
        node = items.get(key)
        if node is None:
            return None, None
        if node.type == "integer":
            return file.text(node), file.site(node)
        if node.type == "function_call_expression" and file.text(node.child_by_field_name("function")) == "env":
            name = string_value(file, next((value for _, value in arguments(file, node)), None))
            return env[name] if name in env and env[name][0] else (None, None)
        text = string_value(file, node)
        return (text, file.site(node)) if text else (None, None)

    url = read("url")
    if url[0]:
        return _database({"DB_URL": url})
    driver, host, port, name = (read(key) for key in ("driver", "host", "port", "database"))
    system = DB_SYSTEMS.get((driver[0] or "").lower())
    if system is None:
        return None
    database = name[0].rsplit("/", 1)[-1] if system == "sqlite" and name[0] else name[0]
    return _node(system, None if system == "sqlite" else host[0],
                 int(port[0]) if port[0] and port[0].isdecimal() else None, database, [host[1] or name[1], driver[1]])


def analyze_php(files: dict[str, str], compose: ComposeIndex, *, scan_root: str | None = None,
                requested_profiles: dict[str, list[str]] | None = None,
                sensitive_rules: dict | None = None, taken_names: set[str] | frozenset = frozenset()) -> Analysis:
    """taken_names: service names the scan's other languages already use; a PHP project declaring one of them takes its
    folder path instead (SERVICE_NAME_FALLBACK), as a Node.js package does."""
    projects = php_projects(files, scan_root)
    inventory_issues: list[dict] = []
    flow_issues: list[dict] = list(compose.issues)
    for project in projects:
        for framework, evidence in sorted(project.unsupported.items()):
            inventory_issues.append({"code": "FRAMEWORK_UNSUPPORTED", "at": "/apis",
                                     "detail": f"{framework} is a dependency of {project.manifest_file} "
                                               f"({evidence['file']}:{evidence['line']}); its APIs are not listed"})
    supported = [project for project in projects if project.frameworks]
    if not supported:
        if any(project.unsupported for project in projects):
            return Analysis([], {}, {}, [], inventory_issues, flow_issues)
        # PHP served file by file (scan/php/plain.py): no Composer project, or Composer projects without a framework
        # (an app that only takes libraries from Composer). Files inside those projects are read only under a web
        # root the scan finds; without one they are tooling (a phpstan composer.json), not an application.
        from sade_code_worker.scan.php.plain import plain_routes
        services, found, issues = plain_routes(files, compose, scan_root,
                                               composer_dirs=tuple(project.directory for project in projects))
        inventory_issues.extend(issues)
        if not found:
            return Analysis([], {}, {}, [], inventory_issues, flow_issues)
        index = Index({path: text for path, text in files.items() if path.endswith(".php")})
        for path in index.parse_errors:
            inventory_issues.append({"code": "PHP_PARSE", "at": "/apis",
                                     "detail": f"{path} has syntax the parser could not read; its fields may be missing"})
        for _, route in found:
            route.inline = (index.files[route.source["file"]], index.files[route.source["file"]].root)
        return _analysis(index, services, found, inventory_issues, flow_issues, compose, sensitive_rules)
    index = Index(files)
    for path in index.parse_errors:
        inventory_issues.append({"code": "PHP_PARSE", "at": "/apis",
                                 "detail": f"{path} has syntax the parser could not read; routes in it may be missing"})
    services = _services(supported, files, compose, requested_profiles, scan_root, taken_names)
    found: list[tuple[str, routes.Route]] = []
    for project in supported:
        for framework in project.frameworks:
            reader = {"laravel": lambda: routes.Laravel(index, project.directory),
                      "symfony": lambda: routes.Symfony(index, files, project.directory),
                      "slim": lambda: routes.Slim(index, project.directory)}[framework]()
            reader.scan()
            inventory_issues.extend(reader.issues)
            found.extend((project.directory, route) for route in reader.routes)
    analysis = _analysis(index, services, found, inventory_issues, flow_issues, compose, sensitive_rules)
    analysis.active_profiles = _profiles(services, requested_profiles)
    return analysis


def _handler(index: Index, route: routes.Route):
    """(owner class, file, function node, handler name, problem)."""
    if route.inline is not None:
        return None, route.inline[0], route.inline[1], "(inline handler)", None
    if route.controller is None:                 # a route without code (view, redirect, health) has no handler
        return None, None, None, None, None if route.label else "handler is not static"
    cls = index.find(route.controller)
    found = index.method(cls.fqcn, route.action or "__invoke") if cls is not None else None
    if found is None:
        return None, None, None, route.action or "__invoke", \
            f"handler {route.controller}::{route.action} is not a class method the scan read"
    return found[0], found[0].file, found[1], route.action, None


def _profiles(services, requested: dict[str, list[str]] | None) -> dict:
    """APP_ENV per project, as Node.js records NODE_ENV: the scan request's value, else the deployment's."""
    result = {}
    for directory, settings in services.items():
        wanted = (requested or {}).get(settings.name)
        source = settings.env.get("APP_ENV", (None, None))[1]
        if wanted:
            result[directory] = {"profiles": [wanted[0]], "unknown": False, "sources": []}
        elif isinstance(source, dict) and source.get("file"):
            result[directory] = {"profiles": [settings.env["APP_ENV"][0]], "unknown": False, "sources": [source]}
        else:
            result[directory] = {"profiles": [], "unknown": False, "sources": []}
    return result


HTTP_KERNEL = "Illuminate\\Foundation\\Http\\Kernel"
UNAUTHENTICATED_EXCEPTIONS = {"AuthenticationException", "UnauthorizedHttpException"}


def _middleware_aliases(index: Index) -> list[tuple[str, str, str]]:
    """(file, alias, class) of every Laravel route middleware alias: ->alias([...]) on the configurator that
    withMiddleware() hands its closure (Laravel 11+), and the $middlewareAliases / $routeMiddleware property of a class
    extending the HTTP kernel (Laravel 10 and before). An alias() of any other object names no middleware."""
    found = []
    kernels = {cls.node for cls in index.classes.values() if HTTP_KERNEL in index.lineage(cls.fqcn)[1:]}
    for path, file in index.files.items():
        for node in walk(file.root):
            table = None
            if node.type == "member_call_expression" and file.text(node.child_by_field_name("name")) == "alias" \
                    and _withmiddleware_configurator(file, node.child_by_field_name("object")):
                table = argument(file, node, 0)
            elif node.type == "property_element" and file.text(node.child_by_field_name("name")) in {
                    "$middlewareAliases", "$routeMiddleware"} and _enclosing_class(node) in kernels:
                table = node.child_by_field_name("default_value")
            for key, value in array_items(table) or []:
                name, target = string_value(file, key), string_value(file, value)
                if name and target and value.type == "class_constant_access_expression":
                    found.append((path, name, target))
    return found


def _enclosing_class(node):
    while node is not None and node.type != "class_declaration":
        node = node.parent
    return node


def _withmiddleware_configurator(file, receiver) -> bool:
    """The receiver is the first parameter of the closure passed to ->withMiddleware(...)."""
    if receiver is None or receiver.type != "variable_name":
        return False
    closure = receiver.parent
    while closure is not None and closure.type not in {"anonymous_function", "arrow_function"}:
        closure = closure.parent
    if closure is None:
        return False
    params = [child for child in (closure.child_by_field_name("parameters") or closure).named_children
              if child.type == "simple_parameter"]
    call = closure.parent.parent.parent if closure.parent is not None and closure.parent.parent is not None else None
    return bool(params) and file.text(params[0].child_by_field_name("name")) == file.text(receiver) \
        and call is not None and call.type == "member_call_expression" \
        and file.text(call.child_by_field_name("name")) == "withMiddleware"


def _rejects_unauthenticated(index: Index, fqcn: str | None) -> bool:
    """A middleware whose handle() ends the request with 401 on some path (return of a response built with 401 or
    HTTP_UNAUTHORIZED, abort(401), throwing AuthenticationException or UnauthorizedHttpException) and passes it on with
    $next(...) on another: it lets through only callers it authenticated itself. Read from the syntax tree, so comments
    and strings do not count."""
    found = index.method(fqcn, "handle")
    if found is None:
        return False
    file, method = found[0].file, found[1]
    params = [child for child in (method.child_by_field_name("parameters") or method).named_children
              if child.type == "simple_parameter"]
    if len(params) < 2:
        return False
    next_name = file.text(params[1].child_by_field_name("name"))
    passes = rejects = False
    for node in walk(method):
        if node.type == "function_call_expression":
            function = node.child_by_field_name("function")
            if function is not None and file.text(function) == next_name:
                passes = True
            elif function is not None and file.text(function).lstrip("\\") == "abort" \
                    and _unauthorized(file, argument(file, node, 0)):
                rejects = True
        elif node.type == "throw_expression" and any(
                child.type == "object_creation_expression"
                and file.text(next((c for c in child.named_children if c.type in {"name", "qualified_name"}), None))
                .rsplit("\\", 1)[-1] in UNAUTHENTICATED_EXCEPTIONS for child in node.named_children):
            rejects = True
        elif node.type == "return_statement" and any(
                item.type == "argument" and _unauthorized(file, item.named_children[-1] if item.named_children else None)
                for item in walk(node)):
            rejects = True
    return passes and rejects


def _unauthorized(file, node) -> bool:
    if node is None:
        return False
    if node.type == "integer":
        return file.text(node) == "401"
    return node.type == "class_constant_access_expression" and file.text(node).endswith("::HTTP_UNAUTHORIZED")


def _analysis(index, services, found, inventory_issues, flow_issues, compose, sensitive_rules) -> Analysis:
    apis, metas, eligible, starts = [], [], [], []
    calls = handlers.Calls(index)
    aliases = _middleware_aliases(index)
    for directory, route in found:
        service = services[directory].name
        owner, file, function, name, problem = _handler(index, route)
        method = route.methods[0] if route.methods else None
        plain = getattr(route, "plain", None)
        if plain is not None:                    # a file served without a framework: fields read by plain.py
            parameters, required, body = plain.fields
            responses = None
            source = route.source
            name = "(file)"
        elif file is not None:
            parameters, required, body = handlers.request_fields(index, file, function, method, route.path,
                                                                    route.framework)
            responses = handlers.responses(file, function, route.framework)
            source = {"file": file.path, "line": file.line(function)}
        else:
            parameters, required = [], []
            for variable in re.findall(r"\{(\w+)\}", route.path or ""):
                parameters.append({"in": "path", "name": variable, "schema": {"type": "string", "state": "unresolved"}})
                required.append(True)
            body = {"state": "absent"} if method in handlers.NO_BODY else {"state": "unresolved"}
            responses = None
            source = route.source
        confirmed, declarations = [], []
        for item in route.middleware:
            entry = {"name": item["name"], "arguments": item["arguments"], "source": item["source"]}
            declarations.append({**entry, "scope": item["scope"], "declared_at": item["source"]})
            target = item.get("class")
            if target is None and item["name"] not in ACCESS:
                # an alias of this project: decided by the class it names, when it names exactly one
                named = {cls for path, alias, cls in aliases if alias == item["name"]
                         and (directory in ("", ".") or path.startswith(directory.rstrip("/") + "/"))}
                target = next(iter(named)) if len(named) == 1 else None
            if item.get("access") or item["name"] in ACCESS or \
                    ACCESS_CLASSES & set(index.lineage(target)) or _rejects_unauthenticated(index, target):
                confirmed.append(entry)
        index_ = len(apis)
        apis.append({"service": {"name": service}, "method": method, "path": route.path,
                     "fields": {"request": {"parameters": parameters, "body": body}, "responses": responses},
                     "code": {"file": source["file"], "line": source["line"], "handler": name, "access": confirmed,
                              "access_declarations": {"schema_version": "code-access-declarations-v1",
                                                      "items": declarations},
                              "language": "php", "framework": route.framework}})
        if plain is not None and plain.auth is not None:
            apis[-1]["code"]["auth_evidence"] = plain.auth
        metas.append({"parameters_required": required})
        eligible.append(route.path is not None)
        where = f"{route.source['file']}:{route.source['line']}"
        if method is None or route.path is None:
            inventory_issues.append({"code": "API_MAPPING_UNRESOLVED", "at": f"/apis/{index_}",
                                     "detail": f"Mapping unresolved at {where}: {route.problem or 'HTTP method is not static'}"})
        if problem:
            inventory_issues.append({"code": "API_MAPPING_UNRESOLVED", "at": f"/apis/{index_}/code/handler",
                                     "detail": f"{where}: {problem}"})
        if route.conditional:
            inventory_issues.append({"code": "API_CONDITIONAL", "at": f"/apis/{index_}",
                                     "detail": "Activation depends on runtime configuration: " + route.conditional})
        if responses is None:
            inventory_issues.append({"code": "RESPONSES_UNRESOLVED", "at": f"/apis/{index_}/fields/responses",
                                     "detail": f"No response the handler sends could be read at "
                                               f"{source['file']}:{source['line']}"})
        for place, items in (("access", confirmed), ("access_declarations/items", declarations)):
            for position, item in enumerate(items):
                if item["arguments"] is None:
                    inventory_issues.append({"code": "ACCESS_ARGUMENTS_UNRESOLVED",
                                             "at": f"/apis/{index_}/code/{place}/{position}/arguments",
                                             "detail": f"Arguments of {item['name'][:120]} are not statically known at "
                                                       f"{item['source']['file']}:{item['source']['line']}"})
        if function is not None:
            starts.append((index_, directory, owner, file, function, route))
    seen: dict = {}
    for position, api in enumerate(apis):
        if api["method"] is None or api["path"] is None:
            continue
        identity = (api["service"]["name"], api["method"], api["path"])
        if identity in seen:
            inventory_issues.append({"code": "API_DUPLICATE", "at": f"/apis/{position}",
                                     "detail": f"{api['code']['file']}:{api['code']['line']} conflicts with /apis/{seen[identity]}"})
        else:
            seen[identity] = position
    nodes: dict[str, dict] = {}
    for directory, settings in services.items():
        rows = [api for api in apis if api["service"]["name"] == settings.name]
        if not rows:
            continue
        evidence = [settings.name_source] if settings.name_source and settings.name_source.get("file") else \
            [{"file": rows[0]["code"]["file"], "line": rows[0]["code"]["line"]}]
        node = nodes.setdefault(service_node_id(directory, settings.name),
                                {"kind": "service", "name": settings.name, "evidence": evidence})
        if settings.other_names:
            node.setdefault("aliases", settings.other_names)
        if settings.name_taken is not None:
            inventory_issues.append({"code": "SERVICE_NAME_FALLBACK", "at": "/apis",
                                     "detail": f"Another service of the scan is already named {settings.name_taken}; "
                                               f"using the folder path {settings.name} for the service in {directory}"})
        elif settings.name_source is None:
            inventory_issues.append({"code": "SERVICE_NAME_FALLBACK", "at": "/apis",
                                     "detail": f"Using folder name for service in {directory}"})
    from sade_code_worker.scan.ir import PHP, enabled
    ledger = None
    if enabled(*PHP):                            # the rows and calls as read, transcribed (stage 6); always true since stage 9
        from sade_code_worker.scan.ir.facts import Ledger
        from sade_code_worker.scan.ir.listed import record_listed_route, record_services
        ledger = Ledger()
        for api in apis:
            record_listed_route(ledger, api, "listed")
        record_services(ledger, services, "php")
        # a site without a framework that Compose builds is named by that Compose service through the build-folder
        # rule the shared linker applies with every language's services counted (ir/shadow.py link_targets)
    edges = _flows(apis, starts, services, calls, nodes, flow_issues, ledger)
    flow_issues.extend(calls.issues)
    analysis = Analysis(apis, {}, nodes, edges, inventory_issues, flow_issues, openapi_meta=metas,
                        api_history_eligible=eligible, call_graph=calls.call_graph())
    if ledger is not None:
        analysis.ir_ledger = ledger              # not a dataclass field: the analysis and its digest stay the same
    from sade_code_worker.scan.php.privacy import PhpPrivacy, request_path
    privacy = PhpPrivacy(index, calls, analysis.edges, analysis.nodes, sensitive_rules)
    for position, directory, owner, file, function, route in starts:
        api = apis[position]
        entry = {"method": api["method"], "path": api["path"]}
        plain = getattr(route, "plain", None)
        if plain is not None:                    # a file without a framework: $_GET / $_POST values (plain.py)
            from sade_code_worker.scan.php.plain import value_flows
            findings, sourced = value_flows(route.source["file"], plain.text, plain.sinks, privacy.types_of)                 if plain.text is not None else ([], False)
            api["code"]["privacy_taint"] = {"status": "complete" if sourced else "not_analyzed",
                                            "findings": findings, "unresolved": []}
            privacy.flows.extend({"entry_api": {"service": services[directory].name, **entry}, **finding}
                                 for finding in findings)
            continue
        api["code"]["privacy_taint"] = privacy.run(
            entry, services[directory].name, route.framework, owner, file, function, api["path"],
            request_path(index, route.framework, directory, route.middleware))
    analysis.privacy_flows = privacy.output()
    return analysis


def _flows(apis, starts, services, calls, nodes, issues, ledger=None) -> list[dict]:
    edges: list[dict] = []
    unresolved: dict[str, list] = {}
    for position, directory, owner, file, function, route in starts:
        settings = services[directory]
        service_id = service_node_id(directory, settings.name)
        api = apis[position]
        plain = getattr(route, "plain", None)
        database = plain.database if plain is not None else _database(settings.env)
        entry = {"service": settings.name, "method": api["method"], "path": api["path"]} \
            if api["method"] and api["path"] else None
        found_sinks = plain.sinks if plain is not None else calls.sinks(owner, file, function, service=settings.name,
                                                                         entry=entry)
        for sink in found_sinks:
            # code_flow: via lists the methods between the handler and the call (at least one when present)
            base = {"from": service_id, "evidence": [sink.site], **({"via": sink.via} if sink.via else {})}
            if api["method"] and api["path"]:
                base["entry_api"] = {"method": api["method"], "path": api["path"]}
            if sink.kind == "http":
                # every PHP call, a file without a framework (route.framework "php") as well: the IR links them all
                if ledger is not None:
                    from sade_code_worker.scan.php.ir_facts import record_call
                    record_call(ledger, sink, settings.name)
                parsed = urlparse(sink.url) if sink.url and re.match(r"https?://", sink.url) else None
                edge = {**base, "to": None, "kind": "http_call", "resolution": "unresolved",
                        "http_call": {"method": sink.method, "path": (parsed.path or "/") if parsed else None,
                                      "library": sink.library}}
                if parsed and parsed.hostname:
                    target = "http_" + _slug(f"{directory}_{parsed.scheme}_{parsed.hostname}_{parsed.port or ''}")
                    nodes.setdefault(target, {"kind": "http_endpoint", "scheme": parsed.scheme,
                                              "host": parsed.hostname, "port": parsed.port, "evidence": [sink.site]})
                    edge.update(to=target, resolution="resolved", basis="code_reference")
                edges.append(edge)
                if edge["to"] is None:
                    issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": f"/edges/{len(edges) - 1}",
                                   "detail": f"{sink.library} request destination unresolved at "
                                             f"{sink.site['file']}:{sink.site['line']}"})
            else:
                detail = {"operation": sink.operation, "tables": [{"name": sink.table}] if sink.table else None,
                          "repository_call": {"type_name": sink.type_name or "DB", "method_name": sink.method_name or "call"}}
                if sink.query:
                    detail["query"] = {"language": "sql", "statement": sink.query[:4000]}
                named = _named_database(calls.index, directory, sink.connection, settings.env) \
                    if sink.connection is not None else None
                if sink.connection is not None and named is None:   # a named connection whose settings are not known
                    edges.append({**base, "to": None, "kind": "database_access", "resolution": "unresolved",
                                  "database": detail})
                    issues.append({"code": "DATABASE_UNRESOLVED", "at": f"/edges/{len(edges) - 1}",
                                   "detail": f"Database connection {sink.connection} of {settings.name} is not the "
                                             f"default one and its address is not statically known from "
                                             f"config/database.php ({sink.site['file']}:{sink.site['line']})"})
                elif (named or database) is None:
                    edges.append({**base, "to": None, "kind": "database_access", "resolution": "unresolved",
                                  "database": detail})
                    if directory not in unresolved:
                        issue = {"code": "DATABASE_UNRESOLVED", "at": "/nodes",
                                 "detail": f"Default database connection of {settings.name} is not configured in "
                                           f"Compose, a Dockerfile or the project's .env"}
                        issues.append(issue)
                        unresolved[directory] = [issue, 0]
                    unresolved[directory][1] += 1
                else:
                    used = named or database
                    target = "database_" + _slug(f"{directory}_{used['system']}_{used['host'] or ''}_"
                                                 f"{used['name'] or ''}")
                    nodes.setdefault(target, used)
                    edges.append({**base, "to": target, "kind": "database_access", "resolution": "resolved",
                                  "basis": "configured_address", "evidence": [sink.site, used["evidence"][0]],
                                  "database": detail})
            if "entry_api" not in edges[-1]:
                issues.append({"code": "ENTRY_API_UNRESOLVED", "at": f"/edges/{len(edges) - 1}",
                               "detail": f"No API path confirmed for call at {sink.site['file']}:{sink.site['line']}"})
    for issue, count in unresolved.values():
        issue["detail"] += f" ({count} database_access edge{'s' if count != 1 else ''} without a destination)"
    return edges
