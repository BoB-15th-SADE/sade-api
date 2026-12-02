"""HTTP routes of Laravel, Symfony and Slim 4 projects, read statically from their registration code.

Laravel  route files loaded by bootstrap/app.php `->withRouting(web:, api:, apiPrefix:, health:, then:, using:)` or by
         a service provider (`Route::prefix('api')->group(base_path('routes/api.php'))`); Route::get/post/put/patch/
         delete/options/any/match/view/redirect/permanentRedirect, resource/apiResource/resources/apiResources
         (+ only/except/parameters/shallow, nested a.b), singleton/apiSingleton (+ creatable/destroyable),
         prefix/middleware/withoutMiddleware/can/controller/namespace/group (closure, file or attribute array), require
         of a route file; controller middleware ($this->middleware() in the constructor, HasMiddleware::middleware()).
Symfony  config/routes.yaml and config/routes/*.yaml: routes with path + controller, imports of controller directories
         or files (#[Route] attributes, @Route annotations) and of other YAML files, with their prefix; class-level
         route prefix and methods, invokable controllers, condition / env / when@env (conditional), #[IsGranted].
Slim 4   $app = AppFactory::create() / Bridge::create() (or a parameter typed Slim\\App / RouteCollectorProxy):
         get/post/put/patch/delete/options/any/map/redirect/group, setBasePath, ->add() middleware.
Optional parts are expanded like Express's: Laravel {id?}, Symfony {page?1}, Slim [/{id}] each give the path with and
without them. A part that is not static (a variable prefix, a computed URI) leaves the path unknown (None) with the
reason; nothing is guessed.
"""

import posixpath
import re
from dataclasses import dataclass, field, replace

import yaml
from tree_sitter import Node

from sade_code_worker.scan.php.source import (FUNCTIONS, Index, PhpFile, argument, array_items, arguments, chain,
                                              is_outermost, named_argument, param_type, parameters, repo_path,
                                              string_value, walk)

VERBS = {"get": ["GET"], "post": ["POST"], "put": ["PUT"], "patch": ["PATCH"], "delete": ["DELETE"],
         "options": ["OPTIONS"], "any": ["*"]}
RESOURCE_ACTIONS = [("index", "GET", ""), ("create", "GET", "/create"), ("store", "POST", ""),
                    ("show", "GET", "/{p}"), ("edit", "GET", "/{p}/edit"), ("update", "PUT", "/{p}"),
                    ("update", "PATCH", "/{p}"), ("destroy", "DELETE", "/{p}")]
SINGLETON_ACTIONS = [("create", "GET", "/create"), ("store", "POST", ""), ("show", "GET", ""),
                     ("edit", "GET", "/edit"), ("update", "PUT", ""), ("update", "PATCH", ""), ("destroy", "DELETE", "")]
LARAVEL_ROUTE = {"Route", "Illuminate\\Support\\Facades\\Route"}
LARAVEL_MIDDLEWARE = "Illuminate\\Routing\\Controllers\\Middleware"
SLIM_RECEIVERS = {"Slim\\App", "Slim\\Routing\\RouteCollectorProxy", "Slim\\Interfaces\\RouteCollectorProxyInterface"}
SLIM_FACTORIES = {"Slim\\Factory\\AppFactory", "DI\\Bridge\\Slim\\Bridge"}
SYMFONY_ROUTE = ("\\Routing\\Attribute\\Route", "\\Routing\\Annotation\\Route")
IRREGULAR = {"people": "person", "men": "man", "women": "woman", "children": "child", "mice": "mouse",
             "feet": "foot", "teeth": "tooth", "geese": "goose"}
OPTIONAL = re.compile(r"\{\w+(?::\w+)?(?:<[^>]*>)?\?[^}]*\}")


@dataclass
class Route:
    framework: str
    methods: list[str]
    path: str | None
    source: dict
    controller: str | None = None            # class name (fully qualified when the code says so)
    action: str | None = None                # method name
    inline: tuple[PhpFile, Node] | None = None
    label: str | None = None                 # a route without handler code (Route::view, redirect, health)
    middleware: list[dict] = field(default_factory=list)
    conditional: str | None = None
    problem: str | None = None               # why the path is unknown


def normalize(path: str) -> str:
    """Route parameters as {name}: Laravel {post:slug}, Symfony {id<\\d+>}, Slim {id:[0-9]+}."""
    path = re.sub(r"\{(\w+)(?::(?:[^{}]|\{[^}]*\})*)?(?:<[^>]*>)?(?:\?[^}]*)?\}", r"{\1}", path)
    return "/" + path.lstrip("/") if path else "/"


def _brackets(path: str) -> list[str]:
    """Slim / FastRoute trailing optional parts: /a[/{b}[/{c}]] -> /a, /a/{b}, /a/{b}/{c}."""
    depth = 0
    for index, char in enumerate(path):
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        elif char == "[" and depth == 0:
            inner = path[index + 1:]
            if not inner.endswith("]"):
                return [path.replace("[", "").replace("]", "")]
            return [path[:index]] + [path[:index] + rest for rest in _brackets(inner[:-1])]
    return [path]


def variants(raw: str | None) -> list[str | None]:
    """Every path a pattern matches: optional trailing parameters ({id?}, {page?1}, [/{id}]) with and without them."""
    if raw is None:
        return [None]
    result = []
    for path in _brackets(raw):
        segments = path.rstrip("/").split("/")
        first = len(segments)
        while first > 1 and OPTIONAL.fullmatch(segments[first - 1]):
            first -= 1
        for end in range(first, len(segments) + 1):
            result.append(normalize("/".join(segments[:end])))
    return list(dict.fromkeys(result))


def _join(parts: list[str]) -> str:
    return "/" + "/".join(part.strip("/") for part in parts if part.strip("/"))


def singular(word: str) -> str:
    # shortcut: regular English plurals and a few irregular ones (Laravel uses Doctrine's inflector); upgrade if
    # resource parameters with unusual plurals matter
    if word in IRREGULAR:
        return IRREGULAR[word]
    if word.endswith("ies") and len(word) > 3:
        return word[:-3] + "y"
    if word.endswith(("sses", "shes", "ches", "xes", "zes", "uses")):
        return word[:-2]
    if word.endswith("s") and not word.endswith("ss"):
        return word[:-1]
    return word


def _condition(file: PhpFile, node: Node) -> str | None:
    """The `if` / `switch` / ternary around a registration, as source text."""
    current = node.parent
    while current is not None and current.type not in FUNCTIONS | {"method_declaration", "function_definition"}:
        if current.type in {"if_statement", "switch_statement", "conditional_expression", "else_if_clause",
                            "else_clause", "match_expression"}:
            test = current.child_by_field_name("condition") or current.named_children[0]
            return f"{file.text(test)[:200]} at {file.path}:{file.line(current)}"
        current = current.parent
    return None


def _strings(file: PhpFile, node: Node | None) -> list[str] | None:
    """A static string or array of static strings; None when any part is not static."""
    items = array_items(node)
    values = [string_value(file, value) for _, value in items] if items is not None else \
        [string_value(file, node)] if node is not None else []
    return None if None in values else values


def _middleware(file: PhpFile, node: Node | None, scope: str) -> list[dict]:
    """Middleware names ('auth:sanctum' -> auth with ["sanctum"]); one unresolved item when not static."""
    if node is None:
        return []
    items = array_items(node)
    values = [value for _, value in items] if items is not None else [node]
    texts = [string_value(file, value) for value in values]
    if None in texts:
        return [{"name": file.text(node)[:200], "arguments": None, "source": file.site(node), "scope": scope}]
    result = []
    for value, text in zip(values, texts):
        name, _, args = text.partition(":")
        item = {"name": name.rsplit("\\", 1)[-1], "arguments": [a for a in args.split(",") if a] if args else [],
                "source": file.site(node), "scope": scope}
        if value.type == "class_constant_access_expression":
            item["class"] = name               # Authenticate::class: decided by what the class is, not its name
        result.append(item)
    return result


def _class_name(file: PhpFile, node: Node | None) -> str | None:
    """X::class (resolved by the file's imports) or a string (already fully qualified in PHP)."""
    value = string_value(file, node)
    if value is None:
        return None
    return value if node.type == "class_constant_access_expression" else value.lstrip("\\")


# ---------------------------------------------------------------- Laravel

@dataclass
class _Group:
    prefix: list[str | None] = field(default_factory=list)
    middleware: list[dict] = field(default_factory=list)
    without: set[str] = field(default_factory=set)
    namespace: str | None = None
    controller: str | None = None
    conditional: str | None = None


class Laravel:
    def __init__(self, index: Index, project: str):
        self.index, self.project = index, project
        self.helpers = {"base_path": project, "app_path": posixpath.join(project, "app")}
        self.routes: list[Route] = []
        self.issues: list[dict] = []
        self.loaded: set[str] = set()
        self.loading: list[str] = []

    def _in(self, path: str) -> bool:
        return self.project == "." or path.startswith(self.project + "/")

    def scan(self) -> None:
        loaders = 0
        bootstrap = self.index.files.get(posixpath.normpath(posixpath.join(self.project, "bootstrap/app.php")))
        if bootstrap is not None:
            loaders += self._with_routing(bootstrap)
        for path, file in sorted(self.index.files.items()):
            if self._in(path) and "/Providers/" in "/" + path and b"Route::" in file.source:
                before = len(self.loaded)
                self._region(file, file.root, _Group())
                loaders += len(self.loaded) > before
        prefix = posixpath.join(self.project, "routes") + "/" if self.project != "." else "routes/"
        for path in sorted(self.index.files):
            name = posixpath.basename(path)
            if not path.startswith(prefix) or path in self.loaded or name in {"console.php", "channels.php"}:
                continue
            if loaders:
                self.issues.append({"code": "CONTROLLER_NOT_IN_APPLICATION", "at": "/apis",
                                    "detail": f"No route loader the scan reads loads {path}; its routes are not listed"})
            else:
                self.issues.append({"code": "APPLICATION_SCAN_UNRESOLVED", "at": "/apis",
                                    "detail": f"No Laravel route loader (bootstrap/app.php withRouting or a service "
                                              f"provider group) was found for {path}; its routes are not listed"})
        for route in self.routes:
            if route.controller and route.action:
                route.middleware = [*route.middleware, *controller_middleware(self.index, route.controller, route.action)]

    def _with_routing(self, file: PhpFile) -> int:
        found = 0
        for node in walk(file.root):
            if node.type != "member_call_expression" or file.text(node.child_by_field_name("name")) != "withRouting":
                continue
            if any(name is None for name, _ in arguments(file, node)):
                self.issues.append({"code": "APPLICATION_SCAN_UNRESOLVED", "at": "/apis",
                                    "detail": f"withRouting with positional arguments at {file.path}:{file.line(node)} "
                                              f"is not read; routes it loads are not listed"})
                continue
            args = dict(arguments(file, node))
            api_prefix = string_value(file, args["apiPrefix"]) if "apiPrefix" in args else "api"
            for key, group in (("web", _Group(middleware=[{"name": "web", "arguments": [], "scope": "route_class",
                                                            "source": file.site(node)}])),
                               ("api", _Group(prefix=[api_prefix], middleware=[
                                   {"name": "api", "arguments": [], "scope": "route_class", "source": file.site(node)}]))):
                if key in args:
                    found += 1
                    self._load(file, args[key], group)
            if "health" in args:
                health = string_value(file, args["health"])
                self.routes.append(Route("laravel", ["GET"], normalize(health) if health is not None else None,
                                         file.site(args["health"]), label="health",
                                         problem=None if health is not None else "health route path is not static"))
            for key in ("then", "using"):
                if key in args and args[key].type in FUNCTIONS:
                    found += 1
                    self._region(file, args[key].child_by_field_name("body"), _Group())
        return found

    def _load(self, file: PhpFile, node: Node, group: _Group) -> None:
        values = array_items(node)
        for value in [v for _, v in values] if values is not None else [node]:
            path = repo_path(string_value(file, value, self.helpers))
            target = self.index.files.get(path) if path else None
            if target is None:
                self.issues.append({"code": "APPLICATION_SCAN_UNRESOLVED", "at": "/apis",
                                    "detail": f"Route file {file.text(value)[:200]} loaded at {file.path}:"
                                              f"{file.line(value)} is not a file the scan read; its routes are not listed"})
                continue
            if path in self.loading:
                continue
            self.loaded.add(path)
            self.loading.append(path)
            self._region(target, target.root, group)
            self.loading.pop()

    def _region(self, file: PhpFile, node: Node | None, group: _Group) -> None:
        """Every route registration below `node` (statements, closures of service providers, require of files)."""
        if node is None:
            return
        stack = [node]                      # an arrow function's body is the registration itself
        while stack:
            current = stack.pop()
            if current.type in {"member_call_expression", "scoped_call_expression"} and is_outermost(current):
                kind, root, _ = chain(current)
                if kind == "static" and file.resolve(file.text(root)) in LARAVEL_ROUTE:
                    self._chain(file, current, replace(group, conditional=group.conditional
                                                       or _condition(file, current)))
                    continue
            if current.type in {"require_expression", "require_once_expression", "include_expression",
                                "include_once_expression"} and current.named_children:
                self._load(file, current.named_children[0], group)
                continue
            stack.extend(reversed(current.children))

    def _chain(self, file: PhpFile, node: Node, outer: _Group) -> None:
        group = replace(outer, prefix=list(outer.prefix), middleware=list(outer.middleware), without=set(outer.without))
        created: list[Route] = []
        resources: list[dict] = []
        route_middleware: list[dict] = []
        route_without: set[str] = set()
        for name, call in chain(node)[2]:
            lname = name.lower()
            defined = bool(created or resources)
            scope = "route_method" if defined else "route_class"
            if lname in VERBS or lname in {"match", "view", "redirect", "permanentredirect"}:
                offset = 1 if lname == "match" else 0
                if lname == "match":
                    methods = _strings(file, argument(file, call, 0, "methods"))
                    methods = [m.upper() for m in methods] if methods else []
                else:
                    methods = VERBS.get(lname, ["GET"] if lname == "view" else ["*"])
                uri = string_value(file, argument(file, call, offset, "uri"))
                created.extend(self._route(file, call, group, methods or [None], uri,
                                           argument(file, call, offset + 1, "action"), lname))
            elif lname in {"resource", "apiresource", "singleton", "apisingleton"}:
                resources.append(self._resource_spec(file, call, group, argument(file, call, 0, "name"),
                                                     argument(file, call, 1, "controller"), lname))
            elif lname in {"resources", "apiresources", "singletons", "apisingletons"}:
                for key, value in array_items(argument(file, call, 0)) or []:
                    resources.append(self._resource_spec(file, call, group, key, value, lname[:-1]))
            elif lname in {"only", "except"} and resources:
                values = _strings(file, argument(file, call, 0)) if len(arguments(file, call)) == 1 else \
                    [string_value(file, value) for _, value in arguments(file, call)]
                for resource in resources:
                    if lname == "only":
                        resource["only"] = set(values or [])
                    else:
                        resource["except"] |= set(values or [])
            elif lname in {"parameters", "parameter"} and resources:
                pairs = array_items(argument(file, call, 0)) if lname == "parameters" else \
                    [(argument(file, call, 0), argument(file, call, 1))]
                for key, value in pairs or []:
                    for resource in resources:
                        resource["parameters"][string_value(file, key)] = string_value(file, value)
            elif lname in {"shallow", "creatable", "destroyable"} and resources:
                for resource in resources:
                    resource[lname] = True
            elif lname == "prefix" and not defined:
                group.prefix.append(string_value(file, argument(file, call, 0)))
            elif lname == "middleware":
                (route_middleware if defined else group.middleware).extend(
                    _middleware(file, argument(file, call, 0), scope))
            elif lname == "can":
                ability = string_value(file, argument(file, call, 0))
                (route_middleware if defined else group.middleware).append(
                    {"name": "can", "arguments": [ability] if ability else None, "source": file.site(call),
                     "scope": scope})
            elif lname == "withoutmiddleware":
                names = {item["name"] for item in _middleware(file, argument(file, call, 0), scope)}
                (route_without if defined else group.without).update(names)
            elif lname == "namespace" and not defined:
                group.namespace = string_value(file, argument(file, call, 0))
            elif lname == "controller" and not defined:
                group.controller = _class_name(file, argument(file, call, 0))
            elif lname == "group":
                args = [value for _, value in arguments(file, call)]
                if len(args) == 2 and array_items(args[0]) is not None:
                    self._attributes(file, args[0], group)
                body = args[-1] if args else None
                if body is not None and body.type in FUNCTIONS:
                    self._region(file, body.child_by_field_name("body"), group)
                elif body is not None:
                    self._load(file, body, group)
        for resource in resources:
            created.extend(self._resource(file, resource, group))
        for route in created:
            removed = group.without | route_without
            route.middleware = [item for item in [*route.middleware, *route_middleware] if item["name"] not in removed]
        self.routes.extend(created)

    def _attributes(self, file: PhpFile, node: Node, group: _Group) -> None:
        """Route::group(['prefix' => …, 'middleware' => …, 'namespace' => …], …)."""
        for key, value in array_items(node) or []:
            key = string_value(file, key)
            if key == "prefix":
                group.prefix.append(string_value(file, value))
            elif key == "middleware":
                group.middleware.extend(_middleware(file, value, "route_class"))
            elif key == "namespace":
                group.namespace = string_value(file, value)
            elif key == "excluded_middleware":
                group.without.update(item["name"] for item in _middleware(file, value, "route_class"))

    def _route(self, file, call, group, methods, uri, action, kind) -> list[Route]:
        problem = "route group prefix is not static" if None in group.prefix else \
            "route URI is not static" if uri is None else None
        paths = [None] if problem else variants(_join([*group.prefix, uri]))
        base = Route("laravel", [], None, file.site(call), middleware=list(group.middleware),
                     conditional=group.conditional, problem=problem)
        if kind in {"view", "redirect", "permanentredirect"}:
            base.label = "view" if kind == "view" else "redirect"
        elif action is not None and action.type in FUNCTIONS:
            base.inline = (file, action)
        elif action is not None:
            items = array_items(action)
            if items is not None and len(items) == 2:
                base.controller, base.action = _class_name(file, items[0][1]), string_value(file, items[1][1])
            else:
                text = string_value(file, action)
                if text and "@" in text:
                    controller, base.action = text.split("@", 1)
                    base.controller = self._namespaced(controller, group)
                elif text and group.controller:
                    base.controller, base.action = group.controller, text
                elif text and action.type == "class_constant_access_expression":
                    base.controller, base.action = text, "__invoke"
                elif text:
                    base.controller, base.action = self._namespaced(text, group), "__invoke"
        return [replace(base, methods=[method] if method else [], path=path, middleware=list(base.middleware))
                for path in paths for method in methods]

    @staticmethod
    def _namespaced(name: str, group: _Group) -> str:
        if group.namespace and not name.startswith("\\"):
            return group.namespace.strip("\\") + "\\" + name
        return name.lstrip("\\")

    def _resource_spec(self, file, call, group, name_node, controller_node, kind) -> dict:
        controller = _class_name(file, controller_node)
        if controller and controller_node.type in {"string", "encapsed_string"}:
            controller = self._namespaced(controller, group)
        return {"call": call, "name": string_value(file, name_node), "controller": controller,
                "api": kind.startswith("api"), "singleton": kind.endswith("singleton"), "only": None,
                "except": set(), "parameters": {}, "shallow": False, "creatable": False, "destroyable": False}

    def _resource(self, file: PhpFile, resource: dict, group: _Group) -> list[Route]:
        name, controller = resource["name"], resource["controller"]
        site = file.site(resource["call"])
        if name is None or None in group.prefix:
            return [Route("laravel", [], None, site, controller=controller, middleware=list(group.middleware),
                          conditional=group.conditional,
                          problem="resource name is not static" if name is None else "route group prefix is not static")]
        prefix, _, name = name.rpartition("/")
        parts = name.split(".")
        params = [resource["parameters"].get(part) or singular(part).replace("-", "_") for part in parts]
        nested = "/".join(f"{part}/{{{param}}}" for part, param in zip(parts[:-1], params[:-1]))
        base = _join([*group.prefix, prefix, nested, parts[-1]])
        member = _join([*group.prefix, prefix, parts[-1]]) if resource["shallow"] else base
        routes = []
        if resource["singleton"]:
            actions = [(a, m, s) for a, m, s in SINGLETON_ACTIONS if a in {"show", "update"}
                       or (a == "edit" and not resource["api"])
                       or (a in {"create", "store"} and resource["creatable"] and not
                           (resource["api"] and a == "create"))
                       or (a == "destroy" and (resource["creatable"] or resource["destroyable"]))]
        else:
            actions = [(a, m, s) for a, m, s in RESOURCE_ACTIONS if not (resource["api"] and a in {"create", "edit"})]
        for action, method, suffix in actions:
            if (resource["only"] is not None and action not in resource["only"]) or action in resource["except"]:
                continue
            uri = (member if "{p}" in suffix else base) + suffix.replace("{p}", "{" + params[-1] + "}")
            routes.append(Route("laravel", [method], normalize(uri), site, controller=controller, action=action,
                                middleware=list(group.middleware), conditional=group.conditional))
        return routes


def controller_middleware(index: Index, controller: str, action: str) -> list[dict]:
    """Middleware a Laravel controller declares for one action: $this->middleware(…)->only/except(…) in the
    constructor (Laravel 10 and before) and the static middleware() of HasMiddleware (Laravel 11)."""
    result: list[dict] = []
    for name in index.lineage(index.find(controller).fqcn if index.find(controller) else controller):
        cls = index.classes.get(name)
        if cls is None:
            continue
        file = cls.file
        constructor = cls.methods.get("__construct")
        for node in walk(constructor) if constructor is not None else []:
            if node.type != "member_call_expression" or not is_outermost(node):
                continue
            kind, root, calls = chain(node)
            if kind != "object" or file.text(root) != "$this" or calls[0][0] != "middleware":
                continue
            only = except_ = None
            for call_name, call in calls[1:]:
                values = _strings(file, argument(file, call, 0)) if len(arguments(file, call)) == 1 else \
                    [string_value(file, value) for _, value in arguments(file, call)]
                if call_name == "only":
                    only = values
                elif call_name == "except":
                    except_ = values
            for key, value in array_items(argument(file, calls[0][1], 1)) or []:   # middleware(x, ['except' => …])
                if string_value(file, key) in {"only", "except"}:
                    values = _strings(file, value)
                    only, except_ = (values, except_) if string_value(file, key) == "only" else (only, values)
            if _applies(action, only, except_):
                result.extend(_middleware(file, argument(file, calls[0][1], 0), "handler_class"))
        static = cls.methods.get("middleware")
        if static is not None and "static" in file.text(static).split("(", 1)[0]:
            returns = [n for n in walk(static) if n.type == "return_statement" and n.named_children]
            items = array_items(returns[0].named_children[0]) if len(returns) == 1 else None
            if items is None:
                result.append({"name": "middleware()", "arguments": None, "source": file.site(static),
                               "scope": "handler_class"})
                continue
            for _, value in items:
                if value.type == "object_creation_expression" and \
                        file.resolve(file.text(value.named_children[0])) == LARAVEL_MIDDLEWARE:
                    only, except_ = (_strings(file, named_argument(file, value, key))
                                     if named_argument(file, value, key) is not None else None
                                     for key in ("only", "except"))
                    if _applies(action, only, except_):
                        result.extend(_middleware(file, argument(file, value, 0, "middleware"), "handler_class"))
                elif value.type in FUNCTIONS:
                    result.append({"name": "(inline middleware)", "arguments": None, "source": file.site(value),
                                   "scope": "handler_class"})
                else:
                    result.extend(_middleware(file, value, "handler_class"))
    return result


def _applies(action: str, only: list[str] | None, except_: list[str] | None) -> bool:
    return (only is None or action in only) and (except_ is None or action not in except_)


# ---------------------------------------------------------------- Symfony

class Symfony:
    def __init__(self, index: Index, files: dict[str, str], project: str):
        self.index, self.files, self.project = index, files, project
        self.routes: list[Route] = []
        self.issues: list[dict] = []
        self.seen: set[tuple] = set()
        self.loaded: set[str] = set()

    def scan(self) -> None:
        config = posixpath.normpath(posixpath.join(self.project, "config"))
        found = [path for path in sorted(self.files) if path.endswith((".yaml", ".yml")) and (
            path in {config + "/routes.yaml", config + "/routes.yml"}
            or posixpath.dirname(path) == config + "/routes")]
        for path in found:
            if path not in self.loaded:
                self._yaml(path, None, "")
        if posixpath.join(config, "routes.php") in self.files:
            self.issues.append({"code": "APPLICATION_SCAN_UNRESOLVED", "at": "/apis",
                                "detail": f"Routes configured in PHP ({config}/routes.php) are not read"})
        if not found and any(b"Route" in file.source for path, file in self.index.files.items()
                             if self.project == "." or path.startswith(self.project + "/")):
            self.issues.append({"code": "APPLICATION_SCAN_UNRESOLVED", "at": "/apis",
                                "detail": f"No config/routes.yaml or config/routes/*.yaml in {self.project}; "
                                          f"routes declared on controllers are not listed"})

    def _yaml(self, path: str, condition: str | None, prefix: str | None) -> None:
        self.loaded.add(path)
        text = self.files.get(path)
        try:
            document = yaml.safe_load(text) if text is not None else None
        except yaml.YAMLError:
            self.issues.append({"code": "CONFIG_PARSE", "at": "/apis", "detail": f"Cannot parse routes in {path}"})
            return
        if not isinstance(document, dict):
            return
        lines = text.splitlines()

        def line_of(key: str) -> int:
            return next((number for number, line in enumerate(lines, 1) if re.match(rf"\s*{re.escape(key)}\s*:", line)), 1)

        entries = []
        for key, value in document.items():
            if isinstance(key, str) and key.startswith("when@") and isinstance(value, dict):
                entries.extend((k, v, f"APP_ENV is {key[5:]} ({path}:{line_of(key)})") for k, v in value.items())
            else:
                entries.append((key, value, condition))
        for key, value, cond in entries:
            if not isinstance(value, dict):
                continue
            site = {"file": path, "line": line_of(str(key))}
            if isinstance(value.get("condition"), str):
                cond = (cond + "; " if cond else "") + f"{value['condition'][:200]} ({path}:{site['line']})"
            local = value.get("prefix", "")
            joined = None if prefix is None or not isinstance(local, str) else prefix + local
            if "resource" in value:
                self._import(path, value, site, cond, joined)
            elif "path" in value:
                raw = value["path"]
                methods = value.get("methods")
                methods = methods.split("|") if isinstance(methods, str) else methods if isinstance(methods, list) else ["*"]
                controller = value.get("controller") or (value.get("defaults") or {}).get("_controller")
                static = isinstance(raw, str) and prefix is not None
                base = Route("symfony", [str(m).upper() for m in methods], None, site, conditional=cond,
                             problem=None if static else "localized or prefixed path")
                if isinstance(controller, str):
                    base.controller, _, action = controller.partition("::")
                    base.action = action or "__invoke"
                for full in variants(prefix + raw) if static else [None]:
                    for method in base.methods:
                        self._add(replace(base, path=full, methods=[method]))

    def _import(self, path: str, value: dict, site: dict, condition: str | None, prefix: str | None) -> None:
        resource, kind = value["resource"], value.get("type")
        if isinstance(resource, dict):
            resource = resource.get("path")
        if not isinstance(resource, str):
            return
        if resource == "routing.controllers":
            # Symfony 7.1+: the controller services, i.e. the classes under src/ (services.yaml App\ resource)
            source = posixpath.normpath(posixpath.join(self.project, "src"))
            classes = [c for c in self.index.classes.values() if c.file.path.startswith(source + "/")]
            for cls in classes:
                self._controller(cls, prefix, condition)
            if not classes:
                self._import_empty(path, resource, site, condition)
            return
        target = posixpath.normpath(posixpath.join(posixpath.dirname(path), resource))
        if resource.startswith("@") or kind not in {None, "attribute", "annotation", "yaml"}:
            if condition is None:
                self.issues.append({"code": "APPLICATION_SCAN_UNRESOLVED", "at": "/apis",
                                    "detail": f"Route import {resource} (type {kind}) at {path}:{site['line']} is not "
                                              f"read; its routes are not listed"})
            return
        if target.endswith((".yaml", ".yml")):
            if target in self.files:
                self._yaml(target, condition, prefix)
            else:
                self._import_empty(path, resource, site, condition)
            return
        matched = False
        for file_path, file in sorted(self.index.files.items()):
            if file_path == target or file_path.startswith(target.rstrip("/") + "/"):
                matched = True
                for cls in [c for c in self.index.classes.values() if c.file is file]:
                    self._controller(cls, prefix, condition)
        if not matched:
            self._import_empty(path, resource, site, condition)

    def _import_empty(self, path: str, resource: str, site: dict, condition: str | None) -> None:
        """An import whose resource matches no file the scan read (a glob, a missing folder): its routes are not
        listed, and the scan says so instead of reporting no APIs without a reason."""
        if condition is None:
            self.issues.append({"code": "APPLICATION_SCAN_UNRESOLVED", "at": "/apis",
                                "detail": f"Route import {resource} at {path}:{site['line']} matches no file the scan "
                                          f"read; its routes are not listed"})

    @staticmethod
    def _attributes(file: PhpFile, node: Node, wanted: tuple[str, ...]) -> list[Node]:
        found = []
        for child in node.named_children:
            if child.type != "attribute_list":
                continue
            for attribute in walk(child):
                if attribute.type == "attribute" and attribute.named_children:
                    name = file.resolve(file.text(attribute.named_children[0]))
                    if name.endswith(wanted):
                        found.append(attribute)
        return found

    @staticmethod
    def _route_args(file: PhpFile, attribute: Node) -> tuple[str | None, list[str] | None, str | None]:
        """(path, methods, condition) of one #[Route]."""
        args = {}
        params = attribute.child_by_field_name("parameters")
        positional = 0
        for arg in params.named_children if params is not None else []:
            if arg.type != "argument" or not arg.named_children:
                continue
            name = arg.child_by_field_name("name")
            key = file.text(name) if name is not None else ("path" if positional == 0 else None)
            positional += name is None
            args[key] = arg.named_children[-1]
        path = string_value(file, args["path"]) if "path" in args else ""
        methods = [m.upper() for m in _strings(file, args["methods"]) or []] if "methods" in args else None
        conditions = []
        for key in ("condition", "env"):
            if key in args:
                value = string_value(file, args[key])
                conditions.append(f"{key} {value if value is not None else file.text(args[key])[:200]} "
                                  f"({file.path}:{file.line(attribute)})")
        return path, methods, "; ".join(conditions) or None

    @staticmethod
    def _annotations(file: PhpFile, node: Node) -> list[tuple[str, list[str] | None, str | None, int]]:
        comment = node.prev_named_sibling
        while comment is not None and comment.type == "attribute_list":
            comment = comment.prev_named_sibling
        if comment is None or comment.type != "comment":
            return []
        text = file.text(comment)
        found = []
        for match in re.finditer(r"@Route\(\s*(?:path\s*=\s*)?\"([^\"]*)\"([^)]*)\)", text):
            methods = re.search(r"methods\s*=\s*\{([^}]*)\}", match.group(2))
            found.append((match.group(1), [m.strip().strip("\"'").upper() for m in methods.group(1).split(",")]
                          if methods else None, None, file.line(comment) + text.count("\n", 0, match.start())))
        return found

    def _declared(self, file: PhpFile, node: Node) -> list[tuple[str | None, list[str] | None, str | None, int]]:
        return [(*self._route_args(file, a), file.line(a)) for a in self._attributes(file, node, SYMFONY_ROUTE)] \
            + self._annotations(file, node)

    def _controller(self, cls, prefix: str | None, condition: str | None) -> None:
        file = cls.file
        heads = self._declared(file, cls.node) or [("", None, None, None)]
        guards = self._granted(file, cls.node, "handler_class")
        declared = {name: self._declared(file, method) for name, method in cls.methods.items()}
        for head_path, head_methods, head_condition, head_line in heads:
            for name, routes in declared.items():
                for path, methods, method_condition, line in routes:
                    self._emit(cls, name, prefix, head_path, path, methods or head_methods, line,
                               _conditions(condition, head_condition, method_condition),
                               guards + self._granted(file, cls.methods[name], "handler_method"))
            if not any(declared.values()) and "__invoke" in cls.methods and head_line is not None:
                self._emit(cls, "__invoke", prefix, "", head_path, head_methods, head_line,
                           _conditions(condition, head_condition), guards)

    def _emit(self, cls, action, prefix, head, path, methods, line, condition, guards) -> None:
        static = prefix is not None and head is not None and path is not None
        base = Route("symfony", methods or ["*"], None, {"file": cls.file.path, "line": line}, controller=cls.fqcn,
                     action=action, middleware=guards, conditional=condition,
                     problem=None if static else "route path is not static")
        for full in variants(prefix + head + path) if static else [None]:
            for method in base.methods:
                self._add(replace(base, path=full, methods=[method]))

    def _granted(self, file: PhpFile, node: Node, scope: str) -> list[dict]:
        result = []
        for attribute in self._attributes(file, node, ("\\IsGranted", "IsGranted")):
            params = attribute.child_by_field_name("parameters")
            first = next((a.named_children[-1] for a in params.named_children if a.named_children), None) \
                if params is not None else None
            value = string_value(file, first)
            result.append({"name": "IsGranted", "arguments": [value] if value else None if first is not None else [],
                           "source": file.site(attribute), "scope": scope, "access": True})
        return result

    def _add(self, route: Route) -> None:
        key = (tuple(route.methods), route.path, route.controller, route.action, route.source["line"])
        if key not in self.seen:
            self.seen.add(key)
            self.routes.append(route)


def _conditions(*values: str | None) -> str | None:
    return "; ".join(value for value in values if value) or None


# ---------------------------------------------------------------- Slim

class Slim:
    def __init__(self, index: Index, project: str):
        self.index, self.project = index, project
        self.routes: list[Route] = []
        self.issues: list[dict] = []
        self.handled: set[int] = set()
        self.base_paths: set[str | None] = set()

    def scan(self) -> None:
        for path, file in sorted(self.index.files.items()):
            if not (self.project == "." or path.startswith(self.project + "/")):
                continue
            for node in walk(file.root):
                if node.type in {"program", "function_definition", "method_declaration", *FUNCTIONS} \
                        and node.id not in self.handled:
                    receivers = self._receivers(file, node)
                    if receivers:
                        self._scope(file, node, receivers, [], [])
        if len(self.base_paths) > 1 or None in self.base_paths:
            for route in self.routes:
                route.path, route.problem = None, "Slim base path (setBasePath) is not one static value"
            self.issues.append({"code": "PATH_PREFIX_UNRESOLVED", "at": "/apis",
                                "detail": f"setBasePath in {self.project} is not one static value; Slim paths unknown"})
        elif self.base_paths:
            base = next(iter(self.base_paths)).rstrip("/")
            for route in self.routes:
                if route.path is not None:
                    route.path = normalize(base + route.path)

    def _receivers(self, file: PhpFile, scope: Node) -> set[str]:
        names = set()
        if scope.type != "program":
            for param in parameters(scope):
                kind, _ = param_type(file, param)
                if kind in SLIM_RECEIVERS:
                    names.add(file.text(param.child_by_field_name("name")))
        for node in self._own(scope):
            if node.type == "assignment_expression":
                right = node.child_by_field_name("right")
                if right is not None and right.type == "scoped_call_expression" and \
                        file.resolve(file.text(right.child_by_field_name("scope"))) in SLIM_FACTORIES:
                    names.add(file.text(node.child_by_field_name("left")))
        return names

    @staticmethod
    def _own(scope: Node):
        """Nodes of a function scope, not those of the functions nested in it."""
        stack = list(reversed(scope.children))
        while stack:
            node = stack.pop()
            yield node
            if node.type not in FUNCTIONS | {"function_definition", "method_declaration", "class_declaration"}:
                stack.extend(reversed(node.children))

    def _scope(self, file, scope, receivers, prefix, middleware) -> None:
        for node in self._own(scope):
            if node.type != "member_call_expression" or not is_outermost(node):
                continue
            kind, root, calls = chain(node)
            if kind != "object" or file.text(root) not in receivers or not calls:
                continue
            name, call = calls[0]
            name = name.lower()
            chained = [item for extra, extra_call in calls[1:] if extra.lower() == "add"
                       for item in _middleware_ref(file, extra_call, "route_method")]
            if name == "setbasepath":
                self.base_paths.add(string_value(file, argument(file, call, 0)))
            elif name == "group":
                pattern = string_value(file, argument(file, call, 0))
                body = argument(file, call, 1)
                group_mw = [{**item, "scope": "route_class"} for item in chained]
                if body is None or body.type not in FUNCTIONS:
                    self.issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                                        "detail": f"Slim group callable at {file.path}:{file.line(call)} is not an "
                                                  f"inline function; its routes are not listed"})
                    continue
                self.handled.add(body.id)
                inner = {file.text(p.child_by_field_name("name")) for p in parameters(body)[:1]}
                self._scope(file, body, inner, [*prefix, pattern], [*middleware, *group_mw])
            elif name in VERBS or name in {"map", "redirect"}:
                offset = 1 if name == "map" else 0
                if name == "map":
                    methods = [m.upper() for m in _strings(file, argument(file, call, 0)) or []]
                else:
                    methods = VERBS.get(name, ["GET"])
                pattern = string_value(file, argument(file, call, offset))
                static = None not in prefix and pattern is not None
                route = Route("slim", [], None, file.site(call), middleware=[*middleware, *chained],
                              conditional=_condition(file, call), label="redirect" if name == "redirect" else None,
                              problem=None if static else "route pattern or group prefix is not static")
                if name != "redirect":
                    self._handler(file, route, argument(file, call, offset + 1))
                # Slim joins a group pattern and a route pattern as plain strings ("/v1" + "items" is "/v1items")
                for path in variants("".join(prefix) + pattern) if static else [None]:
                    for method in methods or [None]:
                        self.routes.append(replace(route, path=path, methods=[method] if method else []))

    @staticmethod
    def _handler(file: PhpFile, route: Route, handler: Node | None) -> None:
        if handler is None:
            return
        if handler.type in FUNCTIONS:
            route.inline = (file, handler)
            return
        items = array_items(handler)
        if items is not None and len(items) == 2:
            route.controller, route.action = _class_name(file, items[0][1]), string_value(file, items[1][1])
            return
        text = _class_name(file, handler)
        if text:
            route.controller, _, action = text.partition(":")
            route.action = action or "__invoke"


def _middleware_ref(file: PhpFile, call: Node, scope: str) -> list[dict]:
    value = argument(file, call, 0)
    if value is None:
        return []
    name = _class_name(file, value)
    if value.type == "object_creation_expression" and value.named_children:
        name = file.resolve(file.text(value.named_children[0]))
    return [{"name": (name or file.text(value)[:200]).rsplit("\\", 1)[-1], "arguments": [] if name else None,
             "source": file.site(value), "scope": scope}]
