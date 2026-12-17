"""Personal request values of FastAPI handlers followed to the response, a log, a database (PostgreSQL, Redis) or an
outbound HTTP call. Same rules (sade_common.sensitive joined with the team's saved Data Types) and the same output
shape as Spring, Node.js and PHP (code.privacy_taint per API, code_flow privacy_flows).

source       handler parameters that carry request data: path / query / header / cookie / body / form values
             (Query() / Header() / Cookie() / Body() / Form() / Path(), also inside Annotated[...]), Pydantic models
             by field (dto.email -> email, dto.address.city -> address.city; EmailStr is email, SecretStr a
             password), dict bodies read by key, Depends() functions and classes (their own parameters, run like the
             handler), security schemes (the token is a credential), and the Request object read explicitly
             (request.headers["x"], request.query_params.get("k"), await request.json()["k"]). DB reads, settings and
             constants are not sources.
propagation  assignment, tuple unpacking, attributes and keys of dict / list / tuple literals, project functions and
             methods (arguments -> parameters, return values, what a method sets on self), construction of Pydantic /
             ORM / dataclass objects (keywords, **obj), model_dump() / dict() / json() / jsonable_encoder / str() /
             lower() / upper() / strip(): the whole value; f-strings with other text, + and %, format, join,
             slicing, replace and split: a part (fragment); len, bool, comparisons, arithmetic, hashlib / hmac /
             bcrypt / passlib / argon2 / uuid: nothing.
sinks        the handler's return value, JSONResponse / Response classes, HTTPException(detail=); logging and its
             getLogger loggers, print, structlog, loguru; the HTTP, Redis and SQL calls code_flow records (same call
             site: file, line, call start byte, entry API) and SQLAlchemy Session add / add_all / merge / execute;
             BackgroundTasks.add_task(fn, value) followed into fn (bg).
Anything not followed makes the API `partial` with the reason in `unresolved`: a personal value given to a function
outside the project or to a method whose target is not known (call_target_unresolved), a request map whose keys are
not known reaching a sink (request_map_unresolved), a middleware of the app not read (middleware_not_traced; the
project's own middleware runs before each API with the request, P-1 E-4), a handler the
reader failed on (handler_body_unresolved) and the limits (analysis_limit, finding_limit). privacy.md P-4 E-13 names
no other reason: what the reader does not follow (an upload, keys dumped by alias, a response filter that is not a
literal) is analysis_limit.
Nothing of a value is written: flows name fields, types, files and lines.
"""

import re
from dataclasses import dataclass, field, replace

from sade_code_worker.scan.return_summary import return_indices
from sade_code_worker.scan.ir.sanitize import safe_env, safe_text
from sade_code_worker.scan.python import access
from sade_code_worker.scan.python.source import arguments, local_scope, parameters, string_value, walk
from sade_code_worker.scan.spring_boot.privacy_flows import person_type

MAX_DEPTH = 8               # project functions on the stack
MAX_FRAMES = 3000           # function bodies run for one API
MAX_FINDINGS = 32
MAX_SCAN_FLOWS = 2000
MODEL_DEPTH = 4             # nested request models expanded
LOOP_PASSES = 2

ONE_WAY_ROOTS = {"hashlib", "hmac", "bcrypt", "passlib", "argon2", "uuid"}
KEEP_FUNCTIONS = {"str", "repr", "dict", "list", "tuple", "set", "frozenset", "sorted", "reversed", "copy.copy",
                  "copy.deepcopy", "json.dumps", "json.loads", "dataclasses.asdict",
                  "fastapi.encoders.jsonable_encoder", "fastapi.jsonable_encoder"}
CUT_FUNCTIONS = {"len", "bool", "int", "float", "hash", "isinstance", "issubclass", "id", "abs", "round", "type",
                 "callable", "any", "all", "sum", "range", "enumerate", "zip", "getattr", "hasattr"}
KEEP_METHODS = {"model_dump", "dict", "json", "model_dump_json", "copy", "model_copy", "lower", "upper", "strip",
                "lstrip", "rstrip", "casefold", "title", "capitalize", "encode", "decode", "items", "values",
                "keys", "pop", "get_secret_value"}
FRAGMENT_METHODS = {"replace", "split", "rsplit", "splitlines", "partition", "rpartition", "format", "join",
                    "removeprefix", "removesuffix", "zfill", "ljust", "rjust", "center", "format_map"}
CUT_METHODS = {"startswith", "endswith", "isdigit", "isalpha", "isalnum", "isnumeric", "isdecimal", "isspace",
               "islower", "isupper", "count", "find", "rfind", "index", "rindex"}
MUTATORS = {"append", "extend", "add", "update", "insert", "setdefault", "appendleft"}
RESPONSE_CLASSES = {"JSONResponse", "ORJSONResponse", "UJSONResponse", "HTMLResponse", "PlainTextResponse", "Response",
                    "StreamingResponse"}
LOG_LEVELS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "fatal", "log", "msg", "success",
              "trace"}
LOG_ROOTS = {"logging", "structlog", "loguru"}
LOGGER_FACTORIES = {"logging.getLogger", "structlog.get_logger", "structlog.getLogger", "structlog.stdlib.get_logger"}
LOGGER_CHAINS = {"bind", "opt", "new", "getChild", "patch", "contextualize"}
INJECTED = {"Response", "BackgroundTasks", "WebSocket", "Session", "AsyncSession", "SecurityScopes"}
REQUESTS = {"Request", "HTTPConnection"}
# calls that run a function they are given (a nested function or lambda handed to one is not run: said)
SCHEDULERS = {"add_task", "BackgroundTask", "create_task", "ensure_future", "gather", "run_in_executor", "to_thread",
              "start_soon", "submit", "run_sync", "call_soon", "call_later", "Thread", "Timer", "run", "map"}
MARKERS = re.compile(r"\b(Query|Header|Cookie|Body|Form|File|Path)\(")
REQUEST_MAPS = {"headers": "header", "query_params": "query", "cookies": "cookie", "path_params": "path"}
TOKEN = frozenset({"access_token"})   # an Authorization header or a security scheme's credential


@dataclass(frozen=True)
class Source:
    field: str
    where: str                          # path | query | header | cookie | body | form
    file: str
    line: int
    types: tuple
    fragment: bool = False


@dataclass(eq=False)
class Model:
    """A request model parameter: its fields are sources when read (dto.email) or when the whole object is used."""
    module: object
    node: object                        # class_definition
    prefix: str
    where: str
    file: str
    line: int


@dataclass(eq=False)
class Callback:
    module: object
    function: object
    owner: "Frame | None" = None    # late binding, even after the defining frame has returned


@dataclass
class Value:
    sources: frozenset = frozenset()
    keys: dict = field(default_factory=dict)       # dict keys, list positions, object attributes
    model: Model | None = None
    request: str | None = None          # "request" (the Request object), "map:<in>" (request values read by key),
    #                                     "next" (a middleware's call_next)
    cls: tuple | None = None            # (module, class node) of a project object

    callbacks: tuple[Callback, ...] = ()

    def merge(self, other: "Value") -> "Value":
        keys = dict(self.keys)
        for key, value in other.keys.items():
            keys[key] = keys[key].merge(value) if key in keys else value
        return Value(self.sources | other.sources, keys, self.model or other.model, self.request or other.request,
                     self.cls or other.cls, tuple(dict.fromkeys(self.callbacks + other.callbacks)))

    def empty(self) -> bool:
        return not self.callbacks and not self.sources and self.model is None and self.request is None and \
            all(value.empty() for value in self.keys.values())


NONE = Value()


def join(states: list[dict]) -> dict:
    result = dict(states[0])
    for state in states[1:]:
        for name, value in state.items():
            result[name] = result[name].merge(value) if name in result else value
    return result


def union(values) -> Value:
    result = NONE
    for value in values:
        result = result.merge(value)
    return result


# ---------- request fields: names and personal types only (shortcut: own binding, switch to python/fields.py
# ---------- once it lists the request fields with their models)

def unwrap(module, annotation):
    """The class an annotation names under Optional[...] / list[...] / Annotated[...] / X | None, as a node."""
    node = annotation
    for _ in range(6):
        if node is None:
            return None
        if node.type == "type" and node.named_children:
            node = node.named_children[0]
        elif node.type == "generic_type" or node.type == "subscript":
            inner = [child for child in node.named_children if child.type in ("type_parameter", "type")] or \
                node.named_children[1:]
            name = module.text(node.named_children[0]) if node.named_children else ""
            if not inner:
                return node.named_children[0] if node.named_children else None
            node = inner[0] if name.rsplit(".", 1)[-1] not in ("dict", "Dict", "Mapping") else node.named_children[0]
            if node.type == "type_parameter" and node.named_children:
                node = node.named_children[0]
        elif node.type == "binary_operator":                   # X | None
            node = node.child_by_field_name("left")
        else:
            return node
    return node


def type_name(module, annotation) -> str:
    node = unwrap(module, annotation)
    return module.text(node).rsplit(".", 1)[-1] if node is not None else ""


def project_class(values, module, annotation):
    node = unwrap(module, annotation)
    if node is None or node.type not in ("identifier", "attribute"):
        return None
    found = values.resolve(module, node)
    return (found[1], found[2]) if found and found[0] == "class" else None


WRAPPERS = {"Optional", "Union", "list", "List", "Sequence", "set", "Set", "frozenset", "FrozenSet", "tuple", "Tuple",
            "Annotated", "None", "typing", "t"}
MODEL_BASES = {"BaseModel", "SQLModel", "object"}


def response_class(values, module, annotation, depth: int = 0):
    """The project model a response annotation validates into, when the scan knows every field pydantic keeps: one
    class under Optional / list / ...; its bases project classes or BaseModel; no extra="allow". Else None: the
    returned value is then taken whole (a generic Page[T], a union, a library model, a RootModel are not filtered)."""
    names = {name.rsplit(".", 1)[-1] for name in re.findall(r"[A-Za-z_][\w.]*", module.text(annotation))} - WRAPPERS
    cls = project_class(values, module, annotation) if len(names) == 1 else None
    return cls if cls is not None and _closed(values, *cls, depth) else None


def _closed(values, module, cls, depth: int = 0) -> bool:
    if depth > MODEL_DEPTH or re.search(r"\bextra\s*=\s*(['\"]allow['\"]|Extra\.allow)|__root__|__getattr__|computed_field|model_serializer",
                                        module.text(cls)):
        return False
    bases = cls.child_by_field_name("superclasses")
    for base in bases.named_children if bases is not None else []:
        if base.type == "keyword_argument":
            continue
        found = values.resolve(module, base) if base.type in ("identifier", "attribute") else None
        if found and found[0] == "class":
            if not _closed(values, found[1], found[2], depth + 1):
                return False
        elif module.text(base).rsplit(".", 1)[-1] not in MODEL_BASES:
            return False
    return True


def class_members(values, module, cls, kind: str, depth: int = 0) -> dict:
    """name -> (module, node) of a class's annotated fields ("fields") or methods ("methods"), project bases first."""
    found: dict = {}
    if depth > MODEL_DEPTH:
        return found
    bases = cls.child_by_field_name("superclasses")
    for base in bases.named_children if bases is not None else []:
        resolved = values.resolve(module, base) if base.type in ("identifier", "attribute") else None
        if resolved and resolved[0] == "class":
            found.update(class_members(values, resolved[1], resolved[2], kind, depth + 1))
    for item in (cls.child_by_field_name("body") or cls).named_children:
        if kind == "methods":
            definition = item.child_by_field_name("definition") if item.type == "decorated_definition" else item
            if definition is not None and definition.type == "function_definition":
                found[module.text(definition.child_by_field_name("name"))] = (module, definition)
        elif item.type == "expression_statement" and item.named_children and \
                item.named_children[0].type == "assignment":
            assignment = item.named_children[0]
            left = assignment.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                found[module.text(left)] = (module, assignment.child_by_field_name("type"))
    return found


# ---------- sink predicates (logs; HTTP and database calls are read from what python/calls.py recorded)

def _callee(node):
    return node.child_by_field_name("function") if node.type == "call" else None


def _origin(values, module, node, scope, depth: int = 0) -> str | None:
    """The outside name an expression is made from: hashlib.sha256(...) -> hashlib.sha256, a local or module name
    assigned from such a call, an imported name."""
    if node is None or depth > 6:
        return None
    if node.type == "await" and node.named_children:
        return _origin(values, module, node.named_children[-1], scope, depth + 1)
    if node.type == "call":
        callee = _callee(node)
        if callee is not None and callee.type == "attribute" and \
                module.text(callee.child_by_field_name("attribute")) in LOGGER_CHAINS:
            return _origin(values, module, callee.child_by_field_name("object"), scope, depth + 1)
        return _origin(values, module, callee, scope, depth + 1)
    if node.type == "identifier" and scope.get(module.text(node)) is not None:
        return _origin(values, module, scope[module.text(node)], scope, depth + 1)
    if node.type in ("identifier", "attribute"):
        external = values.external(module, node)
        if external:
            return external
        found = values.resolve(module, node)
        if found and found[0] == "assign":
            return _origin(values, found[1], found[2], {}, depth + 1)
    return None


def log_call(values, module, node, scope) -> bool:
    """print(...), logging.info(...), logger.info(...) on a logging / structlog / loguru logger."""
    callee = _callee(node)
    if callee is None:
        return False
    if callee.type == "identifier":
        return module.text(callee) == "print" and values.resolve_name(module, "print") is None
    if callee.type != "attribute" or module.text(callee.child_by_field_name("attribute")) not in LOG_LEVELS:
        return False
    origin = _origin(values, module, callee.child_by_field_name("object"), scope) or ""
    return origin.split(".", 1)[0] in LOG_ROOTS and (origin in LOGGER_FACTORIES or origin.startswith("loguru")
                                                     or origin in ("logging", "structlog"))


def one_way(values, module, node, scope) -> bool:
    """A hash, HMAC, password hash or uuid: the result is not the personal value."""
    callee = _callee(node)
    origin = _origin(values, module, callee, scope) or ""
    if not origin and callee is not None and callee.type == "attribute":
        origin = _origin(values, module, callee.child_by_field_name("object"), scope) or ""
    return origin.split(".", 1)[0] in ONE_WAY_ROOTS


# ---------- the trace of one API

class Trace:
    def __init__(self, privacy: "PythonPrivacy", values, project, env: dict):
        self.privacy, self.values, self.project, self.env = privacy, values, project, env
        self.findings: list[dict] = []
        self.keys: dict = {}
        self.unresolved: set[str] = set()
        self.sourced = False
        self.stack: list[tuple] = []
        self.frames = 0
        self.bg = 0
        self.response: tuple = (None, None)    # (the response model's class, its include / exclude) when filtered

    # sources

    def source(self, name: str | None, where: str, module, node, annotation: str = "", owner: str | None = None,
               types: frozenset | None = None) -> Value:
        if not name:
            return NONE
        if types is None and where == "header" and name.lower() == "authorization":
            types = TOKEN                       # declared or read from request.headers alike (P-1)
        types = types if types is not None else self.privacy.types_of(name, annotation, owner)
        if not types:
            return NONE
        self.sourced = True
        return Value(frozenset({Source(name, where, module.path, module.line(node), tuple(sorted(types)))}))

    def field(self, model: Model, name: str) -> Value:
        members = class_members(self.values, model.module, model.node, "fields")
        if name not in members:
            return NONE
        owner, annotation = members[name]
        nested = project_class(self.values, owner, annotation) if annotation is not None else None
        if nested is not None and model.prefix.count(".") < MODEL_DEPTH:
            return Value(model=Model(nested[0], nested[1], f"{model.prefix}{name}.", model.where, model.file,
                                     model.line), cls=nested)
        types = self.privacy.types_of(name, owner.text(annotation),
                                      model.module.text(model.node.child_by_field_name("name")))
        if not types:
            return NONE
        self.sourced = True
        return Value(frozenset({Source(model.prefix + name, model.where, model.file, model.line,
                                       tuple(sorted(types)))}))

    def expand(self, value: Value, depth: int = 0) -> set:
        """Every source a value carries: its keys, a model's personal fields; a request map whose keys are not known
        makes the result partial."""
        found = set(value.sources)
        if depth > 12:
            return found
        for child in value.keys.values():
            found |= self.expand(child, depth + 1)
        if value.model is not None:
            for name in class_members(self.values, value.model.module, value.model.node, "fields"):
                found |= self.expand(self.field(value.model, name), depth + 1)
        if value.request is not None:
            self.sourced = True
            self.unresolved.add("request_map_unresolved")
        return found

    def sent(self, value: Value, cls: tuple, keep, depth: int = 0) -> set:
        """The sources of a returned value its response model lets through: a key or attribute the model (or its
        response_model_include / exclude) does not name is dropped, as pydantic drops it; the rest as expand()."""
        if depth > MODEL_DEPTH:
            return self.expand(value)
        found = set(value.sources)
        if value.keys and all(key.isdigit() for key in value.keys):     # a list: each element
            for child in value.keys.values():
                found |= self.sent(child, cls, keep, depth + 1)
            return found
        accepted = {}                           # a key the model takes (field name or alias) -> (field, child model)
        for name, (owner, annotation) in class_members(self.values, cls[0], cls[1], "fields").items():
            if keep is not None and not keep(name):
                continue
            child = response_class(self.values, owner, annotation) if annotation is not None else None
            accepted[name] = (name, child)
            right = annotation.parent.child_by_field_name("right") if annotation is not None else None
            for alias in re.findall(r"\b(?:validation_)?alias\s*=\s*['\"]([^'\"]+)['\"]",
                                    owner.text(right) if right is not None else ""):
                accepted[alias] = (name, child)
        for key, child in value.keys.items():
            if key in accepted:
                name, model = accepted[key]
                found |= self.sent(child, model, keep.sub(name) if keep else None, depth + 1) if model else \
                    self.expand(child, depth + 1)
        if value.model is not None:
            for key, (name, model) in accepted.items():
                if key == name:
                    child = self.field(value.model, name)
                    found |= self.sent(child, model, keep.sub(name) if keep else None, depth + 1) if model else \
                        self.expand(child, depth + 1)
        if value.request is not None:
            self.sourced = True
            self.unresolved.add("request_map_unresolved")
        return found

    # parameters

    def parameter(self, module, function, name, annotation, default, path_vars: set, depth: int) -> Value:
        values = self.values
        owner, declared = access._annotated(values, module, annotation)
        written = (module.text(default) if default is not None else "") + " " + \
            (owner.text(declared) if declared is not None else "")
        holder, dependency = next(access.dependency_sites(values, module, default), (module, None))
        if dependency is None:
            holder, dependency = next(access.dependency_sites(values, owner, declared), (owner, None))
        if dependency is not None:
            return self.dependency(holder, dependency, owner, declared, depth)
        base = type_name(owner, declared)
        if base in REQUESTS:
            return Value(request="request")
        if base in INJECTED:
            return NONE
        marker = MARKERS.search(written)
        where = marker.group(1).lower() if marker else ("path" if name in path_vars else None)
        cls = project_class(values, owner, declared)
        site = annotation if annotation is not None else default if default is not None else function
        if cls is not None and where not in ("path", "header", "cookie"):
            model = Model(cls[0], cls[1], "", where or "body", module.path, module.line(site))
            value = Value(model=model, cls=cls)
            self.expand(value)                  # a personal field makes the API analyzed even when unread
            return value
        if base in ("dict", "Dict", "Mapping", "Any") and where in (None, "body", "form"):
            return Value(request="map:" + (where or "body"))
        if where == "file":
            self.unresolved.add("analysis_limit")   # an upload's filename / content is not followed: said
            return NONE
        where = where or "query"
        # the name the request carries, as python/fields.py reads it: validation_alias > alias (F-REQ-08), a header's
        # underscores turned to dashes unless convert_underscores=False, header names in lower case
        alias = re.search(r"\bvalidation_alias\s*=\s*['\"]([^'\"]+)['\"]", written) or \
            re.search(r"(?<![\w.])alias\s*=\s*['\"]([^'\"]+)['\"]", written)
        convert = not re.search(r"\bconvert_underscores\s*=\s*False\b", written)
        field_name = alias.group(1) if alias else name.replace("_", "-") if where == "header" and convert else name
        field_name = field_name.lower() if where == "header" else field_name
        if where == "header" and field_name.lower() == "authorization":
            return self.source(field_name, where, module, site, types=TOKEN)
        return self.source(field_name, where, module, site, owner.text(declared) if declared is not None else "")

    def parameters(self, module, function, path_vars: set, depth: int) -> dict:
        return {name: self.parameter(module, function, name, annotation, default, path_vars, depth)
                for name, annotation, default in parameters(module, function)}

    def dependency(self, module, call, owner, declared, depth: int) -> Value:
        """Depends(fn) / Depends(Cls) / Depends() / a security scheme: what FastAPI injects."""
        values = self.values
        positional, keywords = arguments(call)
        target = positional[0] if positional else keywords.get("dependency")
        if target is None:
            cls = project_class(values, owner, declared)
            if cls is None:
                return NONE
            found, holder = ("class", *cls), owner
        else:
            scheme = access._scheme(values, module, target)
            holder, node = module, target
            if scheme is None and target.type in ("identifier", "attribute"):
                resolved = values.resolve(module, target)
                if resolved and resolved[0] == "assign":
                    holder, node = resolved[1], resolved[2]
                    scheme = access._scheme(values, holder, node)
            if scheme is not None:
                # privacy.md P-1 / fastapi.md F-REQ-13 as corrected (E-2): a library scheme's credential is no request
                # field, so no flow starts from it; it shows in the access judgement only
                return NONE
            found = values.resolve(module, target) if target.type in ("identifier", "attribute") else None
            holder = found[1] if found and found[0] in ("function", "class") else module
            if not found and not (target.type in ("identifier", "attribute") and values.external(module, target)):
                # a lambda, a factory's result or an object made in place: what it reads is not followed, said
                # (sourced: it may read request values, so the API is partial rather than "not analyzed")
                self.sourced = True
                self.unresolved.add("call_target_unresolved")
        if found and found[0] in ("function", "class") and depth > MODEL_DEPTH:
            self.sourced = True                              # dependencies nested deeper are not followed, said
            self.unresolved.add("analysis_limit")
            return NONE
        if not found or found[0] not in ("function", "class"):
            return NONE
        via = [{"file": module.path, "line": module.line(call), "handler": None}]
        if found[0] == "function":
            env = self.parameters(holder, found[2], set(), depth + 1)
            return self.function(holder, found[2], env, via, False)[0]
        init = class_members(values, holder, found[2], "methods").get("__init__")
        if init is None:                        # a dataclass / model: its fields are query values
            value = Value(model=Model(holder, found[2], "", "query", module.path, module.line(call)),
                          cls=(holder, found[2]))
            self.expand(value)
            return value
        env = self.parameters(init[0], init[1], set(), depth + 1)
        names = [item[0] for item in _parameter_names(init[0], init[1])]
        obj = Value(cls=(holder, found[2]))
        if names:
            env[names[0]] = obj
        _, out = self.function(init[0], init[1], env, via, False)
        return out.get(names[0], obj) if names else obj

    # running functions

    def function(self, module, function, env: dict, via: list, handler: bool) -> tuple[Value, dict]:
        key = (module.path, function.start_byte)
        if key in self.stack:
            # a recursive call is not run again; with request values in its arguments a flow in it may be missed
            if any(not value.empty() for value in env.values() if isinstance(value, Value)):
                self.unresolved.add("analysis_limit")
            return NONE, env
        if len(self.stack) >= MAX_DEPTH or self.frames >= MAX_FRAMES:
            self.unresolved.add("analysis_limit")
            return NONE, env
        self.frames += 1
        self.stack.append(key)
        try:
            frame = Frame(self, module, function, env, via, handler)
            frame.run()
        finally:
            self.stack.pop()
        return frame.returns, frame.env

    def finding(self, sources: set, sink: dict, via: list, start: int | None) -> None:
        for source in sorted(sources, key=lambda s: (s.field, s.where, str(s.file), s.line, s.fragment)):
            key = (source.field, source.where, source.file, source.line, sink["kind"], sink["file"], sink["line"],
                   start)
            if key in self.keys:
                item = self.keys[key]
                if not source.fragment:
                    item.pop("fragment", None)       # the whole value reaches the same sink too
                if not self.bg:
                    item.pop("bg", None)             # also before the response
                continue
            if len(self.findings) >= MAX_FINDINGS:
                self.unresolved.add("finding_limit")
                return
            item = {"source": {"field": source.field, "in": source.where, "file": source.file, "line": source.line,
                               "types": list(source.types)}, "sink": sink, "via": list(via)}
            if source.fragment:
                item["fragment"] = True
            if self.bg:
                item["bg"] = True                    # sent by a background task after the response
            self.keys[key] = item
            self.findings.append(item)

    def result(self) -> dict:
        if not self.sourced:
            return {"status": "not_analyzed", "findings": [], "unresolved": []}
        return {"status": "partial" if self.unresolved else "complete", "findings": self.findings,
                "unresolved": sorted(self.unresolved)}


def _parameter_names(module, function) -> list[tuple[str, str]]:
    """(name, kind) of every parameter, self included: kind is "", "*" or "**"."""
    found = []
    for item in (function.child_by_field_name("parameters") or function).named_children:
        node = item.named_children[0] if item.type == "typed_parameter" and item.named_children else item
        if node.type == "identifier":
            found.append((module.text(node), ""))
        elif node.type in ("list_splat_pattern", "dictionary_splat_pattern") and node.named_children:
            found.append((module.text(node.named_children[0]), "*" if node.type == "list_splat_pattern" else "**"))
        elif item.type in ("default_parameter", "typed_default_parameter"):
            name = item.child_by_field_name("name")
            if name is not None:
                found.append((module.text(name), ""))
    return found


class Frame:
    def __init__(self, trace: Trace, module, function, env: dict, via: list, handler: bool):
        self.trace, self.module, self.function, self.via, self.handler = trace, module, function, via, handler
        self.values = trace.values
        self.env = dict(env)
        self.returns = NONE
        self.scope = local_scope(module, function)
        self.name = module.text(function.child_by_field_name("name")) or "(lambda)"
        # Also recognize local functions when the scheduler or call target is unresolved.
        self.local_functions = {module.text(node.child_by_field_name("name")) for node in walk(function)
                                if node.type == "function_definition" and node is not function} | \
            {name for name, value in self.scope.items() if value is not None and value.type == "lambda"}

    def run(self) -> None:
        body = self.function.child_by_field_name("body")
        if self.function.type == "lambda":
            self.returns = self.eval(body)
        elif body is not None:
            self.block(body)

    # statements

    def block(self, node) -> None:
        for child in node.named_children:
            self.statement(child)

    def statement(self, node) -> None:
        kind = node.type
        if kind == "return_statement":
            value = self.eval(node.named_children[0]) if node.named_children else NONE
            self.returns = self.returns.merge(value)
            if self.handler:
                model, keep = self.trace.response
                self.sink({"kind": "response"}, node, self.trace.sent(value, model, keep) if model is not None
                          else self.trace.expand(value))
        elif kind == "if_statement":
            outs = []
            for part in [node, *node.children_by_field_name("alternative")]:
                condition = part.child_by_field_name("condition")
                self.eval(condition)
                if condition is not None and condition.type == "false":
                    continue
                before = self.env
                self.env = dict(before)
                body = part.child_by_field_name("body" if condition is None else "consequence")
                if body is not None:
                    self.block(body)
                outs.append(self.env)
                if condition is None or condition.type == "true":
                    break
                self.env = before
            else:
                outs.append(self.env)
            self.env = join(outs)
        elif kind in ("for_statement", "while_statement"):
            items = self.eval(node.child_by_field_name("right") if kind == "for_statement"
                              else node.child_by_field_name("condition"))
            before = self.env
            for _ in range(LOOP_PASSES):        # a value set in one pass is read in the next
                if kind == "for_statement":
                    self.store(node.child_by_field_name("left"), self.element(items))
                self.block(node.child_by_field_name("body"))
                self.env = join([before, self.env])
            otherwise = node.child_by_field_name("alternative")
            if otherwise is not None:
                self.statement(otherwise)
        elif kind == "try_statement":
            before = self.env
            self.block(node.child_by_field_name("body"))
            reached = join([before, self.env])  # an exception may leave any state of the try block
            outs = [self.env]
            for clause in node.named_children:
                if clause.type in ("except_clause", "except_group_clause", "else_clause"):
                    self.env = dict(reached if clause.type != "else_clause" else outs[0])
                    self.generic(clause)
                    outs.append(self.env)
            self.env = join(outs)
            final = next((child for child in node.named_children if child.type == "finally_clause"), None)
            if final is not None:
                self.generic(final)
        elif kind == "with_statement":
            for item in walk(node):
                if item.type == "with_item":
                    value = item.child_by_field_name("value")
                    if value is not None and value.type == "as_pattern" and value.named_children:
                        alias = value.child_by_field_name("alias")
                        result = self.eval(value.named_children[0])
                        if alias is not None:
                            self.store(alias.named_children[0] if alias.named_children else alias, result)
                    else:
                        self.eval(value)
            self.block(node.child_by_field_name("body"))
        elif kind == "function_definition":
            name = self.module.text(node.child_by_field_name("name"))
            self.env[name] = Value(callbacks=(Callback(self.module, node, self),))
        elif kind in ("class_definition", "decorated_definition", "import_statement",
                      "import_from_statement", "pass_statement", "comment", "global_statement",
                      "nonlocal_statement"):
            return
        else:
            self.generic(node)

    def generic(self, node) -> None:
        for child in node.named_children:
            if child.type == "block":
                self.block(child)
            elif child.type.endswith(("_statement", "_clause")):
                self.statement(child)
            else:
                self.eval(child)

    def store(self, target, value: Value) -> None:
        kind = target.type
        if kind == "identifier":
            self.env[self.module.text(target)] = value
        elif kind in ("pattern_list", "tuple_pattern", "list_pattern", "tuple", "list", "expression_list"):
            for position, child in enumerate(target.named_children):
                if child.type in ("list_splat_pattern", "list_splat"):
                    self.store(child.named_children[0], self.flat(value)) if child.named_children else None
                else:
                    self.store(child, value.keys.get(str(position)) or self.flat(value))
        elif kind in ("attribute", "subscript"):
            path = []
            while target.type in ("attribute", "subscript"):
                if target.type == "attribute":
                    path.insert(0, self.module.text(target.child_by_field_name("attribute")))
                    target = target.child_by_field_name("object")
                else:
                    key = self._key(target.child_by_field_name("subscript"))
                    path.insert(0, key)
                    target = target.child_by_field_name("value")
            if target.type == "identifier":
                name = self.module.text(target)
                old = self.env.get(name, NONE)
                self.update_object(name, old, self.put(old, path, value))

    def update_object(self, name, old, updated):
        # Values are persistent. A write creates a new snapshot for this branch
        # and every local pointing to this exact project instance, never NONE.
        for alias, held in self.env.items():
            if old.cls is not None and held is old:
                self.env[alias] = updated
        self.env[name] = updated

    def put(self, base: Value, path: list, value: Value) -> Value:
        if not path:
            return value
        if path[0] is None:                     # a[i] = v: the container holds it somewhere
            return base.merge(Value(frozenset(self.trace.expand(value))))
        result = Value(base.sources, dict(base.keys), base.model, base.request, base.cls, base.callbacks)
        result.keys[path[0]] = self.put(base.keys.get(path[0], NONE), path[1:], value)
        return result

    # expressions

    def eval(self, node) -> Value:
        if node is None:
            return NONE
        kind = node.type
        text = self.module.text
        if kind == "identifier":
            if text(node) in self.env:
                return self.env[text(node)]
            target = self.values.resolve(self.module, node)
            if target and target[0] == "function":
                return Value(callbacks=(Callback(target[1], target[2]),))
            return NONE
        if kind == "lambda":
            return Value(callbacks=(Callback(self.module, node, self),))
        if kind in ("integer", "float", "true", "false", "none", "ellipsis", "comment"):
            return NONE
        if kind in ("string", "concatenated_string"):
            pieces = [child for item in ([node] if kind == "string" else node.named_children)
                      for child in item.children if child.type in ("interpolation", "string_content")]
            inner = [self.eval(child.named_children[0]) for child in pieces
                     if child.type == "interpolation" and child.named_children]
            value = union(inner)
            return value if len(pieces) == 1 and len(inner) == 1 else self.part(value)
        if kind == "attribute":
            base = node.child_by_field_name("object")
            return self.member(self.eval(base), text(node.child_by_field_name("attribute")), node)
        if kind == "subscript":
            return self.subscript(node)
        if kind == "call":
            return self.call(node)
        if kind == "binary_operator":
            both = self.eval(node.child_by_field_name("left")).merge(self.eval(node.child_by_field_name("right")))
            # + and % join text (a part of the value); arithmetic gives no personal value
            return self.part(both) if text(node.child_by_field_name("operator")) in ("+", "%") else NONE
        if kind in ("comparison_operator", "not_operator", "unary_operator"):
            for child in node.named_children:
                self.eval(child)
            return NONE
        if kind == "conditional_expression":
            parts = [self.eval(child) for child in node.named_children]
            return parts[0].merge(parts[2]) if len(parts) == 3 else union(parts)
        if kind == "dictionary":
            result = Value()
            for child in node.named_children:
                if child.type == "pair":
                    key = self._key(child.child_by_field_name("key"))
                    value = self.eval(child.child_by_field_name("value"))
                    if key is None:
                        result = result.merge(Value(frozenset(self.trace.expand(value))))
                    else:
                        result.keys[key] = value
                elif child.type == "dictionary_splat" and child.named_children:
                    result = result.merge(self.eval(child.named_children[0]))      # {**obj}
            return result
        if kind in ("list", "tuple", "set", "expression_list"):
            result = Value()
            for position, child in enumerate(node.named_children):
                if child.type == "list_splat":
                    result = result.merge(Value(frozenset(self.trace.expand(self.eval(child)))))
                else:
                    result.keys[str(position)] = self.eval(child)
            return result
        if kind in ("list_comprehension", "set_comprehension", "generator_expression", "dictionary_comprehension"):
            for clause in node.named_children:
                if clause.type == "for_in_clause":
                    self.store(clause.child_by_field_name("left"),
                               self.element(self.eval(clause.child_by_field_name("right"))))
                elif clause.type == "if_clause":
                    self.generic(clause)
            body = node.child_by_field_name("body")
            return self.eval(body.child_by_field_name("value") if body is not None and body.type == "pair" else body)
        if kind == "named_expression":
            value = self.eval(node.child_by_field_name("value"))
            self.store(node.child_by_field_name("name"), value)
            return value
        if kind in ("assignment", "augmented_assignment"):
            value = self.eval(node.child_by_field_name("right"))
            left = node.child_by_field_name("left")
            if kind == "augmented_assignment":
                value = self.part(value.merge(self.eval(left))) if text(node.child_by_field_name("operator")) in \
                    ("+=", "%=") else NONE
            if left is not None and node.child_by_field_name("right") is not None:
                self.store(left, value)
            return value
        return union(self.eval(child) for child in node.named_children)

    def _key(self, node) -> str | None:
        if node is None:
            return None
        if node.type == "integer":
            return self.module.text(node)
        return string_value(self.module, node)

    def part(self, value: Value) -> Value:
        return Value(frozenset(replace(source, fragment=True) for source in self.trace.expand(value)))

    def flat(self, value: Value) -> Value:
        return Value(frozenset(self.trace.expand(value)))

    def element(self, value: Value) -> Value:
        """One element of a list, a dict or a request list (a list[Model] parameter is read as the model)."""
        return union(value.keys.values()).merge(Value(value.sources, {}, value.model, value.request, value.cls, value.callbacks))

    def member(self, base: Value, name: str | None, node) -> Value:
        if name in base.keys:
            return base.keys[name]
        if base.model is not None and name is not None:
            found = self.trace.field(base.model, name)
            if not found.empty():
                return found
        if base.request == "request":
            return Value(request="map:" + REQUEST_MAPS[name]) if name in REQUEST_MAPS else NONE
        if base.request and name is not None:
            return self.trace.source(name.lower() if base.request == "map:header" else name, base.request[4:],
                                     self.module, node)
        return Value(base.sources) if base.sources else NONE

    def subscript(self, node) -> Value:
        base = self.eval(node.child_by_field_name("value"))
        index = node.child_by_field_name("subscript")
        if index is not None and index.type == "slice":
            self.eval(index)
            return self.part(base)
        key = self._key(index)
        if key is None:
            self.eval(index)
            return self.flat(base) if base.request is None else self._unknown_key()
        return self.member(base, key, node)

    def _unknown_key(self) -> Value:
        self.trace.sourced = True
        self.trace.unresolved.add("request_map_unresolved")
        return NONE

    # calls

    def args(self, node):
        """(positional values, keyword values, *splats, **splats) of a call."""
        found = node.child_by_field_name("arguments")
        positional, keywords, stars, doubles = [], {}, [], []
        if found is not None and found.type == "generator_expression":     # "".join(x for x in y)
            return [self.eval(found)], keywords, stars, doubles
        for child in found.named_children if found is not None else []:
            if child.type == "keyword_argument":
                keywords[self.module.text(child.child_by_field_name("name"))] = \
                    self.eval(child.child_by_field_name("value"))
            elif child.type == "list_splat":
                stars.append(self.eval(child.named_children[0]) if child.named_children else NONE)
            elif child.type == "dictionary_splat":
                doubles.append(self.eval(child.named_children[0]) if child.named_children else NONE)
            elif child.type != "comment":
                positional.append(self.eval(child))
        return positional, keywords, stars, doubles

    def dispatch(self, targets, node, positional, keywords, stars, doubles):
        results = []
        for target in targets:
            module, function = target.module, target.function
            params = self.bind(module, function, positional, keywords, stars, doubles, None)
            if target.owner is not None:
                names = {module.text(item) for item in walk(function) if item.type == "identifier"}
                for name in names - params.keys():
                    if name in target.owner.env:
                        params[name] = target.owner.env[name]
                if any(item.type == "nonlocal_statement" for item in walk(function)):
                    self.trace.unresolved.add("analysis_limit")
            via = [*self.via, {"file": self.module.path, "line": self.module.line(node), "handler": self.name}]
            results.append(self.trace.function(module, function, params, via, False)[0])
        return union(results)

    def call(self, node) -> Value:
        module, values = self.module, self.values
        callee = _callee(node)
        if callee is None:
            return NONE
        if callee.type == "attribute" and module.text(callee.child_by_field_name("attribute")) == "add_task":
            return self.background(node)
        if callee.type == "identifier" and getattr(self.env.get(module.text(callee)), "request", None) == "next":
            return NONE                         # a middleware's call_next(request): the request goes on to the API
        scheduled = [item for item in node.child_by_field_name("arguments").named_children if self.local(item)] \
            if module.text(callee).rsplit(".", 1)[-1] in SCHEDULERS else []
        positional, keywords, stars, doubles = self.args(node)
        everything = union([*positional, *keywords.values(), *stars, *doubles])
        carried = self.trace.expand(everything)
        if callee.type in ("lambda", "subscript", "call") or (
                callee.type == "identifier" and module.text(callee) in self.env):
            targets = self.eval(callee).callbacks
            if targets:
                return self.dispatch(targets, node, positional, keywords, stars, doubles)
        if self.local(callee):
            if self.reaches(callee, carried):
                self.trace.unresolved.add("call_target_unresolved")     # a nested function / lambda is not run
            return NONE
        local_target = values.resolve(module, callee) if scheduled else None
        if not (local_target and local_target[0] == "function") and any(
                self.reaches(item, carried) for item in scheduled):
            self.trace.unresolved.add("call_target_unresolved")     # a nested function / lambda scheduled
        name = module.text(callee)
        # sinks: the call itself sends what it is given
        if log_call(values, module, node, self.scope):
            self.sink({"kind": "log", "call": name}, node, carried)
            return NONE
        # HTTP and database calls: what python/calls.py recorded at this call site, so both read a call alike
        recorded = getattr(self.trace.project, "_calls_index", None)
        detail = recorded.sinks.get((module.path, node.start_byte)) if recorded is not None else None
        if detail is not None:
            self.sink({**detail, "call": name}, node, carried, start=node.start_byte)
            return NONE
        root = callee
        while root.type == "attribute":
            root = root.child_by_field_name("object")
        resolved = values.resolve(module, callee) if callee.type in ("identifier", "attribute") else None
        if root.type == "identifier" and module.text(root) in self.env:
            resolved = None                     # a local: not the module-level name
        elif resolved is None and callee.type == "identifier":
            resolved = ("builtin", module.text(callee))
        if resolved and resolved[0] in ("external", "builtin"):
            outside = resolved[1] if resolved[0] == "builtin" else f"{resolved[1]}.{resolved[2]}" if resolved[2] \
                else resolved[1]
            return self.outside(outside, node, everything, carried, doubles)
        if resolved and resolved[0] == "function":
            if positional and not (keywords or stars or doubles):
                target, function = resolved[1:3]
                params = _parameter_names(target, function)
                if (target.path, function.start_byte) not in self.trace.stack and not any(kind for _, kind in params):
                    actuals = [module.text(arg) for arg in node.child_by_field_name("arguments").named_children
                               if arg.type != "comment"]
                    selected = return_indices(function, [name for name, _ in params], actuals, target.text)
                    if selected is not None and len(actuals) == len(positional):
                        return union(positional[i] for i in selected)
            return self.invoke(resolved[1], resolved[2], node, positional, keywords, stars, doubles)
        if resolved and resolved[0] == "class":
            return self.construct(resolved[1], resolved[2], node, positional, keywords, stars, doubles)
        if callee.type == "attribute":
            return self.method(callee, node, positional, keywords, stars, doubles, carried)
        if carried:                             # a callable value: its target is not known
            self.trace.unresolved.add("call_target_unresolved")
        return NONE

    def local(self, node) -> bool:
        """A lambda, or the name of a function defined in this one (or of a local lambda)."""
        node = node.child_by_field_name("value") if node is not None and node.type == "keyword_argument" else node
        while node is not None and node.type == "parenthesized_expression" and node.named_children:
            node = node.named_children[0]
        return node is not None and (node.type == "lambda" or node.type == "identifier" and
                                     self.module.text(node) in self.local_functions)

    def reaches(self, node, carried: set) -> bool:
        """Whether a request value can reach a nested function / lambda that is not run: the call hands it one, or
        its body reads a local / closure variable holding one. Only then is it call_target_unresolved."""
        if carried:
            return True
        node = node.child_by_field_name("value") if node.type == "keyword_argument" else node
        while node.type == "parenthesized_expression" and node.named_children:
            node = node.named_children[0]
        if node.type == "identifier":
            name = self.module.text(node)
            node = next((item for item in walk(self.function) if item.type == "function_definition" and
                         item is not self.function and self.module.text(item.child_by_field_name("name")) == name),
                        None) or self.scope.get(name)
        if node is None:
            return True                         # not found: not known to be free of request values
        return any(item.type == "identifier" and self.module.text(item) in self.env and
                   self.trace.expand(self.env[self.module.text(item)]) for item in walk(node))

    def outside(self, name: str, node, everything: Value, carried: set, doubles: list) -> Value:
        """A function or class outside the project: known responses and value functions, else not followed."""
        last, root = name.rsplit(".", 1)[-1], name.split(".", 1)[0]
        if root in ("fastapi", "starlette") and last in RESPONSE_CLASSES | {"HTTPException"}:
            self.sink({"kind": "response", "call": last}, node, carried)
            return NONE
        if name in KEEP_FUNCTIONS or root == "fastapi" and last == "jsonable_encoder":
            return everything
        if name in CUT_FUNCTIONS or root in ONE_WAY_ROOTS:
            return NONE
        if carried:
            self.trace.unresolved.add("call_target_unresolved")
        return NONE

    def method(self, callee, node, positional, keywords, stars, doubles, carried: set) -> Value:
        module = self.module
        verb = module.text(callee.child_by_field_name("attribute"))
        receiver_node = callee.child_by_field_name("object")
        if one_way(self.values, module, node, self.scope):
            return NONE
        receiver = self.eval(receiver_node)
        targets = receiver.keys.get(verb, NONE).callbacks
        if targets:
            return self.dispatch(targets, node, positional, keywords, stars, doubles)
        if receiver.request == "request" and verb in ("json", "form", "body"):
            return Value(request="map:" + ("form" if verb == "form" else "body"))
        if verb == "get" and (receiver.request or receiver.keys or receiver.model):
            key = self._key(node.child_by_field_name("arguments").named_children[0]) \
                if node.child_by_field_name("arguments").named_children else None
            return self.member(receiver, key, node) if key is not None else self._unknown_key()
        target = self.method_target(receiver, receiver_node, verb)
        if target is not None:
            returned, out = self.invoke(target[0], target[1], node, positional, keywords, stars, doubles,
                                        receiver=receiver, out=True)
            if receiver_node.type == "identifier" and out is not None:
                self.update_object(module.text(receiver_node), receiver, out)
            return returned
        if verb in MUTATORS and receiver_node.type in ("identifier", "attribute", "subscript"):
            given = union([*positional, *keywords.values(), *stars, *doubles])
            self.store(receiver_node, receiver.merge(given if verb == "update" else Value(
                frozenset(carried), callbacks=given.callbacks)))
            return NONE
        if verb in KEEP_METHODS:
            if any(re.fullmatch(r"by_alias\s*=\s*True", module.text(item))
                   for item in node.child_by_field_name("arguments").named_children):
                # the dump's keys are the aliases; the value keeps the Python names, so a read by key may be missed
                self.trace.unresolved.add("analysis_limit")    # P-4: the key mapping is a limit
            return receiver
        if verb in FRAGMENT_METHODS:
            return self.part(receiver.merge(union([*positional, *keywords.values(), *stars])))
        if verb in CUT_METHODS:
            return NONE
        if carried or self.trace.expand(receiver):
            self.trace.unresolved.add("call_target_unresolved")      # a method whose target is not known
        return NONE

    def method_target(self, receiver: Value, receiver_node, verb: str):
        if receiver.cls is not None:
            return class_members(self.values, receiver.cls[0], receiver.cls[1], "methods").get(verb)
        if receiver_node.type in ("identifier", "attribute") and receiver.empty():
            found = self.values.resolve(self.module, receiver_node)       # Class.method(...)
            if found and found[0] == "class":
                return class_members(self.values, found[1], found[2], "methods").get(verb)
        return None

    def bind(self, module, function, positional, keywords, stars, doubles, receiver: Value | None) -> dict:
        names = _parameter_names(module, function)
        env: dict = {}
        if names and (receiver is not None or names[0][0] in ("self", "cls")):
            env[names[0][0]] = receiver if receiver is not None else NONE
            names = names[1:]
        rest = list(positional)
        star = union(self.flat(value) for value in stars)
        for name, kind in names:
            if kind == "*":
                env[name] = union(rest).merge(star)
                rest = []
            elif kind == "**":
                env[name] = Value(keys={key: value for key, value in keywords.items()
                                        if key not in env}).merge(union(doubles))
            elif name in keywords:
                env[name] = keywords[name]
            elif rest:
                env[name] = rest.pop(0)
            else:
                env[name] = union([star, *(self.member(value, name, self.function) for value in doubles)])
        return env

    def invoke(self, module, function, node, positional, keywords, stars, doubles, receiver: Value | None = None,
               out: bool = False):
        env = self.bind(module, function, positional, keywords, stars, doubles, receiver)
        if all(value.empty() for value in env.values()):
            return (NONE, None) if out else NONE       # nothing personal goes in: nothing can come out
        via = [*self.via, {"file": self.module.path, "line": self.module.line(node), "handler": self.name}]
        returned, after = self.trace.function(module, function, env, via, False)
        names = _parameter_names(module, function)
        if out:
            return returned, after.get(names[0][0]) if receiver is not None and names else None
        return returned

    def construct(self, module, cls, node, positional, keywords, stars, doubles) -> Value:
        """A project class made: __init__ run with self, else a model / dataclass / ORM object by field."""
        init = class_members(self.values, module, cls, "methods").get("__init__")
        obj = Value(cls=(module, cls))
        if init is not None:
            returned, after = self.invoke(init[0], init[1], node, positional, keywords, stars, doubles,
                                          receiver=obj, out=True)
            return after if after is not None else obj
        fields = list(class_members(self.values, module, cls, "fields"))
        keys = dict(zip(fields, positional))
        keys.update(keywords)
        obj = Value(frozenset(self.trace.expand(union(positional[len(fields):] + stars))) if
                    len(positional) > len(fields) or stars else frozenset(), keys, cls=(module, cls))
        for value in doubles:
            obj = obj.merge(value)              # User(**dto.model_dump()): the model's fields
        return obj

    def background(self, node) -> Value:
        """BackgroundTasks.add_task(fn, *args, **kwargs): fn runs after the response with those values (bg)."""
        positional, keywords, stars, doubles = self.args(node)
        arguments_ = node.child_by_field_name("arguments").named_children
        task = next((child for child in arguments_ if child.type not in ("keyword_argument", "comment")), None)
        found = self.values.resolve(self.module, task) if task is not None and \
            task.type in ("identifier", "attribute") else None
        carried = self.trace.expand(union([*positional[1:], *keywords.values(), *stars, *doubles]))
        if self.local(task):
            if self.reaches(task, carried):
                self.trace.unresolved.add("call_target_unresolved")     # a nested function / lambda scheduled
            return NONE
        if not found or found[0] != "function":
            if task is not None and task.type == "attribute":
                receiver = self.eval(task.child_by_field_name("object"))
                target = self.method_target(receiver, task.child_by_field_name("object"),
                                            self.module.text(task.child_by_field_name("attribute")))
                if target is not None:
                    found = ("function", target[0], target[1])
            if not found or found[0] != "function":
                if carried:
                    self.trace.unresolved.add("call_target_unresolved")
                return NONE
        self.trace.bg += 1
        try:
            self.invoke(found[1], found[2], node, positional[1:], keywords, stars, doubles)
        finally:
            self.trace.bg -= 1
        return NONE

    # sinks

    def sink(self, detail: dict, node, sources: set, start: int | None = None) -> None:
        if not sources:
            return
        sink = {key: safe_text(value)[:80] if isinstance(value, str) and key == "call" else value
                for key, value in detail.items() if value is not None}
        sink.update({"file": self.module.path, "line": self.module.line(node), "function": self.name})
        if start is not None:
            sink["start_byte"] = start          # the call site's identity with the code_flow edge / Call fact
        self.trace.finding(sources, sink, self.via, start)


def _response(values, module, function, options, trace: Trace) -> tuple:
    """(class, keep) of the model FastAPI validates a handler's return value into: response_model=, else the return
    annotation; (None, None) when the value is taken whole (none, response_model=None, not a model the scan reads)."""
    from sade_code_worker.scan.python import fields
    owner, call = options
    owner = owner or module
    keywords = arguments(call)[1] if call is not None else {}
    holder, node = (owner, keywords["response_model"]) if "response_model" in keywords else \
        (module, function.child_by_field_name("return_type"))
    cls = response_class(values, holder, node) if node is not None and node.type != "none" else None
    if cls is None:
        return None, None
    given = [keywords.get(name) for name in ("response_model_include", "response_model_exclude")]
    include, exclude = (fields._filter(owner, item) if item is not None else None for item in given)
    if any(item is not None and found is None for item, found in zip(given, (include, exclude))):
        trace.unresolved.add("analysis_limit")     # not a literal: the model's fields are kept, said (P-4)
        return cls, None
    return cls, fields._Keep(include, exclude or {}) if include is not None or exclude else None


class PythonPrivacy:
    def __init__(self, saved_rules: dict | None = None):
        from sade_common.sensitive import effective, name_key
        self.name_key = name_key
        self.ruleset = effective(saved_rules)
        self.origin = "sade_common.sensitive" + (" + saved rules" if saved_rules else "")
        self.flows: list[dict] = []

    def types_of(self, name: str, annotation: str = "", owner: str | None = None) -> frozenset:
        """Personal types of a request field: EmailStr is an email and SecretStr a password whatever the name;
        else the shared name rules (`name` only on a class that names a person, as PHP and Spring, or where a person
        declared it: Ruleset.user_types)."""
        types = set()
        if re.search(r"\bEmailStr\b", annotation):
            types.add("email")
        if re.search(r"\bSecret(Str|Bytes)\b", annotation):
            types |= self.ruleset.source_types(name) or {"password"}
        if self.name_key(name) == "name" and not person_type(owner):
            return frozenset(types | self.ruleset.user_types(name))
        base = re.sub(r"^(Optional|Annotated)\[", "", annotation).split("[")[0].split("|")[0].split(",")[0].strip()
        return frozenset(types | self.ruleset.source_types(name, base or None))

    def run(self, api: dict, project, settings, module, function, values, dependencies=(), options=(None, None),
            middleware=((), ())) -> dict:
        """dependencies: (module, Depends call) of the route's dependencies= lists (decorator, routers, includes,
        application): they run on every request, and may log or send request values. options: (module, call) of the
        route options, for response_model= and its include / exclude. middleware: (the project middleware that run
        on this API, those whose app is not known), each (kind, module, node, site)."""
        trace = Trace(self, values, project, safe_env(settings.env))
        trace.response = _response(values, module, function, options, trace)
        entry = {"service": settings.name, "method": api["method"], "path": api["path"]}
        applied, unplaced = middleware
        untraced = bool(unplaced)
        try:
            # the app's project middleware runs on every request (privacy.md P-1 E-4): the headers it reads are
            # request fields of this API, and what it does with them is found once per API, at the middleware
            for kind, owner, node, site in applied:
                found = access.project_function(values, kind, owner, node)
                names = [name for name, _, _ in parameters(*found) if name != "self"] if found else []
                if found is None or not names or found[0].text(found[1].child_by_field_name("name")) == "__call__":
                    external = (values.external(owner, node) or "") if node is not None and kind == "class" else ""
                    untraced = untraced or external.rsplit(".", 1)[-1] not in access.QUIET | {access.AUTHENTICATION}
                    continue
                trace.function(found[0], found[1], {names[0]: Value(request="request"),
                                                    **({names[1]: Value(request="next")} if len(names) > 1 else {})},
                               [{"file": site["file"], "line": site["line"], "handler": None}], False)
            for owner, call in dependencies:
                positional, keywords = arguments(call)
                target = positional[0] if positional else keywords.get("dependency")
                if target is None or target.type in ("identifier", "attribute") and \
                        (values.resolve(owner, target) or values.external(owner, target)):
                    trace.dependency(owner, call, owner, None, 0)
                else:                                   # a lambda or an expression: not followed, said
                    trace.unresolved.add("call_target_unresolved")
            env = trace.parameters(module, function, set(re.findall(r"\{(\w+)", api["path"] or "")), 0)
            trace.function(module, function, env, [], True)
        except RecursionError:
            trace.unresolved.add("analysis_limit")
        except Exception:                       # noqa: BLE001 - code the reader cannot follow: this API is partial
            trace.sourced = True
            trace.unresolved.add("handler_body_unresolved")
        if trace.sourced and untraced:
            trace.unresolved.add("middleware_not_traced")   # a middleware not read may log or send request values
        result = trace.result()
        for finding in result["findings"]:
            if len(self.flows) >= MAX_SCAN_FLOWS:
                break
            self.flows.append({"entry_api": entry, **finding})
        return result

    def output(self) -> dict:
        return {"status": "ran", "rules": self.origin,
                "scope": "Personal request values of FastAPI handlers followed through locals, attributes, dict / "
                         "list literals, Pydantic / ORM objects, string building and project functions, to API "
                         "responses, logs, databases (PostgreSQL, Redis) and outbound HTTP calls in source. Per-API "
                         "status and what was not read are in each API's code.privacy_taint. Not runtime proof.",
                "flows": self.flows, "truncated": len(self.flows) >= MAX_SCAN_FLOWS}
