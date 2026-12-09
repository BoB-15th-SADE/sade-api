"""FastAPI request and response fields (stage 3): a route's parameters, request body and responses, with the Pydantic
models, dataclasses and TypedDicts they name written once as shared $defs ({"$ref": "#/$defs/<Name>"}).

Read without running anything (fastapi.md F-REQ, F-RES): the handler signature (Query / Path / Header / Cookie / Body /
Form / File, default and Annotated forms), the Depends() functions and classes the route reaches, direct reads of the
Request object, the route options (response_model=, status_code=, responses=, response_model_include= ...), the return
annotation and the handler's return / yield / raise statements. No default value is copied into a schema.
Names follow Pydantic: a request reads validation_alias > alias > alias_generator > field name; a response (FastAPI's
response_model_by_alias=True) writes serialization_alias > alias > alias_generator > field name. One model may so give
up to three definitions (request, response by alias, response by field name); identical ones share a name.
"""

import re
from dataclasses import dataclass
from http import HTTPStatus

from sade_code_worker.scan.ir.sanitize import safe_text
from sade_code_worker.scan.python import access
from sade_code_worker.scan.python.generator import Generator, project_generator
from sade_code_worker.scan.python.source import Module, Values, arguments, parameters, string_value, walk

MAX_DEPTH = 8
DEPENDS_DEPTH = 4
SCALARS = {"str": ("string",), "int": ("integer",), "float": ("number",), "bool": ("boolean",), "Decimal": ("number",),
           "bytes": ("string", "binary"), "UploadFile": ("string", "binary"),
           "UUID": ("string", "uuid"), "UUID1": ("string", "uuid1"), "UUID3": ("string", "uuid3"),
           "UUID4": ("string", "uuid4"), "UUID5": ("string", "uuid5"),
           "datetime": ("string", "date-time"), "AwareDatetime": ("string", "date-time"),
           "NaiveDatetime": ("string", "date-time"), "PastDatetime": ("string", "date-time"),
           "FutureDatetime": ("string", "date-time"), "date": ("string", "date"), "PastDate": ("string", "date"),
           "FutureDate": ("string", "date"), "time": ("string", "time"), "timedelta": ("string", "duration"),
           "EmailStr": ("string", "email"), "NameEmail": ("string", "name-email"),
           "SecretStr": ("string", "password"), "SecretBytes": ("string", "password"),
           "AnyUrl": ("string", "uri"), "AnyHttpUrl": ("string", "uri"), "HttpUrl": ("string", "uri"),
           "IPvAnyAddress": ("string", "ipvanyaddress"), "StrictStr": ("string",), "StrictInt": ("integer",),
           "StrictFloat": ("number",), "StrictBool": ("boolean",), "PositiveInt": ("integer",),
           "NegativeInt": ("integer",), "NonNegativeInt": ("integer",), "NonPositiveInt": ("integer",),
           "PositiveFloat": ("number",), "NegativeFloat": ("number",), "NonNegativeFloat": ("number",),
           "constr": ("string",), "conint": ("integer",), "confloat": ("number",), "condecimal": ("number",),
           "conbytes": ("string", "binary"), "condate": ("string", "date")}
OPEN = {"Any", "object", "Json", "JsonValue"}
ARRAYS = {"list", "List", "set", "Set", "frozenset", "FrozenSet", "Sequence", "MutableSequence", "Iterable",
          "Collection", "tuple", "Tuple", "deque", "Deque", "AbstractSet", "conlist", "conset"}
MAPS = {"dict", "Dict", "Mapping", "MutableMapping", "DefaultDict", "defaultdict", "OrderedDict"}
STREAMS = {"AsyncIterable", "AsyncIterator", "AsyncGenerator", "Iterable", "Iterator", "Generator"}
MODEL_BASES = {"BaseModel", "SQLModel", "RootModel", "TypedDict", "GenericModel"}
ENUM_BASES = {"Enum", "StrEnum", "IntEnum", "Flag", "IntFlag"}
MARKERS = {"Query": "query", "Path": "path", "Header": "header", "Cookie": "cookie", "Body": "body", "Form": "form",
           "File": "file", "Depends": "depends", "Security": "depends"}
# FastAPI fills these itself (F-REQ-13); sessions normally come through Depends, listed in case they do not
INJECTED = {"Request", "Response", "BackgroundTasks", "WebSocket", "HTTPConnection", "SecurityScopes", "Session",
            "AsyncSession"}
# class -> (media type, kind); kind decides how the body is read
RESPONSE_CLASSES = {"JSONResponse": ("application/json", "json"), "ORJSONResponse": ("application/json", "json"),
                    "UJSONResponse": ("application/json", "json"), "HTMLResponse": ("text/html", "text"),
                    "PlainTextResponse": ("text/plain", "text"), "RedirectResponse": (None, "redirect"),
                    "StreamingResponse": (None, "stream"), "FileResponse": (None, "stream"),
                    "EventSourceResponse": ("text/event-stream", "stream"), "Response": (None, "raw")}
NO_BODY = re.compile(r"1\d\d|204|304")
STATUS = re.compile(r"[1-5]\d\d|[1-5]XX|default")
HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9a-z-]+")
CONDITIONS = ("response_model_exclude_unset", "response_model_exclude_defaults", "response_model_exclude_none")


def _pascal(name: str) -> str:
    return "".join(part[:1].upper() + part[1:] for part in name.split("_"))


# pydantic.alias_generators; a project's own generator function is read, not run (generator.py)
GENERATORS = {"to_camel": lambda name: (lambda text: text[:1].lower() + text[1:])(_pascal(name)),
              "to_pascal": _pascal,
              "to_snake": lambda name: re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", name).lower()}
# pyhumps (`from humps import camelize`), the other alias generator library FastAPI projects commonly use
HUMPS = {"camelize": GENERATORS["to_camel"], "pascalize": GENERATORS["to_pascal"], "decamelize": GENERATORS["to_snake"],
         "kebabize": lambda name: GENERATORS["to_snake"](name).replace("_", "-")}


def _unresolved() -> dict:
    return {"state": "unresolved"}


def _json(schema: dict, media: str | None = "application/json") -> dict:
    return {"content": [{"media_type": media, "schema": schema}]}


def _bare(node):
    """The expression inside a `type` wrapper or parentheses."""
    while node is not None and node.type in ("type", "parenthesized_expression") and node.named_children:
        node = node.named_children[0]
    return node


TRANSPORT_HEADERS = {"content-length", "content-type", "content-encoding", "transfer-encoding", "host", "connection",
                     "upgrade", "te", "trailer"}


def _local_value(module: Module, name):
    """The value a name is given once in a function enclosing it (a closure's variable); None otherwise."""
    scope = access._enclosing_function(name)
    while scope is not None and scope.type == "function_definition":
        given = [item.child_by_field_name("right") for item in walk(scope.child_by_field_name("body") or scope)
                 if item.type == "assignment" and access._enclosing_function(item) == scope and
                 module.text(item.child_by_field_name("left")) == module.text(name)]
        if given:
            return given[0] if len(given) == 1 else None
        scope = access._enclosing_function(scope)
    return None


def _generic(node):
    """(head, [arguments]) of list[X] / Optional[X] / Annotated[...] in both parse forms, else None."""
    node = _bare(node)
    if node is None:
        return None
    if node.type == "generic_type" and node.named_children:
        parameter = next((child for child in node.named_children if child.type == "type_parameter"), None)
        return node.named_children[0], list(parameter.named_children) if parameter is not None else []
    if node.type == "subscript":
        return node.child_by_field_name("value"), node.children_by_field_name("subscript")
    return None


def _members(module: Module, node) -> list:
    """The members of an `A | B | None` union."""
    node = _bare(node)
    if node is not None and node.type == "union_type":                  # the form inside an annotation
        return [member for child in node.named_children for member in _members(module, child)]
    if node is not None and node.type == "binary_operator" and module.text(node.child_by_field_name("operator")) == "|":
        return _members(module, node.child_by_field_name("left")) + _members(module, node.child_by_field_name("right"))
    return [node]


def _status(module: Module, node, default: str | None = "200") -> str | None:
    """"404" from 404, "404" / status.HTTP_404_NOT_FOUND; None when not static."""
    if node is None:
        return default
    text = module.text(node)
    found = text if node.type == "integer" else string_value(module, node) if node.type == "string" else \
        (re.search(r"HTTP_(\d{3})(?:_|$)", text) or [None, None])[1]
    if found is None and node.type == "attribute":            # HTTPStatus.CREATED / http.HTTPStatus.CREATED
        name = re.fullmatch(r"(?:http\.)?HTTPStatus\.([A-Z_]+)", text)
        found = str(HTTPStatus[name[1]].value) if name and name[1] in HTTPStatus.__members__ else None
    return found if found and STATUS.fullmatch(found) else None


def _filter(module: Module, node):
    """A response_model_include / exclude literal as {name: True | nested filter}: a set / list / tuple of names, or a
    dict whose values are True / ... or a nested filter ({"__all__": f} of a list field is f). None: not read."""
    node = _bare(node)
    if node is None or node.type not in ("set", "list", "tuple", "dictionary"):
        return None
    found = {}
    for child in node.named_children:
        key = string_value(module, child.child_by_field_name("key") if child.type == "pair" else child)
        if key is None:
            return None
        value = _bare(child.child_by_field_name("value")) if child.type == "pair" else None
        if value is None or value.type in ("true", "ellipsis"):
            found[key] = True
        else:
            nested = _filter(module, value)
            if nested is None:
                return None
            found[key] = nested
    if set(found) == {"__all__"}:
        return found["__all__"]
    return None if "__all__" in found else found


class _Keep:
    """Which fields of a response model FastAPI sends (response_model_include / exclude), level by level."""

    def __init__(self, include: dict | None, exclude: dict):
        self.include, self.exclude = include, exclude

    def __call__(self, name: str) -> bool:
        return (self.include is None or name in self.include) and self.exclude.get(name) is not True

    def sub(self, name: str):
        include = self.include.get(name) if self.include is not None else None
        exclude = self.exclude.get(name)
        if not isinstance(include, dict) and not isinstance(exclude, dict):
            return None
        return _Keep(include if isinstance(include, dict) else None, exclude if isinstance(exclude, dict) else {})


UNREAD_FILTER = object()


def _put(properties: dict, path: list, schema: dict) -> None:
    """A field at a (possibly nested, AliasPath) property path; an int in the path is a list index: an array level."""
    key, rest, arrays = path[0], path[1:], 0
    while rest and isinstance(rest[0], int):
        rest, arrays = rest[1:], arrays + 1
    inner = schema if not rest else {"type": "object", "properties": {}}
    value = inner
    for _ in range(arrays):
        value = {"type": "array", "items": value}
    child = properties.setdefault(key, value)
    for _ in range(arrays):
        child = child.get("items", {}) if child.get("type") == "array" else {}
    if rest and "properties" in child:
        _put(child["properties"], rest, schema)


def _mentions(schema, name: str) -> bool:
    return f'"#/$defs/{name}"' in repr(schema).replace("'", '"')


@dataclass
class _Field:
    name: str
    module: Module
    annotation: object
    value: object
    alias: str | None = None
    validation: list | None = None          # property paths a request may use (validation_alias)
    serialization: str | None = None
    exclude: bool = False
    computed: bool = False                  # @computed_field: in the response only


class Schemas:
    """The $defs of one scan, shared by every route (a model named by several routes is written once)."""

    def __init__(self):
        self.definitions: dict[str, dict] = {}
        self.sources: dict[str, dict] = {}
        self.names: dict[tuple, str] = {}           # (file, class start byte, view) -> definition name

    def free(self, *candidates: str) -> str:
        taken = set(self.definitions) | set(self.names.values())
        for name in candidates:
            if name not in taken:
                return name
        number = 2
        while f"{candidates[-1]}_{number}" in taken:
            number += 1
        return f"{candidates[-1]}_{number}"


def route_call(project, route, function):
    """(module, call) carrying the route options: the registration call S0 records, else the handler's decorator."""
    found = getattr(project, "route_calls", {}).get(route.id)
    if found is not None:
        return found
    parent = function.parent
    for decorator in parent.named_children if parent is not None and parent.type == "decorated_definition" else []:
        if decorator.type == "decorator" and decorator.start_byte == route.location.start_byte and \
                decorator.named_children and decorator.named_children[0].type == "call":
            return None, decorator.named_children[0]
    return None, None


class Reader:
    """Fields of one route."""

    def __init__(self, values: Values, schemas: Schemas):
        self.values, self.schemas = values, schemas
        self.parameters: list[dict] = []
        self.required: list[bool] = []
        self.parts: list[tuple] = []                # (key, schema, kind json | form | file, embed, model)
        self.seen: set = set()
        self.reasons: dict[int, str] = {}           # id(unresolved body) -> why
        self.body_keys: list[str] = []
        self.typed: dict[str, object] = {}          # handler parameter -> annotation, for returned literals
        self.bindings: list[dict] = []              # type variable -> (module, argument) of generic models read
        self.notes: list[str] = []                  # types left unresolved inside a schema (TYPE_UNRESOLVED)
        self.skipped: list[str] = []                # dependencies whose parameters are not read (PARAMETERS_PARTIAL)
        self.given: dict[str, str] = {}             # factory parameter -> the string its call gives (_given)

    # ---------- types ----------

    def _final(self, module: Module, node) -> str:
        """The last name of what a type or callee names: "EmailStr" for pydantic.EmailStr."""
        node = _bare(node)
        if node is None or node.type not in ("identifier", "attribute"):
            return ""
        found = self.values.resolve(module, node)
        if found and found[0] == "external":
            return (found[2] or found[1]).rsplit(".", 1)[-1]
        return module.text(node).rsplit(".", 1)[-1]

    def _external(self, module: Module, node, prefixes=("fastapi", "starlette", "sse_starlette")) -> str:
        """The last name of an external callee from one of the prefixes, else ""."""
        name = self.values.external(module, node) if node is not None and node.type in ("identifier", "attribute") \
            else None
        return name.rsplit(".", 1)[-1] if name and name.startswith(prefixes) else ""

    def type(self, module: Module, node, view: str, depth: int = 0, keep=None) -> dict:
        """The TypeNode of an annotation or a response_model= expression; keep filters a response model's fields."""
        node = _bare(node)
        if node is None:
            return {"state": "open"}
        if depth > MAX_DEPTH:
            return _unresolved()
        if node.type == "none":
            return {"type": "null"}
        if node.type == "string":                    # a forward reference "Item"
            text = string_value(module, node)
            found = self.values.resolve_name(module, text) if text and text.isidentifier() else None
            return self._class(found[1], found[2], view, depth, keep) if found and found[0] == "class" else \
                _unresolved()
        members = _members(module, node)
        if len(members) > 1:
            return self._union(module, members, view, depth, keep)
        generic = _generic(node)
        if generic is not None:
            return self._generic_type(module, *generic, view, depth, keep)
        if node.type == "call":                      # constr(...), conlist(str, ...)
            name = self._final(module, node.child_by_field_name("function"))
            if name in ARRAYS:
                positional, keywords = arguments(node)
                item = positional[0] if positional else keywords.get("item_type")
                return {"type": "array", "items": self.type(module, item, view, depth + 1)}
            return self._scalar(name) or _unresolved()
        if node.type not in ("identifier", "attribute"):
            return _unresolved()
        if node.type == "identifier" and self.bindings and module.text(node) in self.bindings[-1]:
            bound = self.bindings.pop()                # the argument is written in the outer scope
            try:
                return self.type(*bound[module.text(node)], view, depth + 1, keep)
            finally:
                self.bindings.append(bound)
        found = self.values.resolve(module, node)
        if found and found[0] == "class":
            return self._class(found[1], found[2], view, depth, keep)
        if found and found[0] == "assign":           # a type alias: UserId = int
            return self.type(found[1], found[2], view, depth + 1, keep)
        name = self._final(module, node)
        if name == "None":
            return {"type": "null"}
        if name in OPEN:
            return {"state": "open"}
        if name in ARRAYS:
            return {"type": "array", "items": {"state": "open"}}
        if name in MAPS:
            return {"type": "object", "additionalProperties": True}
        return self._scalar(name) or _unresolved()

    @staticmethod
    def _scalar(name: str) -> dict | None:
        found = SCALARS.get(name)
        return None if found is None else {"type": found[0], **({"format": found[1]} if len(found) > 1 else {})}

    def _union(self, module, members, view, depth, keep) -> dict:
        kept = [member for member in members if not (member.type == "none" or module.text(member) == "None")]
        if len(kept) == 1:
            return self.type(module, kept[0], view, depth + 1, keep)
        found = []
        for member in kept:
            schema = self.type(module, member, view, depth + 1, keep)
            if schema not in found:
                found.append(schema)
        if {"state": "open"} in found:               # X | Any accepts anything
            return {"state": "open"}
        if len(found) != 1 and any("type" not in item and "$ref" not in item for item in found):
            return _unresolved()
        if len(found) > 1:
            kind = self._union_type(found)
            if not kind:
                return _unresolved()
            union = {"type": kind, "anyOf": found}
            if "array" in kind:                    # the contract wants items beside an array type, anyOf or not
                def kinds(item):                   # a model $ref is its definition's type (unknown: maybe a list)
                    kind = item.get("type") if "$ref" not in item else self.schemas.definitions.get(
                        item["$ref"].removeprefix("#/$defs/"), {"type": "array"}).get("type", "array")
                    return kind if isinstance(kind, list) else [kind]

                arrays = [item for item in found if "array" in kinds(item)]
                # top-level items bind every array alternative: only one plain list[...] member may give its own
                single = len(arrays) == 1 and arrays[0].get("type") == "array" and "items" in arrays[0]
                union["items"] = arrays[0]["items"] if single else {"state": "open"}
            return union
        return found[0] if found else {"type": "null"}

    def _union_type(self, found: list[dict]):
        """The `type` the contract wants beside anyOf: every alternative's type; a model $ref is its definition's.
        None: a definition without a type (open / unresolved root model), so the union's type is not known."""
        kinds: list[str] = []
        for item in found:
            # shortcut: a $ref still being built (a model that names itself) is taken as an object; a RootModel that
            # names itself would be wrong, upgrade if one is ever seen
            kind = item.get("type") if "$ref" not in item else \
                self.schemas.definitions.get(item["$ref"].removeprefix("#/$defs/"), {"type": "object"}).get("type")
            if kind is None:
                return None
            for name in kind if isinstance(kind, list) else [kind]:
                if name not in kinds:
                    kinds.append(name)
        return kinds[0] if len(kinds) == 1 else kinds

    def _generic_type(self, module, head, items, view, depth, keep) -> dict:
        name = self._final(module, head)
        if name == "Optional" and items:
            return self.type(module, items[0], view, depth + 1, keep)
        if name == "Union":
            return self._union(module, [_bare(item) for item in items], view, depth, keep)
        if name == "Annotated" and items:
            return self.type(module, items[0], view, depth + 1, keep)
        if name in ARRAYS or name in STREAMS:
            items = [item for item in items if module.text(item) not in ("...", "Ellipsis")]
            schema = self._union(module, [_bare(item) for item in items], view, depth, keep) if items else \
                {"state": "open"}
            return {"type": "array", "items": schema}
        if name in MAPS:
            value = self.type(module, items[1], view, depth + 1, keep) if len(items) > 1 else True
            return {"type": "object", "additionalProperties": value}
        if name == "Literal":
            kinds = sorted({{"string": "string", "concatenated_string": "string", "integer": "integer",
                             "float": "number", "true": "boolean", "false": "boolean",
                             "none": "null"}.get(_bare(item).type, "string") for item in items})
            return {"type": kinds[0] if len(kinds) == 1 else kinds}
        found = self.values.resolve(module, head) if head.type in ("identifier", "attribute") else None
        if found and found[0] == "class":
            # a generic model Page[Item]: its type variables (class Page(BaseModel, Generic[T])) stand for the
            # arguments; written inline, as each parametrization is its own shape
            params = next((generic[1] for base in self._bases(found[2]) if (generic := _generic(base)) is not None
                           and self._final(found[1], generic[0]) == "Generic"), [])
            if params and len(params) == len(items):
                self.bindings.append({found[1].text(param): (module, item) for param, item in zip(params, items)})
                try:
                    return self._model(found[1], found[2], view, depth + 1, keep)
                finally:
                    self.bindings.pop()
            self.notes.append(f"the type arguments of {module.text(head)}[...] are not matched to its type variables")
        return self.type(module, head, view, depth + 1, keep)

    # ---------- models ----------

    def _bases(self, cls) -> list:
        found = cls.child_by_field_name("superclasses")
        return [item for item in found.named_children if item.type != "keyword_argument"] if found is not None else []

    def _kind(self, module: Module, cls, depth: int = 0) -> str | None:
        """model | enum:<type> | None for a project class."""
        if depth > MAX_DEPTH:
            return None
        parent = cls.parent
        if parent is not None and parent.type == "decorated_definition" and any(
                re.search(r"\bdataclass\b", module.text(item)) for item in parent.named_children
                if item.type == "decorator"):
            return "model"
        names = []
        for base in self._bases(cls):
            head = (_generic(base) or (base,))[0]
            found = self.values.resolve(module, head) if head.type in ("identifier", "attribute") else None
            if found and found[0] == "class":
                kind = self._kind(found[1], found[2], depth + 1)
                if kind:
                    return kind
            names.append(self._final(module, head))
        if any(name in MODEL_BASES for name in names):
            return "model"
        if any(name in ENUM_BASES for name in names):
            if "int" in names or "IntEnum" in names or "IntFlag" in names:
                return "enum:integer"
            first = next((statement.named_children[0].child_by_field_name("right")
                          for statement in cls.child_by_field_name("body").named_children
                          if statement.type == "expression_statement" and statement.named_children
                          and statement.named_children[0].type == "assignment"), None)
            return "enum:integer" if "str" not in names and first is not None and first.type == "integer" \
                else "enum:string"
        return None

    def _class(self, module, cls, view, depth, keep=None) -> dict:
        kind = self._kind(module, cls)
        if kind is None:
            return _unresolved()
        if kind.startswith("enum:"):
            return {"type": kind[5:]}
        found, config = self.fields(module, cls)
        if view != "py" and config.get("alias_generator") is not None and \
                config["alias_generator"][1].type != "none":
            generator = self._generator(config)
            if generator is None or isinstance(generator, Generator) and any(
                    generator(item.name) is None for item in found.values()
                    if item.name != "__root__" and not (item.alias or item.serialization or item.validation)):
                # an alias generator the scan cannot read: the names the model is sent and read by are not known
                written = config["alias_generator"]
                why = f" ({generator.reason})" if isinstance(generator, Generator) and generator.reason else ""
                self.notes.append(f"model {module.text(cls.child_by_field_name('name'))} names its fields with "
                                  f"alias_generator {written[0].text(written[1])[:60]}, which the scan does not read"
                                  + why)
                return _unresolved()
        self.bindings.append({})                     # another class does not see a generic model's type variables
        try:
            if keep is not None:                     # response_model_include / exclude: only this level, inline
                return self._model(module, cls, view, depth, keep)
            return self._ref(module, cls, view, depth)
        finally:
            self.bindings.pop()

    def _ref(self, module, cls, view, depth) -> dict:
        schemas = self.schemas
        key = (module.path, cls.start_byte, view)
        if key not in schemas.names:
            base = module.text(cls.child_by_field_name("name"))
            name = schemas.names[key] = schemas.free(base, f"{base}_{view}", f"{module.name}.{base}",
                                                     f"{module.name}.{base}_{view}")
            try:
                schema = self._model(module, cls, view, depth)
            except Exception:
                schemas.names.pop(key)               # no $ref to a definition that was never written
                raise
            twin = next((other for found, other in schemas.names.items()
                         if found[:2] == key[:2] and found != key and schemas.definitions.get(other) == schema), None)
            if twin is not None and not _mentions(schema, name):
                schemas.names[key] = twin
            else:
                schemas.definitions[name] = schema
                schemas.sources[name] = {"file": module.path, "line": module.line(cls)}
        return {"$ref": "#/$defs/" + schemas.names[key]}

    def _model(self, module, cls, view, depth, keep=None) -> dict:
        fields, config = self.fields(module, cls)
        root = next((items[0] for base in self._bases(cls) if (generic := _generic(base)) is not None
                     and self._final(module, generic[0]) == "RootModel" for items in [generic[1]] if items), None)
        if root is not None or "__root__" in fields:        # RootModel[X] (v2) / __root__: X (v1)
            item = fields.get("__root__")
            return self.type(item.module, item.annotation, view, depth + 1, keep) if item else \
                self.type(module, root, view, depth + 1, keep)
        properties: dict = {}
        for item in fields.values():
            if keep is not None and not keep(item.name) or item.computed and view == "in":
                continue
            schema = self.type(item.module, item.annotation, view, depth + 1, keep.sub(item.name) if keep else None)
            for path in self._names(item, config, view):
                _put(properties, path, schema)
        return {"type": "object", "properties": properties}

    def fields(self, module: Module, cls, depth: int = 0) -> tuple[dict, dict]:
        """(name -> _Field, config) of a model, its project base classes' fields first."""
        fields: dict = {}
        config: dict = {}
        for base in self._bases(cls) if depth <= MAX_DEPTH else []:
            head = (_generic(base) or (base,))[0]
            found = self.values.resolve(module, head) if head.type in ("identifier", "attribute") else None
            if found and found[0] == "class":
                inherited, settings = self.fields(found[1], found[2], depth + 1)
                fields.update(inherited)
                config.update(settings)
        arguments_ = cls.child_by_field_name("superclasses")
        for item in arguments_.named_children if arguments_ is not None else []:
            if item.type == "keyword_argument":           # class M(BaseModel, alias_generator=to_camel)
                config[module.text(item.child_by_field_name("name"))] = (module, item.child_by_field_name("value"))
        for statement in (cls.child_by_field_name("body") or cls).named_children:
            computed = self._computed(module, statement)
            if computed is not None:
                fields[computed.name] = computed
                continue
            if statement.type == "class_definition" and module.text(statement.child_by_field_name("name")) == "Config":
                for inner in walk(statement.child_by_field_name("body")):       # v1: class Config
                    if inner.type == "assignment" and inner.child_by_field_name("right") is not None:
                        config[module.text(inner.child_by_field_name("left"))] = (module,
                                                                                inner.child_by_field_name("right"))
                continue
            if statement.type != "expression_statement" or not statement.named_children or \
                    statement.named_children[0].type != "assignment":
                continue
            assignment = statement.named_children[0]
            left, kind, right = (assignment.child_by_field_name(name) for name in ("left", "type", "right"))
            name = module.text(left)
            if name == "model_config" and right is not None:                  # v2: ConfigDict(...) or {...}
                config.update(self._config(module, right))
            elif left.type == "identifier" and kind is not None and not name.startswith("_") or name == "__root__":
                if kind is not None and "ClassVar" not in module.text(kind):
                    fields[name] = self._field(module, name, kind, right)
        return fields, config

    def _computed(self, module: Module, statement) -> _Field | None:
        """A pydantic @computed_field property: serialized with its return type, under its alias when one is given."""
        if statement.type != "decorated_definition":
            return None
        decorators = [_bare(item.named_children[0]) for item in statement.named_children if item.type == "decorator"]
        found = next((item for item in decorators if self._final(
            module, item.child_by_field_name("function") if item.type == "call" else item) == "computed_field"), None)
        definition = statement.child_by_field_name("definition")
        if found is None or definition is None or definition.type != "function_definition":
            return None
        name = module.text(definition.child_by_field_name("name"))
        alias = string_value(module, arguments(found)[1].get("alias")) if found.type == "call" else None
        returned = definition.child_by_field_name("return_type")
        return _Field(name, module, returned, None, alias=alias, computed=True)

    @staticmethod
    def _config(module: Module, node) -> dict:
        if node.type == "call":
            return {key: (module, value) for key, value in arguments(node)[1].items()}
        if node.type == "dictionary":
            return {string_value(module, pair.child_by_field_name("key")): (module, pair.child_by_field_name("value"))
                    for pair in node.named_children if pair.type == "pair"}
        return {}

    def _field(self, module: Module, name: str, annotation, value) -> _Field:
        found = _Field(name, module, annotation, value)
        calls = [value] if value is not None and value.type == "call" else []
        generic = _generic(annotation)
        if generic is not None and self._final(module, generic[0]) == "Annotated":
            calls += [_bare(item) for item in generic[1][1:] if _bare(item).type == "call"]
        for call in calls:
            if self._final(module, call.child_by_field_name("function")) != "Field":
                continue
            _, keywords = arguments(call)
            found.alias = string_value(module, keywords.get("alias")) or found.alias
            found.serialization = string_value(module, keywords.get("serialization_alias")) or found.serialization
            found.validation = self._choices(module, keywords.get("validation_alias")) or found.validation
            found.exclude = found.exclude or module.text(keywords.get("exclude")) == "True"
        return found

    def _choices(self, module: Module, node) -> list | None:
        """Property paths of a validation_alias: "x", AliasChoices("a", "b"), AliasPath("addr", "zip")."""
        if node is None:
            return None
        if node.type == "string":
            text = string_value(module, node)
            return [[text]] if text else None
        if node.type != "call":
            return None
        name = self._final(module, node.child_by_field_name("function"))
        positional, _ = arguments(node)
        if name == "AliasChoices":
            return [path for item in positional for path in self._choices(module, item) or []] or None
        if name == "AliasPath":
            path = []                                # a list index (AliasPath("names", 0)) is an array level
            for item in positional:
                text = module.text(item)
                path.append(string_value(module, item) if item.type == "string" else
                            int(text) if re.fullmatch(r"-?\d+", text.replace(" ", "")) else None)
            return [path] if path and isinstance(path[0], str) and None not in path else None
        return None

    def _generator(self, config: dict):
        found = config.get("alias_generator")
        if found is None:
            return None
        # pydantic.alias_generators functions, or a project function / lambda read by generator.py (F-REQ-08)
        return GENERATORS.get(self._external(found[0], found[1], ("pydantic",))) or \
            HUMPS.get(self._external(found[0], found[1], ("humps.",))) or \
            project_generator(self.values, found[0], _bare(found[1]), GENERATORS)

    def _names(self, item: _Field, config: dict, view: str) -> list[list]:
        generator = self._generator(config)
        generated = generator(item.name) if generator and item.name != "__root__" else None
        if view == "in":
            return item.validation or [[item.alias or generated or item.name]]
        if item.exclude:
            return []
        return [[item.name]] if view == "py" else [[item.serialization or item.alias or generated or item.name]]

    def _required_member(self, module: Module, node):
        """X of `X | None`, Optional[X] or Union[X, None]; the node itself otherwise."""
        node = _bare(node)
        generic = _generic(node) if node is not None else None
        members = [_bare(item) for item in generic[1]] if generic is not None and \
            self._final(module, generic[0]) in ("Optional", "Union") else _members(module, node)
        members = [item for item in members if item is not None and module.text(item) != "None"]
        return members[0] if len(members) == 1 else node

    def model_class(self, module: Module, node):
        """(module, class) when an annotation names a project model (also `Model | None`)."""
        node = self._required_member(module, node)
        found = self.values.resolve(module, node) if node is not None and node.type in ("identifier", "attribute") \
            else None
        return (found[1], found[2]) if found and found[0] == "class" and \
            self._kind(found[1], found[2]) == "model" else None

    # ---------- request ----------

    def request(self, module: Module, function, variables: list[str], dependencies: list,
                middleware: list = ()) -> tuple[list, list, dict]:
        """(parameters, parameters_required, body) of a route; dependencies: (module, dependencies= node) of the
        decorator, routers, include_router calls and the app; middleware: (module, function, request name) of the
        app's project middleware, whose header / query / cookie reads are parameters of every route, as a Node.js
        app.use() middleware's are (the decision on F-REQ-13: a library scheme's token is not one)."""
        requests = set()
        for name, annotation, default in parameters(module, function):
            if self._final(module, annotation) == "Request":
                requests.add(name)
            self._param(module, name, annotation, default, variables, 0)
        for owner, node in dependencies:
            for holder, call in access.dependency_sites(self.values, owner, node, []):
                self._depends(holder, call, None, variables, 1)
        for name in variables:                       # in the path template, not declared (F-REQ-01)
            self._add("path", name, {"type": "string"}, True)
        read = self._reads(module, function, requests) if requests else None
        for owner, node, request in middleware:
            self._request_maps(owner, node, {request}, middleware=True)
        return self.parameters, self.required, self._body(read)

    def _request_maps(self, module: Module, function, requests: set[str], middleware: bool = False) -> None:
        """Literal keys read from request.headers / query_params / cookies in a function: parameters, not required."""
        for node in walk(function.child_by_field_name("body") or function):
            if node.type == "attribute" and module.text(node.child_by_field_name("object")) in requests:
                where = {"query_params": "query", "headers": "header", "cookies": "cookie"}.get(
                    module.text(node.child_by_field_name("attribute")))
                key = self._key(module, node) if where else None
                # a middleware reading a header of the message itself (content-length, host) gives every API no
                # parameter of its own; one the API may use (accept-language, a credential) stays one
                if middleware and where == "header" and key and key.lower() in TRANSPORT_HEADERS:
                    continue
                if where:
                    self._add(where, key, {"type": "string"}, False)

    def _add(self, where: str, name: str | None, schema: dict, required: bool) -> None:
        if not name:
            return
        if where == "header":
            name = name.lower()
            if not HEADER_NAME.fullmatch(name):
                return
        if (where, name) in self.seen:
            return
        self.seen.add((where, name))
        self.parameters.append({"in": where, "name": name, "schema": schema})
        self.required.append(required)

    def _annotation(self, module: Module, annotation):
        """(module, type, metadata) with an Annotated alias (CurrentUser = Annotated[...]) followed."""
        node = _bare(annotation)
        if node is not None and node.type in ("identifier", "attribute"):
            found = self.values.resolve(module, node)
            if found and found[0] == "assign" and (generic := _generic(found[2])) is not None and \
                    self._final(found[1], generic[0]) == "Annotated":
                module, node = found[1], found[2]
        generic = _generic(node)
        if generic is not None and self._final(module, generic[0]) == "Annotated" and generic[1]:
            return module, generic[1][0], [_bare(item) for item in generic[1][1:]]
        return module, node, []

    def _marker(self, module: Module, node) -> str | None:
        if node is None or node.type != "call":
            return None
        name = self._external(module, node.child_by_field_name("function"), ("fastapi",))
        return MARKERS.get(name)

    def _one_marker(self, module: Module, node):
        """node, or for `Query(alias=n, default_factory=f) if f else Query(alias=n, default=d)` its first side when
        both sides are the same marker."""
        node = _bare(node)
        if node is None or node.type != "conditional_expression":
            return node
        sides = [node.named_children[0], node.named_children[-1]] if len(node.named_children) == 3 else []
        kinds = {self._marker(module, side) for side in sides}
        return sides[0] if len(kinds) == 1 and None not in kinds else None

    def _defaults(self, module: Module, node) -> bool:
        """A default value is given (Query(...), Field() and Field(...) give none)."""
        if node is None:
            return False
        if node.type == "call" and (self._marker(module, node) or
                                    self._final(module, node.child_by_field_name("function")) == "Field"):
            positional, keywords = arguments(node)
            first = positional[0] if positional else keywords.get("default")
            return "default_factory" in keywords or first is not None and module.text(first) not in ("...", "Ellipsis")
        return True

    def _param(self, module, name, annotation, default, variables, depth) -> None:
        owner, kind_node, metadata = self._annotation(module, annotation)
        marker = next(((owner, item) for item in metadata if self._marker(owner, item)), None)
        written = module, default
        if default is not None and default.type in ("identifier", "attribute"):
            # USER = Depends(verify) / LIMIT = Query(10): a default bound to a marker by name is that marker
            found = self.values.resolve(module, default)
            if found and found[0] == "assign":
                given = found[1], self._one_marker(found[1], found[2])
            elif not found and default.type == "identifier":
                # def factory(): q = Query(default=[...]); def inner(order_by: list[str] = q): ...; return inner
                given = module, self._one_marker(module, _local_value(module, default))
            else:
                given = module, None
            if given[1] is not None and self._marker(*given):
                written = given
        required = not self._defaults(*written)
        if marker is None and self._marker(*written):
            marker = written
        kind = self._marker(*marker) if marker else None
        if kind == "depends":
            self._depends(marker[0], marker[1], (owner, kind_node), variables, depth + 1)
            return
        if self._final(owner, kind_node) in INJECTED:
            return
        keywords = arguments(marker[1])[1] if marker else {}
        named = keywords.get("validation_alias") or keywords.get("alias") if marker else None
        alias = self._alias(marker[0], named) if named is not None else None
        if named is not None and alias is None:
            # Query(alias=name) whose value is not known: the wire name is not the Python one, so none is listed
            self.skipped.append(f"{module.path}:{module.line(named)}: parameter {name} takes the name "
                                f"{safe_text(module.text(named))[:60]}, which is not read")
            return
        schema = self.type(owner, kind_node, "in")
        if kind == "path" or kind is None and name in variables:
            if name in variables:
                variables.remove(name)
            self._add("path", alias or name, schema, True)
        elif kind in ("query", "header", "cookie"):
            convert = kind == "header" and marker[0].text(keywords.get("convert_underscores")) != "False"
            model = self.model_class(owner, kind_node)
            if model is not None:                    # a parameter model (F-REQ-07): each field is a parameter
                fields, config = self.fields(*model)
                for item in fields.values():
                    wire = self._names(item, config, "in")[0][0]
                    wire = wire.replace("_", "-") if convert and not (item.alias or item.validation) else wire
                    self._add(kind, wire, self.type(item.module, item.annotation, "in"),
                              not self._defaults(item.module, item.value))
                return
            self._add(kind, alias or (name.replace("_", "-") if convert else name), schema, required)
        elif kind in ("body", "form", "file"):
            embed = module.text(keywords.get("embed")) == "True"
            self.parts.append((alias or name, schema, "json" if kind == "body" else kind, embed,
                               self.model_class(owner, kind_node) is not None))
        elif "UploadFile" in {self._final(owner, kind_node), self._final(owner, self._required_member(owner, kind_node)),
                              *(self._final(owner, item) for item in (_generic(kind_node) or (None, []))[1])}:
            self.parts.append((name, schema, "file", False, False))
        elif self._is_scalar(schema):                # F-REQ-02: list[str] without Query() is a body (FastAPI)
            self._add("query", name, schema, required)
        else:
            self.parts.append((name, schema, "json", False, False))

    @staticmethod
    def _is_scalar(schema: dict) -> bool:
        if "anyOf" in schema:
            return all(Reader._is_scalar(item) for item in schema["anyOf"])
        kind = schema.get("type")
        return schema.get("state") == "open" or kind in ("string", "integer", "number", "boolean", "null") or \
            isinstance(kind, list) and not {"object", "array"} & set(kind)

    def _depends(self, module, call, annotated, variables, depth) -> None:
        """The request parameters of a Depends() target (F-REQ-12) and of a security scheme (F-REQ-13): a function's
        parameters, a class's __init__ (or a model's fields), an object's __call__ (Depends(Pager()), check =
        Checker()). A dependency not read is said (skipped: PARAMETERS_PARTIAL)."""
        positional, keywords = arguments(call)
        target = positional[0] if positional else keywords.get("dependency")
        if target is None and annotated is not None:            # Depends() takes the annotated class
            module, target = annotated
        target = _bare(target)
        where = f"{module.path}:{module.line(call)}"
        if depth > DEPENDS_DEPTH:
            self.skipped.append(f"{where}: dependencies nested deeper than {DEPENDS_DEPTH} are not read")
            return
        if target is None:
            self.skipped.append(f"{where}: Depends() names no dependency the scan read")
            return
        if self._scheme(module, target):
            return
        called = target.type == "call"                          # an object FastAPI calls
        callee = target.child_by_field_name("function") if called else target
        found = self.values.resolve(module, callee) if callee is not None and \
            callee.type in ("identifier", "attribute") else None
        if found and found[0] == "assign" and not called:
            if self._scheme(found[1], found[2]):
                return
            value = found[2]
            function = value.child_by_field_name("function") if value.type == "call" else None
            made = self.values.resolve(found[1], function) if function is not None and \
                function.type in ("identifier", "attribute") else None
            if made and made[0] == "class":                     # check = Checker(): its __call__ runs
                found, called = made, True
        if called and found and found[0] == "function" or not found and target.type in ("attribute", "call"):
            made = access.callable_target(self.values, module, target)     # E-12: a factory's result, a method
            if made is not None:
                found, called = made[:3], made[3]
        if not found or found[0] not in ("function", "class") or called and found[0] != "class":
            self.skipped.append(f"{where}: dependency {safe_text(module.text(target))[:80]} is not read (a factory's "
                                "result, an object or outside the project); the parameters it reads are not listed")
            return
        owner, node = found[1], found[2]
        given = self._given(module, target) if found[0] == "function" else {}
        if (owner.path, node.start_byte, called, tuple(sorted(given.items()))) in self.seen:
            return
        self.seen.add((owner.path, node.start_byte, called, tuple(sorted(given.items()))))
        outer, self.given = self.given, given
        try:
            self._read_target(module, target, where, owner, node, found, called, variables, depth)
        finally:
            self.given = outer

    def _given(self, module: Module, target) -> dict[str, str]:
        """The strings a dependency factory's call gives its parameters (`range_filter("run_after", DagRun)`): the
        function it returns names its query parameters with them (Query(alias=f"{filter_name}_gte"))."""
        callee = target.child_by_field_name("function") if target is not None and target.type == "call" else None
        factory = self.values.resolve(module, callee) if callee is not None and             callee.type in ("identifier", "attribute") else None
        if not (factory and factory[0] == "function"):
            return {}
        positional, keywords = arguments(target)
        names = [name for name, _, _ in parameters(factory[1], factory[2])]
        given = {**dict(zip(names, positional)), **{name: keywords[name] for name in names if name in keywords}}
        return {name: text for name, node in given.items() if (text := string_value(module, node)) is not None}

    def _alias(self, module: Module, node) -> str | None:
        """An alias= value: a literal, or a factory parameter (or an f-string of them) its call gives (_given)."""
        text = string_value(module, node)
        if text is not None or node is None:
            return text
        if node.type == "identifier":
            return self.given.get(module.text(node))
        if node.type != "string":
            return None
        out = []
        for child in node.children:
            if child.type == "string_content":
                out.append(module.text(child))
            elif child.type == "interpolation":
                expression = child.named_children[0] if child.named_children else None
                if expression is None or expression.type != "identifier" or                         module.text(expression) not in self.given:
                    return None
                out.append(self.given[module.text(expression)])
        return "".join(out)

    def _read_target(self, module, target, where, owner, node, found, called, variables, depth) -> None:
        """_depends once the target is resolved: the parameters it takes, with self.given bound."""
        if found[0] == "class":
            entry = "__call__" if called else "__init__"
            method = next((item for item in (node.child_by_field_name("body") or node).named_children
                           if item.type == "function_definition"
                           and owner.text(item.child_by_field_name("name")) == entry), None)
            if method is None and not called and self._kind(owner, node) == "model":   # a dataclass / model
                found_fields, config = self.fields(owner, node)
                generator = self._generator(config)
                for item in found_fields.values():
                    # FastAPI reads the model's __init__ signature, which Pydantic writes with the alias (given or
                    # generated) or a single validation_alias when it is an identifier, else the field name
                    generated = generator(item.name) if generator and item.name != "__root__" else None
                    single = item.validation[0] if item.validation and len(item.validation) == 1 and \
                        len(item.validation[0]) == 1 else [None]
                    name = next((text for text in (item.alias or generated, single[0])
                                 if isinstance(text, str) and text.isidentifier()), item.name)
                    self._param(item.module, name, item.annotation, item.value, variables, depth)
                return
            if method is None and (called or node.child_by_field_name("superclasses") is not None):
                self.skipped.append(f"{where}: dependency {safe_text(module.text(target))[:80]} has no {entry} the "
                                    "scan read; the parameters it reads are not listed")
                return
            node = method
        elif node.parent is not None:
            # `f.__signature__ = signature(Model)`: FastAPI reads the signature set at run time, not the one written
            assigned = f"{owner.text(node.child_by_field_name('name'))}.__signature__"
            if any(item.type == "assignment" and owner.text(item.child_by_field_name("left")) == assigned
                   for item in walk(node.parent)):
                made = self._signature_model(module, target, owner, node)
                if made is not None:
                    # FastAPI issue #1474's recipe (make_dependable(Model)): the signature is the model's __init__,
                    # each field a query parameter when the factory wraps the defaults in Query(), else a parameter
                    # FastAPI places by its type as for any function
                    (model_module, model), queries = made
                    found_fields, config = self.fields(model_module, model)
                    for item in found_fields.values():
                        if queries:
                            self._add("query", self._names(item, config, "in")[0][0],
                                      self.type(item.module, item.annotation, "in"),
                                      not self._defaults(item.module, item.value))
                        else:
                            self._param(item.module, self._names(item, config, "in")[0][0], item.annotation,
                                        item.value, variables, depth)
                    return
                self.skipped.append(f"{where}: dependency {safe_text(module.text(target))[:80]} sets its "
                                    "__signature__ at run time; the parameters it reads are not listed")
                return
        for name, annotation, default in parameters(owner, node) if node is not None else []:
            self._param(owner, name, annotation, default, variables, depth)

    def _signature_model(self, module: Module, target, owner: Module, function):
        """(module, class) of the model a factory call passes when the function it returns gets its signature from
        that model at run time, and whether its defaults are wrapped in FastAPI's Query: the factory calls
        inspect.signature(<its parameter>) and the call (make_dependable(ArtifactFilter)) gives a project model for that
        parameter. None otherwise."""
        callee = target.child_by_field_name("function") if target is not None and target.type == "call" else None
        factory = self.values.resolve(module, callee) if callee is not None and \
            callee.type in ("identifier", "attribute") else None
        if not (factory and factory[0] == "function" and factory[1].path == owner.path and
                access._enclosing_function(function) == factory[2]):
            return None
        # its own parameter names, `cls` included (parameters() leaves self and cls out, as a method's)
        names = [owner.text(item if item.type == "identifier" else item.child_by_field_name("name") or next(
            (child for child in item.named_children if child.type == "identifier"), item))
            for item in (factory[2].child_by_field_name("parameters") or factory[2]).named_children]
        read = [owner.text(arguments(item)[0][0]) for item in walk(factory[2])
                if item.type == "call" and arguments(item)[0] and
                self.values.external(owner, item.child_by_field_name("function")) == "inspect.signature"]
        queries = any(item.type == "call" and self._marker(owner, item) == "query" for item in walk(factory[2]))
        positional, keywords = arguments(target)
        for position, name in enumerate(names):
            argument = positional[position] if position < len(positional) else keywords.get(name)
            if name in read and argument is not None and argument.type in ("identifier", "attribute"):
                found = self.values.resolve(module, argument)
                if found and found[0] == "class" and self._kind(found[1], found[2]) == "model":
                    return (found[1], found[2]), queries
        return None

    def _scheme(self, module: Module, node) -> bool:
        """A fastapi.security scheme object (F-REQ-13, as corrected): it adds no request parameter, the way Spring
        Security and Node.js library middleware (passport) add none; the credential shows in the access judgement."""
        if node is None or node.type != "call":
            return False
        name = self.values.external(module, node.child_by_field_name("function")) or ""
        return name.startswith("fastapi.security") and name.rsplit(".", 1)[-1] in access.SCHEMES

    def _reads(self, module: Module, function, requests: set[str]) -> str | None:
        """Literal keys a handler reads from the Request it takes (F-REQ-15): query / header / cookie parameters,
        body keys of `data = await request.json()`. Returns the body reader used (json, body, form, stream)."""
        body = function.child_by_field_name("body") or function
        documents, read, keys = set(), None, []
        for node in walk(body):
            if node.type == "assignment":
                right = _bare(node.child_by_field_name("right"))
                right = right.named_children[-1] if right is not None and right.type == "await" else right
                callee = right.child_by_field_name("function") if right is not None and right.type == "call" else None
                if callee is not None and callee.type == "attribute" and \
                        module.text(callee) in {f"{name}.json" for name in requests}:
                    documents.add(module.text(node.child_by_field_name("left")))
            if node.type != "attribute":
                continue
            owner, attribute = module.text(node.child_by_field_name("object")), \
                module.text(node.child_by_field_name("attribute"))
            if owner in requests and attribute in ("json", "body", "form", "stream"):
                read = read if read == "json" else attribute
            if owner in documents and attribute == "get":
                keys.append(self._key(module, node))
        self._request_maps(module, function, requests)
        keys += [string_value(module, node.child_by_field_name("subscript")) for node in walk(body)
                 if node.type == "subscript" and module.text(node.child_by_field_name("value")) in documents]
        self.body_keys = [key for key in dict.fromkeys(keys) if key]
        return read

    @staticmethod
    def _key(module: Module, node) -> str | None:
        """"q" of x["q"] / x.get("q") where node is x (or x.get)."""
        parent = node.parent
        if parent is not None and parent.type == "subscript":
            return string_value(module, parent.child_by_field_name("subscript"))
        if parent is not None and parent.type == "attribute" and module.text(parent.child_by_field_name("attribute")) \
                == "get":
            parent = parent.parent
        if parent is not None and parent.type == "call":
            positional, _ = arguments(parent)
            return string_value(module, positional[0]) if positional else None
        return None

    def _body(self, read: str | None) -> dict:
        if not self.parts:
            if read is None:
                return {"state": "absent"}
            if read == "json" and self.body_keys:
                return _json({"type": "object", "properties": {key: _unresolved() for key in self.body_keys}})
            body = _unresolved()
            self.reasons[id(body)] = f"the handler reads the request body with request.{read}() and no literal key"
            return body
        kinds = {kind for _, _, kind, _, _ in self.parts}
        if kinds & {"form", "file"}:
            media = "multipart/form-data" if "file" in kinds else "application/x-www-form-urlencoded"
            if len(self.parts) == 1 and self.parts[0][4]:          # a form model: its fields are the form
                return _json(self.parts[0][1], media)
            properties: dict = {}
            for key, schema, kind, *_ in self.parts:
                # a form model next to other form fields is flattened too: FastAPI reads each model's fields from the
                # form itself (`token: Form(), profile: Profile | None = Form()` is the form token, name, age)
                fields = self._model_fields(schema) if kind == "form" else None
                properties.update(fields if fields is not None else {key: schema})
            return _json({"type": "object", "properties": properties}, media)
        if len(self.parts) == 1 and not self.parts[0][3]:
            return _json(self.parts[0][1])
        return _json({"type": "object", "properties": {key: schema for key, schema, *_ in self.parts}})

    def _model_fields(self, schema: dict) -> dict | None:
        """The properties of a model schema ($ref, or a union of models without null); None for any other schema."""
        if "$ref" in schema:
            found = self.schemas.definitions.get(schema["$ref"].removeprefix("#/$defs/"), {})
            return dict(found["properties"]) if found.get("type") == "object" and "properties" in found else None
        members = [item for item in schema.get("anyOf", []) if item.get("type") != "null"]
        merged: dict = {}
        for item in members:
            fields = self._model_fields(item)
            if fields is None:
                return None
            merged.update(fields)
        return merged if members else None

    # ---------- responses ----------

    def responses(self, module: Module, function, options) -> tuple[list | None, list]:
        """(responses, response_evidence) of a route; options: (module, call) carrying the route options."""
        owner, call = options
        owner = owner or module
        keywords = arguments(call)[1] if call is not None else {}
        status = _status(owner, keywords.get("status_code"))
        returns, raises, yields = _statements(function)
        self.typed = {name: annotation for name, annotation, _ in parameters(module, function) if annotation}
        headers = None if any(self._final(module, annotation) == "Response"
                              for _, annotation, _ in parameters(module, function)) else []
        media, kind = RESPONSE_CLASSES.get(self._external(owner, keywords.get("response_class")),
                                           ("application/json", "json"))
        view = "py" if owner.text(keywords.get("response_model_by_alias")) == "False" else "out"
        keep = self._keep(owner, keywords)
        unread_filter = keep is UNREAD_FILTER
        keep = None if unread_filter else keep
        direct, plain = [], []
        for value in returns:
            response = self._direct(module, value)
            (direct if response is not None else plain).append(response if response is not None else value)
        model, stream = None, None
        annotation = function.child_by_field_name("return_type")
        if "response_model" in keywords:
            if keywords["response_model"].type != "none":
                model = self.type(owner, keywords["response_model"], view, keep=keep)
        elif annotation is not None:
            generic = _generic(annotation)
            head = self._final(module, generic[0] if generic else annotation)
            if yields and head in STREAMS:
                stream = self.type(module, generic[1][0], view) if generic and generic[1] else None
            elif head not in RESPONSE_CLASSES:
                model = self.type(module, annotation, view, keep=keep)
        found = []
        if yields:                                   # F-RES-12: JSON Lines, or SSE with EventSourceResponse
            if stream is not None:
                body = _json(stream, "text/event-stream" if media == "text/event-stream" else "application/jsonl")
            else:
                body = self._unread("the handler yields items without an AsyncIterable[...] return type")
            found.append({"status_code": status, "headers": headers, "body": body})
        elif plain or not returns:
            bodies = [self._unread("response_model_include / exclude is not a literal the scan reads")] \
                if unread_filter and model is not None else self._bodies(module, plain, model, media, kind)
            for body in bodies:
                found.append({"status_code": status, "headers": headers,
                              "body": {"state": "absent"} if status and NO_BODY.fullmatch(status) else body})
        found += direct + [response for node in raises if (response := self._raised(module, node))]
        evidence = self._declared(owner, keywords.get("responses"), view, call)
        conditions = [name for name in CONDITIONS if owner.text(keywords.get(name)) == "True"]
        main = [item for item in found[:1] if model is not None]
        if conditions and main:                      # F-RES-06: these fields may be left out
            evidence.append({"basis": "conditional", "source": {"file": owner.path, "line": owner.line(call)},
                             "conditions": [f"{name}=True: a field without a value may be left out"
                                            for name in conditions], "responses": main})
        unique = []
        for item in found:
            if item not in unique:
                unique.append(item)
        return unique or None, evidence

    def _unread(self, reason: str) -> dict:
        body = _unresolved()
        self.reasons[id(body)] = reason
        return body

    def _bodies(self, module, plain, model, media, kind) -> list[dict]:
        if kind == "stream" or kind == "raw":
            return [self._unread("the response class sends a body the scan does not read")]
        if kind == "redirect":
            return [{"state": "absent"}]
        if kind == "text":
            return [_json({"type": "string"}, media)]
        if model is not None:
            return [_json(model, media)]
        if not plain:                                # no return: FastAPI sends null
            return [_json({"type": "null"}, media)]
        return [_json(self._literal(module, value), media) for value in plain]   # F-RES-11

    def _keep(self, module: Module, keywords: dict):
        """A _Keep for the route's response_model_include / exclude; None without them; UNREAD_FILTER when one is
        not a literal the scan reads (the response body is then unresolved, never sent unfiltered)."""
        given = [keywords.get(name) for name in ("response_model_include", "response_model_exclude")]
        include, exclude = (_filter(module, node) if node is not None else None for node in given)
        if any(node is not None and found is None for node, found in zip(given, (include, exclude))):
            return UNREAD_FILTER
        if include is None and not exclude:
            return None
        return _Keep(include, exclude or {})

    def _literal(self, module: Module, node, depth: int = 0) -> dict:
        """The shape of a returned literal: keys of a dict, types of scalar literals."""
        node = _bare(node)
        if node is None:
            return {"type": "null"}
        if depth > MAX_DEPTH:
            return _unresolved()
        kind = {"string": "string", "concatenated_string": "string", "integer": "integer", "float": "number",
                "true": "boolean", "false": "boolean", "none": "null"}.get(node.type)
        if kind:
            return {"type": kind}
        if node.type in ("list", "tuple"):
            return {"type": "array", "items": self._literal(module, node.named_children[0], depth + 1)
                    if node.named_children else {"state": "open"}}
        if node.type == "identifier" and module.text(node) in self.typed:
            return self.type(module, self.typed[module.text(node)], "out", depth + 1)
        if node.type != "dictionary":
            return _unresolved()
        properties = {}
        for pair in node.named_children:
            key = string_value(module, pair.child_by_field_name("key")) if pair.type == "pair" else None
            if key is None:
                return {"type": "object", "additionalProperties": _unresolved()}
            properties[key] = self._literal(module, pair.child_by_field_name("value"), depth + 1)
        return {"type": "object", "properties": properties}

    def _headers(self, module: Module, node) -> list | None:
        if node is None:
            return []
        if node.type != "dictionary":
            return None
        names = [string_value(module, pair.child_by_field_name("key")) for pair in node.named_children
                 if pair.type == "pair"]
        if None in names:
            return None
        return [{"name": name.lower(), "schema": {"type": "string"}} for name in dict.fromkeys(names)
                if HEADER_NAME.fullmatch(name.lower())]

    def _direct(self, module: Module, node) -> dict | None:
        """A Response the handler builds and returns itself (F-RES-07, F-RES-08); it skips response_model."""
        node = _bare(node)
        if node is None or node.type != "call":
            return None
        name = self._external(module, node.child_by_field_name("function"))
        if name not in RESPONSE_CLASSES:
            return None
        media, kind = RESPONSE_CLASSES[name]
        positional, keywords = arguments(node)
        status = _status(module, positional[1] if len(positional) > 1 else keywords.get("status_code"),
                         "307" if kind == "redirect" else "200")
        if "media_type" in keywords:
            media = string_value(module, keywords["media_type"])
        content = positional[0] if positional else keywords.get("content")
        if kind == "stream":
            body = self._unread(f"{name} streams a body the scan does not read")
        elif kind == "redirect" or content is None or status and NO_BODY.fullmatch(status):
            body = {"state": "absent"}
        else:
            body = _json(self._literal(module, content) if kind == "json" else {"type": "string"}, media)
        return {"status_code": status, "headers": self._headers(module, keywords.get("headers")), "body": body}

    def _raised(self, module: Module, node) -> dict | None:
        """raise HTTPException(404, "...") in the handler: FastAPI answers {"detail": ...} (F-RES-10)."""
        call = _bare(node.named_children[0]) if node.named_children else None
        if call is None or call.type != "call" or \
                self._external(module, call.child_by_field_name("function")) != "HTTPException":
            return None
        positional, keywords = arguments(call)
        detail = positional[1] if len(positional) > 1 else keywords.get("detail")
        return {"status_code": _status(module, positional[0] if positional else keywords.get("status_code"), None),
                "headers": self._headers(module, keywords.get("headers")),
                "body": _json({"type": "object", "properties": {
                    "detail": self._literal(module, detail) if detail is not None else {"type": "string"}}})}

    def _declared(self, module: Module, node, view: str, call) -> list:
        """responses={404: {"model": Message}}: documented only, kept apart as declared evidence (F-RES-09). An entry
        without "model" is listed too: its content media types with an open schema, or a body not known."""
        node = _bare(node)
        if node is None or node.type != "dictionary":
            return []
        found = []
        for pair in node.named_children:
            value = pair.child_by_field_name("value") if pair.type == "pair" else None
            if value is None or value.type != "dictionary":
                continue
            model = next((item.child_by_field_name("value") for item in value.named_children if item.type == "pair"
                          and string_value(module, item.child_by_field_name("key")) == "model"), None)
            content = next((item.child_by_field_name("value") for item in value.named_children if item.type == "pair"
                            and string_value(module, item.child_by_field_name("key")) == "content"), None)
            media = [string_value(module, item.child_by_field_name("key")) for item in content.named_children
                     if item.type == "pair"] if content is not None and content.type == "dictionary" else []
            body = _json(self.type(module, model, view)) if model is not None else \
                {"content": [{"media_type": item, "schema": {"state": "open"}} for item in media]} \
                if media and None not in media else _unresolved()
            found.append({"status_code": _status(module, pair.child_by_field_name("key"), None), "headers": [],
                          "body": body})
        return [{"basis": "declared", "source": {"file": module.path, "line": module.line(call)},
                 "responses": found}] if found else []


def _statements(function) -> tuple[list, list, bool]:
    """(returned expressions, raise statements, yields?) of a handler, nested functions and classes left out."""
    returns, raises, yields = [], [], False
    stack = list((function.child_by_field_name("body") or function).children)
    while stack:
        node = stack.pop()
        if node.type in ("function_definition", "lambda", "class_definition", "decorated_definition"):
            continue
        if node.type == "return_statement":
            returns.append(node.named_children[0] if node.named_children else None)
        elif node.type == "raise_statement":
            raises.append(node)
        elif node.type == "yield":
            yields = True
        stack.extend(node.children)
    return returns, raises, yields


def issues(reader: Reader, index: int, where: str, body: dict, responses: list | None) -> list[dict]:
    """REQUEST_BODY_UNRESOLVED / RESPONSES_UNRESOLVED where a body is really not known."""
    found = []
    if body.get("state") == "unresolved":
        found.append({"code": "REQUEST_BODY_UNRESOLVED", "at": f"/apis/{index}/fields/request/body",
                      "detail": f"Request body of {where} is not known: "
                                + reader.reasons.get(id(body), "the body was not read")})
    if responses is None:
        found.append({"code": "RESPONSES_UNRESOLVED", "at": f"/apis/{index}/fields/responses",
                      "detail": f"No response the handler sends could be read at {where}"})
    for position, response in enumerate(responses or []):
        if response["body"].get("state") == "unresolved":
            found.append({"code": "RESPONSES_UNRESOLVED", "at": f"/apis/{index}/fields/responses/{position}/body",
                          "detail": f"Response body of {where} is not known: "
                                    + reader.reasons.get(id(response["body"]), "the body was not read")})
    for reason in dict.fromkeys(reader.skipped):
        found.append({"code": "PARAMETERS_PARTIAL", "at": f"/apis/{index}/fields/request/parameters",
                      "detail": reason})
    for note in dict.fromkeys(reader.notes):
        found.append({"code": "TYPE_UNRESOLVED", "at": f"/apis/{index}/fields", "detail": f"{where}: {note}"})
    return found
