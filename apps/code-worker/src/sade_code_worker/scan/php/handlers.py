"""What a PHP handler reads and calls.

Request fields (from the handler body)
  path       route parameters, typed by the handler parameter of the same name (int $id -> integer)
  Laravel    a FormRequest parameter's rules() array, $request->validate([...]), $this->validate($request, [...]),
             Validator::make(..., [...]) (types from the rules; GET rules are query parameters); reads without rules:
             $request->input/get/post/json/string/integer/float/boolean/date/has/filled('k'), only([...]), query('k'),
             file('k'), header('X'), bearerToken(), cookie('k'), request()->…
  Symfony    #[MapRequestPayload] DTO (body), #[MapQueryString] DTO and #[MapQueryParameter] (query);
             $request->query / request / headers / cookies / files ->get|getInt|getBoolean|has('k'),
             $request->toArray()['k'], json_decode($request->getContent(), true)['k'], getPayload()->get('k')
  PSR-7      $request->getParsedBody()['k'], getQueryParams()['k'], getHeaderLine('X'), getUploadedFiles()['k'],
             getCookieParams()['k'] (Slim), also through a variable holding them
  A body read as a whole (all(), toArray() passed on …) keeps the fields seen and leaves the rest unresolved. Nothing
  read: no body for GET / HEAD / DELETE / OPTIONS, an unresolved body otherwise.
Calls (code_flow sinks), from the handler and the methods it calls ($this->m(), $this->service->m(), a typed
variable's method, a static method of an application class, app(X::class)->m()), up to CALL_DEPTH calls deep; an
interface is followed only to its single implementation in the scan
  database   Laravel DB facade, Eloquent models (static calls, instances typed or assigned), Doctrine EntityManager
             and repositories
  http       Laravel Http facade, Guzzle and Symfony HttpClient with a static URL
"""

import re
from dataclasses import dataclass, field

from tree_sitter import Node

from sade_code_worker.scan import call_probe
from sade_code_worker.scan.php.source import (CALLS, Index, PhpClass, PhpFile, argument, array_items, arguments, chain,
                                              is_outermost, param_name, param_type, parameters, string_value, walk)

CALL_DEPTH = 4
SCALARS = {"int": "integer", "float": "number", "string": "string", "bool": "boolean", "array": "array"}
NO_BODY = {"GET", "HEAD", "DELETE", "OPTIONS"}
RULE_TYPES = {"string": "string", "integer": "integer", "int": "integer", "numeric": "number", "decimal": "number",
              "boolean": "boolean", "bool": "boolean", "array": "array", "email": "string", "date": "string",
              "uuid": "string", "url": "string", "ip": "string", "json": "string", "file": "string",
              "image": "string", "mimes": "string", "mimetypes": "string"}
RULE_FORMATS = {"email": "email", "date": "date", "uuid": "uuid", "url": "uri", "ip": "ip", "file": "binary",
                "image": "binary", "mimes": "binary", "mimetypes": "binary"}
FORM_REQUEST = "Illuminate\\Foundation\\Http\\FormRequest"
REQUESTS = {"Illuminate\\Http\\Request", "Symfony\\Component\\HttpFoundation\\Request",
            "Psr\\Http\\Message\\ServerRequestInterface", "Psr\\Http\\Message\\RequestInterface",
            "Slim\\Psr7\\Request", "Slim\\Http\\ServerRequest"}
LARAVEL_READS = {"input": None, "get": None, "post": None, "json": None, "string": "string", "str": "string",
                 "integer": "integer", "float": "number", "boolean": "boolean", "date": "string", "enum": None,
                 "has": None, "filled": None, "exists": None, "missing": None, "whenhas": None, "whenfilled": None}
LARAVEL_WHOLE = {"all", "collect", "except", "getcontent", "json", "input", "post"}
SYMFONY_BAGS = {"query": "query", "request": "body", "headers": "header", "cookies": "cookie", "files": "file",
                "attributes": None}
SYMFONY_GETTERS = {"get": None, "getint": "integer", "getboolean": "boolean", "getalpha": "string",
                   "getdigits": "string", "getalnum": "string", "getstring": "string", "has": None, "getenum": None}
PSR_WHOLE = {"getparsedbody": "body", "getqueryparams": "query", "getuploadedfiles": "file",
             "getcookieparams": "cookie", "toarray": "json"}
ELOQUENT = {"Illuminate\\Database\\Eloquent\\Model", "Illuminate\\Foundation\\Auth\\User",
            "Illuminate\\Database\\Eloquent\\Relations\\Pivot"}
DOCTRINE_EM = {"Doctrine\\ORM\\EntityManagerInterface", "Doctrine\\ORM\\EntityManager",
               "Doctrine\\Persistence\\ObjectManager", "Doctrine\\Persistence\\ManagerRegistry"}
DOCTRINE_REPOSITORY = {"Doctrine\\Bundle\\DoctrineBundle\\Repository\\ServiceEntityRepository",
                       "Doctrine\\ORM\\EntityRepository"}
HTTP_CLIENTS = {"GuzzleHttp\\Client": "guzzle", "GuzzleHttp\\ClientInterface": "guzzle",
                "Symfony\\Contracts\\HttpClient\\HttpClientInterface": "symfony-http-client",
                "Symfony\\Component\\HttpClient\\HttpClient": "symfony-http-client"}
FACADES = {"Illuminate\\Support\\Facades\\DB": "DB", "DB": "DB",
           "Illuminate\\Support\\Facades\\Http": "Http", "Http": "Http"}
HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options"}
READS = {"get", "first", "firstorfail", "find", "findorfail", "findmany", "all", "paginate", "simplepaginate",
         "cursorpaginate", "count", "exists", "doesntexist", "pluck", "value", "sum", "avg", "max", "min", "select",
         "findall", "findby", "findoneby", "cursor", "chunk", "lazy", "sole"}
WRITES = {"create", "insert", "insertgetid", "insertorignore", "update", "delete", "destroy", "save", "forcedelete",
          "increment", "decrement", "upsert", "truncate", "persist", "remove", "flush", "push", "attach", "detach",
          "sync", "restore", "forcecreate", "statement", "savemany", "createmany", "savequietly", "updatequietly",
          "deletequietly", "createquietly", "insertusing", "updatemany", "detachall", "syncwithoutdetaching", "toggle"}
READ_WRITES = {"updateorcreate", "firstorcreate", "firstornew", "updateorinsert"}


@dataclass
class Sink:
    kind: str                       # "database" | "http"
    site: dict
    operation: str | None = None
    table: str | None = None
    type_name: str | None = None
    method_name: str | None = None
    query: str | None = None
    method: str | None = None
    url: str | None = None
    library: str | None = None
    via: list[dict] = field(default_factory=list)
    connection: str | None = None       # a named database connection (DB::connection('x'), a model's $connection)
    start: int | None = None            # the call's start byte: the shared IR's Call key (shadow mode only)


# ---------------------------------------------------------------- request fields

def _rule_schema(file: PhpFile, value: Node) -> tuple[dict, bool]:
    """(schema, confirmed) of one Laravel rule set ('required|email' or ['required', 'email'])."""
    items = array_items(value)
    if items is not None:
        rules = [string_value(file, v) for _, v in items]
    else:
        text = string_value(file, value)
        rules = text.split("|") if text is not None else []
    names = [rule.split(":", 1)[0].strip().lower() for rule in rules if rule]
    kinds = [RULE_TYPES[name] for name in names if name in RULE_TYPES]
    schema: dict = {"type": kinds[0]} if kinds and len(set(kinds)) == 1 else {"state": "unresolved"}
    formats = [RULE_FORMATS[name] for name in names if name in RULE_FORMATS]
    if "type" in schema and formats:
        schema["format"] = formats[0]
    if "type" in schema and "nullable" in names:
        schema["type"] = [schema["type"], "null"]
    return schema, "confirmed" in names


def _put(root: dict, key: str, schema: dict) -> None:
    """'a.b' and 'items.*.name' keys as nested properties / items."""
    node = root
    parts = key.split(".")
    for index, part in enumerate(parts):
        last = index == len(parts) - 1
        if part == "*":
            if "items" not in node or node.get("type") != "array":
                node.clear()
                node.update(type="array", items={})
            if last:
                node["items"] = schema
            node = node["items"]
        else:
            if "properties" not in node:
                node.clear()
                node.update(type="object", properties={})
            child = node["properties"].setdefault(part, {})
            if last and "properties" not in child and "items" not in child:
                node["properties"][part] = child = schema      # a parent declared after its children keeps them
            node = child


def _closed(schema: dict) -> dict:
    """Placeholders no rule typed become unresolved."""
    if schema == {}:
        schema["state"] = "unresolved"
    kinds = schema.get("type") if isinstance(schema.get("type"), list) else [schema.get("type")]
    if "array" in kinds and "items" not in schema:          # 'tags' => 'array' without 'tags.*': items unknown
        schema["items"] = {"state": "unresolved"}
    for child in (schema.get("properties") or {}).values():
        _closed(child)
    if isinstance(schema.get("items"), dict):
        _closed(schema["items"])
    return schema


def rules_schema(file: PhpFile, node: Node | None) -> tuple[dict, bool] | None:
    """(object schema, has a file field) of a static Laravel rules array."""
    items = array_items(node)
    if items is None:
        return None
    root: dict = {"type": "object", "properties": {}}
    upload = False
    for key, value in items:
        name = string_value(file, key) if key is not None else None
        if name is None:
            return None
        schema, confirmed = _rule_schema(file, value)
        upload = upload or schema.get("format") == "binary"
        _put(root, name, dict(schema))
        if confirmed:
            _put(root, name + "_confirmation", dict(schema))
    return _closed(root), upload


def dto_schema(index: Index, fqcn: str | None, depth: int = 0) -> dict:
    """An object schema from a DTO class's typed public properties (promoted constructor parameters too)."""
    cls = index.find(fqcn)
    if cls is None or depth > 3:
        return {"state": "unresolved"}
    properties = {}
    file = cls.file
    body = cls.node.child_by_field_name("body")
    members = []
    for member in body.named_children if body is not None else []:
        if member.type == "property_declaration" and "public" in file.text(member).split("$")[0]:
            for element in member.named_children:
                if element.type == "property_element" and element.named_children:
                    members.append((file.text(element.named_children[0]).lstrip("$"), member))
    if "__construct" in cls.methods:
        for param in parameters(cls.methods["__construct"]):
            if param.type == "property_promotion_parameter" and "public" in file.text(param).split("$")[0]:
                members.append((param_name(file, param), param))
    for name, declaration in members:
        kind, nullable = param_type(file, declaration)
        properties[name] = _type_schema(index, kind, nullable, depth)
    return {"type": "object", "properties": properties}


def _type_schema(index: Index, kind: str | None, nullable: bool, depth: int) -> dict:
    if kind is None or kind in {"mixed", "object", "callable", "iterable"}:
        return {"state": "unresolved"}
    if kind in SCALARS:
        schema: dict = {"type": SCALARS[kind]}
        if kind == "array":
            schema["items"] = {"state": "unresolved"}
    elif kind.rsplit("\\", 1)[-1] in {"DateTime", "DateTimeImmutable", "DateTimeInterface", "Carbon",
                                      "CarbonImmutable"}:
        schema = {"type": "string", "format": "date-time"}
    else:
        schema = dto_schema(index, kind, depth + 1)
    if nullable and "type" in schema:
        schema["type"] = [schema["type"], "null"]
    return schema


def _attribute_names(file: PhpFile, param: Node) -> dict[str, Node]:
    found = {}
    for child in param.named_children:
        if child.type == "attribute_list":
            for node in walk(child):
                if node.type == "attribute" and node.named_children:
                    found[file.resolve(file.text(node.named_children[0])).rsplit("\\", 1)[-1]] = node
    return found


@dataclass
class _Reads:
    """Fields a handler body reads: (location, name, type or None)."""
    fields: list[tuple[str, str, str | None]] = field(default_factory=list)
    whole_body: bool = False
    media: str | None = None

    def add(self, location: str, name: str | None, kind: str | None = None) -> None:
        if name and (location, name, kind) not in self.fields:
            self.fields.append((location, name, kind))


def _reads(index: Index, file: PhpFile, function: Node, requests: set[str]) -> _Reads:
    reads = _Reads()
    aliases: dict[str, str] = {}             # $data = $request->getParsedBody() -> "$data": "body"

    def request(node: Node | None) -> bool:
        if node is None:
            return False
        if node.type == "function_call_expression":
            return file.text(node.child_by_field_name("function")).lstrip("\\") == "request" \
                and not arguments(file, node)
        return file.text(node) in requests

    def whole(node: Node) -> str | None:
        """The part of the request a call returns as a whole: body / query / file / cookie / json, else None."""
        if node.type == "function_call_expression" and \
                file.text(node.child_by_field_name("function")).lstrip("\\") == "json_decode":
            inner = argument(file, node, 0)
            if inner is not None and inner.type in CALLS and \
                    file.text(inner.child_by_field_name("name")).lower() == "getcontent" and \
                    request(inner.child_by_field_name("object")):
                return "json"
            return None
        if node.type not in CALLS or node.type == "scoped_call_expression":
            return None
        name = file.text(node.child_by_field_name("name")).lower()
        target = node.child_by_field_name("object")
        if arguments(file, node):
            return None
        if request(target):
            if name in PSR_WHOLE:
                return PSR_WHOLE[name]
            if name in LARAVEL_WHOLE:
                return "body"
            if name == "query":
                return "query"
        if target is not None and target.type in CALLS and name == "all" and \
                file.text(target.child_by_field_name("name")).lower() == "getpayload" and \
                request(target.child_by_field_name("object")):
            return "body"
        if target is not None and target.type == "member_access_expression" and name == "all" and \
                request(target.child_by_field_name("object")):
            return {"request": "body", "query": "query"}.get(file.text(target.child_by_field_name("name")))
        return None

    def located(part: str) -> str:
        return {"json": "body"}.get(part, part)

    for node in walk(function):
        if node.type == "assignment_expression":
            right = node.child_by_field_name("right")
            part = whole(right) if right is not None else None
            if part:
                aliases[file.text(node.child_by_field_name("left"))] = part
                if part == "json":
                    reads.media = "application/json"
            continue
        if node.type == "subscript_expression" and node.named_children:
            target = node.named_children[0]
            key = string_value(file, node.named_children[1]) if len(node.named_children) > 1 else None
            part = aliases.get(file.text(target)) or (whole(target) if target.type in CALLS | {
                "function_call_expression"} else None)
            if part:
                reads.add(located(part), key)
                if part == "json":
                    reads.media = "application/json"
            continue
        if node.type not in CALLS or node.type == "scoped_call_expression":
            continue
        name = file.text(node.child_by_field_name("name")).lower()
        target = node.child_by_field_name("object")
        args = [value for _, value in arguments(file, node)]
        first = string_value(file, args[0]) if args else None
        part = whole(node)
        if part and is_outermost(node) and (node.parent is None or node.parent.type not in {
                "subscript_expression", "assignment_expression"}):
            if located(part) == "body":
                reads.whole_body = True
        if request(target):
            if name in LARAVEL_READS and args:
                reads.add("input", first, LARAVEL_READS[name])
            elif name == "only" and args:
                for value in (_strings_of(file, args[0]) if len(args) == 1 else
                              [string_value(file, a) for a in args]) or []:
                    reads.add("input", value)
            elif name == "query" and args:
                reads.add("query", first)
            elif name in {"file", "hasfile"} and args:
                reads.add("file", first)
            elif name in {"header", "hasheader", "getheaderline", "getheader"} and args:
                reads.add("header", first.lower() if first else None)
            elif name == "bearertoken":
                reads.add("header", "authorization")
            elif name in {"cookie", "hascookie"} and args:
                reads.add("cookie", first)
        elif target is not None and target.type == "member_access_expression" and \
                request(target.child_by_field_name("object")) and name in SYMFONY_GETTERS and args:
            bag = SYMFONY_BAGS.get(file.text(target.child_by_field_name("name")))
            if bag:
                reads.add(bag, first.lower() if bag == "header" and first else first, SYMFONY_GETTERS[name])
        elif target is not None and target.type in CALLS and name in {"get", "has", "getint", "getboolean",
                                                                      "getstring"} and args and \
                file.text(target.child_by_field_name("name")).lower() == "getpayload" and \
                request(target.child_by_field_name("object")):
            reads.add("body", first, SYMFONY_GETTERS.get(name))
    for alias in aliases:                  # an alias used other than through a key: the whole part is read
        uses = [n for n in walk(function) if n.type == "variable_name" and file.text(n) == alias]
        keyed = [n for n in uses if n.parent is not None and n.parent.type == "subscript_expression"]
        assigned = [n for n in uses if n.parent is not None and n.parent.type == "assignment_expression"
                    and n.parent.child_by_field_name("left") == n]
        if len(uses) > len(keyed) + len(assigned) and located(aliases[alias]) == "body":
            reads.whole_body = True
    return reads


def _strings_of(file: PhpFile, node: Node) -> list[str] | None:
    items = array_items(node)
    if items is None:
        value = string_value(file, node)
        return [value] if value is not None else None
    values = [string_value(file, v) for _, v in items]
    return None if None in values else values


def request_fields(index: Index, file: PhpFile, function: Node | None, method: str | None,
                   path: str | None, framework: str | None = None) -> tuple[list[dict], list[bool], dict]:
    """(parameters, required flags, body) of one API. A Slim handler's first parameter is the request (PSR-15)."""
    params = parameters(function) if function is not None else []
    by_name = {param_name(file, p): p for p in params}
    parameters_, required = [], []
    for name in re.findall(r"\{(\w+)\}", path or ""):
        kind, _ = param_type(file, by_name[name]) if name in by_name else (None, False)
        schema = {"type": SCALARS[kind]} if kind in SCALARS and kind != "array" else {"type": "string",
                                                                                       "state": "unresolved"}
        parameters_.append({"in": "path", "name": name, "schema": schema})
        required.append(True)
    body: dict | None = None
    media = None
    query: list[tuple[str, dict]] = []
    requests: set[str] = {"$" + param_name(file, params[0])} if framework == "slim" and params else set()
    for param in params:
        kind, _ = param_type(file, param)
        attributes = _attribute_names(file, param)
        lineage = index.lineage(kind) if kind else []
        if kind in REQUESTS or FORM_REQUEST in lineage:
            requests.add("$" + param_name(file, param))
        if "MapRequestPayload" in attributes:
            body = dto_schema(index, kind)
        elif "MapQueryString" in attributes:
            query.extend((name, schema) for name, schema in (dto_schema(index, kind).get("properties") or {}).items())
        elif "MapQueryParameter" in attributes:
            query.append((param_name(file, param), _type_schema(index, kind, False, 0)))
        elif kind and FORM_REQUEST in lineage[1:]:
            found = index.method(kind, "rules")
            rules = None
            if found is not None:
                returns = [n for n in walk(found[1]) if n.type == "return_statement" and n.named_children]
                rules = rules_schema(found[0].file, returns[0].named_children[0]) if len(returns) == 1 else None
            body, media = (rules[0], "multipart/form-data" if rules[1] else None) if rules else ({"state": "unresolved"}, None)
    if function is not None and body is None:
        for node in walk(function):
            if node.type not in CALLS:
                continue
            name = file.text(node.child_by_field_name("name"))
            rules_node = None
            if name == "validate":
                rules_node = argument(file, node, 1 if file.text(node.child_by_field_name("object")) == "$this" else 0)
            elif name == "make" and node.type == "scoped_call_expression" and \
                    file.resolve(file.text(node.child_by_field_name("scope"))).endswith("Validator"):
                rules_node = argument(file, node, 1)
            if rules_node is not None and (rules := rules_schema(file, rules_node)) is not None:
                body, media = rules[0], "multipart/form-data" if rules[1] else None
                break
    if method in NO_BODY and body is not None and body.get("type") == "object" and not query:
        query = list(body.get("properties", {}).items())          # rules of a GET validate the query string
        body = None
    reads = _reads(index, file, function, requests) if function is not None else _Reads()
    extra: dict[str, dict] = {}
    for location, name, kind in reads.fields:
        schema = {"type": kind} if kind else {"state": "unresolved"}
        if location == "input":
            location = "query" if method in NO_BODY else "body"
        if location == "file":
            location, schema, media = "body", {"type": "string", "format": "binary"}, "multipart/form-data"
        if location == "body":
            extra[name] = schema
        elif location in {"query", "header", "cookie"} and not any(
                p["in"] == location and p["name"] == name for p in parameters_) and \
                not (location == "query" and any(q == name for q, _ in query)):
            parameters_.append({"in": location, "name": name, "schema": schema})
            required.append(False)
    for name, schema in query:
        parameters_.append({"in": "query", "name": name, "schema": schema})
        required.append(False)
    if extra or reads.whole_body:
        if body is None or body.get("type") != "object":
            body = {"type": "object", "properties": {}}
        for name, schema in extra.items():
            if "." in name:
                _put(body, name, schema)
            else:
                body["properties"].setdefault(name, schema)
        if reads.whole_body and not media and "additionalProperties" not in body:
            body["additionalProperties"] = {"state": "unresolved"}
        media = media or reads.media
    if body is None:
        result = {"state": "absent"} if method in NO_BODY else {"state": "unresolved"}
    elif body.get("state") == "unresolved" and "type" not in body:
        result = {"state": "unresolved"}
    else:
        result = {"content": [{"media_type": media, "schema": body}]}
    return parameters_, required, result


# ---------------------------------------------------------------- responses

STATUS_CONSTANTS = {"HTTP_OK": 200, "HTTP_CREATED": 201, "HTTP_ACCEPTED": 202, "HTTP_NO_CONTENT": 204,
                    "HTTP_BAD_REQUEST": 400, "HTTP_UNAUTHORIZED": 401, "HTTP_FORBIDDEN": 403, "HTTP_NOT_FOUND": 404,
                    "HTTP_CONFLICT": 409, "HTTP_UNPROCESSABLE_ENTITY": 422}


def _literal_schema(file: PhpFile, node: Node | None, depth: int = 0) -> dict:
    """The shape of a literal a handler returns: keys of an array literal, types of scalar literals."""
    if node is None or depth > 4:
        return {"state": "unresolved"}
    kind = {"string": "string", "encapsed_string": "string", "integer": "integer", "float": "number",
            "boolean": "boolean", "null": "null"}.get(node.type)
    if kind:
        return {"type": kind}
    items = array_items(node)
    if items is None:
        return {"state": "unresolved"}
    if items and all(key is None for key, _ in items):
        return {"type": "array", "items": {"state": "unresolved"}}
    properties = {}
    for key, value in items:
        name = string_value(file, key) if key is not None else None
        if name is None:
            return {"type": "object", "additionalProperties": {"state": "unresolved"}}
        properties[name] = _literal_schema(file, value, depth + 1)
    return {"type": "object", "properties": properties}


def _status(file: PhpFile, node: Node | None, default: int | None) -> str | None:
    if node is None:
        return str(default) if default else None
    if node.type == "integer":
        return file.text(node)
    if node.type == "class_constant_access_expression" and len(node.named_children) == 2:
        code = STATUS_CONSTANTS.get(file.text(node.named_children[1]))
        return str(code) if code else None
    return None


def _response(file: PhpFile, node: Node, framework: str) -> dict | None:
    """One returned value as a code_inventory response, None when its shape is not one the scan reads."""
    def json(body_node, status_node, default=200, media="application/json"):
        body = {"state": "absent"} if body_node is None else {
            "content": [{"media_type": media, "schema": _literal_schema(file, body_node)}]}
        return {"status_code": _status(file, status_node, default), "headers": [], "body": body}

    if node.type in CALLS:
        kind, root, calls = chain(node)
        names = [name.lower() for name, _ in calls]
        helper = file.text(root.child_by_field_name("function")).lstrip("\\") \
            if root.type == "function_call_expression" else None
        if helper == "response" and not arguments(file, root):
            if names == ["json"]:
                return json(argument(file, calls[0][1], 0, "data"), argument(file, calls[0][1], 1, "status"))
            if names == ["nocontent"]:
                return {"status_code": _status(file, argument(file, calls[0][1], 0), 204), "headers": [],
                        "body": {"state": "absent"}}
        if framework == "symfony" and file.text(root) == "$this" and names == ["json"]:
            return json(argument(file, calls[0][1], 0, "data"), argument(file, calls[0][1], 1, "status"))
        return None
    if node.type == "object_creation_expression" and node.named_children:
        name = file.text(node.named_children[0]).rsplit("\\", 1)[-1]
        if name == "JsonResponse":
            return json(argument(file, node, 0, "data"), argument(file, node, 1, "status"))
        return None
    if node.type == "array_creation_expression" and framework == "laravel":
        return json(node, None)                     # Laravel sends a returned array as JSON with 200
    return None


def responses(file: PhpFile, function: Node | None, framework: str) -> list[dict] | None:
    """Responses a handler returns, when every return is a shape the scan reads; None otherwise."""
    if function is None or framework == "slim":
        return None
    body = function.child_by_field_name("body")
    if body is None:
        return None
    if body.type != "compound_statement":
        returned = [body]
    else:
        returned = []
        stack = list(body.children)
        while stack:
            node = stack.pop()
            if node.type == "return_statement":
                if not node.named_children:
                    return None
                returned.append(node.named_children[0])
            elif node.type not in {"anonymous_function", "arrow_function", "function_definition", "class_declaration"}:
                stack.extend(node.children)
    result = []
    for node in returned:
        response = _response(file, node, framework)
        if response is None:
            return None
        if response not in result:
            result.append(response)
    return result or None


# ---------------------------------------------------------------- calls

class Calls:
    """Database and HTTP calls reached from one handler, and the call graph of the methods followed."""

    def __init__(self, index: Index):
        self.index = index
        self.issues: list[dict] = []
        self._reported: set[str] = set()
        self.functions: dict[tuple, dict] = {}         # (file, start byte) -> call_graph function
        self.graph_edges: set[tuple[int, int, int]] = set()

    def _is(self, fqcn: str | None, bases: set[str]) -> bool:
        return bool(fqcn) and any(name in bases for name in self.index.lineage(fqcn))

    def _property(self, fqcn: str | None, name: str) -> str | None:
        """A static string property default of a class or its parents (Eloquent $table, $connection)."""
        for candidate in self.index.lineage(self.index.find(fqcn).fqcn if self.index.find(fqcn) else fqcn):
            cls = self.index.classes.get(candidate)
            body = cls.node.child_by_field_name("body") if cls is not None else None
            for member in body.named_children if body is not None else []:
                if member.type != "property_declaration":
                    continue
                for element in member.named_children:
                    if element.type == "property_element" and cls.file.text(element.named_children[0]) == "$" + name:
                        return string_value(cls.file, element.named_children[-1]) \
                            if len(element.named_children) > 1 else None
        return None

    def _table(self, fqcn: str | None) -> str | None:
        table = self._property(fqcn, "table")
        if table is not None:
            return table
        cls = self.index.find(fqcn)
        for child in cls.node.named_children if cls is not None else []:
            if child.type == "attribute_list":
                for attribute in walk(child):
                    if attribute.type == "attribute" and cls.file.text(attribute.named_children[0]).endswith("Table"):
                        return string_value(cls.file, argument(cls.file, attribute, 0, "name"))
        return None

    def _target(self, fqcn: str | None, site: dict) -> PhpClass | None:
        """The class a call on `fqcn` runs: the class itself, or the one implementation of an interface."""
        cls = self.index.find(fqcn)
        if cls is None:
            return None
        if cls.node.type != "interface_declaration":
            return cls
        implementations = self.index.implementations(cls.fqcn)
        if len(implementations) == 1:
            return implementations[0]
        if implementations and cls.fqcn not in self._reported:
            self._reported.add(cls.fqcn)
            self.issues.append({"code": "CALL_AMBIGUOUS", "at": "/edges",
                                "detail": f"{cls.fqcn} has {len(implementations)} implementations; calls through it "
                                          f"are not followed (first at {site['file']}:{site['line']})"})
        return None

    def types(self, owner: PhpClass | None, file: PhpFile, function: Node) -> dict[str, str]:
        """Variable / property -> class: typed parameters, the owner's typed properties, `new X` and model results."""
        types: dict[str, str] = {}
        for param in parameters(function):
            kind, _ = param_type(file, param)
            if kind:
                types["$" + param_name(file, param)] = kind
        if owner is not None:
            for name in self.index.lineage(owner.fqcn):
                cls = self.index.classes.get(name)
                for prop, kind in (cls.properties.items() if cls is not None else []):
                    types.setdefault("$this->" + prop, kind)
        body = function.child_by_field_name("body")
        for node in walk(body) if body is not None else []:
            if node.type != "assignment_expression":
                continue
            left, right = file.text(node.child_by_field_name("left")), node.child_by_field_name("right")
            kind = self.receiver(file, right, types, owner) if right is not None else None
            if right is not None and right.type in CALLS:
                call_kind, root, _ = chain(right)
                root_type = self.receiver(file, root, types, owner) if call_kind == "object" else \
                    file.resolve(file.text(root))
                kind = root_type if self._is(root_type, ELOQUENT) else None
            if kind:
                types[left] = kind
        return types

    def receiver(self, file: PhpFile, node: Node | None, types: dict[str, str], owner: PhpClass | None) -> str | None:
        """The class of an expression the call is made on: a typed variable, `new X(…)`, `(new X)`, app(X::class)."""
        while node is not None and node.type == "parenthesized_expression" and node.named_children:
            node = node.named_children[0]
        if node is None:
            return None
        if node.type == "object_creation_expression" and node.named_children:
            return file.resolve(file.text(node.named_children[0]))
        if node.type == "function_call_expression":
            return self._container(file, node)
        text = file.text(node)
        if text == "$this":
            return owner.fqcn if owner is not None else None
        return types.get(text)

    def _function(self, owner: PhpClass | None, file: PhpFile, function: Node, service: str | None,
                  entry: dict | None) -> int:
        key = (file.path, function.start_byte)
        if key not in self.functions:
            name = file.text(function.child_by_field_name("name")) if function.type == "method_declaration" else None
            self.functions[key] = {"id": len(self.functions),
                                   "function": f"{owner.name}.{name}" if owner is not None and name else
                                   name or "(anonymous)",
                                   "file": file.path, "line": file.line(function),
                                   "end_line": function.end_point[0] + 1, "service": service, "entry_apis": []}
        if entry is not None and entry not in self.functions[key]["entry_apis"]:
            self.functions[key]["entry_apis"].append(entry)
        return self.functions[key]["id"]

    def sinks(self, owner: PhpClass | None, file: PhpFile, function: Node, via: list[dict] | None = None,
              seen: set | None = None, *, service: str | None = None, entry: dict | None = None) -> list[Sink]:
        via = via or []
        seen = seen if seen is not None else set()
        current = self._function(owner, file, function, service, entry)
        types = self.types(owner, file, function)
        body = function.child_by_field_name("body")
        sinks: list[Sink] = []
        for node in walk(body) if body is not None else []:
            if node.type not in CALLS or not is_outermost(node):
                continue
            sink = self._sink(file, node, types, owner)
            if sink is not None:
                call_probe.note("php", "sink", file.path, file.line(node), file.text(node)[:120])
                sink.via, sink.start = list(via), node.start_byte
                sinks.append(sink)
                continue
            if len(via) < CALL_DEPTH:
                sinks.extend(self._follow(owner, file, node, types, via, seen, current, service, entry))
        return sinks

    def _container(self, file: PhpFile, node: Node) -> str | None:
        """app(X::class) / resolve(X::class): the class asked from Laravel's container."""
        if node.type != "function_call_expression" or \
                file.text(node.child_by_field_name("function")).lstrip("\\") not in {"app", "resolve"}:
            return None
        value = argument(file, node, 0)
        return string_value(file, value) if value is not None and value.type == "class_constant_access_expression" \
            else None

    def resolve(self, owner, file, node, types) -> tuple[PhpClass, Node] | str:
        """The application method a call runs, or why it is not followed: a call_probe outcome (library,
        type_unknown, not_found, ambiguous) or "framework" (facades and models are not application code)."""
        kind, root, calls = chain(node)
        name = calls[0][0]
        root_text = file.text(root)
        if kind == "static":
            receiver = owner.fqcn if root_text in {"self", "static"} and owner else file.resolve(root_text)
            if root_text == "parent" and owner is not None:
                receiver = owner.extends
            if receiver in FACADES or self._is(receiver, ELOQUENT) and name not in self._own_methods(receiver):
                return "framework"
        else:
            receiver = self.receiver(file, root, types, owner)
        if not receiver:
            return "type_unknown"
        if self.index.find(receiver) is None:
            return "library"
        target = self._target(receiver, file.site(calls[0][1]))
        if target is None:
            return "ambiguous"
        found = self.index.method(target.fqcn, name)
        return found if found is not None else ("library" if self.index.lineage(target.fqcn)[-1] not in
                                                self.index.classes else "not_found")

    def _own_methods(self, fqcn: str) -> set[str]:
        cls = self.index.find(fqcn)
        return set(cls.methods) if cls is not None else set()

    def _follow(self, owner, file, node, types, via, seen, current, service, entry) -> list[Sink]:
        """Calls into application methods: their sinks, with this call site added to `via`."""
        kind, root, calls = chain(node)
        site = file.site(calls[0][1])
        found = self.resolve(owner, file, node, types)
        if isinstance(found, str):
            if found != "framework":
                call_probe.note("php", found, file.path, site["line"], file.text(node)[:120])
            return []
        call_probe.note("php", "followed", file.path, site["line"], file.text(node)[:120])
        callee = self._function(found[0], found[0].file, found[1], service, None)
        self.graph_edges.add((current, callee, site["line"]))
        if (found[0].fqcn, file.text(found[1].child_by_field_name("name"))) in seen:
            return []
        seen.add((found[0].fqcn, file.text(found[1].child_by_field_name("name"))))
        return self.sinks(found[0], found[0].file, found[1], [*via, site], seen, service=service, entry=entry)

    def call_graph(self) -> dict:
        if not self.functions:
            return {}
        return {"scope": "Calls declared in source from PHP API handlers to application methods ($this->m(), typed "
                         "properties and parameters, new X(), static calls, app(X::class)); an interface is followed to "
                         "its single implementation. Not runtime proof.",
                "functions": sorted(self.functions.values(), key=lambda item: item["id"]),
                "edges": [{"from": a, "to": b, "line": line} for a, b, line in sorted(self.graph_edges)],
                "truncated": False}

    def _sink(self, file: PhpFile, node: Node, types: dict[str, str], owner: PhpClass | None = None) -> Sink | None:
        kind, root, calls = chain(node)
        names = [name.lower() for name, _ in calls]
        last = names[-1]
        site = file.site(node)
        receiver = file.resolve(file.text(root)) if kind == "static" else self.receiver(file, root, types, owner)
        facade = FACADES.get(receiver) if kind == "static" else None
        if facade == "Http":
            verb = next(((n, c) for n, (_, c) in zip(names, calls) if n in HTTP_VERBS), None)
            if verb is None:
                return None
            return Sink("http", site, method=verb[0].upper(), url=string_value(file, argument(file, verb[1], 0)),
                        library="laravel-http")
        if facade == "DB":
            connection = None
            if names[0] == "connection":             # DB::connection('x')->table(…): a named connection
                connection = string_value(file, argument(file, calls[0][1], 0)) or file.text(
                    argument(file, calls[0][1], 0))[:80]
                names, calls = names[1:] or names, calls[1:] or calls
            first, first_call = names[0], calls[0][1]
            table = string_value(file, argument(file, first_call, 0)) if first == "table" else None
            query = string_value(file, argument(file, first_call, 0)) if first in {"select", "insert", "update",
                                                                                   "delete", "statement"} else None
            operation = self._operation(last if first == "table" else first)
            if operation is None and query is None:
                return None                     # DB::raw, DB::transaction …: not an access by themselves
            return Sink("database", site, operation, table, "DB", calls[-1][0], query, connection=connection)
        if self._is(receiver, ELOQUENT) and self._operation(last) is not None:
            # fill / setAttribute / a model's own method are not queries; its own methods are followed instead
            if kind == "static" and names[0] in self._own_methods(receiver):
                return None
            table = self._table(receiver) if kind == "static" or len(calls) == 1 else None
            return Sink("database", site, self._operation(last), table, receiver.rsplit("\\", 1)[-1], calls[-1][0],
                        connection=self._property(receiver, "connection"))
        if receiver in HTTP_CLIENTS and last in HTTP_VERBS | {"request"}:
            call = calls[-1][1]
            method = string_value(file, argument(file, call, 0)) if last == "request" else last
            url = string_value(file, argument(file, call, 1 if last == "request" else 0))
            return Sink("http", site, method=method.upper() if method else None, url=url, library=HTTP_CLIENTS[receiver])
        if self._is(receiver, DOCTRINE_EM):
            if names[0] == "getrepository":
                entity = string_value(file, argument(file, calls[0][1], 0))
                return Sink("database", site, self._operation(last), self._table(entity),
                            (entity or "EntityRepository").rsplit("\\", 1)[-1], calls[-1][0])
            return Sink("database", site, self._operation(last), None, "EntityManager", calls[-1][0])
        if self._is(receiver, DOCTRINE_REPOSITORY):
            return Sink("database", site, self._operation(last), None, receiver.rsplit("\\", 1)[-1], calls[-1][0])
        return None

    @staticmethod
    def _operation(name: str) -> str | None:
        name = name.lower()
        if name in READ_WRITES:
            return "read_write"
        if name in WRITES:
            return "write"
        if name in READS or name.startswith(("find", "get", "count")):
            return "read"
        return None
