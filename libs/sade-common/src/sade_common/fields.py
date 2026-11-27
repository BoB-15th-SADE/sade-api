"""Field rows for one API, from code or from OpenAPI (mapping_rules.md chapter 5).

The mapper (5), sensitive classification (2) and log analysis (4) all use `flatten_fields`, so a field
has the same key everywhere.

Input
    Code: `flatten_fields(code_inventory_doc, api=code_inventory_doc["apis"][n])`
          `$ref` follows `#/$defs/...` in the same document.
    OpenAPI: `flatten_fields(openapi_doc, path="/orders/{id}", method="GET")`
          `path` is the key under `paths`, `method` in any case. `$ref` follows `#/components/...`.

Output: `Flattened(rows, comparable)`
    rows: list of dicts, in document order
        {
          "direction": "request" | "response",
          "part": "path" | "query" | "header" | "cookie" | "body",
          "field_path": ["items", "[]", "price"],   # one segment per property, "[]" for array items,
                                                    # "{key}" for additionalProperties
          "status_code": "200" | None,               # responses only
          "mime_type": "application/json" | None,    # body only, None = not known
          "name": "items[].price",                   # display only, never compare on it
          "type": "str" | "int" | "num" | "bool" | "obj" | "arr" | "unknown",
        }
        A row's key is `field_key(row)`: (direction, part, field_path, status_code, mime_type).
    comparable: False when some part was not resolved (`parameters: null`, `responses: null`,
        response `headers: null`, body `{"state": "unresolved"}`, or a schema marked unresolved that
        still lists some properties). Rows are still returned for the parts that were resolved;
        callers must not report missing fields for such an API.

Rules
    - Parameter and header names are rows of their own (`["page"]`); header names are lower case.
    - A body's root is not a row; its properties are. Objects and arrays below it are rows too.
    - `allOf`, `anyOf`, `oneOf`: every branch is merged. A property, array `items` or schema-valued
      `additionalProperties` found in several branches is one row whose children come from all of
      them; its type is the first known one.
    - `additionalProperties` given as a schema adds a `{key}` row.
    - A schema marked unresolved (`x-sade-unknown`, `state: unresolved`) is type `unknown`. If it still
      has `properties`, `items` or `additionalProperties`, those are flattened and comparable is False.
    - A `$ref` already open on the current path (recursion) gives an `obj` row and stops there.
    - Finite paths are traversed completely; recursive references stay as boundaries.
    - Body `{"state": "absent"}` (code) or no `requestBody` / `content` (OpenAPI) gives no rows.
"""

from dataclasses import dataclass

from sade_common.schema_walk import SchemaGraph
from typing import Any, Mapping, Sequence


_TYPES = {
    "string": "str",
    "integer": "int",
    "number": "num",
    "boolean": "bool",
    "object": "obj",
    "array": "arr",
}
_HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


@dataclass(frozen=True)
class Flattened:
    rows: list[dict[str, Any]]
    comparable: bool


def field_key(row: Mapping[str, Any]) -> tuple:
    """(direction, part, field_path, status_code, mime_type) as a hashable tuple."""
    return (row["direction"], row["part"], tuple(row["field_path"]), row["status_code"], row["mime_type"])


def field_name(field_path: Sequence[str]) -> str:
    """Display name: segments joined by dots, `[]` glued to the array; a segment with `.` or `[` is quoted."""
    name = ""
    for segment in field_path:
        if segment == "[]":
            name += "[]"
            continue
        if "." in segment or "[" in segment:
            segment = '"' + segment.replace('"', '\\"') + '"'
        name = f"{name}.{segment}" if name else segment
    return name


def flatten_fields(
    document: Mapping[str, Any],
    *,
    api: Mapping[str, Any] | None = None,
    path: str | None = None,
    method: str | None = None,
) -> Flattened:
    if "openapi" in document:
        if path is None or method is None:
            raise ValueError("OpenAPI documents need path and method")
        fields = _openapi_fields(document, path, method)
    else:
        if api is None:
            raise ValueError("code_inventory documents need api")
        fields = api.get("fields") or {}
    return _Flattener(document).fields(fields)


class _Flattener:
    def __init__(self, document: Mapping[str, Any]):
        self.document = document
        self.graph = SchemaGraph(document)
        self.rows: list[dict[str, Any]] = []
        self.comparable = True

    def fields(self, fields: Mapping[str, Any]) -> Flattened:
        request = fields.get("request") or {}
        parameters = request.get("parameters")
        if parameters is None:
            self.comparable = False
        for parameter in parameters or []:
            part = parameter.get("in")
            name = parameter.get("name")
            if not part or not name:
                continue
            if part == "header":
                name = name.lower()
            self._node([(parameter.get("schema"), ())], "request", part, [name], None, None)
        self._body(request.get("body"), "request", None)

        responses = fields.get("responses")
        if responses is None:
            self.comparable = False
        for response in responses or []:
            status = response.get("status_code")
            headers = response.get("headers")
            if headers is None:
                self.comparable = False
            for header in headers or []:
                if header.get("name"):
                    self._node([(header.get("schema"), ())], "response", "header", [header["name"].lower()], status, None)
            self._body(response.get("body"), "response", status)
        return Flattened(self.rows, self.comparable)

    def _body(self, body: Any, direction: str, status: str | None) -> None:
        if not isinstance(body, Mapping):
            self.comparable = False
            return
        if body.get("state") == "absent":
            return
        if "content" not in body:
            self.comparable = False
            return
        for content in body["content"] or []:
            self._children([(content.get("schema"), ())], direction, "body", [], status, content.get("media_type"))

    # A field is given as alternatives: [(schema, $refs open on its path)], one per branch it came from.

    def _node(self, alternatives, direction, part, field_path, status, mime) -> None:
        pending = [(alternatives, field_path)]
        while pending:
            alternatives, field_path = pending.pop()
            resolved = [self._deref(node, refs) for node, refs in alternatives]
            live = [(node, refs) for node, refs, recursive in resolved if not recursive and node is not False]
            if not live and not any(recursive for _, _, recursive in resolved):
                continue
            field_type = next((t for t in (self._type(node, refs) for node, refs in live) if t != "unknown"), "unknown") if live else "obj"
            self.rows.append({"direction": direction, "part": part, "field_path": list(field_path),
                "status_code": status, "mime_type": mime, "name": field_name(field_path), "type": field_type})
            if live:
                pending.extend(reversed(list(self._child_nodes(live, field_path))))

    def _child_nodes(self, alternatives, field_path):
        shape = _empty_shape()
        for node, refs in alternatives:
            node, refs, recursive = self._deref(node, refs)
            if not recursive:
                _merge_shape(shape, self._shape(node, refs, set()))
        for name, children in shape["properties"].items():
            yield children, [*field_path, name]
        if shape["items"]:
            yield shape["items"], [*field_path, "[]"]
        if shape["additional"]:
            yield shape["additional"], [*field_path, "{key}"]

    def _children(self, alternatives, direction, part, field_path, status, mime) -> None:
        for children, path in self._child_nodes(alternatives, field_path):
            self._node(children, direction, part, path, status, mime)

    def _shape(self, node, open_refs, seen: set) -> dict:
        shape = _empty_shape()
        pending = [(node, open_refs)]
        while pending:
            node, refs = pending.pop()
            if not isinstance(node, Mapping):
                continue
            if id(node) in seen:
                continue
            seen.add(id(node))
            if _is_unresolved(node):
                if not (node.get("properties") or isinstance(node.get("items"), Mapping)
                        or isinstance(node.get("additionalProperties"), Mapping)):
                    continue
                self.comparable = False
            for name, child in (node.get("properties") or {}).items():
                shape["properties"].setdefault(name, []).append((child, refs))
            if "items" in node:
                shape["items"].append((node["items"], refs))
            if isinstance(node.get("additionalProperties"), Mapping):
                shape["additional"].append((node["additionalProperties"], refs))
            branches = []
            for kind in ("allOf", "anyOf", "oneOf"):
                for branch in node.get(kind) or []:
                    branch, branch_refs, recursive = self._deref(branch, refs)
                    if not recursive:
                        branches.append((branch, branch_refs))
            pending.extend(reversed(branches))
        return shape

    def _type(self, node, open_refs) -> str:
        pending = [(node, open_refs)]
        while pending:
            node, refs = pending.pop()
            if not isinstance(node, Mapping) or _is_unresolved(node):
                continue
            declared = node.get("type")
            if isinstance(declared, list):
                declared = next((t for t in declared if t != "null"), None)
            if declared is not None:
                found = _TYPES.get(declared, "unknown")
                if found != "unknown":
                    return found
            branches = []
            for kind in ("allOf", "anyOf", "oneOf"):
                for branch in node.get(kind) or []:
                    branch, branch_refs, recursive = self._deref(branch, refs)
                    if recursive:
                        return "obj"
                    branches.append((branch, branch_refs))
            if branches:
                if node.get("properties") or isinstance(node.get("additionalProperties"), Mapping):
                    pending.append(({"type": "object"}, refs))
                elif "items" in node:
                    pending.append(({"type": "array"}, refs))
                pending.extend(reversed(branches))
            elif node.get("properties") or isinstance(node.get("additionalProperties"), Mapping):
                return "obj"
            elif "items" in node:
                return "arr"
        return "unknown"

    def _deref(self, node, open_refs):
        """Follow `$ref` chains. Returns (node, open refs on this path, hit recursion)."""
        while isinstance(node, Mapping) and isinstance(node.get("$ref"), str):
            ref = node["$ref"]
            try:
                target = self.graph.resolve(ref)
            except (ValueError, KeyError, IndexError, TypeError):
                target = None
            if id(target) in open_refs:
                return node, open_refs, True
            open_refs = (*open_refs, id(target))
            node = target
        return node, open_refs, False


def _empty_shape() -> dict:
    return {"properties": {}, "items": [], "additional": []}


def _merge_shape(shape: dict, other: dict) -> None:
    """Adds `other` into `shape`; the same (schema, refs) is kept once."""

    def add(target: list, alternatives: list) -> None:
        known = {(id(node), refs) for node, refs in target}
        for node, refs in alternatives:
            if (id(node), refs) not in known:
                known.add((id(node), refs))
                target.append((node, refs))

    for name, alternatives in other["properties"].items():
        add(shape["properties"].setdefault(name, []), alternatives)
    add(shape["items"], other["items"])
    add(shape["additional"], other["additional"])


def _is_unresolved(node: Mapping[str, Any]) -> bool:
    return node.get("state") == "unresolved" or "x-sade-unknown" in node


def _resolve_pointer(document: Mapping[str, Any], ref: str) -> Any:
    if not ref.startswith("#/"):
        return None
    node: Any = document
    for token in ref[2:].split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, Mapping) or token not in node:
            return None
        node = node[token]
    return node


def _deref_object(document: Mapping[str, Any], node: Any) -> Any:
    seen = set()
    while isinstance(node, Mapping) and isinstance(node.get("$ref"), str):
        ref = node["$ref"]
        if ref in seen:
            raise ValueError("Circular OpenAPI object reference")
        seen.add(ref)
        node = _resolve_pointer(document, ref)
    return node


def _openapi_fields(document: Mapping[str, Any], path: str, method: str) -> dict[str, Any]:
    """An OpenAPI operation in the code_inventory `fields` shape."""
    path_item = _deref_object(document, (document.get("paths") or {}).get(path)) or {}
    operation = _deref_object(document, path_item.get(method.lower())) or {}

    parameters: dict[tuple, dict] = {}
    for raw in [*(path_item.get("parameters") or []), *(operation.get("parameters") or [])]:
        parameter = _deref_object(document, raw) or {}
        schema = parameter.get("schema")
        if schema is None:
            schema = next(iter((parameter.get("content") or {}).values()), {}).get("schema")
        parameters[(parameter.get("in"), parameter.get("name"))] = {
            "in": parameter.get("in"),
            "name": parameter.get("name"),
            "schema": schema,
        }

    request_body = _deref_object(document, operation.get("requestBody"))
    body = _openapi_body(request_body.get("content") if isinstance(request_body, Mapping) else None)

    responses = None
    if isinstance(operation.get("responses"), Mapping):
        responses = []
        for status, raw in operation["responses"].items():
            response = _deref_object(document, raw) or {}
            headers = []
            for name, header in (response.get("headers") or {}).items():
                header = _deref_object(document, header) or {}
                headers.append({"name": name, "schema": header.get("schema")})
            responses.append({"status_code": str(status), "headers": headers, "body": _openapi_body(response.get("content"))})

    return {"request": {"parameters": list(parameters.values()), "body": body}, "responses": responses}


def _openapi_body(content: Any) -> dict[str, Any]:
    if not isinstance(content, Mapping) or not content:
        return {"state": "absent"}
    return {"content": [{"media_type": media, "schema": (item or {}).get("schema")} for media, item in content.items()]}


def openapi_operations(document: Mapping[str, Any]) -> list[tuple[str, str, Mapping[str, Any]]]:
    """(path, METHOD, operation) for every operation in an OpenAPI document, in document order."""
    found = []
    for path, item in (document.get("paths") or {}).items():
        item = _deref_object(document, item) or {}
        for method in _HTTP_METHODS:
            if isinstance(item.get(method), Mapping):
                found.append((path, method.upper(), item[method]))
    return found
