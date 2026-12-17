"""Java string symbols and Spring mapping expressions."""

import json
import re
import textwrap
from collections import Counter
from collections.abc import Callable
from http import HTTPStatus
from dataclasses import dataclass, field
from typing import Any

from tree_sitter import Language, Node, Parser
import tree_sitter_java

from sade_code_worker.github_source_reader import SourceSnapshot

_PARSER = Parser(Language(tree_sitter_java.language()))
_HTTP = {"GetMapping": "GET", "PostMapping": "POST", "PutMapping": "PUT",
         "PatchMapping": "PATCH", "DeleteMapping": "DELETE",
         # Spring 6 serves @HttpExchange methods of a controller like @RequestMapping ones
         "GetExchange": "GET", "PostExchange": "POST", "PutExchange": "PUT",
         "PatchExchange": "PATCH", "DeleteExchange": "DELETE"}
_REQUEST_MAPPING = {"RequestMapping", "HttpExchange"}


def _text(node: Node | None, source: bytes) -> str:
    return source[node.start_byte:node.end_byte].decode("utf-8") if node else ""


def _children(node: Node, kind: str) -> list[Node]:
    return [child for child in node.named_children if child.type == kind]


def _walk(node: Node):
    yield node
    for child in node.named_children:
        yield from _walk(child)


def _bound(expression: str, bindings: dict[str, str]) -> str | None:
    """The bound text for `year`, `year.name` or `year.lowercase()` when `year` is a bound name, else None."""
    head = re.match(r"\s*([A-Za-z_]\w*)\s*(?:$|[.?!])", expression)
    return bindings.get(head[1]) if head else None


def _literal_strings(raw: str) -> list[str]:
    return re.findall(r'"((?:\\.|[^"\\])*)"', raw)


class JavaSymbols:
    """Resolve declared string constants in their Java import and type scope."""

    def __init__(self, classes: dict[tuple[str, str], "JavaClass"]):
        self.expressions: dict[tuple[str, str], tuple[Node, JavaClass]] = {}
        self.kotlin_expressions: dict[tuple[str | None, str], dict[str, tuple[Node, JavaClass]]] = {}
        for clazz in classes.values():
            if clazz.language == "kotlin" and clazz.node:
                from sade_code_worker.scan.spring_boot.kotlin_native import child as kotlin_child
                from sade_code_worker.scan.spring_boot.kotlin_native import text as kotlin_text
                is_file = clazz.kind == "kotlin_file"
                scope = "" if is_file else clazz.qualified_name
                body = clazz.node if is_file else kotlin_child(clazz.node, "class_body", "enum_class_body")
                companion = kotlin_child(body, "companion_object")
                companion_name = kotlin_text(kotlin_child(companion, "identifier"), clazz.source) or "Companion"
                for group in (body, kotlin_child(companion, "class_body")):
                    for prop in _children(group, "property_declaration") if group else ():
                        modifiers = kotlin_text(kotlin_child(prop, "modifiers"), clazz.source).split()
                        if "const" not in modifiers:
                            continue
                        variable = kotlin_child(prop, "variable_declaration")
                        name = kotlin_text(kotlin_child(variable, "identifier"), clazz.source)
                        value = next((part for part in prop.named_children if part.type not in {
                            "modifiers", "variable_declaration"}), None)
                        if not name or value is None:
                            continue
                        scopes = [scope] if group == body else [scope, f"{scope}.{companion_name}"]
                        for declaring_scope in scopes:
                            full_name = ".".join(filter(None, (clazz.package, declaring_scope, name)))
                            private_file = clazz.file if is_file and "private" in modifiers else None
                            key = (private_file, full_name)
                            self.kotlin_expressions.setdefault(key, {})[clazz.module] = (value, clazz)
                continue
            body = clazz.node.child_by_field_name("body") if clazz.node else None
            members = body.named_children if body else []
            if body is not None and body.type == "enum_body":      # an enum's fields follow its constants
                members = [item for part in members if part.type == "enum_body_declarations"
                           for item in part.named_children]
            for field_node in members:
                if field_node.type == "field_declaration":
                    modifiers = next(iter(_children(field_node, "modifiers")), None)
                    if not {"static", "final"} <= ({child.type for child in modifiers.children} if modifiers else set()):
                        continue
                elif field_node.type != "constant_declaration" or clazz.kind != "interface_declaration":
                    continue      # interface fields are implicitly static final
                if _text(field_node.child_by_field_name("type"), clazz.source) not in {"String", "java.lang.String"}:
                    continue
                for variable in _children(field_node, "variable_declarator"):
                    name = _text(variable.child_by_field_name("name"), clazz.source)
                    value = variable.child_by_field_name("value")
                    if name and value:
                        full_name = ".".join(filter(None, (clazz.package, clazz.qualified_name, name)))
                        self.expressions[(clazz.module, full_name)] = (value, clazz)

    def value(self, node: Node, source: bytes, owner: "JavaClass | None",
              active: frozenset[tuple[str, str]] = frozenset()) -> str | None:
        if node.type == "string_literal":
            try:
                raw = _text(node, source)
                if raw.startswith('"""') and raw.endswith('"""'):
                    # Text blocks have an opening line break and incidental indentation.
                    # Keep newlines for SQL line comments. Decline unsupported escapes.
                    lines = raw[3:-3].splitlines(keepends=True)
                    if not lines or lines[0].strip():
                        return None
                    body = textwrap.dedent("".join(lines[1:]))
                    return re.sub(r'\\.', lambda m: json.loads('"' + m[0] + '"'), body)
                return json.loads(raw)
            except (ValueError, json.JSONDecodeError):
                return None
        if node.type == "binary_expression" and _text(node.child_by_field_name("operator"), source) == "+":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left and right:
                first = self.value(left, source, owner, active)
                second = self.value(right, source, owner, active)
                return first + second if first is not None and second is not None else None
        if node.type not in {"identifier", "field_access"} or owner is None:
            return None
        name = _text(node, source)
        candidates = []
        if "." in name:
            typename, field_name = name.rsplit(".", 1)
            if typename in owner.imports:
                typename = owner.imports[typename]
            elif typename.split(".", 1)[0] in owner.imports:
                head, tail = typename.split(".", 1)
                typename = owner.imports[head] + "." + tail
            elif typename == owner.name or typename == owner.qualified_name:
                typename = ".".join(filter(None, (owner.package, owner.qualified_name)))
            elif not typename.startswith(owner.package + ".") and "." not in typename:
                typename = ".".join(filter(None, (owner.package, typename)))
            candidates.append(f"{typename}.{field_name}")
        else:
            scope = owner.qualified_name
            while scope:
                candidates.append(".".join(filter(None, (owner.package, scope, name))))
                scope = scope.rpartition(".")[0]
            candidates.extend(owner.static_imports.get(name, []))
            candidates.extend(wildcard.removesuffix("*") + name
                              for wildcard in owner.static_imports.get("*", []))
        matches = []
        for candidate in candidates:
            if (owner.module, candidate) in self.expressions:
                matches.append((owner.module, candidate))
            else:
                cross_module = [key for key in self.expressions if key[1] == candidate]
                if len(cross_module) == 1:
                    matches.append(cross_module[0])
        matches = list(dict.fromkeys(matches))
        if len(matches) != 1 or matches[0] in active:
            return None
        initializer, declaring_class = self.expressions[matches[0]]
        return self.value(initializer, declaring_class.source, declaring_class, active | {matches[0]})

    def kotlin_value(self, node: Node, source: bytes, owner: "JavaClass",
                     active: frozenset[tuple[str, str]] = frozenset(),
                     bindings: dict[str, str] | None = None) -> str | None:
        """A Kotlin constant string. `bindings` stands in for local names (a router DSL loop variable -> "{year}"):
        `$year`, `${year.name}` and `year` written in the expression take the bound text."""
        written = _text(node, source)
        if node.type in {"string_literal", "multiline_string_literal"}:
            multiline = node.type == "multiline_string_literal"
            value = written[3:-3] if multiline else written[1:-1]
            pattern = r'\$\{([^}]*)\}|\$([A-Za-z_]\w*)'
            if not multiline:
                pattern = r'\\.|' + pattern
            pieces = []
            offset = 0
            for match in re.finditer(pattern, value):
                pieces.append(value[offset:match.start()])
                name = match.group(1) or match.group(2)
                if name is not None and name.strip() == "'$'":
                    pieces.append("$")           # ${'$'}: a dollar sign in a raw string
                elif name is not None and bindings and (bound := _bound(name, bindings)) is not None:
                    pieces.append(bound)
                elif name is not None:
                    resolved = self._kotlin_constant(name, owner, active)
                    if resolved is None:
                        return None
                    pieces.append(resolved if multiline else json.dumps(resolved, ensure_ascii=False)[1:-1])
                else:
                    pieces.append("$" if match.group() == r"\$" else match.group())
                offset = match.end()
            pieces.append(value[offset:])
            result = "".join(pieces)
            try:
                return result if multiline else json.loads(f'"{result}"')
            except ValueError:
                return None
        if node.type == "binary_expression" and _text(node.child_by_field_name("operator"), source) == "+":
            operands = [self.kotlin_value(part, source, owner, active, bindings) for part in node.named_children]
            return "".join(operands) if len(operands) == 2 and None not in operands else None
        if node.type == "parenthesized_expression" and node.named_children:
            return self.kotlin_value(node.named_children[0], source, owner, active, bindings)
        if node.type in {"identifier", "navigation_expression"} and re.fullmatch(r"\w+(?:\.\w+)*", written):
            if bindings and (bound := _bound(written, bindings)) is not None:
                return bound
            return self._kotlin_constant(written, owner, active)
        return None

    def _kotlin_constant(self, name: str, owner: "JavaClass", active: frozenset[tuple[str, str]]) -> str | None:
        candidates = []
        scope = owner.qualified_name if owner.kind != "kotlin_file" else ""
        while scope:
            candidates.append((None, ".".join(filter(None, (owner.package, scope, name)))))
            scope = scope.rpartition(".")[0]
        package_name = ".".join(filter(None, (owner.package, name)))
        candidates.extend(((owner.file, package_name), (owner.file, name)))
        head, _, tail = name.partition(".")
        if head in owner.imports:
            candidates.append((None, ".".join(filter(None, (owner.imports[head], tail)))))
        candidates.append((None, package_name))
        candidates.extend((None, f"{package}.{name}") for package in owner.wildcard_imports)
        candidates.append((None, name))
        for candidate in candidates:
            definitions = self.kotlin_expressions.get(candidate, {})
            definition = definitions.get(owner.module)
            if definition is None and len(definitions) == 1:
                definition = next(iter(definitions.values()))
            if definition:
                node, declaring_class = definition
                key = (declaring_class.file, candidate[1])
                if key not in active:
                    return self.kotlin_value(node, declaring_class.source, declaring_class, active | {key})
                return None
        # a Java `static final String` used from Kotlin (`@GetMapping(Routes.ITEMS)` with Routes in Java)
        for scope, candidate in candidates:
            if scope is not None:
                continue      # file-private names are Kotlin only
            java_key = (owner.module, candidate)
            if java_key not in self.expressions:
                cross_module = [key for key in self.expressions if key[1] == candidate]
                if len(cross_module) != 1:
                    continue
                java_key = cross_module[0]
            if java_key in active:
                return None
            initializer, declaring_class = self.expressions[java_key]
            return self.value(initializer, declaring_class.source, declaring_class, active | {java_key})
        return None


def _mapping_paths(raw: str, constants: JavaSymbols | None = None,
                   owner: "JavaClass | None" = None) -> list[str | None]:
    if owner and owner.language == "kotlin":
        from sade_code_worker.scan.spring_boot.kotlin_native import annotation_arguments
        symbols = constants if constants else JavaSymbols({})
        named, positional = annotation_arguments(raw, lambda node, source: symbols.kotlin_value(node, source, owner))
        selected = next((named[key] for key in ("path", "value", "url") if key in named), positional)
        return list(dict.fromkeys(selected)) if selected else [""]
    source = (raw + " class X {}").encode()
    root = _PARSER.parse(source).root_node
    annotation = next((node for node in _walk(root) if node.type in {"annotation", "marker_annotation"}), None)
    arguments = next(iter(_children(annotation, "annotation_argument_list")), None) if annotation else None
    if arguments is None or not arguments.named_children:
        return [""]
    pairs = [item for item in arguments.named_children if item.type == "element_value_pair"]
    selected = None
    if pairs:
        for key in ("path", "value", "url"):
            selected = next((pair.named_children[-1] for pair in pairs
                             if _text(pair.named_children[0], source) == key), None)
            if selected:
                break
        if selected is None:
            return [""]
    else:
        selected = arguments.named_children[0]
    values = selected.named_children if selected.type == "element_value_array_initializer" else [selected]
    result = []
    for value in values:
        evaluated = constants.value(value, source, owner) if constants else None
        if evaluated is None and value.type == "string_literal":
            try:
                evaluated = json.loads(_text(value, source))
            except ValueError:
                pass
        if evaluated not in result:
            result.append(evaluated)
    return result or [None]


def _mapping_methods(raw: str, owner: "JavaClass | None") -> list[str | None]:
    if owner and owner.language == "kotlin":
        from sade_code_worker.scan.spring_boot.kotlin_native import annotation_arguments
        named, _ = annotation_arguments(raw)
        values = named.get("method")
        if values is None:
            return ["*"]
        allowed = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
        return list(dict.fromkeys(value.rsplit(".", 1)[-1] if value and value.rsplit(".", 1)[-1] in allowed
                                  else None for value in values)) or ["*"]
    source = (raw + " class X {}").encode()
    root = _PARSER.parse(source).root_node
    annotation = next((node for node in _walk(root) if node.type in {"annotation", "marker_annotation"}), None)
    arguments = next(iter(_children(annotation, "annotation_argument_list")), None) if annotation else None
    pair = next((item for item in arguments.named_children if item.type == "element_value_pair"
                 and _text(item.named_children[0], source) == "method"), None) if arguments else None
    if pair is None:
        return ["*"]
    expression = pair.named_children[-1]
    values = expression.named_children if expression.type == "element_value_array_initializer" else [expression]
    result = []
    allowed = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
    for value in values:
        raw_value = _text(value, source)
        if value.type == "string_literal":   # @HttpExchange(method = "GET")
            method = raw_value.strip('"').upper()
            method = method if method in allowed else None
            if method not in result:
                result.append(method)
            continue
        method = raw_value.rsplit(".", 1)[-1]
        qualified = owner.static_imports.get(method, []) if owner else []
        if method not in allowed or not ("RequestMethod." in raw_value or any(
                imported.endswith("RequestMethod." + method) for imported in qualified)):
            method = None
        if method not in result:
            result.append(method)
    return result or [None]


def _mapping(annotations: list[tuple[str, str, int]],
             constants: JavaSymbols | None = None,
             composed: dict[str, tuple[list[tuple[str, str, int]], str]] | None = None,
             owner: "JavaClass | None" = None) -> list[tuple[str | None, str | None]]:
    result = []
    for name, raw, _ in annotations:
        if name not in _HTTP and name not in _REQUEST_MAPPING and composed and name in composed:
            for method, path in _mapping(composed[name][0], constants, owner=owner):
                used_paths = _mapping_paths(raw, constants, owner)
                for used_path in used_paths if used_paths != [""] else [path]:
                    result.append((method, used_path))
            continue
        if name not in _HTTP and name not in _REQUEST_MAPPING:
            continue
        methods = _mapping_methods(raw, owner) if name in _REQUEST_MAPPING else [_HTTP[name]]
        paths = _mapping_paths(raw, constants, owner)
        for method in methods:
            for path in paths:
                result.append((method or None, path))
    return list(dict.fromkeys(result))


def _annotations(node: Node, source: bytes) -> list[tuple[str, str, int]]:
    mods = next((child for child in node.named_children if child.type == "modifiers"), None)
    if mods is None:
        return []
    result = []
    for child in mods.named_children:
        if child.type in {"annotation", "marker_annotation"}:
            raw = _text(child, source)
            name = raw.split("(", 1)[0].lstrip("@").strip().split(".")[-1]  # "@GetMapping (" -> GetMapping
            result.append((name, raw, child.start_point.row + 1))
    return result


def _module(path: str) -> str:
    for root in ("/src/main/java/", "/src/main/kotlin/"):
        prefix, found, _ = ("/" + path).partition(root)
        if found:
            return prefix.lstrip("/") or "."
    return "."


def _annotation_attribute(raw: str, key: str) -> list[str]:
    match = re.search(r"\b" + re.escape(key) + r"\s*=\s*(\{[^}]*\}|\"(?:\\.|[^\"\\])*\")", raw)
    return _literal_strings(match.group(1)) if match else []


_MEDIA_TYPES = {
    "APPLICATION_JSON_VALUE": "application/json",
    "APPLICATION_PROBLEM_JSON_VALUE": "application/problem+json",
    "APPLICATION_XML_VALUE": "application/xml",
    "APPLICATION_FORM_URLENCODED_VALUE": "application/x-www-form-urlencoded",
    "APPLICATION_OCTET_STREAM_VALUE": "application/octet-stream",
    "MULTIPART_FORM_DATA_VALUE": "multipart/form-data",
    "TEXT_EVENT_STREAM_VALUE": "text/event-stream",
    "TEXT_HTML_VALUE": "text/html",
    "TEXT_PLAIN_VALUE": "text/plain",
    "IMAGE_JPEG_VALUE": "image/jpeg",
    "IMAGE_PNG_VALUE": "image/png",
}
_MAPPING_ANNOTATIONS = {*_REQUEST_MAPPING, *_HTTP}


def _kotlin_media_types(raw: str, clazz: "JavaClass", key: str) -> list[str] | None:
    """consumes/produces of a Kotlin mapping annotation (None: not given); [] when one value is not known."""
    from sade_code_worker.scan.spring_boot.kotlin_native import annotation_arguments

    def value(node: Node, source: bytes) -> str | None:
        written = _text(node, source)
        if node.type == "string_literal" and all(part.type == "string_content" for part in node.named_children):
            return "\0" + written[1:-1]                 # a literal, marked apart from a constant's name
        return written if node.type in {"identifier", "navigation_expression"} else None

    named, _ = annotation_arguments(raw, value)
    if key not in named:
        return None
    values = []
    for part in named[key]:
        if part is None:
            return []
        if part.startswith("\0"):
            values.append(part[1:])
            continue
        constant = part.rsplit(".", 1)[-1]
        imported = part.startswith("org.springframework.http.MediaType.") or (
            part.startswith("MediaType.") and clazz.imports.get("MediaType") == "org.springframework.http.MediaType") or (
            part == constant and clazz.imports.get(constant) == "org.springframework.http.MediaType." + constant)
        if not imported or constant not in _MEDIA_TYPES:
            return []
        values.append(_MEDIA_TYPES[constant])
    return values


def _media_types(method: "JavaMethod", clazz: "JavaClass", key: str) -> list[str]:
    for annotations in (method.annotations, clazz.annotations):
        for name, raw, _ in annotations:
            if name not in _MAPPING_ANNOTATIONS:
                continue
            if clazz.language == "kotlin":
                kotlin = _kotlin_media_types(raw, clazz, key)
                if kotlin is None:
                    continue
                return kotlin
            match = re.search(r"\b" + key + r"\s*=\s*(\{[^}]*\}|[^,)]+)", raw)
            if not match:
                continue
            values = []
            for part in match.group(1).strip("{} ").split(","):
                part = part.strip()
                if part.startswith('"') and part.endswith('"'):
                    values.extend(_literal_strings(part))
                    continue
                constant = part.rsplit(".", 1)[-1]
                imported = part.startswith("org.springframework.http.MediaType.") or (
                    part.startswith("MediaType.") and clazz.imports.get("MediaType") == "org.springframework.http.MediaType") or (
                    part == constant and "org.springframework.http.MediaType." + constant
                    in clazz.static_imports.get(constant, []))
                if not imported or constant not in _MEDIA_TYPES:
                    return []
                values.append(_MEDIA_TYPES[constant])
            return values
    return []


def implicit_json_allowed(method: "JavaMethod", clazz: "JavaClass", attribute: str) -> bool:
    if not any(name in _MAPPING_ANNOTATIONS for name, _, _ in method.annotations):
        return False
    return not any(
        re.search(r"\b" + attribute + r"\s*=", raw)
        or re.search(r"\bheaders\s*=", raw) and re.search(r"\b(?:accept|content-type)\b", raw, re.IGNORECASE)
        for name, raw, _ in [*clazz.annotations, *method.annotations] if name in _MAPPING_ANNOTATIONS
    )


def _media_type_expression(node: Node, clazz: "JavaClass") -> str | None:
    raw = _text(node, clazz.source)
    if node.type == "string_literal":
        values = _literal_strings(raw)
        return values[0] if len(values) == 1 and "/" in values[0] else None
    name = raw.rsplit(".", 1)[-1] + "_VALUE"
    if name not in _MEDIA_TYPES:
        return None
    imported = raw.startswith("org.springframework.http.MediaType.") or (
        raw.startswith("MediaType.") and clazz.imports.get("MediaType") == "org.springframework.http.MediaType") or (
        "." not in raw and "org.springframework.http.MediaType." + raw in clazz.static_imports.get(raw, []))
    return _MEDIA_TYPES[name] if imported else None


def _join_path(parent: str | None, child: str | None) -> str | None:
    if parent is None or child is None:
        return None
    if not parent:
        return child if child.startswith("/") else "/" + child
    joined = parent if not child else parent.rstrip("/") + "/" + child.lstrip("/")
    # Spring serves @RequestMapping("api/v1") at /api/v1; a ${placeholder} prefix is resolved later.
    return joined if joined.startswith(("/", "${")) else "/" + joined


@dataclass
class JavaMethod:
    name: str
    returns: str
    node: Node
    annotations: list[tuple[str, str, int]]
    params: list[tuple[str, str, list[tuple[str, str, int]]]]
    extension_receiver: str | None = None
    captured_types: dict[str, str] = field(default_factory=dict)
    # Kotlin: where `this` is not the extension receiver or the class, outer first. Each is (start byte, end byte,
    # holder): the value with(x) { .. }, x.run { .. } or x.apply { .. } hands its lambda (holder x), or an object
    # expression or local class with a `this` of its own (holder None). Set by kotlin_native, read by kotlin_privacy.
    this_scopes: tuple[tuple[int, int, Node | None], ...] = ()


@dataclass
class JavaClass:
    module: str
    name: str
    file: str
    line: int
    source: bytes
    annotations: list[tuple[str, str, int]]
    fields: dict[str, str] = field(default_factory=dict)
    constructor_fields: set[str] = field(default_factory=set)
    field_annotations: dict[str, list[tuple[str, str, int]]] = field(default_factory=dict)
    field_modifiers: dict[str, set[str]] = field(default_factory=dict)
    methods: dict[str, list[JavaMethod]] = field(default_factory=dict)
    record_fields: list[tuple[str, str]] = field(default_factory=list)
    extends: str = ""
    type_parameters: list[str] = field(default_factory=list)
    interfaces: list[str] = field(default_factory=list)
    superclass: str | None = None
    kind: str = "class"
    package: str = ""
    qualified_name: str = ""
    imports: dict[str, str] = field(default_factory=dict)
    static_imports: dict[str, list[str]] = field(default_factory=dict)
    wildcard_imports: list[str] = field(default_factory=list)
    compiler_types: dict[tuple[int, str], str] = field(default_factory=dict)
    generated: bool = False      # rebuilt from an OpenAPI spec: the generator writes it at build time
    node: Node | None = None     # the declaration in the parsed source
    language: str = "java"
    dependency: dict[str, str] | None = None  # selected CI binary and source artifact identity
    binary_methods: set[tuple[str, str]] = field(default_factory=set)

    def source_ref(self, line: int | None = None, handler: str | None = None) -> dict[str, Any]:
        result: dict[str, Any] = {"file": self.file, "line": line or self.line}
        if handler:
            result["handler"] = handler
        return result


def _java_modifiers(node: Node) -> set[str]:
    modifiers = next((child for child in node.children if child.type == "modifiers"), None)
    return {child.type for child in modifiers.children if not child.is_named} if modifiers else set()


def _parse_classes(snapshot: SourceSnapshot, on_progress: Callable[[float], None] | None = None,
                   extra: list[tuple[str, str, str | None, bool]] = ()
                   ) -> tuple[dict[tuple[str, str], JavaClass], list[dict]]:
    """Java under src/main/java, plus `extra` sources as (evidence path, Java text, module or None, generated):
    the Java an OpenAPI generator writes at build time."""
    classes: dict[tuple[str, str], JavaClass] = {}
    issues = []
    java_files = [(path, content, None, False, "java") for path, content in snapshot.files.items()
                  if path.endswith(".java") and "/src/main/java/" in f"/{path}"]
    java_files += [(path, content, module, generated, "java") for path, content, module, generated in extra]
    kotlin_files = [(path, content) for path, content in snapshot.files.items()
                    if path.endswith(".kt") and any(root in f"/{path}"
                                                    for root in ("/src/main/kotlin/", "/src/main/java/"))]
    if kotlin_files:
        from sade_code_worker.scan.spring_boot.kotlin_native import parse_file
        for path, content in kotlin_files:
            try:
                parsed, kotlin_issues = parse_file(path, content)
                issues.extend(kotlin_issues)
                for clazz in parsed:
                    key = (clazz.module, ".".join(filter(None, (clazz.package, clazz.qualified_name))))
                    if key in classes:
                        issues.append({"code": "DUPLICATE_TYPE", "at": "/apis",
                                       "detail": f"Duplicate Kotlin type in {clazz.module}: {key[1]}"})
                    else:
                        classes[key] = clazz
            except Exception as exc:          # any failure costs this file only: the other files are still read
                issues.append({"code": "KOTLIN_PARSE", "at": "/apis", "detail": f"Kotlin parse error in {path}: {exc}"})
    for index, (path, content, module_override, generated, language) in enumerate(java_files, 1):
        source = content.encode("utf-8")
        root = _PARSER.parse(source).root_node
        package = next((_text(item, source).removeprefix("package ").rstrip(";").strip()
                        for item in root.named_children if item.type == "package_declaration"), "")
        imports: dict[str, str] = {}
        static_imports: dict[str, list[str]] = {}
        wildcard_imports: list[str] = []
        for item in root.named_children:
            if item.type != "import_declaration":
                continue
            declaration = _text(item, source).removeprefix("import ").rstrip(";").strip()
            if declaration.startswith("static "):
                declaration = declaration.removeprefix("static ")
                static_imports.setdefault(declaration.rsplit(".", 1)[-1], []).append(declaration)
            elif declaration.endswith(".*"):
                wildcard_imports.append(declaration[:-2])
            else:
                imports[declaration.rsplit(".", 1)[-1]] = declaration
        if root.has_error:
            issues.append({"code": "JAVA_PARSE", "at": "/apis", "detail": f"Java parse error in {path}"})
        for node in _walk(root):
            if node.type not in {"class_declaration", "interface_declaration", "record_declaration", "enum_declaration"}:
                continue
            name = _text(node.child_by_field_name("name"), source)
            if not name:
                continue
            module = module_override or _module(path)
            body = node.child_by_field_name("body")
            clazz = JavaClass(module, name, path, node.start_point.row + 1, source, _annotations(node, source))
            clazz.generated = generated
            clazz.node = node
            clazz.language = language
            parents = []
            ancestor = node.parent
            while ancestor:
                if ancestor.type in {"class_declaration", "interface_declaration", "record_declaration", "enum_declaration"}:
                    parents.append(_text(ancestor.child_by_field_name("name"), source))
                ancestor = ancestor.parent
            clazz.package = package
            clazz.qualified_name = ".".join([*reversed(parents), name])
            clazz.imports = imports
            clazz.static_imports = static_imports
            clazz.wildcard_imports = wildcard_imports
            clazz.kind = node.type
            clazz.extends = _text(next((child for child in node.named_children if child.type in {"extends_interfaces", "superclass", "super_interfaces"}), None), source)
            parent = next(iter(_children(node, "superclass")), None)
            if parent:
                clazz.superclass = re.sub(r"^extends\s+", "", _text(parent, source)).split("<", 1)[0].strip()
            interfaces = next(iter(_children(node, "super_interfaces")), None)
            if interfaces:
                clazz.interfaces = [value.strip().split("<", 1)[0] for value in
                                    _text(interfaces, source).removeprefix("implements ").split(",")]
            type_params = node.child_by_field_name("type_parameters")
            if type_params:
                clazz.type_parameters = [name for name in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", _text(type_params, source))
                                         if name not in {"extends", "super"}]
            if node.type == "record_declaration":
                params = node.child_by_field_name("parameters")
                if params:
                    for param in params.named_children:
                        ptype = _text(param.child_by_field_name("type"), source)
                        pname = _text(param.child_by_field_name("name"), source)
                        if ptype and pname:
                            clazz.record_fields.append((pname, ptype))
                            clazz.field_annotations[pname] = _annotations(param, source)
            if body:
                for item in body.named_children:
                    if item.type == "field_declaration":
                        ftype = _text(item.child_by_field_name("type"), source)
                        modifiers = _java_modifiers(item)
                        for var in _children(item, "variable_declarator"):
                            fname = _text(var.child_by_field_name("name"), source)
                            if fname:
                                clazz.fields[fname] = ftype + _text(var.child_by_field_name("dimensions"), source)
                                clazz.field_annotations[fname] = _annotations(item, source)
                                clazz.field_modifiers[fname] = modifiers
                    elif item.type == "method_declaration":
                        mname = _text(item.child_by_field_name("name"), source)
                        if not mname:
                            continue
                        params = []
                        param_list = item.child_by_field_name("parameters")
                        if param_list:
                            for param in param_list.named_children:
                                if param.type in {"formal_parameter", "spread_parameter"}:
                                    params.append((_text(param.child_by_field_name("name"), source),
                                                   _text(param.child_by_field_name("type"), source)
                                                   + _text(param.child_by_field_name("dimensions"), source),
                                                   _annotations(param, source)))
                        clazz.methods.setdefault(mname, []).append(JavaMethod(
                            mname, _text(item.child_by_field_name("type"), source), item,
                            _annotations(item, source), params))
            type_key = (module, ".".join(filter(None, (package, clazz.qualified_name))))
            if type_key in classes:
                issues.append({"code": "DUPLICATE_TYPE", "at": "/apis", "detail": f"Duplicate Java type in {module}: {type_key[1]}"})
            else:
                classes[type_key] = clazz
        if on_progress:
            on_progress(index / len(java_files))
    return classes, issues


def _composed_annotations(files: dict[str, str], on_progress: Callable[[float], None] | None = None
                          ) -> dict[str, tuple[list[tuple[str, str, int]], str]]:
    result = {}
    java_files = [(path, content) for path, content in files.items() if path.endswith(".java")]
    for index, (path, content) in enumerate(java_files, 1):
        source = content.encode("utf-8")
        root = _PARSER.parse(source).root_node
        for node in _walk(root):
            if node.type == "annotation_type_declaration":
                name = _text(node.child_by_field_name("name"), source)
                if name:
                    result[name] = (_annotations(node, source), path)
        if on_progress:
            on_progress(index / len(java_files))
    kotlin_files = [(path, content) for path, content in files.items() if path.endswith(".kt")]
    if kotlin_files:
        from sade_code_worker.scan.spring_boot.kotlin_native import parse_file
        for path, content in kotlin_files:
            try:
                classes, _ = parse_file(path, content)
            except Exception:                # the class pass reports this file as KOTLIN_PARSE
                continue
            for clazz in classes:
                if clazz.kind == "annotation_type_declaration":
                    result[clazz.name] = (clazz.annotations, path)
    return result


def _resolve_class(classes: dict[tuple[str, str], JavaClass], owner: JavaClass | None,
                   type_name: str, module: str | None = None) -> JavaClass | None:
    name = type_name.split("<", 1)[0].strip()
    if not name:
        return None
    scope = module or (owner.module if owner else None)

    def find(candidate: str) -> JavaClass | None:
        if scope and (scope, candidate) in classes:
            return classes[(scope, candidate)]
        matches = [clazz for key, clazz in classes.items() if key[1] == candidate]
        return matches[0] if len(matches) == 1 else None

    if owner:
        explicit = owner.imports.get(name)
        if explicit and (match := find(explicit)):
            return match
        if "." in name:
            head, rest = name.split(".", 1)
            if head in owner.imports and (match := find(owner.imports[head] + "." + rest)):
                return match
        local = [owner.package + "." + name] if owner.package else [name]
        parts = owner.qualified_name.split(".")
        local.extend(".".join(filter(None, (owner.package, ".".join(parts[:size]), name)))
                     for size in range(len(parts), 0, -1))
        for candidate in local:
            if match := find(candidate):
                return match
        wildcard_matches = {match.file: match for prefix in owner.wildcard_imports
                            if (match := find(prefix + "." + name))}
        if len(wildcard_matches) == 1:
            return next(iter(wildcard_matches.values()))
        if len(wildcard_matches) > 1:
            return None
    return find(name) if "." in name or owner is None or not owner.package else None


def value_property(owner: JavaClass, field_name: str) -> str | None:
    """Return a literal @Value placeholder key declared on a Java field."""
    for name, raw, _ in owner.field_annotations.get(field_name, []):
        if name != "Value":
            continue
        values = _literal_strings(raw)
        if len(values) != 1:
            return None
        match = re.fullmatch(r"\$\{([A-Za-z0-9_.-]+)(?::[^}]*)?\}", values[0])
        return match.group(1) if match else None
    return None


def configuration_property_key(clazz: JavaClass, getter: str) -> str | None:
    annotation = next((raw for name, raw, _ in clazz.annotations
                       if name == "ConfigurationProperties"), None)
    if annotation is None:
        return None
    prefixes = _annotation_attribute(annotation, "prefix") or _literal_strings(annotation)
    if not prefixes:
        return None
    field = re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", getter).lower()
    return prefixes[0] + "." + field


def mapping_conditions(class_annotations: list[tuple[str, str, int]],
                       method_annotations: list[tuple[str, str, int]]) -> dict[str, tuple[str, ...]]:
    """Keep mapping predicates internal even though Inventory has no such fields."""
    result = {}
    for key in ("params", "headers", "consumes", "produces"):
        values = [value for name, raw, _ in [*class_annotations, *method_annotations]
                  if name in _REQUEST_MAPPING or name in _HTTP
                  for value in _annotation_attribute(raw, key)]
        if values:
            result[key] = tuple(values)
    return result


def _interface_defaults(interfaces: list[JavaClass], concrete: list[JavaMethod], constants: JavaSymbols,
                        composed: dict) -> list[tuple[JavaClass, JavaMethod]]:
    """Mapped default methods of the controller's interfaces that no concrete method overrides: Spring serves them."""
    signatures = {(method.name, len(method.params)) for method in concrete}
    found: dict[tuple[str, int], list[tuple[JavaClass, JavaMethod]]] = {}
    for interface in interfaces:
        if interface.kind != "interface_declaration":
            continue
        for methods in interface.methods.values():
            for method in methods:
                key = (method.name, len(method.params))
                modifiers = next(iter(_children(method.node, "modifiers")), None)
                if (key in signatures or modifiers is None or not any(child.type == "default" for child in modifiers.children)
                        or not _mapping(method.annotations, constants, composed, interface)):
                    continue
                found.setdefault(key, []).append((interface, method))
    return [matches[0] for matches in found.values() if len(matches) == 1]


def controller_mappings(clazz: JavaClass, classes: dict[tuple[str, str], JavaClass],
                        constants: JavaSymbols,
                        composed: dict[str, tuple[list[tuple[str, str, int]], str]]) -> tuple[list[tuple], list[dict]]:
    """Enumerate controller declarations without assigning a service or Flow edge. Each row:
    (method owner, method, mapping owner, mapping method, HTTP method, path, type path, method path, type owners)."""
    issues = []
    result = []
    # type-level path -> the types that declare it (the controller, or the interfaces it takes the path from)
    class_paths = {path: [clazz] for _, path in _mapping(clazz.annotations, constants, composed, clazz)}
    interfaces = [candidate for interface in clazz.interfaces
                  for candidate in [_resolve_class(classes, clazz, interface)] if candidate]
    if not class_paths:
        for interface in interfaces:
            for _, path in _mapping(interface.annotations, constants, composed, interface):
                if interface not in class_paths.setdefault(path, []):
                    class_paths[path].append(interface)
    if not class_paths:
        class_paths[""] = [clazz]
    own_methods = [method for group in clazz.methods.values() for method in group]
    inherited = []
    parent = _resolve_class(classes, clazz, clazz.superclass) if clazz.superclass else None
    if parent:
        inherited = [method for group in parent.methods.values() for method in group
                     if method.name not in clazz.methods]
    concrete = [(clazz, method) for method in own_methods] + [(parent, method) for method in inherited]
    for method_owner, method in [*concrete, *_interface_defaults(interfaces, own_methods + inherited, constants, composed)]:
        api_method = method
        api_owner = method_owner
        method_mappings = _mapping(method.annotations, constants, composed, method_owner)
        if not method_mappings:
            matches = [(interface, candidate) for interface in interfaces
                       for candidate in interface.methods.get(method.name, [])
                       if len(candidate.params) == len(method.params)]
            if not matches:
                # the generator adds parameters the spec does not list (Pageable, ServerWebExchange): match by name
                matches = [(interface, candidate) for interface in interfaces if interface.generated
                           for candidate in interface.methods.get(method.name, [])]
            if len(matches) == 1:
                api_owner, api_method = matches[0]
                method_mappings = _mapping(api_method.annotations, constants, composed, api_owner)
            elif len(matches) > 1:
                issues.append({"code": "API_MAPPING_AMBIGUOUS", "at": "/apis",
                               "detail": f"Inherited mapping ambiguous for {clazz.name}.{method.name}"})
        for method_name, path in method_mappings:
            for base, type_owners in class_paths.items():
                result.append((method_owner, method, api_owner, api_method,
                               method_name, _join_path(base, path), base, path, type_owners))
    return result, issues


def _receiver_type(owner: JavaClass, method: JavaMethod, receiver: Node, source: bytes) -> str | None:
    return _receiver_binding(owner, method, receiver, source)[0]


def _receiver_binding(owner: JavaClass, method: JavaMethod, receiver: Node, source: bytes
                      ) -> tuple[str | None, str | None]:
    """Return the declared type and, when the receiver denotes a class field, its name."""
    if receiver.type == "field_access" and (obj := receiver.child_by_field_name("object")) and obj.type == "this":
        field_name = _text(receiver.child_by_field_name("field"), source)
        return owner.fields.get(field_name), field_name
    if receiver.type in {"object_creation_expression", "cast_expression"}:
        return _text(receiver.child_by_field_name("type"), source) or None, None
    if receiver.type == "parenthesized_expression" and len(receiver.named_children) == 1:
        return _receiver_binding(owner, method, receiver.named_children[0], source)
    if receiver.type != "identifier":
        return None, None
    name = _text(receiver, source)
    child = receiver
    while (scope := child.parent) is not None and scope != method.node:
        declarations = []
        if scope.type in {"block", "constructor_body", "switch_block_statement_group"}:
            declarations = [node for node in scope.named_children
                            if node.start_byte <= child.start_byte and node.type == "local_variable_declaration"]
        elif scope.type == "for_statement":
            init = scope.child_by_field_name("init")
            declarations = [init] if init and init.type == "local_variable_declaration" else []
        elif scope.type == "enhanced_for_statement" and child == scope.child_by_field_name("body"):
            if _text(scope.child_by_field_name("name"), source) == name:
                return _text(scope.child_by_field_name("type"), source) or None, None
        elif scope.type == "lambda_expression":
            params = scope.child_by_field_name("parameters")
            if params and params.type == "identifier" and _text(params, source) == name:
                return None, None
            for param in params.named_children if params else []:
                param_name = param if param.type == "identifier" else param.child_by_field_name("name")
                if _text(param_name, source) == name:
                    return _text(param.child_by_field_name("type"), source) or None, None
        elif scope.type == "catch_clause":
            param = next(iter(_children(scope, "catch_formal_parameter")), None)
            if param and _text(param.child_by_field_name("name"), source) == name:
                catch_type = next(iter(_children(param, "catch_type")), None)
                return (_text(catch_type, source)
                        if catch_type and len(catch_type.named_children) == 1 else None), None
        elif scope.type == "try_with_resources_statement":
            resources = next(iter(_children(scope, "resource_specification")), None)
            if child in (resources, scope.child_by_field_name("body")) and resources:
                for resource in _children(resources, "resource"):
                    if resource.start_byte < receiver.start_byte and _text(resource.child_by_field_name("name"), source) == name:
                        return _text(resource.child_by_field_name("type"), source) or None, None
        elif scope.type in {"method_declaration", "class_body"}:
            anonymous = (scope if scope.type == "class_body" else scope.parent)
            if anonymous is None or anonymous.type != "class_body" or anonymous.parent is None \
                    or anonymous.parent.type != "object_creation_expression":
                return None, None
            # a method of an anonymous class: its own parameters, then the enclosing method and class
            if scope.type == "method_declaration":
                for param in _children(scope.child_by_field_name("parameters"), "formal_parameter"):
                    if _text(param.child_by_field_name("name"), source) == name:
                        return _text(param.child_by_field_name("type"), source) or None, None
        for declaration in reversed(declarations):
            for variable in _children(declaration, "variable_declarator"):
                variable_name = variable.child_by_field_name("name")
                if variable_name and variable_name.start_byte < receiver.start_byte and _text(variable_name, source) == name:
                    declared = _text(declaration.child_by_field_name("type"), source)
                    if declared == "var":
                        value = variable.child_by_field_name("value")
                        if value and value.type == "object_creation_expression":
                            return _text(value.child_by_field_name("type"), source) or None, None
                        return None, None
                    return declared + _text(variable.child_by_field_name("dimensions"), source) or None, None
        child = scope
    params = {param_name: param_type for param_name, param_type, _ in method.params}
    if name in params:
        return params[name] or None, None
    return owner.fields.get(name), name if name in owner.fields else None


_PRIMITIVES = {"String": "string", "char": "string", "Character": "string", "UUID": "string",
               "int": "integer", "Integer": "integer", "long": "integer", "Long": "integer",
               "short": "integer", "Short": "integer", "byte": "integer", "Byte": "integer",
               "float": "number", "Float": "number", "double": "number", "Double": "number",
               "BigDecimal": "number", "boolean": "boolean", "Boolean": "boolean"}


def _package_qualified(clazz: JavaClass) -> str:
    return ".".join(filter(None, (clazz.package, clazz.qualified_name)))


@dataclass(frozen=True)
class DefinitionNames:
    """How many classes of one class table share each simple name and each package-qualified name.

    Counted once per table: naming a definition then looks two numbers up instead of walking every class, which made
    naming all definitions cost the square of the class count."""
    simple: Counter
    qualified: Counter

    @classmethod
    def of(cls, classes: dict[tuple[str, str], JavaClass]) -> "DefinitionNames":
        return cls(Counter(item.name for item in classes.values()),
                   Counter(_package_qualified(item) for item in classes.values()))


def _definition_base(clazz: JavaClass, classes: dict[tuple[str, str], JavaClass],
                     names: DefinitionNames | None = None) -> str:
    """names: DefinitionNames.of(classes), when the caller names many classes of the same table."""
    if names is None:
        names = DefinitionNames.of(classes)
    # Keep a unique simple name when it is a valid OpenAPI component name.
    if names.simple[clazz.name] == 1 and re.fullmatch(r"[A-Za-z0-9_]+", clazz.name):
        return clazz.name
    qualified = _package_qualified(clazz)
    value = qualified
    if names.qualified[qualified] > 1:
        value = clazz.module + "." + qualified
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", value):
        # A reversible encoding preserves distinct Java names. The hyphen keeps the key out
        # of the namespace used by simple names and sanitized ASCII qualified names.
        return f"java-{value.encode('utf-8').hex()}"
    return re.sub(r"[^A-Za-z0-9_]+", "_", value).strip("_")


@dataclass
class DtoMember:
    annotations: list[tuple[str, str, int]]
    visible: bool
    readable: bool = True
    writable: bool = True

    def has_json_property(self) -> bool:
        return any(kind == "JsonProperty" for kind, _, _ in self.annotations)

    def is_ignored(self) -> bool:
        return any(kind == "JsonIgnore" and not re.search(r"\(\s*(?:value\s*=\s*)?false\s*\)$", raw)
                   for kind, raw, _ in self.annotations)


@dataclass
class DtoProperty:
    type_name: str
    owner: JavaClass
    members: list[DtoMember]

    @property
    def annotations(self) -> list[tuple[str, str, int]]:
        return [annotation for member in self.members for annotation in member.annotations]


def _dto_accessor(method: JavaMethod) -> tuple[str, str] | None:
    name = method.name
    if not method.params and method.returns not in {"", "void"}:
        if re.match(r"get[A-Z]", name):
            suffix = name[3:]
        elif re.match(r"is[A-Z]", name) and method.returns in {"boolean", "Boolean", "java.lang.Boolean"}:
            suffix = name[2:]
        else:
            return None
        type_name = method.returns
    elif len(method.params) == 1 and re.match(r"set[A-Z]", name):
        suffix = name[3:]
        type_name = method.params[0][1]
    else:
        return None
    return re.sub(r"^[A-Z]+", lambda match: match[0].lower(), suffix), type_name


def _dto_properties(clazz: JavaClass, classes: dict[tuple[str, str], JavaClass]) -> dict[str, DtoProperty]:
    lineage = []
    seen = set()
    current = clazz
    while current is not None:
        identity = (current.module, current.package, current.qualified_name)
        if identity in seen:
            break
        seen.add(identity)
        lineage.append(current)
        current = _resolve_class(classes, current, current.superclass) if current.superclass else None

    properties: dict[str, DtoProperty] = {}
    for owner in reversed(lineage):
        pairs = owner.record_fields or list(owner.fields.items())
        for name, type_name in pairs:
            modifiers = owner.field_modifiers.get(name, set())
            declared_annotations = owner.field_annotations.get(name, [])
            explicit = any(kind == "JsonProperty" for kind, _, _ in declared_annotations)
            if ("static" in modifiers or type_name.endswith("Repository") or
                    (owner is not clazz and "public" not in modifiers and not explicit)):
                continue
            inherited = properties.get(name)
            member = DtoMember(declared_annotations, "public" in modifiers or bool(owner.record_fields) or explicit)
            properties[name] = DtoProperty(type_name, owner, [member, *(inherited.members if inherited else [])])
        for overloads in owner.methods.values():
            for method in overloads:
                accessor = _dto_accessor(method)
                if accessor is None:
                    continue
                modifiers = _java_modifiers(method.node)
                annotated = any(kind in {"JsonProperty", "JsonIgnore"} for kind, _, _ in method.annotations)
                if "static" in modifiers or ("public" not in modifiers and not annotated):
                    continue
                name, type_name = accessor
                getter = not method.params
                writable = not getter or bool(re.match(r"(?:java\.util\.)?(?:List|Set|Collection|Map)\s*<", type_name))
                if name not in properties:
                    field_annotations = owner.field_annotations.get(name, [])
                    properties[name] = DtoProperty(type_name, owner, [DtoMember(field_annotations, False, False, False)])
                properties[name].members.append(DtoMember(method.annotations, True, getter, writable))

    json_properties = {}
    for name, prop in properties.items():
        remaining = [member for member in prop.members if not member.is_ignored()]
        if len(remaining) < len(prop.members):
            # JsonIgnore suppresses a logical property unless another member explicitly keeps it.
            remaining = [member for member in remaining if member.visible]
            if not any(member.has_json_property() for member in remaining):
                continue
            prop.members = remaining
        json_properties[name] = prop
    return json_properties


def _dto_external_name(name: str, annotations: list[tuple[str, str, int]]) -> str:
    for kind, raw, _ in annotations:
        if kind == "JsonProperty" and (renamed := _name_from_annotation(raw, "")):
            return renamed
    return name


def _dto_access(prop: DtoProperty) -> str | None:
    for kind, raw, _ in prop.annotations:
        if kind != "JsonProperty":
            continue
        arguments = re.sub(r'"(?:\\.|[^"\\])*"', '""', raw)
        match = re.search(r"[(,]\s*access\s*=\s*(?:[\w.]+\.)?(READ_ONLY|WRITE_ONLY|READ_WRITE|AUTO)\b",
                          arguments)
        if match and match[1] != "AUTO":
            return {"READ_ONLY": "readOnly", "WRITE_ONLY": "writeOnly", "READ_WRITE": None}[match[1]]
    if not any(member.writable for member in prop.members):
        return "readOnly"
    if not any(member.readable for member in prop.members):
        return "writeOnly"
    return None


_UNQUALIFY = re.compile(r"\b(?:[a-z_][A-Za-z0-9_]*\.)+(?=[A-Z])")
_TYPE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
_BUILTIN_TYPES = {"List", "Set", "Collection", "Optional", "Map", "MultipartFile", "OffsetDateTime",
                  "LocalDateTime", "Instant", "LocalDate", "extends", "super"}


def _qualify_type(type_text: str, classes: dict[tuple[str, str], JavaClass], owner: JavaClass | None,
                  module: str) -> str:
    """Write each class named in a generic argument with its package, as resolved from `owner`."""
    def qualified(match: re.Match) -> str:
        name = match.group(0)
        if name in _PRIMITIVES or name in _BUILTIN_TYPES:
            return name
        clazz = _resolve_class(classes, owner, name, module)
        return ".".join(filter(None, (clazz.package, clazz.qualified_name))) if clazz else name
    return _TYPE_NAME.sub(qualified, type_text)


def _schema(type_name: str, classes: dict[tuple[str, str], JavaClass], module: str,
            definitions: dict[str, dict], active: set[str] | None = None,
            owner: JavaClass | None = None) -> dict:
    raw_type = type_name.strip()
    if raw_type.endswith("[]"):
        return {"type": "array", "items": _schema(raw_type[:-2], classes, module, definitions, active, owner)}
    base_type = raw_type.split("<", 1)[0]
    name = base_type.split(".")[-1]
    generic_arg = raw_type[len(base_type) + 1:-1] if "<" in raw_type and raw_type.endswith(">") else None
    if name in _PRIMITIVES:
        value = {"type": _PRIMITIVES[name]}
        if name == "UUID":
            value["format"] = "uuid"
        return value
    if name == "MultipartFile":
        return {"type": "string", "format": "binary"}
    if name in {"OffsetDateTime", "LocalDateTime", "Instant"}:
        return {"type": "string", "format": "date-time"}
    if name == "LocalDate":
        return {"type": "string", "format": "date"}
    if name in {"List", "Set", "Collection"} and generic_arg:
        return {"type": "array", "items": _schema(generic_arg, classes, module, definitions, active, owner)}
    if name == "Optional" and generic_arg:
        return _schema(generic_arg, classes, module, definitions, active, owner)
    if name == "Map":
        return {"type": "object", "additionalProperties": {"state": "unresolved"}}
    clazz = _resolve_class(classes, owner, base_type, module)
    if clazz is None:
        return {"state": "unresolved"}
    if clazz.kind == "enum_declaration":
        return {"type": "string"}
    base_definition = _definition_base(clazz, classes)
    definition_name = base_definition if generic_arg is None else base_definition + "_" + re.sub(
        r"[^A-Za-z0-9_]+", "_", _UNQUALIFY.sub("", generic_arg)).strip("_")
    if generic_arg and clazz.type_parameters:
        # The argument was written where the wrapper is used: resolve its names there, not from the wrapper's imports.
        generic_arg = _qualify_type(generic_arg, classes, owner, module)
    if active is None:
        active = set()
    if definition_name in active:
        return {"$ref": f"#/$defs/{definition_name}"}
    if definition_name not in definitions:
        definitions[definition_name] = {"type": "object", "properties": {}}
        active.add(definition_name)
        for field_name, prop in _dto_properties(clazz, classes).items():
            annotations = prop.annotations
            output_name = _dto_external_name(field_name, annotations)
            field_type = prop.type_name
            type_owner = prop.owner
            if generic_arg and type_owner is clazz and clazz.type_parameters:
                field_type = re.sub(r"\b" + re.escape(clazz.type_parameters[0]) + r"\b", generic_arg, field_type)
            field_schema = _schema(field_type, classes, type_owner.module, definitions, active, type_owner)
            if field_schema.get("type") == "string" and any(kind == "Email" for kind, _, _ in annotations):
                field_schema["format"] = "email"
            if access := _dto_access(prop):
                field_schema["_dto_access"] = access
            definitions[definition_name]["properties"][output_name] = field_schema
        active.remove(definition_name)
    return {"$ref": f"#/$defs/{definition_name}"}


def _name_from_annotation(raw: str, default: str) -> str:
    for key in ("name", "value"):
        values = _annotation_attribute(raw, key)
        if values:
            return values[0]
    arguments = raw.partition("(")[2].rpartition(")")[0].strip()
    if arguments.startswith('"'):
        values = _literal_strings(arguments.split(",", 1)[0])
        if values:
            return values[0]
    return default


def _framework_argument(model: JavaClass, classes: dict, seen: set[str] | None = None) -> bool:
    seen = seen or set()
    identity = f"{model.file}:{model.line}"
    if identity in seen:
        return False
    seen.add(identity)
    for base in [model.superclass, *model.interfaces]:
        if not base:
            continue
        simple = base.split("<", 1)[0].rsplit(".", 1)[-1]
        qualified = model.imports.get(simple, base)
        if qualified in {"java.security.Principal", "org.springframework.security.core.Authentication"} or (
            qualified.startswith("org.springframework.security.") and simple.endswith("AuthenticationToken")
        ):
            return True
        parent = _resolve_class(classes, model, base)
        if parent and _framework_argument(parent, classes, seen):
            return True
    return False


def _parameters(method: JavaMethod, clazz: JavaClass, classes: dict, definitions: dict):
    params = []
    required = []
    body = {"state": "absent"}
    body_required = None
    multipart: dict[str, dict] = {}
    unannotated = False
    consumes = _media_types(method, clazz, "consumes")
    for name, type_name, annotations in method.params:
        kotlin_optional = any(kind in {"KotlinNullable", "KotlinDefault"} for kind, _, _ in annotations)
        simple_type = type_name.rsplit(".", 1)[-1]
        if simple_type == "Pageable" and (
            type_name == "org.springframework.data.domain.Pageable"
            or clazz.imports.get("Pageable") == "org.springframework.data.domain.Pageable"
        ):
            qualifiers = [_literal_strings(raw) for kind, raw, _ in annotations if kind == "Qualifier"]
            if qualifiers and (len(qualifiers) != 1 or len(qualifiers[0]) != 1):
                unannotated = True
                continue
            prefix = qualifiers[0][0] + "_" if qualifiers else ""
            for key, schema_type in (("page", "integer"), ("size", "integer"), ("sort", "string")):
                params.append({"in": "query", "name": prefix + key, "schema": {"type": schema_type}})
                required.append(False)
            continue
        ann = next(((kind, raw) for kind, raw, _ in annotations if kind in {
            "PathVariable", "RequestParam", "RequestHeader", "CookieValue", "RequestBody", "RequestPart"}), None)
        file_type = simple_type == "MultipartFile" or type_name.endswith("MultipartFile[]")
        if file_type and (ann is None or ann[0] in {"RequestParam", "RequestPart"}):
            multipart[_name_from_annotation(ann[1], name) if ann else name] = _schema(
                type_name, classes, clazz.module, definitions, owner=clazz)
            body_required = bool(body_required) or ann is None or re.search(
                r"\brequired\s*=\s*false\b", ann[1]) is None
            continue
        if ann is None:
            if not annotations and simple_type in _PRIMITIVES:
                params.append({"in": "query", "name": name, "schema": _schema(
                    type_name, classes, clazz.module, definitions, owner=clazz)})
                required.append(False)
                continue
            model = _resolve_class(classes, clazz, type_name)
            model_annotations = {kind for kind, _, _ in annotations}
            if model and not _framework_argument(model, classes) and model.kind in {
                "class_declaration", "record_declaration"
            } and model_annotations <= {
                "ModelAttribute", "Valid", "Validated", "ParameterObject"
            }:
                model_name = next((_name_from_annotation(raw, name) for kind, raw, _ in annotations
                                   if kind == "ModelAttribute"), name)
                params.append({"in": "query", "name": model_name, "schema": _schema(
                    type_name, classes, clazz.module, definitions, owner=clazz)})
                required.append(False)
                continue
            if type_name not in {"HttpServletRequest", "HttpServletResponse", "Principal", "Authentication"}:
                unannotated = True
            continue
        kind, raw = ann
        schema = _schema(type_name, classes, clazz.module, definitions, owner=clazz)
        if kind == "RequestBody":
            body = {"content": [{"media_type": media_type, "schema": schema}
                                for media_type in (consumes or [None])]}
            body_required = not kotlin_optional and re.search(r"\brequired\s*=\s*false\b", raw) is None
        elif kind == "RequestPart":
            multipart[_name_from_annotation(raw, name)] = schema
            body_required = True
        else:
            location = {"PathVariable": "path", "RequestParam": "query", "RequestHeader": "header", "CookieValue": "cookie"}[kind]
            pname = _name_from_annotation(raw, name)
            if location == "header":
                pname = pname.lower()
            params.append({"in": location, "name": pname, "schema": schema})
            required.append(location == "path" or (
                not kotlin_optional and re.search(r"\brequired\s*=\s*false\b", raw) is None
                and "defaultValue" not in raw))
    if multipart:
        body = {"content": [{"media_type": "multipart/form-data",
                             "schema": {"type": "object", "properties": multipart}}]}
    return params, body, unannotated, {"parameters_required": required,
                                       "body_required": body_required}


def _definition_candidates(classes: dict[tuple[str, str], JavaClass],
                           definitions: dict[str, dict]) -> dict[str, list[JavaClass]]:
    """{definition name: the classes it may name}, in class table order: a class whose definition base is the name,
    or the name with generic arguments appended (Base_Arg)."""
    names = DefinitionNames.of(classes)
    bases = [(clazz, _definition_base(clazz, classes, names)) for clazz in classes.values()]
    return {definition_name: [clazz for clazz, base in bases
                              if definition_name == base or definition_name.startswith(base + "_")]
            for definition_name in definitions}


def _openapi_constraints(classes: dict[tuple[str, str], JavaClass], definitions: dict[str, dict],
                         candidates_by_name: dict[str, list[JavaClass]] | None = None) -> dict[str, dict]:
    """candidates_by_name: _definition_candidates(classes, definitions), when the caller already has it."""
    if candidates_by_name is None:
        candidates_by_name = _definition_candidates(classes, definitions)
    result = {}
    for definition_name, definition in definitions.items():
        candidates = candidates_by_name[definition_name]
        if len(candidates) != 1:
            continue
        clazz = candidates[0]
        required = []
        properties = {}
        for field_name, prop in _dto_properties(clazz, classes).items():
            annotations = prop.annotations
            output_name = _dto_external_name(field_name, annotations)
            if output_name not in definition.get("properties", {}):
                continue
            constraint = {}
            for name, raw, _ in annotations:
                if name in {"NotNull", "NotBlank", "NotEmpty", "KotlinRequired"}:
                    required.append(output_name)
                if name == "Email":
                    constraint["format"] = "email"
                if name == "Size":
                    for part in ("min", "max"):
                        match = re.search(r"\b" + part + r"\s*=\s*(\d+)", raw)
                        if match:
                            typ = definition["properties"][output_name].get("type")
                            suffix = "Items" if typ == "array" else "Length"
                            constraint[part + suffix] = int(match.group(1))
                if name in {"Min", "Max"}:
                    numbers = re.findall(r"\d+", raw)
                    if numbers:
                        constraint["minimum" if name == "Min" else "maximum"] = int(numbers[0])
            if constraint:
                properties[output_name] = constraint
        if required or properties:
            result[definition_name] = {"required": sorted(set(required)), "properties": properties}
    return result


_HTTP_STATUS_NAMES = {status.name: str(status.value) for status in HTTPStatus}
_HTTP_STATUS_NAMES.update({"UNPROCESSABLE_ENTITY": "422", "UNPROCESSABLE_CONTENT": "422"})


def _annotation_status(raw: str, clazz: JavaClass) -> str | None:
    if "(" not in raw:
        return "500"
    value = re.search(r"(?:\b(?:value|code)\s*=\s*)?"
                      r"((?:org\.springframework\.http\.)?HttpStatus\.[A-Z_]+|[A-Z][A-Z_]+)", raw)
    if not value:
        return None
    expression = value.group(1)
    name = expression.rsplit(".", 1)[-1]
    if "." not in expression and "org.springframework.http.HttpStatus." + name not in clazz.static_imports.get(name, []):
        return None
    return _HTTP_STATUS_NAMES.get(name)


def _status_values(node: Node | None, clazz: JavaClass) -> list[str | None]:
    if node is None:
        return [None]
    if node.type == "ternary_expression":
        return list(dict.fromkeys(value for branch in ("consequence", "alternative")
                                  for value in _status_values(node.child_by_field_name(branch), clazz)))
    if node.type == "parenthesized_expression" and node.named_children:
        return _status_values(node.named_children[0], clazz)
    raw = _text(node, clazz.source)
    if node.type in {"decimal_integer_literal", "hex_integer_literal"}:
        try:
            number = int(raw.replace("_", "").rstrip("lL"), 0 if raw.startswith("0x") else 10)
            return [str(number)] if 100 <= number <= 599 else [None]
        except ValueError:
            return [None]
    if node.type == "field_access" and raw.startswith(("HttpStatus.", "org.springframework.http.HttpStatus.")):
        return [_HTTP_STATUS_NAMES.get(raw.rsplit(".", 1)[-1])]
    if node.type == "identifier":
        imports = clazz.static_imports.get(raw, [])
        if any(item == "org.springframework.http.HttpStatus." + raw for item in imports):
            return [_HTTP_STATUS_NAMES.get(raw)]
    if node.type == "method_invocation" and _text(node.child_by_field_name("name"), clazz.source) == "valueOf":
        receiver = _text(node.child_by_field_name("object"), clazz.source)
        args = node.child_by_field_name("arguments")
        if receiver.removeprefix("org.springframework.http.") in {"HttpStatusCode", "HttpStatus"} and args and len(args.named_children) == 1:
            return _status_values(args.named_children[0], clazz)
    return [None]


def _declared_response_status(method: JavaMethod, clazz: JavaClass) -> tuple[str | None, bool, bool]:
    for annotations in (method.annotations, clazz.annotations):
        for name, raw, _ in annotations:
            if name != "ResponseStatus":
                continue
            status = _annotation_status(raw, clazz)
            has_reason = bool(re.search(r'\breason\s*=\s*"[^"\\]+"', raw))
            return status, True, has_reason
    return None, False, False


def _exception_type_at_throw(node: Node, owner: JavaClass) -> str | None:
    expression = next(iter(node.named_children), None)
    if expression is None:
        return None
    if expression.type == "object_creation_expression":
        return _text(expression.child_by_field_name("type"), owner.source)
    if expression.type == "identifier":
        name = _text(expression, owner.source)
        body = node
        while body.parent and body.type != "method_declaration":
            body = body.parent
        for declaration in _walk(body):
            if declaration.type != "local_variable_declaration" or declaration.start_byte >= node.start_byte:
                continue
            for variable in _children(declaration, "variable_declarator"):
                if _text(variable.child_by_field_name("name"), owner.source) == name:
                    return _text(declaration.child_by_field_name("type"), owner.source)
    return None


def _catch_types(try_node: Node, owner: JavaClass) -> set[str]:
    return {name for clause in _children(try_node, "catch_clause")
            for parameter in _children(clause, "catch_formal_parameter")
            for catch_type in _children(parameter, "catch_type")
            for name in re.findall(r"[A-Za-z_$][\w.$]*", _text(catch_type, owner.source))}


def _enclosing_catches(node: Node, owner: JavaClass) -> set[str]:
    result = set()
    parent = node.parent
    while parent is not None and parent.type != "method_declaration":
        if parent.type == "try_statement":
            try_body = parent.child_by_field_name("body")
            if try_body and try_body.start_byte <= node.start_byte < try_body.end_byte:
                result.update(_catch_types(parent, owner))
        parent = parent.parent
    return result


def _java_invocation(node: Node | None, source: bytes) -> tuple[str, Node | None, list[Node]]:
    if node is None or node.type != "method_invocation":
        return "", None, []
    args = node.child_by_field_name("arguments")
    return (_text(node.child_by_field_name("name"), source), node.child_by_field_name("object"),
            [arg for arg in args.named_children if not arg.is_extra] if args else [])


def _optional_receiver(node: Node | None, owner: JavaClass, method: JavaMethod, types) -> bool:
    if types.library_type(owner, types.of(owner, method, node)) == "java.util.Optional":
        return True
    name, receiver, _ = _java_invocation(node, owner.source)
    if not name:
        return False
    if name in {"map", "filter", "flatMap", "or"} and _optional_receiver(receiver, owner, method, types):
        return True
    # A service can import Optional even when its caller never names the type.
    written = types.of(owner, method, receiver)
    target = owner if receiver is None else types.resolve(owner, written.removeprefix("static:")) if written else None
    declaring = types.declaring(target, name)
    if declaring is None:
        return False
    from sade_code_worker.scan.spring_boot.call_resolution import overload_candidates
    matches = overload_candidates(node, owner, method, declaring, name, types.classes, types)
    return bool(matches) and all(types.library_type(declaring, item.returns) == "java.util.Optional" for item in matches)


def _thrown_exceptions(method: JavaMethod, owner: JavaClass, types) -> list[tuple[str | None, Node, set[str]]]:
    if owner.language == "kotlin":
        return _kotlin_thrown_exceptions(method, owner)
    body = method.node.child_by_field_name("body")
    result = []
    for node in _walk(body) if body else []:
        if node.type == "throw_statement":
            result.append((_exception_type_at_throw(node, owner), node, _enclosing_catches(node, owner)))
        elif node.type == "method_invocation":
            name, receiver, args = _java_invocation(node, owner.source)
            if name != "orElseThrow" or len(args) != 1 or not _optional_receiver(receiver, owner, method, types):
                continue
            supplier = args[0]
            supplied = supplier.child_by_field_name("body") if supplier.type == "lambda_expression" else None
            type_name = types.of(owner, method, supplied)
            if supplier.type == "method_reference" and _text(supplier, owner.source).endswith("::new"):
                type_name = _text(supplier.named_children[0], owner.source) if supplier.named_children else None
            parent = node.parent
            while parent is not None and parent != body and parent.type not in {"lambda_expression", "class_body"}:
                parent = parent.parent
            if parent == body:
                result.append((type_name, supplied or supplier, _enclosing_catches(node, owner)))
    return result


def _kotlin_exception_type(node: Node, owner: JavaClass, body: Node) -> str | None:
    """The class a Kotlin `throw` raises: `throw NotFound(..)`, or a local `val e = NotFound(..)` / `val e: T`."""
    from sade_code_worker.scan.spring_boot.kotlin_native import child, type_name, walk
    expression = next(iter(node.named_children), None)
    if expression is not None and expression.type == "identifier":
        name = _text(expression, owner.source)
        expression = None
        for declaration in walk(body):
            if declaration.type != "property_declaration" or declaration.start_byte >= node.start_byte:
                continue
            variable = child(declaration, "variable_declaration")
            if _text(child(variable, "identifier"), owner.source) != name:
                continue
            declared = child(variable, "user_type", "nullable_type")
            if declared is not None:
                return type_name(declared, owner.source)[0]
            expression = next((part for part in declaration.named_children
                               if part.type not in {"modifiers", "variable_declaration"}), None)
    if expression is None or expression.type != "call_expression" or not expression.named_children:
        return None
    written = _text(expression.named_children[0], owner.source)     # NotFound(..), errors.NotFound(..)
    return written if re.fullmatch(r"(?:\w+\.)*[A-Z]\w*", written) else None


def _kotlin_enclosing_catches(node: Node, owner: JavaClass, stop: Node | None = None) -> set[str]:
    """The types the Kotlin try blocks around node catch, up to stop (the function or lambda)."""
    from sade_code_worker.scan.spring_boot.kotlin_native import child, type_name
    result = set()
    parent = node.parent
    while parent is not None and parent != stop and parent.type != "function_declaration":
        if parent.type == "try_expression":
            block = child(parent, "block")
            if block is not None and block.start_byte <= node.start_byte < block.end_byte:
                result.update(type_name(child(clause, "user_type", "nullable_type"), owner.source)[0]
                              for clause in _children(parent, "catch_block"))
        parent = parent.parent
    return {item for item in result if item}


def _kotlin_thrown_exceptions(method: JavaMethod, owner: JavaClass) -> list[tuple[str | None, Node, set[str]]]:
    from sade_code_worker.scan.spring_boot.kotlin_native import child, walk
    body = method.node if method.node.type == "lambda_literal" else child(method.node, "function_body")
    return [(_kotlin_exception_type(node, owner, body), node, _kotlin_enclosing_catches(node, owner, method.node))
            for node in (walk(body) if body is not None else ()) if node.type == "throw_expression"]


def _kotlin_status_values(node: Node | None, clazz: JavaClass) -> list[str | None]:
    """The HTTP status a Kotlin expression names: 404, HttpStatus.NOT_FOUND, NOT_FOUND imported from HttpStatus,
    HttpStatus.valueOf(404), HttpStatusCode.valueOf(404)."""
    from sade_code_worker.scan.spring_boot.kotlin_native import calls
    if node is None:
        return [None]
    if node.type == "parenthesized_expression" and node.named_children:
        return _kotlin_status_values(node.named_children[0], clazz)
    raw = _text(node, clazz.source)
    if node.type == "number_literal" and raw.replace("_", "").isdecimal():
        number = int(raw.replace("_", ""))
        return [str(number)] if 100 <= number <= 599 else [None]
    if node.type == "navigation_expression" and raw.startswith(("HttpStatus.", "org.springframework.http.HttpStatus.")):
        return [_HTTP_STATUS_NAMES.get(raw.rsplit(".", 1)[-1])]
    if node.type == "identifier" and clazz.imports.get(raw) == "org.springframework.http.HttpStatus." + raw:
        return [_HTTP_STATUS_NAMES.get(raw)]
    call = next(calls(node, clazz.source), None) if node.type == "call_expression" else None
    if call is not None and call.node == node and call.name == "valueOf" and len(call.arguments) == 1 and \
            _text(call.receiver, clazz.source) in {"HttpStatusCode", "HttpStatus"}:
        return _kotlin_status_values(call.arguments[0], clazz)
    return [None]


def _kotlin_response(method: JavaMethod, clazz: JavaClass, classes: dict, definitions: dict) -> list[dict]:
    from sade_code_worker.scan.spring_boot.kotlin_native import calls, child, expression_body, receiver_type, return_expressions

    source_body = method.node if method.node.type == "lambda_literal" else child(method.node, "function_body")
    expressions = list(return_expressions(source_body)) if source_body else []
    inferred = (method.returns == "void" and expression_body(source_body) is not None
                and not any(token.type == ":" for token in method.node.children))
    response_entity = method.returns.startswith("ResponseEntity<") or method.returns == "ResponseEntity"
    declared_type = method.returns
    if response_entity:
        declared_type = method.returns[len("ResponseEntity<"):-1] if method.returns.startswith("ResponseEntity<") else None
    produces = _media_types(method, clazz, "produces") or [None]

    def value_type(node: Node) -> str | None:
        if node.type == "number_literal":
            value = _text(node, clazz.source).lower()
            if value.endswith("l"):
                return "Long"
            if value.endswith("f"):
                return "Float"
            return "Double" if "." in value or ("e" in value and not value.startswith(("0x", "0b"))) else "Integer"
        if _text(node, clazz.source) in {"true", "false"}:
            return "Boolean"
        literal = {"string_literal": "String", "multiline_string_literal": "String", "character_literal": "Character"}
        return literal.get(node.type) or receiver_type(clazz, method, node, classes)

    def body(type_name: str | None) -> dict:
        if type_name == "void":
            return {"state": "absent"}
        if not type_name:
            return {"state": "unresolved"}
        return {"content": [{"media_type": media_type, "schema": _schema(
            type_name, classes, clazz.module, definitions, owner=clazz)} for media_type in produces]}

    results = []
    if response_entity or inferred:
        factories = {"ok": "200", "created": "201", "accepted": "202", "noContent": "204",
                     "badRequest": "400", "unauthorized": "401", "forbidden": "403",
                     "notFound": "404", "unprocessableEntity": "422", "internalServerError": "500"}
        for expression in expressions:
            terminal = next(calls(expression, clazz.source), None)
            if not terminal or terminal.node != expression:
                continue
            factory = terminal
            while factory.receiver is not None and factory.receiver.type == "call_expression":
                receiver = next(calls(factory.receiver, clazz.source), None)
                if receiver is None or receiver.node != factory.receiver:
                    break
                factory = receiver
            receiver_name = _text(factory.receiver, clazz.source)
            if clazz.imports.get(receiver_name, receiver_name).rsplit(".", 1)[-1] != "ResponseEntity":
                continue
            if factory.name == "status" and len(factory.arguments) == 1:
                value = _text(factory.arguments[0], clazz.source).rsplit(".", 1)[-1]
                status = value if value.isdecimal() and 100 <= int(value) <= 599 else _HTTP_STATUS_NAMES.get(value)
            elif factory.name in factories:
                status = factories[factory.name]
            else:
                continue
            response_type = declared_type if response_entity else None
            if terminal.name == "build":
                response_type = "void"
            elif terminal.name in {"body", "ok"} and terminal.arguments and response_type in {None, "Object", "*", "ResponseEntity"}:
                response_type = value_type(terminal.arguments[0])
            results.append({"status_code": status, "headers": [], "body": body(response_type)})
        if results:
            if len(results) < len(expressions):
                results.append({"status_code": None, "headers": None, "body": {"state": "unresolved"}})
            return [item for index, item in enumerate(results) if item not in results[:index]]

    if inferred:
        known_types = {value_type(expression) for expression in expressions}
        declared_type = next(iter(known_types)) if len(known_types) == 1 else None
    declared_status, declared, has_reason = _declared_response_status(method, clazz)
    return [{"status_code": None if response_entity else declared_status if declared else "200",
             "headers": None if response_entity else [],
             "body": {"state": "unresolved"} if has_reason else body(declared_type)}]


_ENTITY_STATUSES = {
    "ok": "200", "created": "201", "accepted": "202", "noContent": "204",
    "badRequest": "400", "unauthorized": "401", "forbidden": "403", "notFound": "404",
    "unprocessableEntity": "422", "unprocessableContent": "422", "internalServerError": "500",
}
_BUILDER_HEADERS = {
    "allow": "allow", "cacheControl": "cache-control", "contentLength": "content-length",
    "eTag": "etag", "lastModified": "last-modified", "location": "location", "varyBy": "vary",
}


def _spring_http_type(written: str | None, name: str, clazz: JavaClass) -> bool:
    qualified = "org.springframework.http." + name
    return written == qualified or (written == name and (
        clazz.imports.get(name) == qualified or "org.springframework.http" in clazz.wildcard_imports))


def _method_returns(body: Node) -> list[Node]:
    nodes = [body]
    returns = []
    while nodes:
        node = nodes.pop()
        if node.type == "return_statement":
            returns.append(node)
        elif node.type not in {"lambda_expression", "class_body", "method_declaration"}:
            nodes.extend(reversed(node.named_children))
    return returns


def _response_local(expression: Node, body: Node, clazz: JavaClass) -> Node:
    if expression.type != "identifier":
        return expression
    name = _text(expression, clazz.source)
    declarations = [node for node in _walk(body) if node.type == "variable_declarator"
                    and node.start_byte < expression.start_byte
                    and _text(node.child_by_field_name("name"), clazz.source) == name]
    reassigned = any(node.type == "assignment_expression" and node.start_byte < expression.start_byte
                     and _text(node.child_by_field_name("left"), clazz.source) == name for node in _walk(body))
    if len(declarations) == 1 and not reassigned:
        return declarations[0].child_by_field_name("value") or expression
    return expression


def _problem_status(expression: Node, body: Node, clazz: JavaClass) -> list[str | None]:
    origin = _response_local(expression, body, clazz)
    name, receiver, args = _java_invocation(origin, clazz.source)
    if name not in {"forStatus", "forStatusAndDetail"} or not args or not _spring_http_type(
            _text(receiver, clazz.source), "ProblemDetail", clazz):
        return [None]
    statuses = _status_values(args[0], clazz)
    if expression.type != "identifier":
        return statuses
    variable = _text(expression, clazz.source)
    local = origin
    while local.parent is not None and local.type != "local_variable_declaration":
        local = local.parent
    for node in _walk(body):
        if not origin.end_byte < node.start_byte < expression.start_byte:
            continue
        operation, target, arguments = _java_invocation(node, clazz.source)
        if _text(target, clazz.source) != variable:
            continue
        if operation == "setStatus" and len(arguments) == 1:
            # Only a sequential write in the same block supersedes the factory status.
            if node.parent is None or node.parent.type != "expression_statement" or node.parent.parent != local.parent:
                return [None]
            statuses = _status_values(arguments[0], clazz)
    return statuses


def _entity_return(expression: Node, method: JavaMethod, clazz: JavaClass, types
                   ) -> tuple[list[str | None], Node | None, bool, list[dict] | None, str | None] | None:
    terminal, receiver, args = _java_invocation(expression, clazz.source)
    if terminal == "orElseThrow":
        name, optional, mapper = _java_invocation(receiver, clazz.source)
        if name == "map" and len(mapper) == 1 and mapper[0].type == "method_reference":
            reference = re.sub(r"\s+", "", _text(mapper[0], clazz.source))
            if reference in {"ResponseEntity::ok", "org.springframework.http.ResponseEntity::ok"} and (
                    _optional_receiver(optional, clazz, method, types)):
                return ["200"], None, False, [], None
    chain = []
    origin = expression
    while origin is not None and origin.type == "method_invocation":
        invocation = _java_invocation(origin, clazz.source)
        chain.append(invocation)
        origin = invocation[1]
    if not chain or _text(origin, clazz.source) not in {"ResponseEntity", "org.springframework.http.ResponseEntity"}:
        return None
    factory, _, factory_args = chain[-1]
    if factory == "of" and terminal == "of" and len(factory_args) == 1 and (
            _optional_receiver(factory_args[0], clazz, method, types)):
        return ["200", "404"], None, False, [], None
    codes = _status_values(factory_args[0], clazz) if factory == "status" and len(factory_args) == 1 else [
        _ENTITY_STATUSES.get(factory)]
    if factory != "status" and factory not in _ENTITY_STATUSES:
        return None
    if terminal not in {"ok", "body", "build"} or terminal == "ok" and len(args) != 1:
        return None
    argument = args[0] if terminal in {"ok", "body"} and len(args) == 1 else None
    no_body = terminal == "build" or (argument is not None and argument.type == "null_literal")
    unknown_headers = False
    names = ["location"] if factory == "created" and len(factory_args) == 1 else []
    content_type = None
    for name, _, values in reversed(chain[:-1]):
        if name == "contentType":
            content_type = _media_type_expression(values[0], clazz) if len(values) == 1 else None
            unknown_headers |= content_type is None
            names.append("content-type")
        elif name == "header" and len(values) >= 2:
            header = _literal_strings(_text(values[0], clazz.source)) if values[0].type == "string_literal" else []
            if header:
                names.append(header[0].lower())
            else:
                unknown_headers = True
        elif name in _BUILDER_HEADERS and values:
            names.append(_BUILDER_HEADERS[name])
        elif name not in {"body", "build"}:
            unknown_headers = True
    headers = None if unknown_headers else [
        {"name": name, "schema": {"type": "string"}} for name in dict.fromkeys(names)]
    return codes, argument, no_body, headers, content_type


def _response(method: JavaMethod, clazz: JavaClass, classes: dict, definitions: dict, types, *,
              problem_json: bool = False) -> list[dict] | None:
    if clazz.language == "kotlin":
        return _kotlin_response(method, clazz, classes, definitions)
    written = method.returns
    if not written:
        return None
    base = written.split("<", 1)[0]
    entity = base in {"ResponseEntity", "org.springframework.http.ResponseEntity"}
    type_name = written[len(base) + 1:-1] if entity and "<" in written else None if entity else written
    produces = _media_types(method, clazz, "produces")

    def body_for(response_type: str | None, media_type: str | None = None) -> dict:
        if response_type in {"void", "Void", "java.lang.Void"}:
            return {"state": "absent"}
        if not response_type or response_type == "?":
            return {"state": "unresolved"}
        if _spring_http_type(response_type, "ProblemDetail", clazz):
            schema = {"type": "object", "properties": {
                "type": {"type": "string", "format": "uri-reference"}, "title": {"type": "string"},
                "status": {"type": "integer"}, "detail": {"type": "string"},
                "instance": {"type": "string", "format": "uri-reference"},
            }}
            default_media = "application/problem+json" if problem_json else None
        else:
            schema = _schema(response_type, classes, clazz.module, definitions, owner=clazz)
            default_media = None
        return {"content": [{"media_type": media, "schema": schema}
                            for media in ([media_type] if media_type else produces or [default_media])]}

    source = method.node.child_by_field_name("body")
    returns = _method_returns(source) if source is not None else []
    if entity and source is not None:
        variants = []
        recognized = False
        for statement in returns:
            returned = next((item for item in statement.named_children if not item.is_extra), None)
            if returned is None:
                continue
            expression = _response_local(returned, source, clazz)
            decoded = _entity_return(expression, method, clazz, types)
            if decoded is None:
                variants.append({"status_code": None, "headers": None, "body": {"state": "unresolved"}})
                continue
            codes, argument, absent, headers, content_type = decoded
            recognized = True
            response_type = type_name
            if argument is not None and (not response_type or response_type in {"?", "Object", "java.lang.Object"}
                                         or response_type.startswith("? ")):
                value = _response_local(argument, source, clazz)
                response_type = types.of(clazz, method, argument)
                if response_type in {None, "var", "Object", "java.lang.Object"}:
                    response_type = types.of(clazz, method, value)
            for code in codes:
                empty = absent or (code == "404" and _java_invocation(expression, clazz.source)[0] == "of")
                variants.append({"status_code": code, "headers": headers,
                                 "body": {"state": "absent"} if empty else body_for(response_type, content_type)})
        if recognized:
            return [variant for index, variant in enumerate(variants) if variant not in variants[:index]]
    if _spring_http_type(type_name, "ProblemDetail", clazz):
        statuses = [code for statement in returns for expression in statement.named_children
                    if not expression.is_extra for code in _problem_status(expression, source, clazz)]
        return [{"status_code": code, "headers": [], "body": body_for(type_name)}
                for code in dict.fromkeys(statuses or [None])]
    declared_status, declared, has_reason = _declared_response_status(method, clazz)
    if type_name != "void" and source is not None and not returns:
        throws = [node for node in _walk(source) if node.type == "throw_statement"]
        if throws and all((_exception_type_at_throw(node, clazz) or "").rsplit(".", 1)[-1] == "ResponseStatusException"
                          for node in throws):
            return []
    status = None if entity else declared_status if declared else "200"
    return [{"status_code": status, "headers": None if entity else [],
             "body": {"state": "unresolved"} if has_reason else body_for(type_name)}]


def _access(clazz: JavaClass, method: JavaMethod,
            composed: dict[str, tuple[list[tuple[str, str, int]], str]] | None = None,
            *, scope_prefix: str | None = None) -> list[dict]:
    result = []
    for scope, annotations in (("class", clazz.annotations), ("method", method.annotations)):
        for name, raw, line in annotations:
            provenance = ({"scope": f"{scope_prefix}_{scope}",
                           "declared_at": {"file": clazz.file, "line": line}}
                          if scope_prefix else {})
            if name in {"PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed", "PermitAll", "DenyAll"}:
                result.append({"name": name, "arguments": _literal_strings(raw),
                               "source": {"file": clazz.file, "line": line}, **provenance})
            if composed and name in composed:
                meta, source_file = composed[name]
                for meta_name, meta_raw, meta_line in meta:
                    if meta_name in {"PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed", "PermitAll", "DenyAll"}:
                        result.append({"name": meta_name, "arguments": _literal_strings(meta_raw),
                                       "source": {"file": source_file, "line": meta_line}, **provenance})
    return result
