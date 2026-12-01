"""PHP sources parsed with tree-sitter-php: files, namespaces, `use` imports, classes, and static string values.

Nothing is executed. A value is static when it is a literal, a concatenation of static values, `X::class`, `__DIR__`
or a path helper the caller knows (base_path); anything else is None, and callers report it as unknown.
"""

import posixpath
import re
from dataclasses import dataclass, field

import tree_sitter_php
from tree_sitter import Language, Node, Parser

PARSER = Parser(Language(tree_sitter_php.language_php()))
CALLS = {"member_call_expression", "nullsafe_member_call_expression", "scoped_call_expression"}
FUNCTIONS = {"anonymous_function", "arrow_function"}


@dataclass
class PhpFile:
    path: str
    source: bytes
    root: Node
    namespace: str = ""
    uses: dict[str, str] = field(default_factory=dict)       # alias -> fully qualified name

    def text(self, node: Node | None) -> str:
        return node.text.decode("utf-8", "replace") if node is not None else ""

    def line(self, node: Node) -> int:
        return node.start_point[0] + 1

    def site(self, node: Node) -> dict:
        return {"file": self.path, "line": self.line(node)}

    def resolve(self, name: str) -> str:
        """A class name as written here -> fully qualified (no leading backslash)."""
        if name.startswith("\\"):
            return name[1:]
        first, _, rest = name.partition("\\")
        if first in self.uses:
            return self.uses[first] + ("\\" + rest if rest else "")
        return f"{self.namespace}\\{name}" if self.namespace else name


@dataclass
class PhpClass:
    fqcn: str
    file: PhpFile
    node: Node
    extends: str | None
    methods: dict[str, Node]
    properties: dict[str, str]          # property name -> declared class type (fully qualified)
    interfaces: list[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.fqcn.rsplit("\\", 1)[-1]


def _use_clauses(file: PhpFile, node: Node, prefix: str = "") -> None:
    for child in node.named_children:
        if child.type == "namespace_use_clause":
            names = [c for c in child.named_children if c.type in {"qualified_name", "name"}]
            alias = child.child_by_field_name("alias")
            if not names:
                continue
            full = (prefix + "\\" if prefix else "") + file.text(names[0]).lstrip("\\")
            key = file.text(alias) if alias is not None and alias != names[0] else full.rsplit("\\", 1)[-1]
            file.uses[key] = full
        elif child.type == "namespace_use_group":
            _use_clauses(file, child, prefix)
        elif child.type == "namespace_name" and node.type == "namespace_use_declaration":
            prefix = file.text(child).lstrip("\\")


def parse(path: str, text: str) -> tuple[PhpFile, list[tuple[str, Node]]]:
    """The file and its class-like declarations as (namespace, node)."""
    source = text.encode("utf-8")
    file = PhpFile(path, source, PARSER.parse(source).root_node)
    classes: list[tuple[str, Node]] = []

    def walk(node: Node, namespace: str) -> str:
        for child in node.named_children:
            if child.type == "namespace_definition":
                name = file.text(child.child_by_field_name("name"))
                body = child.child_by_field_name("body")
                if body is not None:
                    file.namespace = name
                    walk(body, name)
                else:
                    namespace = file.namespace = name
            elif child.type == "namespace_use_declaration":
                _use_clauses(file, child)
            elif child.type in {"class_declaration", "interface_declaration", "trait_declaration", "enum_declaration"}:
                classes.append((namespace, child))
        return namespace

    walk(file.root, "")
    return file, classes


class Index:
    """Every class the scan read, by fully qualified name."""

    def __init__(self, files: dict[str, str]):
        self.files: dict[str, PhpFile] = {}
        self.classes: dict[str, PhpClass] = {}
        self.parse_errors: list[str] = []
        for path, text in sorted(files.items()):
            if not path.endswith(".php"):
                continue
            file, declarations = parse(path, text)
            self.files[path] = file
            if file.root.has_error:
                self.parse_errors.append(path)
            for namespace, node in declarations:
                name = file.text(node.child_by_field_name("name"))
                fqcn = f"{namespace}\\{name}" if namespace else name
                base = next((c for c in node.named_children if c.type == "base_clause"), None)
                parent = base.named_children[0] if base is not None and base.named_children else None
                implements = next((c for c in node.named_children if c.type == "class_interface_clause"), None)
                cls = PhpClass(fqcn, file, node, file.resolve(file.text(parent)) if parent is not None else None,
                               {}, {}, [file.resolve(file.text(name)) for name in implements.named_children]
                               if implements is not None else [])
                body = node.child_by_field_name("body")
                for member in body.named_children if body is not None else []:
                    if member.type == "method_declaration":
                        method = file.text(member.child_by_field_name("name"))
                        cls.methods[method] = member
                        if method == "__construct":       # promoted constructor properties
                            for param in parameters(member):
                                if param.type == "property_promotion_parameter":
                                    _typed(file, cls, param, param.child_by_field_name("name"))
                    elif member.type == "property_declaration":
                        for element in member.named_children:
                            if element.type == "property_element":
                                _typed(file, cls, member, element.named_children[0] if element.named_children else None)
                self.classes.setdefault(fqcn, cls)
        self.by_short: dict[str, list[PhpClass]] = {}
        for cls in self.classes.values():
            self.by_short.setdefault(cls.name, []).append(cls)

    def find(self, fqcn: str | None) -> PhpClass | None:
        """The class by its name; a name the file could not qualify matches a class with that short name only when
        exactly one class has it."""
        if not fqcn:
            return None
        if fqcn in self.classes:
            return self.classes[fqcn]
        same = self.by_short.get(fqcn.rsplit("\\", 1)[-1], [])
        return same[0] if "\\" not in fqcn and len(same) == 1 else None

    def lineage(self, fqcn: str | None) -> list[str]:
        """The class and its parents, as far as declared (the first parent the scan did not read ends it)."""
        names, seen = [], set()
        while fqcn and fqcn not in seen:
            seen.add(fqcn)
            names.append(fqcn)
            cls = self.classes.get(fqcn)
            fqcn = cls.extends if cls is not None else None
        return names

    def implementations(self, fqcn: str) -> list[PhpClass]:
        """Classes the scan read that implement an interface (directly or through a parent class)."""
        return [cls for cls in self.classes.values() if cls.node.type == "class_declaration"
                and any(fqcn in self.classes[name].interfaces for name in self.lineage(cls.fqcn) if name in self.classes)]

    def method(self, fqcn: str | None, name: str) -> tuple[PhpClass, Node] | None:
        for candidate in self.lineage(fqcn):
            cls = self.classes.get(candidate)
            if cls is not None and name in cls.methods:
                return cls, cls.methods[name]
        return None


def _typed(file: PhpFile, cls: PhpClass, declaration: Node, variable: Node | None) -> None:
    kind = declaration.child_by_field_name("type")
    if variable is None or kind is None or kind.type != "named_type":
        return
    cls.properties[file.text(variable).lstrip("$")] = file.resolve(file.text(kind))


def parameters(function: Node) -> list[Node]:
    params = function.child_by_field_name("parameters")
    return [p for p in params.named_children if p.type.endswith("parameter")] if params is not None else []


def param_name(file: PhpFile, param: Node) -> str:
    return file.text(param.child_by_field_name("name")).lstrip("$")


def param_type(file: PhpFile, param: Node) -> tuple[str | None, bool]:
    """(type, nullable): a scalar keyword as written (int, string …), a class fully qualified; None for unions."""
    kind = param.child_by_field_name("type")
    nullable = False
    if kind is not None and kind.type == "optional_type":
        nullable, kind = True, kind.named_children[0] if kind.named_children else None
    if kind is None:
        return None, nullable
    if kind.type == "primitive_type":
        return file.text(kind).lower(), nullable
    if kind.type == "named_type":
        return file.resolve(file.text(kind)), nullable
    return None, nullable


def arguments(file: PhpFile, call: Node) -> list[tuple[str | None, Node]]:
    """(named argument name or None, value) of a call."""
    args = call.child_by_field_name("arguments") or next(
        (child for child in call.named_children if child.type == "arguments"), None)   # `new X(…)` has no field
    result = []
    for arg in args.named_children if args is not None else []:
        if arg.type != "argument" or not arg.named_children:
            continue
        name = arg.child_by_field_name("name")
        result.append((file.text(name) if name is not None else None, arg.named_children[-1]))
    return result


def named_argument(file: PhpFile, call: Node, name: str) -> Node | None:
    return next((value for key, value in arguments(file, call) if key == name), None)


def argument(file: PhpFile, call: Node, position: int, name: str | None = None) -> Node | None:
    args = arguments(file, call)
    if name is not None:
        for key, value in args:
            if key == name:
                return value
    positional = [value for key, value in args if key is None]
    return positional[position] if position < len(positional) else None


def array_items(node: Node | None) -> list[tuple[Node | None, Node]] | None:
    """(key or None, value) of an array literal; None when the node is not one (or spreads another array)."""
    if node is None or node.type != "array_creation_expression":
        return None
    items = []
    for element in node.named_children:
        if element.type != "array_element_initializer":
            continue
        children = element.named_children
        if not children or children[0].type == "variadic_unpacking":
            return None
        items.append((children[0], children[1]) if len(children) == 2 else (None, children[0]))
    return items


def chain(node: Node) -> tuple[str, Node, list[tuple[str, Node]]]:
    """A fluent call chain from its root: ("static", class name node, calls) for X::a()->b(), ("object", receiver,
    calls) for $x->a()->b(); calls are (method name, call node) in call order."""
    calls = []
    while node.type in {"member_call_expression", "nullsafe_member_call_expression"}:
        calls.append((node.child_by_field_name("name"), node))
        node = node.child_by_field_name("object")
    kind = "object"
    if node.type == "scoped_call_expression":
        calls.append((node.child_by_field_name("name"), node))
        node, kind = node.child_by_field_name("scope"), "static"
    names = [(n.text.decode("utf-8", "replace") if n is not None else "", call) for n, call in reversed(calls)]
    return kind, node, names


def is_outermost(node: Node) -> bool:
    parent = node.parent
    return not (parent is not None and parent.type in CALLS and parent.child_by_field_name("object") == node)


def string_value(file: PhpFile, node: Node | None, helpers: dict[str, str] | None = None) -> str | None:
    """The static string a node evaluates to, else None. helpers: path helper function -> base directory."""
    if node is None:
        return None
    kind = node.type
    if kind == "string":
        raw = file.text(node)
        body = raw[1:-1] if len(raw) >= 2 else ""
        return body.replace("\\'", "'").replace("\\\\", "\\") if raw.startswith("'") else body
    if kind == "encapsed_string":
        if any(child.type not in {"string_content", "escape_sequence"} for child in node.named_children):
            return None
        body = file.text(node)[1:-1]
        return re.sub(r"\\([\\\"$nrt])", lambda m: {"n": "\n", "r": "\r", "t": "\t"}.get(m.group(1), m.group(1)),
                      body)
    if kind == "parenthesized_expression" and node.named_children:
        return string_value(file, node.named_children[0], helpers)
    if kind == "binary_expression" and file.text(node.child_by_field_name("operator")) == ".":
        left = string_value(file, node.child_by_field_name("left"), helpers)
        right = string_value(file, node.child_by_field_name("right"), helpers)
        return left + right if left is not None and right is not None else None
    if kind == "class_constant_access_expression" and len(node.named_children) == 2 \
            and file.text(node.named_children[1]) == "class" and node.named_children[0].type in {"name", "qualified_name"}:
        return file.resolve(file.text(node.named_children[0]))
    if kind == "name" and file.text(node) == "__DIR__":
        return "/" + (posixpath.dirname(file.path) or ".")
    if kind == "function_call_expression":
        function = file.text(node.child_by_field_name("function")).lstrip("\\")
        args = [value for _, value in arguments(file, node)]
        if function == "dirname" and len(args) == 1:
            inner = string_value(file, args[0], helpers)
            return posixpath.dirname(inner) if inner else None
        if helpers and function in helpers and len(args) <= 1:
            inner = string_value(file, args[0], helpers) if args else ""
            return None if inner is None else "/" + posixpath.join(helpers[function], inner.lstrip("/"))
    return None


def repo_path(value: str | None) -> str | None:
    """A static path from string_value ("/" + repository path, with ../ parts) as a repository path."""
    if not value or not value.startswith("/"):
        return None
    normal = posixpath.normpath(value.lstrip("/").replace("/./", "/"))
    return None if normal.startswith("..") else normal.removeprefix("./")


def walk(node: Node):
    """Every node below `node`, depth first, in source order."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))
