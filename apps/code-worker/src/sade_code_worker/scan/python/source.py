"""Python sources parsed with tree-sitter-python: modules, imports, names and the static value of an expression.

Nothing is executed. A value is a fragment list (ir/facts.py): a literal, an environment variable read through os.getenv /
os.environ or a pydantic BaseSettings field, a function parameter (a request-time value), else Unknown with the reason.
A file the parser cannot read in part keeps the rest (tree-sitter marks only the broken part as ERROR).
"""

import posixpath
import re
from dataclasses import dataclass, field

import tree_sitter_python
from tree_sitter import Language, Node, Parser

from sade_code_worker.scan.ir.facts import EnvRef, Literal, Param, Unknown
from sade_code_worker.scan.ir.sanitize import safe_text

PARSER = Parser(Language(tree_sitter_python.language()))
MAX_DEPTH = 8


@dataclass(eq=False)
class Module:
    path: str
    name: str
    source: bytes
    root: Node
    imports: dict[str, tuple[str, str | None]] = field(default_factory=dict)   # alias -> (module, name or None)
    assigns: dict[str, Node] = field(default_factory=dict)        # module-level name -> value expression
    functions: dict[str, Node] = field(default_factory=dict)      # module-level def name -> function_definition
    classes: dict[str, Node] = field(default_factory=dict)        # module-level class name -> class_definition

    def text(self, node: Node | None) -> str:
        return node.text.decode("utf-8", "replace") if node is not None else ""

    def line(self, node: Node) -> int:
        return node.start_point[0] + 1

    def site(self, node: Node) -> dict:
        return {"file": self.path, "line": self.line(node)}


def walk(node: Node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def module_names(path: str, directory: str) -> list[str]:
    """Dotted names a file is imported by: from the project folder, and from its src/ folder (src layout)."""
    relative = path if directory == "." else path[len(directory) + 1:]
    names = []
    for base in ("", "src/"):
        if base and not relative.startswith(base):
            continue
        parts = relative[len(base):].removesuffix(".py").split("/")
        if parts[-1] == "__init__":
            parts = parts[:-1]
        if parts and all(part.isidentifier() for part in parts):
            names.append(".".join(parts))
    return names


def parse(path: str, text: str, name: str) -> Module:
    source = text.encode("utf-8")
    module = Module(path, name, source, PARSER.parse(source).root_node)
    package = name if path.endswith("__init__.py") else name.rpartition(".")[0]
    for node in module.root.named_children:
        if node.type == "import_statement":
            for item in node.children_by_field_name("name"):
                if item.type == "aliased_import":
                    module.imports[module.text(item.child_by_field_name("alias"))] = (
                        module.text(item.child_by_field_name("name")), None)
                else:
                    dotted = module.text(item)
                    module.imports[dotted.split(".", 1)[0]] = (dotted.split(".", 1)[0], None)
        elif node.type == "import_from_statement":
            origin = node.child_by_field_name("module_name")
            target = _absolute(module, origin, package)
            for item in node.children_by_field_name("name"):
                if item.type == "aliased_import":
                    module.imports[module.text(item.child_by_field_name("alias"))] = (
                        target, module.text(item.child_by_field_name("name")))
                else:
                    module.imports[module.text(item).rsplit(".", 1)[-1]] = (target, module.text(item))
        elif node.type == "expression_statement" and node.named_children and \
                node.named_children[0].type == "assignment":
            assignment = node.named_children[0]
            left, right = assignment.child_by_field_name("left"), assignment.child_by_field_name("right")
            if left is not None and left.type == "identifier" and right is not None:
                module.assigns.setdefault(module.text(left), right)
        else:
            definition = node.child_by_field_name("definition") if node.type == "decorated_definition" else node
            if definition is not None and definition.type in ("function_definition", "class_definition"):
                table = module.functions if definition.type == "function_definition" else module.classes
                table.setdefault(module.text(definition.child_by_field_name("name")), definition)
    return module


def _absolute(module: Module, origin: Node | None, package: str) -> str:
    if origin is None:
        return ""
    if origin.type != "relative_import":
        return module.text(origin)
    prefix = next((child for child in origin.children if child.type == "import_prefix"), None)
    dots = len(module.text(prefix)) if prefix is not None else 0
    base = package.split(".") if package else []
    base = base[:len(base) - (dots - 1)] if dots > 1 else base
    rest = next((child for child in origin.children if child.type == "dotted_name"), None)
    return ".".join(base + ([module.text(rest)] if rest is not None else []))


def string_value(module: Module, node: Node | None) -> str | None:
    """A plain string literal (no interpolation), or adjacent literals joined."""
    if node is None:
        return None
    if node.type == "concatenated_string":
        parts = [string_value(module, child) for child in node.named_children]
        return None if any(part is None for part in parts) else "".join(parts)
    if node.type != "string" or any(child.type == "interpolation" for child in node.children):
        return None
    return "".join(module.text(child) for child in node.children if child.type == "string_content")


def call_name(module: Module, node: Node) -> str:
    """`a.b.c(...)` -> "a.b.c" (the callee as written)."""
    function = node.child_by_field_name("function") if node.type == "call" else None
    return module.text(function) if function is not None else ""


def arguments(node: Node) -> tuple[list[Node], dict[str, Node]]:
    """Positional and keyword arguments of a call."""
    found = node.child_by_field_name("arguments") if node.type == "call" else None
    positional, keywords = [], {}
    for child in found.named_children if found is not None else []:
        if child.type == "keyword_argument":
            name, value = child.child_by_field_name("name"), child.child_by_field_name("value")
            if name is not None and value is not None:
                keywords[name.text.decode()] = value
        elif child.type not in ("comment", "list_splat", "dictionary_splat"):
            positional.append(child)
    return positional, keywords


def parameters(module: Module, function: Node) -> list[tuple[str, Node | None, Node | None]]:
    """(name, annotation, default) of a function's parameters, self and *args excluded."""
    found = []
    for item in (function.child_by_field_name("parameters") or function).named_children:
        if item.type == "identifier":
            found.append((module.text(item), None, None))
        elif item.type in ("typed_parameter", "default_parameter", "typed_default_parameter"):
            name = item.child_by_field_name("name") or next(
                (child for child in item.named_children if child.type == "identifier"), None)
            if name is not None:
                found.append((module.text(name), item.child_by_field_name("type"), item.child_by_field_name("value")))
    return [item for item in found if item[0] not in ("self", "cls")]


class Values:
    """Static values of expressions, across the project's modules (by dotted name)."""

    def __init__(self, modules: dict[str, Module]):
        self.modules = modules

    def resolve_name(self, module: Module, name: str, depth: int = 0):
        """("assign"|"function"|"class", module, node) for a name defined in the project, ("module", Module) for a
        project module, ("external", module path, name) for an import from elsewhere, None when unknown."""
        if depth > MAX_DEPTH:
            return None
        for kind, table in (("assign", module.assigns), ("function", module.functions), ("class", module.classes)):
            if name in table:
                return kind, module, table[name]
        if name not in module.imports:
            return None
        target, attribute = module.imports[name]
        if attribute is None:
            return ("module", self.modules[target]) if target in self.modules else ("external", target, None)
        if f"{target}.{attribute}" in self.modules:
            return "module", self.modules[f"{target}.{attribute}"]
        if target in self.modules:
            return self.resolve_name(self.modules[target], attribute, depth + 1)
        return "external", target, attribute

    def resolve(self, module: Module, node: Node, depth: int = 0):
        """resolve_name for an identifier or a dotted attribute (module.name)."""
        if node.type == "identifier":
            return self.resolve_name(module, module.text(node), depth)
        if node.type == "attribute":
            base = self.resolve(module, node.child_by_field_name("object"), depth + 1)
            attribute = module.text(node.child_by_field_name("attribute"))
            if base and base[0] == "module":
                return self.resolve_name(base[1], attribute, depth + 1)
            if base and base[0] == "external":
                return "external", base[1] + (f".{base[2]}" if base[2] else ""), attribute
        return None

    def external(self, module: Module, node: Node) -> str | None:
        """"httpx.AsyncClient" for a callee imported from outside the project, else None."""
        found = self.resolve(module, node)
        if found and found[0] == "external":
            return f"{found[1]}.{found[2]}" if found[2] else found[1]
        return None

    def fragments(self, module: Module, node: Node | None, scope: dict | None = None, params: set | None = None,
                  depth: int = 0) -> list:
        """The fragment list of a string expression. scope: the function's local name -> value expression;
        params: the function's parameters (request-time values)."""
        scope, params = scope or {}, params or set()
        if node is None:
            return [Unknown("no value")]
        if depth > MAX_DEPTH:
            return [Unknown("value is too deeply nested")]
        kind = node.type
        if kind in ("string", "concatenated_string"):
            children = node.named_children if kind == "concatenated_string" else [node]
            out = []
            for item in children:
                for child in item.children:
                    if child.type == "string_content":
                        out.append(Literal(safe_text(module.text(child))))
                    elif child.type == "interpolation":
                        expression = child.named_children[0] if child.named_children else None
                        out += self.fragments(module, expression, scope, params, depth + 1)
            return _joined(out)
        if kind == "binary_operator" and module.text(node.child_by_field_name("operator")) == "+":
            return _joined(self.fragments(module, node.child_by_field_name("left"), scope, params, depth + 1) +
                           self.fragments(module, node.child_by_field_name("right"), scope, params, depth + 1))
        if kind == "parenthesized_expression" and node.named_children:
            return self.fragments(module, node.named_children[0], scope, params, depth + 1)
        if kind == "await" and node.named_children:
            return self.fragments(module, node.named_children[-1], scope, params, depth + 1)
        if kind == "call":
            env = self.env_read(module, node)
            if env is not None:
                return [env]
            if call_name(module, node) in ("str", "f"):
                positional, _ = arguments(node)
                return self.fragments(module, positional[0], scope, params, depth + 1) if positional else \
                    [Unknown("no value")]
            return [Unknown(f"value of a call to {call_name(module, node)[:80]} is not static")]
        if kind == "subscript":
            value = node.child_by_field_name("value")
            if value is not None and module.text(value) in ("os.environ", "environ"):
                key = string_value(module, node.child_by_field_name("subscript"))
                if key:
                    return [EnvRef(key)]
            return [Unknown("value of a subscript is not static")]
        if kind == "identifier":
            name = module.text(node)
            if name in scope:
                return self.fragments(module, scope[name], scope | {name: None}, params, depth + 1) \
                    if scope[name] is not None else [Unknown(f"{name} is reassigned")]
            if name in params:
                return [Param(name)]
            found = self.resolve_name(module, name)
            if found and found[0] == "assign":
                return self.fragments(found[1], found[2], None, None, depth + 1)
            return [Unknown(f"value of {name} is not known")]
        if kind == "attribute":
            settings = self.settings_field(module, node)
            if settings is not None:
                return [settings]
            found = self.resolve(module, node)
            if found and found[0] == "assign":
                return self.fragments(found[1], found[2], None, None, depth + 1)
            return [Unknown(f"value of {module.text(node)[:80]} is not known")]
        return [Unknown(f"{kind} is not a static value")]

    def env_read(self, module: Module, node: Node) -> EnvRef | None:
        """os.getenv("X", d) / os.environ.get("X", d) / environ.get(...) -> EnvRef."""
        name = call_name(module, node)
        if name not in ("os.getenv", "getenv", "os.environ.get", "environ.get"):
            return None
        positional, keywords = arguments(node)
        key = string_value(module, positional[0]) if positional else None
        if not key:
            return None
        default = positional[1] if len(positional) > 1 else keywords.get("default")
        return EnvRef(key, safe_text(string_value(module, default)) if default is not None else None)

    def settings_field(self, module: Module, node: Node) -> EnvRef | None:
        """`settings.redis_url` where settings is an instance of a pydantic BaseSettings class: the environment
        variable of that field (case-insensitive by default: written upper-case) with the field's literal default."""
        base = node.child_by_field_name("object")
        found = self.resolve(module, base) if base is not None else None
        target = found[2] if found and found[0] == "assign" else None
        if target is not None and target.type == "call":
            target = target.child_by_field_name("function")
            found = self.resolve(found[1], target) if target is not None else None
        elif found and found[0] == "function":           # get_settings() -> Settings()
            return None
        if not (found and found[0] == "class"):
            return None
        owner, cls = found[1], found[2]
        superclasses = cls.child_by_field_name("superclasses")
        if superclasses is None or "BaseSettings" not in owner.text(superclasses):
            return None
        attribute = module.text(node.child_by_field_name("attribute"))
        prefix = ""
        for statement in walk(cls.child_by_field_name("body")):
            if statement.type == "assignment" and owner.text(statement.child_by_field_name("left")) == "env_prefix":
                prefix = string_value(owner, statement.child_by_field_name("right")) or ""
        for statement in (cls.child_by_field_name("body") or cls).named_children:
            assignment = statement.named_children[0] if statement.type == "expression_statement" and \
                statement.named_children else None
            if assignment is not None and assignment.type == "assignment" and \
                    owner.text(assignment.child_by_field_name("left")) == attribute:
                default = string_value(owner, assignment.child_by_field_name("right"))
                return EnvRef((prefix + attribute).upper(), safe_text(default))
        return None


def _joined(fragments: list) -> list:
    """Adjacent literals merged."""
    out: list = []
    for item in fragments:
        if isinstance(item, Literal) and out and isinstance(out[-1], Literal):
            out[-1] = Literal(out[-1].text + item.text)
        else:
            out.append(item)
    return out


def local_scope(module: Module, function: Node) -> dict:
    """name -> value of the names a function assigns once (a second assignment makes the name unknown)."""
    scope: dict = {}
    for node in walk(function.child_by_field_name("body") or function):
        if node.type == "assignment":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is not None and left.type == "identifier" and right is not None:
                name = module.text(left)
                scope[name] = None if name in scope else right
        elif node.type == "with_item":
            value = node.child_by_field_name("value")
            if value is not None and value.type == "as_pattern":
                alias = value.child_by_field_name("alias")
                expression = value.named_children[0] if value.named_children else None
                if alias is not None and expression is not None:
                    name = module.text(alias)
                    scope[name] = None if name in scope else expression
    return scope


def relative(path: str, directory: str) -> str:
    return path if directory == "." else posixpath.relpath(path, directory)


PATH_CONVERTER = re.compile(r"\{(\w+):\w+\}")
