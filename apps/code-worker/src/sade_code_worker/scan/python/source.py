"""Python sources parsed with tree-sitter-python: modules, imports, names and the static value of an expression.

Nothing is executed. A value is a fragment list (ir/facts.py): a literal, an environment variable read through os.getenv /
os.environ or a pydantic BaseSettings field, a function parameter (a request-time value), else Unknown with the reason.
A file the parser cannot read in part keeps the rest (tree-sitter marks only the broken part as ERROR).
"""

import configparser
import json
import posixpath
import re
import tomllib
from dataclasses import dataclass, field
from urllib.parse import urljoin

import tree_sitter_python
import yaml
from tree_sitter import Language, Node, Parser

from sade_code_worker.scan.ir.facts import ConfigRef, EnvRef, Literal, Param, Unknown
from sade_code_worker.scan.ir.sanitize import safe_env, safe_text, safe_url, secret_name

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
    reassigned: set[str] = field(default_factory=set)             # module names given differing values more than once
    local_imports: dict[int, dict] = field(default_factory=dict)  # function start byte -> alias -> binding (None: unknown)
    stars: list[str] = field(default_factory=list)                # modules of `from x import *`, in order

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
            if any(item.type == "wildcard_import" for item in node.named_children):
                module.stars.append(target)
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
    _function_imports(module, package)
    module.reassigned = _reassigned(module)
    return module


def _import_bindings(module: Module, node: Node, package: str) -> list[tuple[str, tuple[str, str | None]]]:
    """(alias, (module, name or None)) an import statement binds, as `parse` reads them at module level."""
    found = []
    if node.type == "import_statement":
        for item in node.children_by_field_name("name"):
            if item.type == "aliased_import":
                found.append((module.text(item.child_by_field_name("alias")),
                              (module.text(item.child_by_field_name("name")), None)))
            else:
                head = module.text(item).split(".", 1)[0]
                found.append((head, (head, None)))
    elif node.type == "import_from_statement":
        target = _absolute(module, node.child_by_field_name("module_name"), package)
        for item in node.children_by_field_name("name"):
            if item.type == "aliased_import":
                found.append((module.text(item.child_by_field_name("alias")),
                              (target, module.text(item.child_by_field_name("name")))))
            else:
                found.append((module.text(item).rsplit(".", 1)[-1], (target, module.text(item))))
    return found


def _function_imports(module: Module, package: str) -> None:
    """F-API-16: an import in a function body (`def get_router(): from .api import router; return router`) binds the
    name in that function only (and the functions nested in it). Two imports of one name from different places in one
    function leave it unknown there (None)."""
    for node in walk(module.root):
        if node.type not in ("import_statement", "import_from_statement") or node.parent is None or \
                node.parent.type == "module":
            continue
        owner = node.parent
        while owner is not None and owner.type not in ("function_definition", "class_definition", "module"):
            owner = owner.parent
        if owner is None or owner.type != "function_definition":
            continue
        table = module.local_imports.setdefault(owner.start_byte, {})
        for alias, binding in _import_bindings(module, node, package):
            table[alias] = binding if table.get(alias, binding) == binding else None


def _reassigned(module: Module) -> set[str]:
    """Module names given a value more than once, not all the same literal text: at module level (also inside if /
    try), by += there, or through `global` in a function. Which value a request sees is not known statically."""
    values: dict[str, list] = {}
    stack = list(module.root.named_children)
    while stack:
        node = stack.pop()
        if node.type in ("function_definition", "class_definition", "lambda"):
            continue
        if node.type in ("assignment", "augmented_assignment"):
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is not None and left.type == "identifier":
                values.setdefault(module.text(left), []).append(
                    None if node.type == "augmented_assignment" or right is None else module.text(right))
        stack.extend(node.named_children)
    for node in walk(module.root):
        if node.type != "global_statement":
            continue
        function = node.parent
        while function is not None and function.type != "function_definition":
            function = function.parent
        names = {module.text(item) for item in node.named_children}
        for item in walk(function) if function is not None else ():
            left = item.child_by_field_name("left") if item.type in ("assignment", "augmented_assignment") else None
            if left is not None and left.type == "identifier" and module.text(left) in names:
                values.setdefault(module.text(left), []).append(None)
    return {name for name, found in values.items() if len(found) > 1 and (None in found or len(set(found)) > 1)}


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


CONFIG_LOADERS = {"yaml.safe_load": "yaml", "yaml.load": "yaml", "yaml.full_load": "yaml", "json.load": "json",
                  "tomllib.load": "toml", "tomli.load": "toml", "toml.load": "toml"}
_FORMAT_FIELD = re.compile(r"\{\{|\}\}|\{([^{}]*)\}")
_PERCENT_FIELD = re.compile(r"%%|%(?:\([^)]*\))?[-+ #0]*\d*(?:\.\d+)?[sdirfxXeEgGc]")


def _exported(module: Module, name: str) -> bool:
    """Whether `from module import *` binds name: listed in a literal __all__, else any name not starting with _."""
    listed = module.assigns.get("__all__")
    if listed is not None and listed.type in ("list", "tuple"):
        return any(item.type == "string" and module.text(item).strip("\"'") == name for item in listed.named_children)
    return not name.startswith("_")


class Values:
    """Static values of expressions, across the project's modules (by dotted name). files: the scanned files, for the
    configuration files (YAML / JSON / TOML / INI) the code loads by a literal path."""

    def __init__(self, modules: dict[str, Module], files: dict[str, str] | None = None):
        self.modules = modules
        self.files = files or {}
        self._subclass_index: dict | None = None

    def resolve_name(self, module: Module, name: str, depth: int = 0):
        """("assign"|"function"|"class", module, node) for a name defined in the project, ("module", Module) for a
        project module, ("external", module path, name) for an import from elsewhere, None when unknown."""
        if depth > MAX_DEPTH:
            return None
        for kind, table in (("assign", module.assigns), ("function", module.functions), ("class", module.classes)):
            if name in table:
                return kind, module, table[name]
        if name in module.imports:
            return self._imported(*module.imports[name], depth)
        for target in reversed(module.stars):           # `from .dependencies import *`: a later one shadows
            source = self.modules.get(target)
            if source is not None and _exported(source, name):
                found = self.resolve_name(source, name, depth + 1)
                if found is not None:
                    return found
        return None

    def _imported(self, target: str, attribute: str | None, depth: int):
        """resolve_name of what `import target` / `from target import attribute` binds."""
        if attribute is None:
            return ("module", self.modules[target]) if target in self.modules else ("external", target, None)
        # A relative "from . import routes" at an inferred namespace root
        # can resolve to its sibling even without a package __init__.py.
        if not target and attribute in self.modules:
            return "module", self.modules[attribute]
        if f"{target}.{attribute}" in self.modules:
            return "module", self.modules[f"{target}.{attribute}"]
        if target in self.modules:
            return self.resolve_name(self.modules[target], attribute, depth + 1)
        from sade_code_worker.scan.python.library import library_class      # it parses with this module
        return library_class(target, attribute) or ("external", target, attribute)

    def resolve(self, module: Module, node: Node, depth: int = 0):
        """resolve_name for an identifier or a dotted attribute (module.name); an import in an enclosing function body
        comes first."""
        if node.type == "identifier":
            local = self.local_import(module, node)
            if local is not None:
                return self._imported(*local, depth) if local and depth <= MAX_DEPTH else None
            return self.resolve_name(module, module.text(node), depth)
        if node.type == "attribute":
            base = self.resolve(module, node.child_by_field_name("object"), depth + 1)
            attribute = module.text(node.child_by_field_name("attribute"))
            if base and base[0] == "module":
                found = self.resolve_name(base[1], attribute, depth + 1)
                if found is None and f"{base[1].name}.{attribute}" in self.modules:
                    # a package's submodule (`import pkg.api as api; api.flows.router`): an attribute of the package
                    # once it is imported, as a package that loads its submodules lazily (__getattr__) gives it
                    return "module", self.modules[f"{base[1].name}.{attribute}"]
                return found
            if base and base[0] == "external":
                return "external", base[1] + (f".{base[2]}" if base[2] else ""), attribute
        return None

    def local_import(self, module: Module, node: Node):
        """(module, name) an import in an enclosing function body binds to an identifier, innermost function first;
        False when such an import binds it but which one is not known; None when no function body imports it."""
        if not module.local_imports:
            return None
        name, current = module.text(node), node.parent
        while current is not None:
            table = module.local_imports.get(current.start_byte) if current.type == "function_definition" else None
            if table and name in table:
                return table[name] or False
            current = current.parent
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
        if kind == "binary_operator" and module.text(node.child_by_field_name("operator")) == "%":
            template = string_value(module, node.child_by_field_name("left"))
            right = node.child_by_field_name("right")
            if template is not None and right is not None:
                items = right.named_children if right.type == "tuple" else [right]
                return self._template(module, template, _PERCENT_FIELD, items, {}, scope, params, depth)
        if kind == "parenthesized_expression" and node.named_children:
            return self.fragments(module, node.named_children[0], scope, params, depth + 1)
        if kind == "await" and node.named_children:
            return self.fragments(module, node.named_children[-1], scope, params, depth + 1)
        if kind == "call":
            env = self.env_read(module, node)
            if env is not None:
                return [env]
            if call_name(module, node) == "str" and self.resolve_name(module, "str") is None:
                positional, _ = arguments(node)
                return self.fragments(module, positional[0], scope, params, depth + 1) if positional else \
                    [Unknown("no value")]
            formed = self._call_value(module, node, scope, params, depth)
            if formed is not None:
                return formed
            return [Unknown(f"value of a call to {safe_text(call_name(module, node))[:80]} is not static")]
        if kind == "subscript":
            value = node.child_by_field_name("value")
            if value is not None and module.text(value) in ("os.environ", "environ"):
                key = string_value(module, node.child_by_field_name("subscript"))
                if key:
                    return [EnvRef(key)]
            found = self.config_value(module, node, scope)
            if found is not None:
                return [found]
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
                if name in found[1].reassigned:
                    return [Unknown(f"{name} is assigned more than once in {found[1].path}")]
                return self.fragments(found[1], found[2], None, None, depth + 1)
            return [Unknown(f"value of {name} is not known")]
        if kind == "attribute":
            settings = self.settings_field(module, node, scope)
            if settings is not None:
                return [settings]
            found = self.resolve(module, node)
            if found and found[0] == "assign":
                name = module.text(node.child_by_field_name("attribute"))
                if name in found[1].reassigned:
                    return [Unknown(f"{name} is assigned more than once in {found[1].path}")]
                return self.fragments(found[1], found[2], None, None, depth + 1)
            return [Unknown(f"value of {safe_text(module.text(node))[:80]} is not known")]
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
        return EnvRef(key, _env_default(key, string_value(module, default)))

    def _call_value(self, module: Module, node: Node, scope: dict, params: set, depth: int) -> list | None:
        """"{}/x".format(a), "/".join([a, "x"]), urljoin(a, b), a configuration file's .get("key"); None otherwise."""
        function = node.child_by_field_name("function")
        positional, keywords = arguments(node)
        if function is not None and function.type == "attribute":
            verb = module.text(function.child_by_field_name("attribute"))
            template = string_value(module, function.child_by_field_name("object"))
            if template is not None and verb == "format":
                return self._template(module, template, _FORMAT_FIELD, positional, keywords, scope, params, depth)
            if template is not None and verb == "join" and len(positional) == 1 and \
                    positional[0].type in ("list", "tuple"):
                out: list = []
                for position, item in enumerate(positional[0].named_children):
                    out += ([Literal(safe_text(template))] if position else []) + \
                        self.fragments(module, item, scope, params, depth + 1)
                return _joined(out)
            if verb == "get":
                found = self.config_value(module, node, scope)
                return [found] if found is not None else None
        if self.external(module, function) in ("urllib.parse.urljoin", "requests.compat.urljoin") and \
                len(positional) == 2:
            return _urljoin(self.fragments(module, positional[0], scope, params, depth + 1),
                            self.fragments(module, positional[1], scope, params, depth + 1))
        return None

    def _template(self, module, template, pattern, positional, keywords, scope, params, depth) -> list:
        """str.format / % with the fields replaced by the fragments of their arguments."""
        out: list = []
        position, cursor = 0, 0
        for match in pattern.finditer(template):
            out.append(Literal(safe_text(template[cursor:match.start()])))
            cursor = match.end()
            text = match.group(0)
            if text in ("{{", "}}", "%%"):
                out.append(Literal(text[0]))
                continue
            field_name = re.split(r"[!:.\[]", match.group(1) or "", maxsplit=1)[0] if pattern is _FORMAT_FIELD else ""
            if field_name.isdigit():
                value = positional[int(field_name)] if int(field_name) < len(positional) else None
            elif field_name:
                value = keywords.get(field_name)
            else:
                value = positional[position] if position < len(positional) else None
                position += 1
            out += self.fragments(module, value, scope, params, depth + 1) if value is not None else \
                [Unknown(f"no argument for {text} in a string template")]
        out.append(Literal(safe_text(template[cursor:])))
        return _joined([item for item in out if not (isinstance(item, Literal) and not item.text)])

    def config_value(self, module: Module, node: Node, scope: dict | None = None) -> ConfigRef | Unknown | None:
        """cfg["a"]["b"] / cfg.get("a") where cfg = yaml.safe_load(open("config.yaml")) (also json, tomllib and
        configparser with a literal path): ConfigRef("<file>:a.b") carrying the file's value, cleaned (ir/sanitize);
        None when the expression is not such a read."""
        keys = []
        while True:
            if node.type == "subscript":
                key = string_value(module, node.child_by_field_name("subscript"))
                node = node.child_by_field_name("value")
            elif node.type == "call" and (node.child_by_field_name("function") or node).type == "attribute" and \
                    module.text(node.child_by_field_name("function").child_by_field_name("attribute")) == "get":
                positional, _ = arguments(node)
                key = string_value(module, positional[0]) if positional else None
                node = node.child_by_field_name("function").child_by_field_name("object")
            else:
                break
            if key is None:
                return None
            keys.insert(0, key)
        if not keys or node.type != "identifier":
            return None
        loaded = self._loaded(module, node, scope or {})
        if loaded is None:
            return None
        path, kind = loaded
        if path is None:
            return Unknown("config file path is not static")
        data = _read_config(self.files.get(path), kind)
        for key in keys:
            data = data.get(key) if isinstance(data, dict) else None
        key = f"{path}:{'.'.join(keys)}"
        if data is None or isinstance(data, (dict, list)):
            return ConfigRef(key)
        value = str(data)
        return ConfigRef(key, safe_url(value) if "://" in value else
                         next(iter(safe_env({keys[-1]: (value, None)}).values())))

    def _loaded(self, module: Module, name_node: Node, scope: dict):
        """(file path or None, kind) when a name holds a loaded configuration file."""
        name = module.text(name_node)
        value = scope.get(name) if name in scope else module.assigns.get(name)
        if value is None or value.type != "call":
            return None
        loader = self.external(module, value.child_by_field_name("function")) or ""
        if loader in ("configparser.ConfigParser", "configparser.RawConfigParser"):
            for node in walk(module.root):          # cfg.read("settings.ini") in the same module
                if node.type == "call" and call_name(module, node) == f"{name}.read":
                    positional, _ = arguments(node)
                    text = string_value(module, positional[0]) if positional else None
                    return self._config_path(module, text), "ini"
            return None
        if loader not in CONFIG_LOADERS:
            return None
        positional, _ = arguments(value)
        source = positional[0] if positional else None
        if source is not None and source.type == "identifier":          # with open("x") as f: cfg = yaml.safe_load(f)
            source = scope.get(module.text(source))
        if source is None or source.type != "call" or call_name(module, source) not in ("open", "io.open"):
            return None, CONFIG_LOADERS[loader]
        positional, _ = arguments(source)
        text = string_value(module, positional[0]) if positional else None
        return self._config_path(module, text), CONFIG_LOADERS[loader]

    def _config_path(self, module: Module, text: str | None) -> str | None:
        """The scanned file a literal path names: from the repository root, else from the module's folder up."""
        if not text or text.startswith("/"):
            return None
        folder = posixpath.dirname(module.path)
        candidates = [posixpath.normpath(text)]
        while True:
            candidates.append(posixpath.normpath(posixpath.join(folder, text)))
            if not folder:
                break
            folder = posixpath.dirname(folder)
        return next((path for path in candidates if path in self.files), None)

    def settings_class(self, module: Module, node: Node | None, scope: dict | None = None, depth: int = 0):
        """(module, class node) of the pydantic BaseSettings class an expression gives an instance of: Settings(),
        get_settings() (its return annotation or `return Settings()`), a name assigned one of those."""
        scope = scope or {}
        if node is None or depth > MAX_DEPTH:
            return None
        if node.type == "identifier" and scope.get(module.text(node)) is not None:
            name = module.text(node)
            return self.settings_class(module, scope[name], scope | {name: None}, depth + 1)
        if node.type == "call":
            node = node.child_by_field_name("function")
            if node is None:
                return None
        if node.type not in ("identifier", "attribute"):
            return None
        found = self.resolve(module, node)
        if found and found[0] == "assign":
            return self.settings_class(found[1], found[2], None, depth + 1)
        if found and found[0] == "function":
            owner, function = found[1], found[2]
            annotation = function.child_by_field_name("return_type")
            if annotation is not None and annotation.named_children:
                found_class = self.settings_class(owner, annotation.named_children[0], None, depth + 1)
                if found_class:
                    return found_class
            for item in walk(function.child_by_field_name("body") or function):
                if item.type == "return_statement" and item.named_children:
                    found_class = self.settings_class(owner, item.named_children[0], None, depth + 1)
                    if found_class:
                        return found_class
            return None
        if found and found[0] == "class" and self._is_settings(found[1], found[2]):
            return found[1], found[2]
        return None

    def _is_settings(self, module: Module, cls: Node, depth: int = 0) -> bool:
        """A pydantic BaseSettings class: BaseSettings among its bases, or a project base class that is one."""
        superclasses = cls.child_by_field_name("superclasses")
        if superclasses is None or depth > MAX_DEPTH:
            return False
        if "BaseSettings" in module.text(superclasses):
            return True
        for item in superclasses.named_children:
            found = self.resolve(module, item) if item.type in ("identifier", "attribute") else None
            if found and found[0] == "class" and self._is_settings(found[1], found[2], depth + 1):
                return True
        return False

    def settings_field(self, module: Module, node: Node, scope: dict | None = None) -> EnvRef | Unknown | None:
        """`settings.redis_url` where settings is an instance of a pydantic BaseSettings class (also get_settings()
        and a Depends(get_settings) parameter the caller put in scope): the environment variable of that field with
        the field's literal default (clients_db.md H-PY-66): the field name with env_prefix (model_config =
        SettingsConfigDict(...) or pydantic v1 `class Config`), or its alias / validation_alias / v1 Field(env=)
        without the prefix; upper-cased unless case_sensitive=True. Unknown when that name is not static.
        A field of a nested model (`settings.web.prefix`, web: WebCfg = WebCfg()) is the nested model's default
        (F-API-18). A field a project base class declares is read there; one a project subclass sets to another
        value is Unknown: which class the code instantiates is not static."""
        base = node.child_by_field_name("object")
        attribute = module.text(node.child_by_field_name("attribute"))
        found = self.settings_class(module, base, scope) if base is not None else None
        if found is not None:
            return self._settings_env(found[0], found[1], attribute)
        if base is None or base.type != "attribute":
            return None
        outer = self.settings_class(module, base.child_by_field_name("object"), scope)
        if outer is None:
            return None
        name = module.text(base.child_by_field_name("attribute"))
        hit = self._field(outer[0], outer[1], name)
        inner = self._model_of(hit) if hit else None
        if inner is None:
            return None
        env = self._settings_env(outer[0], outer[1], name)
        if not isinstance(env, EnvRef):
            return env
        value = self._field(inner[0], inner[1], attribute)
        if value is None:
            return Unknown(f"{attribute} is not a field of the settings model {name}")
        changed = self._overridden(inner[0], inner[1], attribute, value)
        if changed:
            return changed
        config = _settings_config(outer[0], outer[1])
        delimiter = config.get("env_nested_delimiter")
        if isinstance(delimiter, Unknown):
            return Unknown(f"env_nested_delimiter of the settings class of {name} is not static")
        # shortcut: without env_nested_delimiter the deployment can still set the whole model as JSON in one
        # variable; that is not read, the name below is never set, so the default is used (partial)
        joined = env.name + (delimiter or ".") + (attribute if config.get("case_sensitive") == "True" else
                                                  attribute.upper())
        default = string_value(value[0], value[2].child_by_field_name("right"))
        return EnvRef(joined, _env_default(joined, default, attribute))

    def _field(self, owner: Module, cls: Node, attribute: str, depth: int = 0):
        """(module, class, assignment) of a class field, in its body or a project base class's."""
        if depth > MAX_DEPTH:
            return None
        for statement in (cls.child_by_field_name("body") or cls).named_children:
            assignment = statement.named_children[0] if statement.type == "expression_statement" and \
                statement.named_children else None
            if assignment is not None and assignment.type == "assignment" and \
                    owner.text(assignment.child_by_field_name("left")) == attribute:
                return owner, cls, assignment
        superclasses = cls.child_by_field_name("superclasses")
        for item in superclasses.named_children if superclasses is not None else ():
            found = self.resolve(owner, item) if item.type in ("identifier", "attribute") else None
            if found and found[0] == "class":
                hit = self._field(found[1], found[2], attribute, depth + 1)
                if hit:
                    return hit
        return None

    def _overridden(self, owner: Module, cls: Node, attribute: str, hit) -> Unknown | None:
        """Unknown when a project subclass of cls (at any depth) sets attribute to another value than hit's."""
        text = hit[0].text(hit[2].child_by_field_name("right")) if hit[2].child_by_field_name("right") else None
        pending, seen = list(self._subclasses().get((owner.path, cls.start_byte), [])), set()
        while pending:                                               # subclasses of subclasses too
            module, klass = pending.pop()
            if (module.path, klass.start_byte) in seen:
                continue
            seen.add((module.path, klass.start_byte))
            pending.extend(self._subclasses().get((module.path, klass.start_byte), []))
            own = self._field(module, klass, attribute, MAX_DEPTH)       # its own body only
            right = own[2].child_by_field_name("right") if own else None
            if right is not None and module.text(right) != text:
                return Unknown(f"{attribute} is set differently by {module.text(klass.child_by_field_name('name'))}, "
                               "a subclass of its settings class; which one the code uses is not static")
        return None

    def _subclasses(self) -> dict:
        """(module path, class start byte) -> [(module, class)] of the project's direct subclasses, read once."""
        if self._subclass_index is None:
            self._subclass_index = {}
            for module in sorted(set(self.modules.values()), key=lambda item: item.path):
                for klass in module.classes.values():
                    superclasses = klass.child_by_field_name("superclasses")
                    for item in superclasses.named_children if superclasses is not None else ():
                        found = self.resolve(module, item) if item.type in ("identifier", "attribute") else None
                        if found and found[0] == "class":
                            self._subclass_index.setdefault((found[1].path, found[2].start_byte), []).append(
                                (module, klass))
        return self._subclass_index

    def _model_of(self, hit):
        """(module, class) of the project model a field holds: its default `Model()` or its annotation `Model`."""
        owner, _, assignment = hit
        right, kind = assignment.child_by_field_name("right"), assignment.child_by_field_name("type")
        for node in ((right.child_by_field_name("function") if right is not None and right.type == "call" else None),
                     kind.named_children[0] if kind is not None and kind.named_children else None):
            found = self.resolve(owner, node) if node is not None and node.type in ("identifier", "attribute") \
                else None
            if found and found[0] == "class":
                return found[1], found[2]
        return None

    def _settings_env(self, owner: Module, cls: Node, attribute: str) -> EnvRef | Unknown | None:
        hit = self._field(owner, cls, attribute)
        if hit is None:
            return None
        changed = self._overridden(hit[0], hit[1], attribute, hit)
        if changed:
            return changed
        where, assignment = hit[0], hit[2]
        config = _settings_config(owner, cls)
        right = assignment.child_by_field_name("right")
        default, alias = string_value(where, right), None
        if default is None and right is not None and right.type in ("string", "binary_operator",
                                                                    "parenthesized_expression"):
            default = self._computed_default(where, hit[1], assignment, right)
        if right is not None and right.type == "call" and \
                where.text(right.child_by_field_name("function")).rsplit(".", 1)[-1] == "Field":
            positional, keywords = arguments(right)
            given = positional[0] if positional else keywords.get("default")
            factory = keywords.get("default_factory")
            if given is None and factory is not None and factory.type == "lambda":
                given = factory.child_by_field_name("body")
            default = string_value(where, given)
            for key in ("validation_alias", "alias", "env"):
                if key in keywords:
                    alias = string_value(where, keywords[key])
                    if alias is None:
                        return Unknown(f"the environment variable of {attribute} is not static: "
                                       f"{key}={safe_text(where.text(keywords[key]))[:80]}")
                    break
        unknown = next((key for key in ("env_prefix", "env_prefix_target", "case_sensitive")
                        if isinstance(config.get(key), Unknown)), None)
        if unknown:
            return Unknown(f"{unknown} of the settings class of {attribute} is not static")
        target = config.get("env_prefix_target") or "variable"
        prefixed = target in ("all", "alias") if alias else target in ("all", "variable")
        name = (config.get("env_prefix", "") if prefixed else "") + (alias or attribute)
        name = name if config.get("case_sensitive") == "True" else name.upper()
        return EnvRef(name, _env_default(name, default, attribute))

    def _computed_default(self, module: Module, cls: Node, assignment: Node, right: Node) -> str | None:
        """fastapi.md F-API-18 E-16: an f-string / `+` default made only of literals, fields the class body set
        before it and module constants is the string computed once at class definition; anything else in it (an
        environment read, a call, another object's attribute, a format spec) leaves the field without a default."""
        if any(len(item.named_children) > 1 for item in walk(right) if item.type == "interpolation"):
            return None
        earlier = {}
        for statement in (cls.child_by_field_name("body") or cls).named_children:
            if statement.start_byte >= assignment.start_byte:
                break
            item = statement.named_children[0] if statement.type == "expression_statement" and \
                statement.named_children else None
            left = item.child_by_field_name("left") if item is not None and item.type == "assignment" else None
            if left is not None and left.type == "identifier" and item.child_by_field_name("right") is not None:
                earlier[module.text(left)] = item.child_by_field_name("right")
        # a secret-named field's literal stays out when it reaches the default through another field (privacy.md)
        used, todo = set(), [right]
        while todo:
            for item in walk(todo.pop()):
                name = module.text(item) if item.type == "identifier" else None
                if name and secret_name(name):
                    return None
                if name in earlier and name not in used:
                    used.add(name)
                    todo.append(earlier[name])
        parts = self.fragments(module, right, earlier)
        return "".join(part.text for part in parts) if parts and all(isinstance(part, Literal) for part in parts) \
            else None


def _settings_config(module: Module, cls: Node) -> dict:
    """env_prefix / env_prefix_target / case_sensitive of a BaseSettings class: literal text, Unknown when written
    but not static. Read from model_config = SettingsConfigDict(...) / dict(...) / {...} and from `class Config`."""
    found: dict = {}
    body = cls.child_by_field_name("body") or cls
    for statement in body.named_children:
        assignment = statement.named_children[0] if statement.type == "expression_statement" and \
            statement.named_children else None
        if assignment is None or assignment.type != "assignment":
            continue
        left, right = module.text(assignment.child_by_field_name("left")), assignment.child_by_field_name("right")
        if left == "model_config" and right is not None:
            if right.type == "call":
                pairs = arguments(right)[1].items()
            elif right.type == "dictionary":
                pairs = [(string_value(module, pair.child_by_field_name("key")) or "",
                          pair.child_by_field_name("value")) for pair in right.named_children if pair.type == "pair"]
            else:
                return {"env_prefix": Unknown("model_config is not static")}
            for key, value in pairs:
                found[key] = _config_value(module, value)
    for statement in body.named_children:                     # pydantic v1: class Config: env_prefix = "APP_"
        if statement.type == "class_definition" and module.text(statement.child_by_field_name("name")) == "Config":
            for item in walk(statement.child_by_field_name("body") or statement):
                if item.type == "assignment":
                    found.setdefault(module.text(item.child_by_field_name("left")),
                                     _config_value(module, item.child_by_field_name("right")))
    return found


def _config_value(module: Module, node: Node | None):
    if node is not None and node.type in ("true", "false"):
        return module.text(node)
    text = string_value(module, node)
    return text if text is not None else Unknown("not static")


def _env_default(name: str, text: str | None, field: str | None = None) -> str | None:
    """A source default of environment variable `name`, cleaned as a deployment value of that name is (a secret
    name's value is not kept); also not kept when the settings field holding it is named as a secret
    (stripe_secret: str = Field("...", alias="STRIPE_SK"))."""
    key = field if field and secret_name(field) else name
    return None if text is None else safe_env({key: (text, None)})["env:" + key]


def _joined(fragments: list) -> list:
    """Adjacent literals merged."""
    out: list = []
    for item in fragments:
        if isinstance(item, Literal) and out and isinstance(out[-1], Literal):
            # cleaned again once joined: a query value or a URL password may come from another piece; a URL as a
            # URL, unless it ends open ("http://auth:" + port, "...?" + query) where safe_url would drop the : / ?
            text = out[-1].text + item.text
            out[-1] = Literal(safe_url(text) if "://" in text and not text.endswith((":", "?")) else safe_text(text))
        else:
            out.append(item)
    return out


_ORIGIN = re.compile(r"^[a-z][a-z0-9+.-]*://[^/?#]*")


def _urljoin(base: list, url: list) -> list:
    """urllib.parse.urljoin (RFC 3986) over fragments: exact when both are literal, else as far as the literal parts
    decide it."""
    if all(isinstance(item, Literal) for item in base + url):
        return [Literal(safe_text(urljoin("".join(item.text for item in base), "".join(item.text for item in url))))]
    head = url[0] if url else None
    if isinstance(head, Literal) and _ORIGIN.match(head.text):
        return url                                              # an absolute URL replaces the base
    first = base[0] if base else None
    if isinstance(head, Literal) and head.text.startswith("/"):
        origin = _ORIGIN.match(first.text) if isinstance(first, Literal) else None
        return [Literal(origin.group(0)), *url] if origin else \
            [Unknown("urljoin of an absolute path onto a base whose origin is not static")]
    last = base[-1] if base else None
    if isinstance(last, Literal) and "/" in last.text and not (len(base) == 1 and _ORIGIN.fullmatch(last.text)):
        return _joined([*base[:-1], Literal(last.text[:last.text.rindex("/") + 1]), *url])
    return [Unknown("urljoin onto a base that may not end with /")]


def _read_config(text: str | None, kind: str):
    if text is None:
        return None
    try:
        if kind == "yaml":
            return yaml.safe_load(text)
        if kind == "json":
            return json.loads(text)
        if kind == "toml":
            return tomllib.loads(text)
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(text)
        return {section: dict(parser[section]) for section in parser.sections()}
    except (ValueError, yaml.YAMLError, configparser.Error):
        return None


PATTERNS = ("pattern_list", "tuple_pattern", "list_pattern", "list_splat_pattern", "tuple", "list")


def local_scope(module: Module, function: Node) -> dict:
    """name -> value of the names a function assigns once (assigned again with another value, by +=, by unpacking or
    as a loop variable, the name is unknown: None)."""
    scope: dict = {}

    def bind(name: str, value) -> None:
        same = name in scope and scope[name] is not None and value is not None and \
            module.text(scope[name]) == module.text(value)
        scope[name] = value if name not in scope or same else None

    for node in walk(function.child_by_field_name("body") or function):
        if node.type in ("assignment", "augmented_assignment"):
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is not None and left.type == "identifier" and right is not None:
                bind(module.text(left), right if node.type == "assignment" else None)
            elif left is not None and left.type in PATTERNS:
                for item in walk(left):
                    if item.type == "identifier" and item.parent.type in PATTERNS:
                        bind(module.text(item), None)
        elif node.type in ("for_statement", "for_in_clause"):
            left = node.child_by_field_name("left")
            for item in walk(left) if left is not None else ():
                if item.type == "identifier":
                    bind(module.text(item), None)
        elif node.type == "named_expression":
            name = node.child_by_field_name("name")
            if name is not None:
                bind(module.text(name), None)
        elif node.type == "with_item":
            value = node.child_by_field_name("value")
            if value is not None and value.type == "as_pattern":
                alias = value.child_by_field_name("alias")
                expression = value.named_children[0] if value.named_children else None
                if alias is not None and expression is not None:
                    bind(module.text(alias), expression)
    return scope


def relative(path: str, directory: str) -> str:
    return path if directory == "." else posixpath.relpath(path, directory)


PATH_CONVERTER = re.compile(r"\{(\w+):\w+\}")
