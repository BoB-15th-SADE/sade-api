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
from sade_code_worker.scan.ir.sanitize import safe_env, safe_text, safe_url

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


CONFIG_LOADERS = {"yaml.safe_load": "yaml", "yaml.load": "yaml", "yaml.full_load": "yaml", "json.load": "json",
                  "tomllib.load": "toml", "tomli.load": "toml", "toml.load": "toml"}
_FORMAT_FIELD = re.compile(r"\{\{|\}\}|\{([^{}]*)\}")
_PERCENT_FIELD = re.compile(r"%%|%(?:\([^)]*\))?[-+ #0]*\d*(?:\.\d+)?[sdirfxXeEgGc]")


class Values:
    """Static values of expressions, across the project's modules (by dotted name). files: the scanned files, for the
    configuration files (YAML / JSON / TOML / INI) the code loads by a literal path."""

    def __init__(self, modules: dict[str, Module], files: dict[str, str] | None = None):
        self.modules = modules
        self.files = files or {}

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
            if call_name(module, node) in ("str", "f"):
                positional, _ = arguments(node)
                return self.fragments(module, positional[0], scope, params, depth + 1) if positional else \
                    [Unknown("no value")]
            formed = self._call_value(module, node, scope, params, depth)
            if formed is not None:
                return formed
            return [Unknown(f"value of a call to {call_name(module, node)[:80]} is not static")]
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
                return self.fragments(found[1], found[2], None, None, depth + 1)
            return [Unknown(f"value of {name} is not known")]
        if kind == "attribute":
            settings = self.settings_field(module, node, scope)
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
        if found and found[0] == "class":
            superclasses = found[2].child_by_field_name("superclasses")
            if superclasses is not None and "BaseSettings" in found[1].text(superclasses):
                return found[1], found[2]
        return None

    def settings_field(self, module: Module, node: Node, scope: dict | None = None) -> EnvRef | None:
        """`settings.redis_url` where settings is an instance of a pydantic BaseSettings class (also get_settings()
        and a Depends(get_settings) parameter the caller put in scope): the environment variable of that field
        (case-insensitive by default: written upper-case) with the field's literal default."""
        base = node.child_by_field_name("object")
        found = self.settings_class(module, base, scope) if base is not None else None
        if found is None:
            return None
        owner, cls = found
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


_ORIGIN = re.compile(r"^[a-z][a-z0-9+.-]*://[^/?#]*")


def _urljoin(base: list, url: list) -> list:
    """urllib.parse.urljoin (RFC 3986) over fragments: exact when both are literal, else as far as the literal parts
    decide it."""
    if all(isinstance(item, Literal) for item in base + url):
        return [Literal(urljoin("".join(item.text for item in base), "".join(item.text for item in url)))]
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
