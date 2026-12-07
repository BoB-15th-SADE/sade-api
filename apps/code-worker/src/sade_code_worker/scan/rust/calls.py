"""reqwest requests of one crate (clients_db.md D.2-D.3, R-RQ-10..39) as shared-IR Call facts.

A request is recorded only where it is sent (R-RQ-16): RequestBuilder::send() that is awaited, handed on (an argument,
a macro such as join!, a let used later) or returned (R-RQ-18; blocking: the call itself, R-RQ-20),
Client::execute(request) (R-RQ-15), reqwest::get / reqwest::blocking::get (R-RQ-11). Its method and URL come from the
builder wherever it was made: a let, a helper function returning it (R-RQ-17), build / build_split / Request::new.
A receiver is a reqwest Client by its path (use aliases, a renamed crate, type aliases: R-RQ-19) or its declared type:
a parameter, a struct field, a static (OnceLock / LazyLock / once_cell / lazy_static), a helper's return type (R-RQ-10).
URL values (R-RQ-30..39): literals, const / static anywhere in the crate, format! / concat! / env! / option_env!,
std::env::var with its fallback, String building (+, push_str, +=, [..].join), Url::parse + join (RFC 3986: Call.join),
set_path / append_pair / path_segments push, a struct field set once in the crate or read by envy, request extractors
and parameters (Param, or the argument of the one call site); anything else is Unknown with its reason.
Every literal passes through ir/sanitize; headers, bodies and credentials (bearer_auth, basic_auth) are never read, a
query value of a sensitive name is never kept.
"""

import re
from dataclasses import dataclass, field, replace
from urllib.parse import urljoin, urlsplit

import tree_sitter_rust
from tree_sitter import Language, Node, Parser

from sade_code_worker.scan.ir.facts import PARTIAL, UNRESOLVED, Call, EnvRef, Ledger, Literal, Location, Param, Status, \
    Unknown
from sade_code_worker.scan.ir.sanitize import REDACTED, safe_env, safe_text
from sade_code_worker.scan.ir.values import resolve

PARSER = Parser(Language(tree_sitter_rust.language()))
VERBS = {"get", "post", "put", "patch", "delete", "head"}
# RequestBuilder methods that keep the request (headers, bodies and credentials are never read)
MODIFIERS = {"header", "headers", "bearer_auth", "basic_auth", "json", "form", "body", "query", "timeout", "version",
             "multipart", "fetch_mode_no_cors", "try_clone"}
THROUGH = {"clone", "unwrap", "expect", "as_ref", "borrow", "deref", "get_or_init", "get_or_try_init", "force",
           "to_owned", "into", "unwrap_or_default"}
STRING_THROUGH = {"to_string", "to_owned", "clone", "as_str", "into", "as_ref", "borrow", "unwrap", "expect",
                  "into_string", "parse", "as_deref"}
CLIENTS = {"reqwest::Client": False, "reqwest::blocking::Client": True}
CLIENT_BUILDERS = {"reqwest::ClientBuilder": False, "reqwest::blocking::ClientBuilder": True}
REQUESTS = {"reqwest::Request": False, "reqwest::blocking::Request": True}
REQUEST_BUILDERS = {"reqwest::RequestBuilder": False, "reqwest::blocking::RequestBuilder": True}
URLS = {"reqwest::Url", "url::Url"}
GETS = {"reqwest::get": False, "reqwest::blocking::get": True}
REQWEST_NAMES = {"Client", "ClientBuilder", "Request", "RequestBuilder", "Method", "Url", "get", "blocking"}
WRAPPERS = {"Arc", "Rc", "Box", "Some", "Ok", "Mutex", "RwLock", "Cow"}
EXTRACTORS = {"Path", "Query", "Json", "Form", "Multipart", "TypedHeader", "RawQuery"}    # request-time values (R-RQ-39)
# same list as the FastAPI reader (clients_db.md C-03)
SENSITIVE_QUERY = re.compile(r"(?i)token|key|secret|passw(or)?d|pwd|auth|signature|sig|session|credential")
SENSITIVE_PAIR = re.compile(r"[?&][^=&#]*(?:token|key|secret|passw(?:or)?d|pwd|auth|signature|sig|session|"
                            r"credential)[^=&#]*=$", re.IGNORECASE)
TEST_ATTRIBUTE = re.compile(r"#\s*\[\s*(?:cfg\s*\(\s*test\s*\)|(?:\w+::)*test\b)")
EXPRESSION_MACROS = {"join", "try_join", "vec", "format", "print", "println", "eprint", "eprintln", "write", "writeln",
                     "dbg", "info", "debug", "warn", "error", "trace", "assert", "assert_eq", "assert_ne", "panic"}
NOT_HELPERS = VERBS | THROUGH | {"send", "execute", "build", "build_split", "request", "new", "default", "join"}
MAX_DEPTH = 40
WRAP = f"fn __sade(){{__sade(".encode()


@dataclass
class Req:
    method: str | None
    url: list
    base: list | None = None
    join: str = "append"
    blocking: bool = False
    reasons: list = field(default_factory=list)


@dataclass
class Kind:
    what: str                      # client | client-builder | builder | request | split (build_split's pair)
    blocking: bool = False
    req: Req | None = None


@dataclass
class Binding:
    name: str
    value: Node | None
    start: int
    end: int
    index: int | None = None       # position in a tuple pattern
    type: str | None = None


@dataclass
class Parameter:
    name: str
    type: str
    extractor: str | None          # Path(id) / State(s): the pattern's wrapper
    index: int                     # among the non-self parameters


@dataclass
class Scope:
    src: "Source"
    function: Node | None
    at: int                        # a let counts when it ends before this byte
    args: dict | None = None       # parameter -> (argument node, caller scope): a helper entered from its call
    depth: int = 0
    notes: list = field(default_factory=list)   # shared by one request's reading: compile-time env!, ...

    def enter(self, src, function, at, args=None) -> "Scope":
        return Scope(src, function, at, args, self.depth + 1, self.notes)


class Source:
    def __init__(self, path: str, text: str):
        self.path = path
        self.data = text.encode("utf-8")
        self.root = PARSER.parse(self.data).root_node
        self.uses: dict[str, str] = {}
        self.globs: list[str] = []
        self.excluded: list[tuple[int, int]] = []

    def text(self, node: Node | None) -> str:
        return node.text.decode("utf-8", "replace") if node is not None else ""

    def line(self, byte: int) -> int:
        return self.data.count(b"\n", 0, byte) + 1

    def in_test(self, byte: int) -> bool:
        return any(start <= byte < end for start, end in self.excluded)


def walk(node: Node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def _same(a: Node | None, b: Node | None) -> bool:
    return a is not None and b is not None and (a.start_byte, a.end_byte, a.type) == (b.start_byte, b.end_byte, b.type)


def _args(node: Node) -> list[Node]:
    arguments = node.child_by_field_name("arguments")
    return [child for child in arguments.named_children if child.type not in ("line_comment", "block_comment")] \
        if arguments is not None else []


def _function_of(node: Node) -> Node | None:
    while node is not None and node.type != "function_item":
        node = node.parent
    return node


def _strip(node: Node | None) -> Node | None:
    while node is not None and node.type in ("reference_expression", "parenthesized_expression", "try_expression",
                                             "unary_expression", "type_cast_expression"):
        inner = node.child_by_field_name("value") or (node.named_children[0] if node.named_children else None)
        if inner is None:
            break
        node = inner
    return node


def _tail(block: Node | None) -> Node | None:
    """The value a block (a function body, a closure) gives: its tail expression, else its first `return x`."""
    if block is None:
        return None
    if block.type != "block":
        return block
    children = [child for child in block.named_children if child.type not in ("line_comment", "block_comment")]
    if children and children[-1].type not in ("let_declaration", "expression_statement") and \
            not children[-1].type.endswith("_item"):
        return children[-1]
    for node in walk(block):
        if node.type == "return_expression" and node.named_children:
            return node.named_children[0]
    return None


ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", '"': '"', "'": "'"}


def _string(src: Source, node: Node | None) -> str | None:
    if node is None or node.type not in ("string_literal", "raw_string_literal"):
        return None
    out = []
    for child in node.named_children:
        text = src.text(child)
        if child.type == "string_content":
            out.append(text)
        elif child.type == "escape_sequence":
            body = text[1:]
            if body.startswith("u{"):
                out.append(chr(int(body[2:-1].replace("_", ""), 16)))
            elif body.startswith("x"):
                out.append(chr(int(body[1:], 16)))
            else:
                out.append(ESCAPES.get(body, "" if body.startswith("\n") else body))
    return "".join(out)


def _unknown(reason: str) -> Unknown:
    return Unknown(safe_text(reason))


def _joined(parts: list) -> list:
    out: list = []
    for item in parts:
        if isinstance(item, Literal) and out and isinstance(out[-1], Literal):
            out[-1] = Literal(out[-1].text + item.text)
        elif not (isinstance(item, Literal) and item.text == ""):
            out.append(item)
    return out or [Literal("")]


def _literal(parts: list) -> str | None:
    return "".join(part.text for part in parts) if all(isinstance(part, Literal) for part in parts) else None


def _scrub(parts: list) -> list:
    """A joined URL as recorded: every literal through ir/sanitize (no literal query value is kept), a query key just
    before a value only known later keeps that value open (`?page=` + Param), unless its name is sensitive (C-03)."""
    out, hide = [], False
    for position, part in enumerate(parts):
        if hide:
            out.append(Literal(REDACTED))
            hide = False
            continue
        if not isinstance(part, Literal):
            out.append(part)
            continue
        later = position + 1 < len(parts) and not isinstance(parts[position + 1], Literal)
        key = re.search(r"[?&][^=&#?]*=$", part.text) if later else None
        out.append(Literal(safe_text(part.text[:key.start()]) + key[0] if key else safe_text(part.text)))
        hide = bool(key and SENSITIVE_PAIR.search(key[0]))
    return _joined(out)


def _with_query(url: list, pairs: list) -> list:
    if not pairs:
        return url
    joiner = "&" if any(isinstance(part, Literal) and "?" in part.text for part in url) else "?"
    out = list(url)
    for position, (key, value) in enumerate(pairs):
        out += [Literal(("&" if position else joiner) + key + "="), value]
    return out


class Crate:
    """The declarations of one crate the reader follows across files: uses, consts and statics, functions, struct
    fields and their initializers, type aliases."""

    def __init__(self, sources: list[Source], aliases: set[str]):
        self.sources = sources
        self.aliases = aliases
        self.consts: dict[str, list] = {}       # name -> [(src, value node | None, type text | None)]
        self.functions: dict[str, list] = {}    # name -> [(src, function_item)]
        self.fields: dict[str, list] = {}       # field -> [(src, struct name, type text)]
        self.derives: dict[str, str] = {}       # struct -> its attributes' text
        self.inits: dict[str, list] = {}        # field -> [(src, value node, function)]
        self.type_aliases: dict[str, tuple] = {}
        self.blocking_used = False
        self._bindings: dict = {}
        self._sites: dict = {}
        self._macros: dict = {}
        for src in sources:
            self._read(src)

    # ---------- declarations ----------

    def _read(self, src: Source) -> None:
        for node in walk(src.root):
            kind = node.type
            if kind == "use_declaration":
                self._uses(src, node.child_by_field_name("argument"), "")
            elif kind in ("const_item", "static_item"):
                name = src.text(node.child_by_field_name("name"))
                self.consts.setdefault(name, []).append(
                    (src, node.child_by_field_name("value"), src.text(node.child_by_field_name("type"))))
            elif kind == "macro_invocation" and src.text(node.child_by_field_name("macro")).endswith("lazy_static"):
                for name, type_text in re.findall(r"static\s+ref\s+(\w+)\s*:\s*([^=]+?)\s*=", src.text(node)):
                    self.consts.setdefault(name, []).append((src, None, type_text))
            elif kind == "function_item":
                self.functions.setdefault(src.text(node.child_by_field_name("name")), []).append((src, node))
            elif kind == "struct_item":
                name = src.text(node.child_by_field_name("name"))
                attributes, previous = [], node.prev_named_sibling
                while previous is not None and previous.type == "attribute_item":
                    attributes.append(src.text(previous))
                    previous = previous.prev_named_sibling
                self.derives[name] = " ".join(attributes)
                body = node.child_by_field_name("body")
                for declaration in (body.named_children if body is not None else []):
                    if declaration.type == "field_declaration":
                        self.fields.setdefault(src.text(declaration.child_by_field_name("name")), []).append(
                            (src, name, src.text(declaration.child_by_field_name("type"))))
            elif kind in ("field_initializer", "shorthand_field_initializer"):
                name = src.text(node.child_by_field_name("field") or node.named_children[0])
                value = node.child_by_field_name("value") or node.named_children[0]
                self.inits.setdefault(name, []).append((src, value, _function_of(node)))
            elif kind == "type_item":
                self.type_aliases[src.text(node.child_by_field_name("name"))] = \
                    (src, src.text(node.child_by_field_name("type")))
            elif kind == "attribute_item" and TEST_ATTRIBUTE.match(src.text(node)):
                item = node.next_named_sibling
                while item is not None and item.type in ("attribute_item", "line_comment", "block_comment"):
                    item = item.next_named_sibling
                if item is not None:
                    src.excluded.append((item.start_byte, item.end_byte))

    def _uses(self, src: Source, node: Node | None, prefix: str) -> None:
        if node is None:
            return
        join = (lambda tail: f"{prefix}::{tail}" if prefix else tail)
        kind = node.type
        if kind in ("identifier", "scoped_identifier", "crate", "super"):
            path = join(src.text(node))
            src.uses[path.rsplit("::", 1)[-1]] = path
        elif kind == "self":
            src.uses[prefix.rsplit("::", 1)[-1]] = prefix
        elif kind == "use_as_clause":
            src.uses[src.text(node.child_by_field_name("alias"))] = join(src.text(node.child_by_field_name("path")))
        elif kind == "scoped_use_list":
            path = node.child_by_field_name("path")
            self._uses(src, node.child_by_field_name("list"), join(src.text(path)) if path is not None else prefix)
        elif kind == "use_list":
            for child in node.named_children:
                self._uses(src, child, prefix)
        elif kind == "use_wildcard":
            src.globs.append(join(src.text(node).removesuffix("*").rstrip(":")))

    def canon(self, src: Source, text: str) -> str:
        """A path as the crate root sees it: `rq::Client` with `use reqwest as rq` -> reqwest::Client."""
        text = re.sub(r"::<.*?>|<.*", "", re.sub(r"\s+", "", text))
        parts = [part for part in text.split("::") if part]
        for _ in range(6):
            while parts and parts[0] in ("crate", "self", "super"):
                parts.pop(0)
            if not parts:
                return ""
            head = parts[0]
            if head in src.uses:
                expanded = [part for part in src.uses[head].split("::") if part] + parts[1:]
                if expanded == parts:
                    break
                parts = expanded
            elif head in self.type_aliases and "<" not in self.type_aliases[head][1]:
                alias_src, alias = self.type_aliases[head]
                parts = self.canon(alias_src, alias).split("::") + parts[1:]
                break
            else:
                break
        if parts and parts[0] in self.aliases:
            parts[0] = "reqwest"
        if len(parts) == 1 and parts[0] in REQWEST_NAMES:
            for glob in src.globs:
                prefix = self.canon(src, glob) if glob else ""
                if prefix.startswith("reqwest"):
                    return f"{prefix}::{parts[0]}"
        return "::".join(parts)

    def type_kind(self, src: Source, text: str | None, depth: int = 0) -> tuple[str, bool] | None:
        """(client | client-builder | builder | request | url, blocking) a declared type names, through wrappers
        (Arc<Client>, OnceLock<Client>, &'static Client, Result<RequestBuilder, E>)."""
        for token in re.findall(r"(?:::)?[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*", text or ""):
            path = self.canon(src, token)
            for table, what in ((CLIENTS, "client"), (CLIENT_BUILDERS, "client-builder"),
                                (REQUEST_BUILDERS, "builder"), (REQUESTS, "request")):
                if path in table:
                    return what, table[path]
            if path in URLS:
                return "url", False
            if "::" not in token and token in self.type_aliases and depth < 4:
                found = self.type_kind(*self.type_aliases[token], depth + 1)
                if found:
                    return found
        return None

    # ---------- names ----------

    def bindings(self, src: Source, function: Node | None) -> tuple[list[Binding], dict[str, Parameter]]:
        key = (src.path, function.start_byte if function is not None else -1)
        if key in self._bindings:
            return self._bindings[key]
        lets, params = [], {}
        if function is not None:
            index = 0
            for parameter in (function.child_by_field_name("parameters") or function).named_children:
                if parameter.type != "parameter":
                    continue
                pattern, type_text = parameter.child_by_field_name("pattern"), \
                    src.text(parameter.child_by_field_name("type"))
                extractor = src.text(pattern.child_by_field_name("type")).rsplit("::", 1)[-1] \
                    if pattern is not None and pattern.type == "tuple_struct_pattern" else None
                for node in walk(pattern) if pattern is not None else []:
                    if node.type == "identifier" and not _same(node, pattern.child_by_field_name("type")):
                        params[src.text(node)] = Parameter(src.text(node), type_text, extractor, index)
                index += 1
            for node in walk(function.child_by_field_name("body") or function):
                if node.type != "let_declaration":
                    continue
                pattern, value = node.child_by_field_name("pattern"), node.child_by_field_name("value")
                type_text = src.text(node.child_by_field_name("type")) or None
                if pattern is None:
                    continue
                if pattern.type == "identifier":
                    lets.append(Binding(src.text(pattern), value, node.start_byte, node.end_byte, None, type_text))
                elif pattern.type == "tuple_pattern":
                    for position, item in enumerate(pattern.named_children):
                        if item.type == "identifier":
                            lets.append(Binding(src.text(item), value, node.start_byte, node.end_byte, position))
        self._bindings[key] = (lets, params)
        return lets, params

    def lookup(self, scope: Scope, name: str):
        """("arg", (node, scope)) | ("let", Binding) | ("param", Parameter) | ("const", (src, value, type)) | None.
        shortcut: lets are matched by name and position in the function, not by block; read scopes if that misleads."""
        if scope.args and name in scope.args:
            return "arg", scope.args[name]
        lets, params = self.bindings(scope.src, scope.function)
        found = [binding for binding in lets if binding.name == name and binding.end <= scope.at]
        if found:
            return "let", found[-1]
        if name in params:
            return "param", params[name]
        consts = self.consts.get(name, [])
        # shortcut: a const of another module is found by its name when the crate has one of it; follow module paths
        # if same-named consts turn up
        consts = [item for item in consts if item[0] is scope.src] or consts
        if len(consts) == 1:
            return "const", consts[0]
        return None

    def call_sites(self, name: str) -> list:
        """(src, call node) of every call of a function the crate defines once."""
        if name not in self._sites:
            sites = []
            if len(self.functions.get(name, [])) == 1 and name not in NOT_HELPERS:
                for src in self.sources:
                    for node in walk(src.root):
                        if node.type != "call_expression" or src.in_test(node.start_byte):
                            continue
                        function = node.child_by_field_name("function")
                        text = src.text(function.child_by_field_name("field")) if function is not None and \
                            function.type == "field_expression" else src.text(function).rsplit("::", 1)[-1]
                        if text == name:
                            sites.append((src, node))
            self._sites[name] = sites
        return self._sites[name]

    def argument(self, scope: Scope, parameter: Parameter):
        """(argument node, caller scope) of a parameter, when its function is called from one place.
        shortcut: several call sites leave the parameter a Param; record one request per site if that turns up."""
        if scope.function is None:
            return None
        sites = self.call_sites(scope.src.text(scope.function.child_by_field_name("name")))
        if len(sites) != 1:
            return None
        src, call = sites[0]
        function = call.child_by_field_name("function")
        has_self = any(child.type == "self_parameter" for child in
                       (scope.function.child_by_field_name("parameters") or scope.function).named_children)
        index = parameter.index + (1 if has_self and function.type != "field_expression" else 0)
        args = _args(call)
        return (args[index], scope.enter(src, _function_of(call), call.start_byte)) if index < len(args) else None

    def macro_args(self, src: Source, node: Node) -> list[Node]:
        """The arguments of a macro read as expressions (tree-sitter keeps a macro's body as tokens)."""
        tree = next((child for child in node.children if child.type == "token_tree"), None)
        if tree is None:
            return []
        inner = tree.text[1:-1]
        if inner not in self._macros:
            root = PARSER.parse(WRAP + inner + b");}").root_node
            call = next((item for item in walk(root) if item.type == "call_expression"), None)
            self._macros[inner] = _args(call) if call is not None else []
        return self._macros[inner]

    # ---------- clients, builders, requests ----------

    def kind(self, node: Node | None, scope: Scope) -> Kind | None:
        if node is None or scope.depth > MAX_DEPTH:
            return None
        scope = replace(scope, depth=scope.depth + 1)
        node = _strip(node)
        kind, src = node.type, scope.src
        if kind == "await_expression":
            return None
        if kind in ("identifier", "self"):
            return self._kind_name(src.text(node), scope)
        if kind == "scoped_identifier":
            path = self.canon(src, src.text(node))
            head, _, last = path.rpartition("::")
            if head in CLIENTS and last in ("new", "default"):          # Lazy::new(Client::new)
                return Kind("client", CLIENTS[head])
            return self._kind_name(last, scope, const_only=True)
        if kind == "field_expression":
            found = {self.type_kind(item_src, type_text) for item_src, _, type_text in
                     self.fields.get(src.text(node.child_by_field_name("field")), [])}
            if len(found) == 1 and None not in found:
                what, blocking = found.pop()
                return Kind(what, blocking) if what in ("client", "client-builder") else None
            return None
        if kind == "closure_expression":
            return self.kind(_tail(node.child_by_field_name("body")), scope)
        if kind == "block":
            return self.kind(_tail(node), scope)
        if kind == "call_expression":
            return self._kind_call(node, scope)
        return None

    def _kind_name(self, name: str, scope: Scope, const_only: bool = False) -> Kind | None:
        found = self.lookup(scope, name) if not const_only else \
            (("const", self.consts[name][0]) if len(self.consts.get(name, [])) == 1 else None)
        if found is None:
            return None
        how, item = found
        if how == "arg":
            return self.kind(item[0], replace(item[1], depth=scope.depth, notes=scope.notes))
        if how == "let":
            # shortcut: a builder reassigned in a branch with another method keeps its let's; list the candidates
            # (R-RQ-17 edge) when that turns up
            declared = self.type_kind(scope.src, item.type) if item.type else None
            if declared and declared[0] == "client":
                return Kind("client", declared[1])
            found = self.kind(item.value, replace(scope, at=item.start))
            if found is not None and item.index is not None:
                if found.what != "split":
                    return None
                return Kind("client", found.blocking) if item.index == 0 else \
                    Kind("request", found.blocking, found.req)
            if found is not None and found.what == "request":
                return Kind("request", found.blocking, self._request_changes(item, scope, found.req))
            return found
        if how == "param":
            declared = self.type_kind(scope.src, item.type)
            if declared is None:
                return None
            if declared[0] in ("client", "client-builder"):
                return Kind(*declared)
            if declared[0] in ("builder", "request"):
                argument = self.argument(scope, item)
                if argument is not None:
                    return self.kind(argument[0], replace(argument[1], notes=scope.notes))
                return Kind(declared[0], declared[1], Req(None, [_unknown(
                    f"the request is the parameter {item.name} of a function not called from exactly one place")],
                    blocking=declared[1]))
            return None
        item_src, value, type_text = item
        declared = self.type_kind(item_src, type_text) if type_text else None
        if declared:
            return Kind(*declared) if declared[0] in ("client", "client-builder") else None
        return self.kind(value, scope.enter(item_src, None, 0)) if value is not None else None

    def _kind_call(self, node: Node, scope: Scope) -> Kind | None:
        src, args = scope.src, _args(node)
        function = node.child_by_field_name("function")
        if function is not None and function.type == "generic_function":
            function = function.child_by_field_name("function")
        if function is None:
            return None
        if function.type == "field_expression":
            method = src.text(function.child_by_field_name("field"))
            receiver = function.child_by_field_name("value")
            found = self.kind(receiver, scope)
            if found is None:
                return self._helper(method, node, args, scope, True) if method not in NOT_HELPERS else None
            if found.what == "client":
                if method in VERBS and len(args) == 1:
                    return Kind("builder", found.blocking, self._req(method.upper(), None, args[0], scope,
                                                                     found.blocking))
                if method == "request" and len(args) == 2:
                    verb, reason = self.method(args[0], scope)
                    return Kind("builder", found.blocking, self._req(verb, reason, args[1], scope, found.blocking))
                return found if method in THROUGH or (method == "get" and not args) else None
            if found.what == "client-builder":
                return Kind("client", found.blocking) if method == "build" else found
            if found.what == "builder":
                if method == "query" and args:
                    req = replace(found.req, url=_with_query(found.req.url, self._query(args[0], scope)))
                    return Kind("builder", found.blocking, req)
                if method in MODIFIERS or method in THROUGH:
                    return found
                if method in ("build", "build_split"):
                    return Kind("request" if method == "build" else "split", found.blocking, found.req)
                return None
            return found if method in THROUGH else None
        path = self.canon(src, src.text(function))
        head, _, last = path.rpartition("::")
        if head in CLIENTS and last in ("new", "default"):
            return Kind("client", CLIENTS[head])
        if head in CLIENTS and last == "builder":
            return Kind("client-builder", CLIENTS[head])
        if head in CLIENT_BUILDERS and last in ("new", "default"):
            return Kind("client-builder", CLIENT_BUILDERS[head])
        if head in REQUESTS and last == "new" and len(args) == 2:
            verb, reason = self.method(args[0], scope)
            return Kind("request", REQUESTS[head], self._req(verb, reason, args[1], scope, REQUESTS[head]))
        if args and (path in WRAPPERS or head.rsplit("::", 1)[-1] in WRAPPERS | {"Lazy", "LazyLock", "OnceCell"}):
            return self.kind(args[0], scope)                        # Arc::new(c), Some(c), Lazy::new(|| ..)
        return self._helper(last or path, node, args, scope, False) if (last or path) not in NOT_HELPERS else None

    def _helper(self, name: str, node: Node, args: list, scope: Scope, method_call: bool) -> Kind | None:
        """A function of the crate returning a client, a builder or a request (R-RQ-17); its parameters take this
        call's arguments."""
        definitions = self.functions.get(name, [])
        if len(definitions) != 1:
            return None                         # shortcut: same-named methods of several impls are not told apart
        src, function = definitions[0]
        declared = self.type_kind(src, src.text(function.child_by_field_name("return_type")))
        if declared is None or declared[0] == "url":
            return None
        if declared[0] in ("client", "client-builder"):
            return Kind(*declared)
        callee = self._callee(src, function, args, scope, method_call)
        return self.kind(_tail(function.child_by_field_name("body")), callee)

    def _callee(self, src: Source, function: Node, args: list, scope: Scope, method_call: bool) -> Scope:
        _, params = self.bindings(src, function)
        has_self = any(child.type == "self_parameter" for child in
                       (function.child_by_field_name("parameters") or function).named_children)
        offset = 1 if has_self and not method_call else 0
        bound = {name: (args[item.index + offset], scope) for name, item in params.items()
                 if item.index + offset < len(args)}
        return scope.enter(src, function, function.end_byte, bound)

    def _request_changes(self, binding: Binding, scope: Scope, req: Req) -> Req:
        """*req.method_mut() = .. / *req.url_mut() = .. between the let and the use (R-RQ-15)."""
        if req is None or scope.function is None:
            return req
        for node in walk(scope.function):
            if not binding.end <= node.start_byte < scope.at:
                continue
            if node.type == "assignment_expression":
                left = _strip(node.child_by_field_name("left"))
                target = left.child_by_field_name("function") if left is not None and \
                    left.type == "call_expression" else None
                if target is not None and target.type == "field_expression" and \
                        scope.src.text(target.child_by_field_name("value")) == binding.name:
                    changed = scope.src.text(target.child_by_field_name("field"))
                    right = node.child_by_field_name("right")
                    if changed == "method_mut":
                        verb, reason = self.method(right, replace(scope, at=node.start_byte))
                        req = replace(req, method=verb, reasons=req.reasons + ([reason] if reason else []))
                    elif changed == "url_mut":
                        new = self._req(req.method, None, right, replace(scope, at=node.start_byte), req.blocking)
                        req = replace(new, reasons=req.reasons + new.reasons)
            elif node.type == "field_expression" and scope.src.text(node.child_by_field_name("field")) == "url_mut" \
                    and scope.src.text(node.child_by_field_name("value")) == binding.name and \
                    node.parent is not None and node.parent.parent is not None and \
                    node.parent.parent.type == "field_expression":
                req = replace(req, reasons=req.reasons + [
                    f"{binding.name}.url_mut() changes the URL in a way not read; the URL the builder set is kept"])
        return req

    def _req(self, method: str | None, reason: str | None, url_node: Node | None, scope: Scope, blocking: bool) -> Req:
        url, base, join = self.url(url_node, scope) if url_node is not None else ([Unknown("no URL")], None, "append")
        return Req(method, url, base, join, blocking, [reason] if reason else [])

    def method(self, node: Node | None, scope: Scope) -> tuple[str | None, str | None]:
        """Method::PATCH, Method::from_bytes(b"PURGE"), "GET".parse::<Method>() (R-RQ-13); (None, reason) otherwise."""
        src = scope.src
        node = _strip(node)
        if node is None or scope.depth > MAX_DEPTH:
            return None, "method is not known"
        text = src.text(node)
        if node.type == "scoped_identifier" and re.fullmatch(r"(?:\w+::)*Method::[A-Z]+", text):
            return text.rsplit("::", 1)[-1], None
        literal = re.search(r"\"([A-Za-z]+)\"", text)
        if node.type == "call_expression" and literal and re.search(r"from_bytes|parse|try_from|from_str", text):
            return literal[1].upper(), None
        if node.type == "identifier":
            found = self.lookup(scope, text)
            if found and found[0] == "let" and found[1].value is not None:
                return self.method(found[1].value, replace(scope, at=found[1].start, depth=scope.depth + 1))
            if found and found[0] == "arg":
                return self.method(found[1][0], replace(found[1][1], depth=scope.depth + 1))
            if found and found[0] == "const" and found[1][1] is not None:
                return self.method(found[1][1], scope.enter(found[1][0], None, 0))
            if found and found[0] == "param":
                argument = self.argument(scope, found[1])
                if argument is not None:
                    return self.method(*argument)
        return None, f"method is runtime value: {safe_text(text[:60])}"

    def _query(self, node: Node | None, scope: Scope) -> list:
        """.query(&[("page", p), ("api_key", k)]) -> [(key, fragment)]: a sensitive key's value is never kept."""
        node = _strip(node)
        if node is not None and node.type == "identifier":
            found = self.lookup(scope, scope.src.text(node))
            node = _strip(found[1].value) if found and found[0] == "let" else None
        if node is not None and node.type == "macro_invocation":
            items = self.macro_args(scope.src, node)
        else:
            items = node.named_children if node is not None and node.type in ("array_expression",
                                                                             "tuple_expression") else []
        if node is not None and node.type == "tuple_expression":
            items = [node]
        pairs = []
        for item in items:
            parts = item.named_children if item.type == "tuple_expression" else []
            key = _string(scope.src, _strip(parts[0])) if len(parts) == 2 else None
            if not key:
                continue
            value = _string(scope.src, _strip(parts[1]))
            if value is None and _strip(parts[1]).type == "integer_literal":
                value = scope.src.text(_strip(parts[1]))
            pairs.append((key, Literal(REDACTED) if SENSITIVE_QUERY.search(key) else
                          Literal(value) if value is not None else Param(key)))
        return pairs

    # ---------- URL values ----------

    def _is_url(self, node: Node | None, scope: Scope) -> bool:
        node = _strip(node)
        if node is None or scope.depth > MAX_DEPTH:
            return False
        src = scope.src
        if node.type == "call_expression":
            function = node.child_by_field_name("function")
            if function is not None and function.type == "generic_function":
                return "Url" in src.text(function.child_by_field_name("type_arguments"))
            if function is not None and function.type == "field_expression":
                method = src.text(function.child_by_field_name("field"))
                return method in ("join", "clone", "unwrap", "expect", "to_owned", "into", "as_ref", "borrow") and \
                    self._is_url(function.child_by_field_name("value"), replace(scope, depth=scope.depth + 1))
            return self.canon(src, src.text(function)).rsplit("::", 1)[0] in URLS
        if node.type == "identifier":
            found = self.lookup(scope, src.text(node))
            if found is None:
                return False
            if found[0] == "let":
                return (self.type_kind(src, found[1].type) or ("",))[0] == "url" or \
                    self._is_url(found[1].value, replace(scope, at=found[1].start, depth=scope.depth + 1))
            if found[0] == "param":
                return (self.type_kind(src, found[1].type) or ("",))[0] == "url"
            if found[0] == "arg":
                return self._is_url(found[1][0], replace(found[1][1], depth=scope.depth + 1))
            return (self.type_kind(found[1][0], found[1][2]) or ("",))[0] == "url"
        if node.type == "field_expression":
            return any((self.type_kind(item_src, text) or ("",))[0] == "url" for item_src, _, text in
                       self.fields.get(src.text(node.child_by_field_name("field")), []))
        return False

    def url(self, node: Node | None, scope: Scope) -> tuple[list, list | None, str]:
        """(url fragments, base fragments, join) of a request URL: `base.join(path)` keeps its base for an RFC 3986
        join (R-RQ-36), anything else is one fragment list."""
        node = _strip(node)
        src = scope.src
        if node is not None and node.type == "identifier" and scope.depth <= MAX_DEPTH:
            found = self.lookup(scope, src.text(node))
            if found and found[0] == "let" and found[1].value is not None and self._is_url(node, scope) and \
                    not self._changed(found[1], scope):
                return self.url(found[1].value, replace(scope, at=found[1].start, depth=scope.depth + 1))
        if node is not None and node.type == "call_expression":
            function = node.child_by_field_name("function")
            args = _args(node)
            if function is not None and function.type == "field_expression":
                method = src.text(function.child_by_field_name("field"))
                receiver = function.child_by_field_name("value")
                if method in ("as_str", "clone", "to_owned", "unwrap", "expect", "into") or \
                        (method == "parse" and self._is_url(node, scope)):
                    return self.url(receiver, replace(scope, depth=scope.depth + 1))
                if method == "join" and len(args) == 1 and self._is_url(receiver, scope):
                    base, inner, _ = self.url(receiver, replace(scope, depth=scope.depth + 1))
                    if inner is not None:
                        joined = _literal(inner), _literal(base)
                        base = [Literal(urljoin(*joined))] if None not in joined else \
                            [_unknown("Url::join on a joined URL whose base is not known")]
                    relative = self.fragments(args[0], scope)
                    known = _literal(base), _literal(relative)
                    if None not in known:
                        return [Literal(urljoin(*known))], None, "append"
                    return relative, base, "rfc3986"
            elif function is not None and args and \
                    self.canon(src, src.text(function)).rsplit("::", 1)[0] in URLS:
                return self.url(args[0], replace(scope, depth=scope.depth + 1))          # Url::parse(x)
        return self.fragments(node, scope), None, "append"

    def fragments(self, node: Node | None, scope: Scope) -> list:
        if node is None:
            return [Unknown("no value")]
        if scope.depth > MAX_DEPTH:
            return [Unknown("value is too deeply nested")]
        scope = replace(scope, depth=scope.depth + 1)
        src = scope.src
        text = _string(src, node)
        if text is not None:
            return [Literal(text)]
        kind = node.type
        if kind in ("integer_literal", "boolean_literal", "float_literal"):
            return [Literal(src.text(node))]
        if kind == "char_literal":
            return [Literal(src.text(node)[1:-1])]
        if kind in ("reference_expression", "parenthesized_expression", "try_expression", "await_expression",
                    "unary_expression", "type_cast_expression"):
            inner = node.child_by_field_name("value") or (node.named_children[0] if node.named_children else None)
            return self.fragments(inner, scope)
        if kind == "identifier":
            return self._name(src.text(node), scope)
        if kind == "scoped_identifier":
            last = src.text(node).rsplit("::", 1)[-1]
            return self._name(last, scope, const_only=True)
        if kind == "field_expression":
            return self._field(node, scope)
        if kind == "binary_expression" and src.text(node.child_by_field_name("operator")) == "+":
            return _joined(self.fragments(node.child_by_field_name("left"), scope) +
                           self.fragments(node.child_by_field_name("right"), scope))
        if kind == "macro_invocation":
            return self._macro(node, scope)
        if kind == "match_expression":
            return self._option_env_match(node, scope)
        if kind in ("block", "closure_expression"):
            return self.fragments(_tail(node if kind == "block" else node.child_by_field_name("body")), scope)
        if kind == "call_expression":
            return self._call_value(node, scope)
        if kind in ("if_expression", "match_expression"):
            return [Unknown("value depends on a branch")]
        return [_unknown(f"{kind} is not a static value")]

    def _name(self, name: str, scope: Scope, const_only: bool = False) -> list:
        found = (("const", self.consts[name][0]) if len(self.consts.get(name, [])) == 1 else None) if const_only \
            else self.lookup(scope, name)
        if found is None:
            return [_unknown(f"value of {name} is not known")]
        how, item = found
        if how == "arg":
            return self.fragments(item[0], replace(item[1], depth=scope.depth, notes=scope.notes))
        if how == "let":
            value = self.fragments(item.value, replace(scope, at=item.start)) if item.value is not None else \
                [_unknown(f"{name} is declared without a value")]
            return self._mutated(value, item, scope)
        if how == "param":
            if item.extractor in EXTRACTORS or (item.extractor is None and
                                                re.search(r"\b(?:" + "|".join(EXTRACTORS) + r")\b", item.type)):
                return [Param(name)]
            argument = self.argument(scope, item)
            if argument is not None:
                return self.fragments(argument[0], replace(argument[1], depth=scope.depth, notes=scope.notes))
            return [Param(name)]
        item_src, value, _ = item
        return self.fragments(value, scope.enter(item_src, None, 0)) if value is not None else \
            [_unknown(f"value of {name} is not known")]

    def _changed(self, binding: Binding, scope: Scope) -> bool:
        return any(True for _ in self._changes(binding, scope))

    def _changes(self, binding: Binding, scope: Scope):
        """(order, node, what) of the statements changing a let between it and the use: push_str, +=, =, set_path,
        query_pairs_mut().append_pair, path_segments_mut().push (R-RQ-36, R-RQ-37)."""
        if scope.function is None:
            return
        found = []
        for node in walk(scope.function):
            if not binding.end <= node.start_byte < scope.at:
                continue
            if node.type in ("assignment_expression", "compound_assignment_expr") and \
                    scope.src.text(node.child_by_field_name("left")) == binding.name:
                found.append((node.start_byte, node, "=" if node.type == "assignment_expression" else "+="))
            elif node.type == "call_expression":
                function = node.child_by_field_name("function")
                if function is None or function.type != "field_expression":
                    continue
                method = scope.src.text(function.child_by_field_name("field"))
                chain = scope.src.text(function.child_by_field_name("value"))
                root = re.match(r"\w+", chain)
                if not root or root[0] != binding.name:
                    continue
                if method in ("push_str", "push", "set_path") and chain == binding.name:
                    found.append((function.child_by_field_name("field").start_byte, node, method))
                elif method == "append_pair" and "query_pairs_mut" in chain:
                    found.append((function.child_by_field_name("field").start_byte, node, method))
                elif method == "push" and "path_segments_mut" in chain:
                    found.append((function.child_by_field_name("field").start_byte, node, "segment"))
        yield from sorted(found, key=lambda item: item[0])

    def _mutated(self, value: list, binding: Binding, scope: Scope) -> list:
        query = []
        for _, node, what in self._changes(binding, scope):
            here = replace(scope, at=node.start_byte)
            args = _args(node)
            if what == "=":
                value, query = self.fragments(node.child_by_field_name("right"), here), []
            elif what == "+=":
                value = value + self.fragments(node.child_by_field_name("right"), here)
            elif what == "push_str" and args:
                value = value + self.fragments(args[0], here)
            elif what == "push" and args:
                value = value + self.fragments(args[0], here)
            elif what == "segment" and args:          # shortcut: one segment after a /, not Url's empty-segment rules
                slash = [] if isinstance(value[-1], Literal) and value[-1].text.endswith("/") else [Literal("/")]
                value = value + slash + self.fragments(args[0], here)
            elif what == "set_path" and args:
                first = value[0] if value else None
                if isinstance(first, Literal) and "://" in first.text:
                    parts = urlsplit(first.text)
                    path = self.fragments(args[0], here)
                    lead = [] if isinstance(path[0], Literal) and path[0].text.startswith("/") else [Literal("/")]
                    value, query = [Literal(f"{parts.scheme}://{parts.netloc}")] + lead + path, []
                else:
                    value = [Unknown("set_path on a URL whose address is not known")]
            elif what == "append_pair" and len(args) == 2:
                key = _string(scope.src, _strip(args[0]))
                if key:
                    literal = _string(scope.src, _strip(args[1]))
                    query.append((key, Literal(REDACTED) if SENSITIVE_QUERY.search(key) else
                                  Literal(literal) if literal is not None else Param(key)))
        return _with_query(_joined(value), query)

    def _field(self, node: Node, scope: Scope) -> list:
        """cfg.payment_url: a request extractor's field (Param), envy (EnvRef), the struct literal that sets it, or
        Unknown naming the config struct (R-RQ-38)."""
        src = scope.src
        name = src.text(node.child_by_field_name("field"))
        owner = _strip(node.child_by_field_name("value"))
        if owner is not None and owner.type == "identifier":
            found = self.lookup(scope, src.text(owner))
            if found and found[0] == "param" and (found[1].extractor in EXTRACTORS or re.search(
                    r"\b(?:" + "|".join(EXTRACTORS) + r")\b", found[1].type)):
                return [Param(name)]
            if found and found[0] == "let" and found[1].value is not None:
                envy = re.search(r"envy::(?:prefixed\(\s*\"([^\"]*)\"\s*\)\s*\.\s*)?from_env\b", src.text(found[1].value))
                if envy:
                    return [EnvRef((envy[1] or "") + name.upper())]
        inits = self.inits.get(name, [])
        if inits:
            values = [self.fragments(value, scope.enter(item_src, function, value.start_byte))
                      for item_src, value, function in inits[:4]]
            if len(inits) <= 4 and all(item == values[0] for item in values):
                return values[0]
            return [_unknown(f"field {name} is set in several places")]
        structs = [struct for _, struct, _ in self.fields.get(name, [])]
        if any("Deserialize" in self.derives.get(struct, "") for struct in structs):
            return [_unknown(f"config struct field: {structs[0]}.{name}")]
        return [_unknown(f"value of field {name} is not known")]

    def _macro(self, node: Node, scope: Scope) -> list:
        src = scope.src
        name = src.text(node.child_by_field_name("macro")).rsplit("::", 1)[-1]
        args = self.macro_args(src, node)
        if name in ("format", "format_args"):
            return self._format(args, scope)
        if name == "concat":
            return _joined([part for arg in args for part in self.fragments(arg, scope)])
        if name in ("env", "option_env"):
            key = _string(src, args[0]) if args else None
            if not key:
                return [Unknown(f"{name}! without a literal name")]
            scope.notes.append(f"{key} is read when the crate is compiled ({name}!), not from the deployment")
            return [EnvRef(key)]
        return [_unknown(f"value of {name}! is not static")]

    def _format(self, args: list, scope: Scope) -> list:
        """format!("{}/items/{id}", base): the literal parts, each placeholder replaced by its argument (R-RQ-31)."""
        pattern = _string(scope.src, args[0]) if args else None
        if pattern is None:
            return [Unknown("format! without a literal format string")]
        positional = [arg for arg in args[1:] if arg.type != "assignment_expression"]
        named = {scope.src.text(arg.child_by_field_name("left")): arg.child_by_field_name("right")
                 for arg in args[1:] if arg.type == "assignment_expression"}
        out, index = [], 0
        for literal, placeholder in re.findall(r"((?:[^{}]|\{\{|\}\})*)(\{[^{}]*\}|$)", pattern):
            if literal:
                out.append(Literal(literal.replace("{{", "{").replace("}}", "}")))
            if not placeholder:
                continue
            key = placeholder[1:-1].split(":", 1)[0].strip()
            if key == "":
                argument, index = (positional[index] if index < len(positional) else None), index + 1
                out += self.fragments(argument, scope) if argument is not None else [Unknown("format! argument missing")]
            elif key.isdigit():
                out += self.fragments(positional[int(key)], scope) if int(key) < len(positional) else \
                    [Unknown("format! argument missing")]
            elif key in named:
                out += self.fragments(named[key], scope)
            else:                                      # captured from the scope: format!("{base}/x")
                out += self._name(key, scope)
        return _joined(out)

    def _option_env_match(self, node: Node, scope: Scope) -> list:
        """match option_env!("X") { Some(v) => v, None => "d" } (R-RQ-35)."""
        value = _strip(node.child_by_field_name("value"))
        if value is None or value.type != "macro_invocation" or \
                not scope.src.text(value.child_by_field_name("macro")).endswith("option_env"):
            return [Unknown("value depends on a branch")]
        env = self._macro(value, scope)
        default = None
        for arm in walk(node.child_by_field_name("body") or node):
            if arm.type == "match_arm" and scope.src.text(arm.child_by_field_name("pattern")).strip() == "None":
                default = _literal(self.fragments(arm.child_by_field_name("value"), scope))
        if isinstance(env[0], EnvRef) and default is not None:
            return [self._env_default(env[0].name, default)]
        return env

    def _env_default(self, name: str, default: str | None) -> EnvRef:
        """A source default as ir/sanitize keeps a deployment value: a URL without credentials, a secret's REDACTED."""
        return EnvRef(name, safe_env({name: (default, None)})["env:" + name] if default is not None else None)

    def _env(self, node: Node, scope: Scope) -> EnvRef | None:
        """std::env::var("X") with .unwrap() / .expect() / ? / .ok() / .unwrap_or(d) / .unwrap_or_else(|_| d) /
        .unwrap_or_default() (R-RQ-33), option_env!("X").unwrap_or(d) (R-RQ-35)."""
        src, default, current = scope.src, None, node
        while current is not None:
            if current.type == "macro_invocation" and src.text(current.child_by_field_name("macro")).endswith("option_env"):
                env = self._macro(current, scope)[0]
                return self._env_default(env.name, default) if isinstance(env, EnvRef) else None
            if current.type != "call_expression":
                return None
            function = current.child_by_field_name("function")
            args = _args(current)
            if function is None:
                return None
            if function.type == "field_expression":
                name = src.text(function.child_by_field_name("field"))
                if name in ("unwrap_or", "unwrap_or_else") and args:
                    value = args[0]
                    if value.type == "closure_expression":
                        value = _tail(value.child_by_field_name("body"))
                    default = _literal(self.fragments(value, scope)) if value is not None else None
                elif name == "unwrap_or_default":
                    default = ""
                elif name not in ("unwrap", "expect", "ok", *STRING_THROUGH):
                    return None
                current = _strip(function.child_by_field_name("value"))
                continue
            if re.fullmatch(r"(?:std::)?env::var|dotenvy?::var", self.canon(src, src.text(function))):
                key = _string(src, _strip(args[0])) if args else None
                return self._env_default(key, default) if key else None
            return None
        return None

    def _call_value(self, node: Node, scope: Scope) -> list:
        src, args = scope.src, _args(node)
        env = self._env(node, scope)
        if env is not None:
            return [env]
        function = node.child_by_field_name("function")
        if function is not None and function.type == "generic_function":
            function = function.child_by_field_name("function")
        if function is None:
            return [Unknown("call without a function")]
        if function.type == "field_expression":
            method = src.text(function.child_by_field_name("field"))
            receiver = _strip(function.child_by_field_name("value"))
            if method in STRING_THROUGH:
                return self.fragments(receiver, scope)
            if method == "join" and len(args) == 1 and receiver is not None and \
                    (receiver.type == "array_expression" or (receiver.type == "macro_invocation" and
                                                             src.text(receiver).startswith("vec"))):
                items = receiver.named_children if receiver.type == "array_expression" else \
                    self.macro_args(src, receiver)
                separator = self.fragments(args[0], scope)
                out = []
                for position, item in enumerate(items):
                    out += (separator if position else []) + self.fragments(item, scope)
                return _joined(out)
            if method == "join" and self._is_url(receiver, scope):
                url, base, _ = self.url(node, scope)
                return url if base is None else [_unknown("Url::join with a base that is not known")]
            if method in ("trim_end_matches", "trim_start_matches", "trim_matches", "trim", "trim_end") :
                inner = self.fragments(receiver, scope)
                literal, strip = _literal(inner), _string(src, args[0]) if args else None
                if literal is not None:
                    chars = strip if strip is not None else (src.text(args[0])[1:-1] if args else None)
                    trimmed = {"trim_end_matches": literal.rstrip, "trim_start_matches": literal.lstrip,
                               "trim_matches": literal.strip, "trim": literal.strip, "trim_end": literal.rstrip}[method]
                    return [Literal(trimmed(chars) if chars else trimmed())]
                return inner                           # shortcut: a trim of an unresolved value is not applied
            return [_unknown(f"value of a call to .{method}() is not static")]
        path = self.canon(src, src.text(function))
        last = path.rsplit("::", 1)[-1]
        if path in ("String::from", "str::to_string", "String::from_str") or \
                path.rsplit("::", 1)[0] in URLS and last in ("parse", "from_str"):
            return self.fragments(args[0], scope) if args else [Unknown("no value")]
        if path == "String::new":
            return [Literal("")]
        definitions = self.functions.get(last, [])
        if len(definitions) == 1 and last not in NOT_HELPERS:      # fn base_url() -> String { env::var(..)... }
            item_src, item = definitions[0]
            callee = self._callee(item_src, item, args, scope, False)
            return self.fragments(_tail(item.child_by_field_name("body")), callee)
        return [_unknown(f"value of a call to {src.text(function)[:80]} is not static")]

    # ---------- sends ----------

    def requests(self, src: Source, service: str, ledger: Ledger, issues: list) -> None:
        """Every request the file sends, as a Call fact (sends inside join! / vec! and other macros included)."""
        unread: list = []
        for node, shift, macro in self._call_nodes(src, unread):
            start = node.start_byte + shift
            if src.in_test(start):
                continue
            function = node.child_by_field_name("function")
            if function is None:
                continue
            outer = macro if macro is not None else node
            scope = Scope(src, _function_of(outer), outer.start_byte)
            args = _args(node)
            found = None
            if function.type == "field_expression":
                method = src.text(function.child_by_field_name("field"))
                receiver = function.child_by_field_name("value")
                if method == "send" and not args:
                    found = self.kind(receiver, scope)
                    if found is None and self._untyped(receiver, scope):
                        found = self._guess(receiver, scope)
                    found = found if found is not None and found.what == "builder" else None
                elif method == "execute" and len(args) == 1:
                    client = self.kind(receiver, scope)
                    if client is not None and client.what == "client":
                        request = self.kind(args[0], scope)
                        found = request if request is not None and request.what == "request" else \
                            Kind("request", client.blocking, Req(None, [Unknown("the request executed is not known")],
                                                                 blocking=client.blocking))
            elif self.canon(src, src.text(function)) in GETS:
                blocking = GETS[self.canon(src, src.text(function))]
                found = Kind("builder", blocking, self._req("GET", None, args[0] if args else None, scope, blocking))
            if found is None or found.req is None:
                continue
            if not (found.blocking or macro is not None or self._sent(node, scope)):
                continue                               # a future never awaited nor handed on sends nothing (R-RQ-18)
            if found.blocking:
                self.blocking_used = True
                if scope.function is not None and any(child.type == "function_modifiers" and "async" in src.text(child)
                                                      for child in scope.function.children):
                    issues.append({"code": "REQWEST_NOTE", "at": "/edges",
                                   "detail": f"reqwest blocking request at {src.path}:{src.line(start)} runs inside an "
                                             "async function, where reqwest panics"})
            self._record(src, start, found.req, scope, service, ledger, issues)
        for name, start in unread:
            if not src.in_test(start):
                issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": "/edges",
                               "detail": f"{name}! at {src.path}:{src.line(start)} may send requests this scan does "
                                         "not read (its body is not an expression list)"})

    def _call_nodes(self, src: Source, unread: list):
        """(call node, byte shift to the file, macro node) of the file's calls, and of the calls macros carry; a macro
        whose body is not read (select!, a crate's own macro) and that holds a `.send()` goes to unread."""
        def visit(root, shift, macro):
            for node in walk(root):
                name = src.text(node.child_by_field_name("macro")).rsplit("::", 1)[-1] \
                    if node.type == "macro_invocation" else None
                if node.type == "call_expression":
                    yield node, shift, macro
                elif name is not None and name not in EXPRESSION_MACROS and \
                        re.search(rb"\.\s*send\s*\(\s*\)", node.text):
                    unread.append((name, node.start_byte + shift))
                elif name in EXPRESSION_MACROS:
                    tree = next((child for child in node.children if child.type == "token_tree"), None)
                    args = self.macro_args(src, node)
                    if tree is not None and args:
                        # the reparsed text starts after WRAP; its bytes map back to the token tree's
                        inner_shift = shift + tree.start_byte + 1 - len(WRAP)
                        for arg in args:
                            yield from visit(arg, inner_shift, macro if macro is not None else node)
        yield from visit(src.root, 0, None)

    def _untyped(self, receiver: Node | None, scope: Scope) -> bool:
        """The client of a builder chain has no type the reader knows (not a different library's client)."""
        node = _strip(receiver)
        while node is not None and node.type == "call_expression":
            function = node.child_by_field_name("function")
            if function is None or function.type != "field_expression":
                return False
            node = _strip(function.child_by_field_name("value"))
        if node is None:
            return False
        if node.type == "identifier":
            return self.lookup(scope, scope.src.text(node)) is None
        if node.type == "field_expression":
            return scope.src.text(node.child_by_field_name("field")) not in self.fields
        return False

    def _guess(self, receiver: Node, scope: Scope) -> Kind | None:
        """x.get(url)...send() in a file that uses reqwest, x of no known type: taken for a reqwest Client, with the
        reason (shortcut: a client of a struct outside the crate; read its type when that turns up)."""
        if b"reqwest" not in scope.src.data and not any(alias.encode() in scope.src.data for alias in self.aliases):
            return None
        node = _strip(receiver)
        while node is not None and node.type == "call_expression":
            function = node.child_by_field_name("function")
            method = scope.src.text(function.child_by_field_name("field"))
            args = _args(node)
            if method in VERBS and len(args) == 1:
                req = self._req(method.upper(), None, args[0], scope, False)
                req.reasons.append(f"the client {safe_text(scope.src.text(function.child_by_field_name('value'))[:60])}"
                                   " has no type this scan reads; taken for a reqwest Client")
                return Kind("builder", False, req)
            node = _strip(function.child_by_field_name("value"))
        return None

    def _sent(self, node: Node, scope: Scope) -> bool:
        """An async request runs when its future is awaited, handed to another call or macro, or returned; a future
        dropped in a statement, or kept in a let never used again, is never polled (R-RQ-18, C-05)."""
        current = node
        while True:
            parent = current.parent
            if parent is None:
                return True
            if parent.type == "await_expression":
                return True
            if parent.type in ("try_expression", "parenthesized_expression") or \
                    (parent.type == "field_expression" and _same(parent.child_by_field_name("value"), current)) or \
                    (parent.type == "call_expression" and _same(parent.child_by_field_name("function"), current)):
                current = parent
                continue
            break
        if parent.type == "expression_statement":
            return False
        if parent.type == "let_declaration":
            pattern = parent.child_by_field_name("pattern")
            if pattern is None or pattern.type != "identifier":
                return pattern is not None and pattern.type != "_"
            name = scope.src.text(pattern)
            if name.startswith("_"):
                return False
            for item in walk(scope.function or scope.src.root):
                if item.type == "identifier" and item.start_byte >= parent.end_byte and scope.src.text(item) == name:
                    call = item.parent.parent if item.parent is not None else None
                    if call is not None and call.type == "call_expression" and \
                            scope.src.text(call.child_by_field_name("function")) in ("drop", "std::mem::drop"):
                        continue
                    return True
            return False
        return True

    def _record(self, src: Source, start: int, req: Req, scope: Scope, service: str, ledger: Ledger,
                issues: list) -> None:
        url, base = list(req.url), req.base
        if req.join == "rfc3986" and base is not None and resolve(base, ledger.settings(service)).text is None:
            url = [Unknown("Url::join with unresolved base: trailing slash unknown"), *url]
        url = _scrub(_joined(url))
        base = _scrub(base) if base is not None else None
        reasons = list(dict.fromkeys(safe_text(reason) for reason in req.reasons + scope.notes))
        unknown = next((part for part in url if isinstance(part, Unknown)), None)
        status = Status(UNRESOLVED, unknown.reason) if unknown else \
            Status(PARTIAL, "; ".join(reasons)) if reasons else Status()
        where = Location(src.path, src.line(start), start)
        ledger.call(Call(f"{service}:{src.path}:{start}:-", service, "rust", where, req.method, url, "reqwest",
                         base=base, status=status, join=req.join))
        for reason in reasons:
            issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": "/edges",
                           "detail": f"reqwest request at {src.path}:{where.line}: {reason}"})
