"""reqwest requests of one crate (clients_db.md D.2-D.3, R-RQ-10..39) as shared-IR Call facts.

A request is recorded only where it is sent (R-RQ-16): RequestBuilder::send() that is awaited, handed on (an argument,
join! / vec!, a let used later) or returned (R-RQ-18; blocking: the call itself, R-RQ-20), Client::execute(request)
(R-RQ-15), reqwest::get / reqwest::blocking::get (R-RQ-11). Its method and URL come from the builder wherever it was
made: a let (block scoped; a reassignment in a branch or an if / match yields every option), a helper function
returning it (R-RQ-17), build / build_split / Request::new. A receiver is a reqwest Client only by proof: its path (use
aliases, a renamed crate, type aliases: R-RQ-19) or its declared type (a parameter, a closure parameter, a struct field,
a static: OnceLock / LazyLock / once_cell / lazy_static, a helper's return type: R-RQ-10). A `.send()` shaped like a
reqwest call whose client has no such proof is an issue, never a request.
URL values (R-RQ-30..39): literals, const / static by module path (same module, use, glob use), format! / concat!,
std::env::var with its fallback, String building (+, push_str, +=, [..].join, trims), Url::parse + join (RFC 3986:
Call.join), set_path / append_pair / path_segments_mut (Url's own rules), a struct field set in the crate or read by
envy, request extractors (Param). env! / option_env! are fixed at build time: Unknown, never the runtime environment.
A parameter of the function that sends takes each call site's argument: one request per call site; a call site, a
helper, a struct and a const are the ones its path / receiver type names (module paths, `use`), never one of the same
bare name elsewhere. Where two answers
are possible (branches, several definitions, several call sites of a nested helper) the value is Unknown, or the method
None, with the reason; nothing is chosen arbitrarily.
Every literal passes through ir/sanitize when recorded; headers, bodies and credentials (bearer_auth, basic_auth) are
never read, a query value of a sensitive name is never kept.
"""

import re
from dataclasses import dataclass, field, replace
from urllib.parse import quote, urljoin, urlsplit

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
           "to_owned", "into", "unwrap_or_default", "map_err", "context", "with_context", "wrap_err", "wrap_err_with"}
STRING_THROUGH = {"to_string", "to_owned", "clone", "as_str", "into", "as_ref", "borrow", "unwrap", "expect",
                  "into_string", "parse", "as_deref", "map_err", "context", "with_context", "wrap_err", "wrap_err_with"}
TRIMS = {"trim_end_matches": "end", "trim_end": "end", "trim_start_matches": "start", "trim_start": "start",
         "trim_matches": "both", "trim": "both"}
CLIENTS = {"reqwest::Client": False, "reqwest::blocking::Client": True}
CLIENT_BUILDERS = {"reqwest::ClientBuilder": False, "reqwest::blocking::ClientBuilder": True}
REQUESTS = {"reqwest::Request": False, "reqwest::blocking::Request": True}
REQUEST_BUILDERS = {"reqwest::RequestBuilder": False, "reqwest::blocking::RequestBuilder": True}
URLS = {"reqwest::Url", "url::Url"}
GETS = {"reqwest::get": False, "reqwest::blocking::get": True}
REQWEST_NAMES = {"Client", "ClientBuilder", "Request", "RequestBuilder", "Method", "Url", "get", "blocking"}
WRAPPERS = {"Arc", "Rc", "Box", "Some", "Ok", "Mutex", "RwLock", "Cow"}
TYPE_WRAPPERS = {"Arc", "Rc", "Box", "Option", "Result", "OnceLock", "LazyLock", "Lazy", "OnceCell", "Mutex", "RwLock",
                 "State", "Extension", "Data", "Cow"}
EXTRACTORS = {"Path", "Query", "Json", "Form", "Multipart", "TypedHeader", "RawQuery"}    # request-time values (R-RQ-39)
FRAMEWORKS = {"axum", "actix_web", "poem", "rocket", "warp"}
DIVERGING_MACROS = {"panic", "unreachable", "todo", "unimplemented"}
SENT_MACROS = {"join", "try_join", "vec"}                     # a future given to them is polled (vec!: join_all)
SEGMENT_SAFE = "!$&'()*+,;=:@-._~"                            # Url::path_segments_mut().push encodes the rest
# same list as the FastAPI reader (clients_db.md C-03)
SENSITIVE_QUERY = re.compile(r"(?i)token|key|secret|passw(or)?d|pwd|auth|signature|sig|session|credential")
SENSITIVE_PAIR = re.compile(r"[?&][^=&#]*(?:token|key|secret|passw(?:or)?d|pwd|auth|signature|sig|session|"
                            r"credential)[^=&#]*=$", re.IGNORECASE)
TEST_ATTRIBUTE = re.compile(r"#\s*\[\s*(?:cfg\s*\(\s*test\s*\)|(?:\w+::)*test\b)")
EXPRESSION_MACROS = {"join", "try_join", "vec", "format", "print", "println", "eprint", "eprintln", "write", "writeln",
                     "dbg", "info", "debug", "warn", "error", "trace", "assert", "assert_eq", "assert_ne", "panic"}
PRELUDE_TYPES = {"String", "Vec", "Option", "Result", "Box", "str", "bool", "char", "u8", "u16", "u32", "u64", "u128",
                 "usize", "i8", "i16", "i32", "i64", "i128", "isize", "f32", "f64"}
NOT_HELPERS = VERBS | THROUGH | {"send", "execute", "build", "build_split", "request", "new", "default", "join"}
MAX_DEPTH = 40
SEND_TEXT = re.compile(rb"\.\s*send\s*\(\s*\)")
WRAP = b"fn __sade(){__sade("


class Uncalled(str):
    """argument(): the function is called from no place in the crate, so the parameter is a runtime value."""


@dataclass
class Req:
    method: str | None
    url: list
    base: list | None = None
    join: str = "append"
    blocking: bool = False
    reasons: list = field(default_factory=list)
    construction: Location | None = None


@dataclass
class Kind:
    what: str                      # client | client-builder | builder | request | split (build_split's pair)
    blocking: bool = False
    req: Req | None = None
    alternatives: tuple[Req, ...] = ()

    def requests(self):
        return (self.req, *self.alternatives) if self.req is not None else ()

    def map_requests(self, update):
        values = [update(req) for req in self.requests()]
        return replace(self, req=values[0], alternatives=tuple(values[1:]))


@dataclass
class Binding:
    name: str
    value: Node | None
    start: int
    end: int
    block: tuple[int, int]         # the block the let is in: it is visible there after its end
    index: int | None = None       # position in a tuple pattern
    type: str | None = None
    pattern: bool = False          # bound by a destructuring pattern: its value is not read


@dataclass
class Shadow:
    """A name a closure parameter, for / match / if-let pattern binds over a range of the function."""
    name: str
    start: int
    end: int
    type: str | None


@dataclass
class Parameter:
    name: str
    type: str
    request: bool                  # a request extractor (axum / actix Path, Query, Json...): a request-time value
    index: int                     # among the non-self parameters


@dataclass
class Scope:
    src: "Source"
    function: Node | None
    at: int                        # a let counts when it ends before this byte, in a block enclosing it
    module: str = ""
    args: dict | None = None       # parameter -> (argument node, caller scope): a function entered from a call
    depth: int = 0
    notes: list = field(default_factory=list)   # what one request's reading could not follow (issues)
    top: int | None = None         # the sending function: its parameters take each call site's argument
    expand: list | None = None     # the parameters of `top` the reading met (None: none is expanded)
    closure_args: dict | None = None  # (binding start, name) -> argument and lexical caller scope



class Source:
    def __init__(self, path: str, text: str):
        self.path = path
        self.data = text.encode("utf-8")
        self.root = PARSER.parse(self.data).root_node
        self.uses: dict[str, str] = {}           # every `use` of the file (type paths: reqwest names)
        self.globs: list[str] = []
        self.scoped: dict[str, dict] = {}        # module (or module@fn<start>) -> its `use` names: item lookups
        self.scoped_globs: dict[str, list] = {}
        self.excluded: list[tuple[int, int]] = []
        self.module = ""

    def text(self, node: Node | None) -> str:
        return node.text.decode("utf-8", "replace") if node is not None else ""

    def line(self, byte: int) -> int:
        return self.data.count(b"\n", 0, byte) + 1

    def in_test(self, byte: int) -> bool:
        return any(start <= byte < end for start, end in self.excluded)


def walk(node: Node, skip: tuple = ()):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        if current is node or current.type not in skip:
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
    """A block's tail expression (an expression that is not a block is its own)."""
    if block is None or block.type != "block":
        return block
    children = [child for child in block.named_children if child.type not in ("line_comment", "block_comment")]
    if children and children[-1].type == "expression_statement":
        last = children[-1]
        if last.named_child_count == 1 and not any(child.type == ";" for child in last.children):
            return last.named_children[0]  # tree-sitter wraps a trailing match/if in a statement
    if children and children[-1].type not in ("let_declaration", "expression_statement") and \
            not children[-1].type.endswith("_item"):
        return children[-1]
    return None


def _values(body: Node | None) -> list[Node]:
    """What a function or closure body gives: its tail and every `return x` (not those of nested closures / fns)."""
    if body is None:
        return []
    found = [_tail(body)] if _tail(body) is not None else []
    for node in walk(body, ("closure_expression", "function_item")):
        if node.type == "return_expression" and node.named_children:
            found.append(node.named_children[0])
    return found


def _branches(node: Node) -> list[Node]:
    """The values of an if / match expression's branches (an if without else gives ())."""
    if node.type == "match_expression":
        body = node.child_by_field_name("body")
        return [arm.child_by_field_name("value") for arm in (body.named_children if body is not None else [])
                if arm.type == "match_arm" and arm.child_by_field_name("value") is not None]
    out, current = [], node
    while current is not None and current.type == "if_expression":
        out.append(current.child_by_field_name("consequence"))
        alternative = current.child_by_field_name("alternative")
        current = next((child for child in alternative.named_children), None) if alternative is not None else None
        if alternative is None:
            out.append(None)
    if current is not None:
        out.append(current)
    return out


def _diverges(src: "Source", node: Node | None) -> bool:
    """return / break / continue / panic! / Err(..): a branch that gives no value."""
    node = _strip(node)
    if node is None:
        return False
    if node.type in ("return_expression", "break_expression", "continue_expression"):
        return True
    if node.type == "macro_invocation":
        return src.text(node.child_by_field_name("macro")).rsplit("::", 1)[-1] in DIVERGING_MACROS
    if node.type == "call_expression":
        return src.text(node.child_by_field_name("function")) == "Err"
    if node.type == "block" and _tail(node) is None:
        last = [child for child in node.named_children if child.type != "line_comment"]
        return bool(last) and last[-1].type == "expression_statement" and \
            _diverges(src, last[-1].named_children[0] if last[-1].named_children else None)
    if node.type == "block":
        return _diverges(src, _tail(node))
    return False


def _pattern_names(src: "Source", pattern: Node | None) -> list[str]:
    """The names a pattern binds (not the paths it matches: Some, Foo::Bar, None)."""
    names = []
    for node in walk(pattern) if pattern is not None else []:
        if node.type in ("identifier", "shorthand_field_identifier"):
            parent = node.parent
            if parent is not None and parent.type in ("tuple_struct_pattern", "struct_pattern") and \
                    _same(parent.child_by_field_name("type"), node):
                continue
            if parent is not None and parent.type in ("scoped_identifier", "field_pattern") and \
                    not _same(parent.named_children[-1], node):
                continue
            text = src.text(node)
            if not text[:1].isupper():
                names.append(text)
    return names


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


def _verb(src: Source, node: Node | None) -> str | None:
    """The method a (byte) string literal names: "PURGE", b"PURGE" (case kept: HTTP methods are case-sensitive)."""
    node = _strip(node)
    match = re.fullmatch(r'b?r?#*"([A-Za-z]+)"#*', src.text(node)) if node is not None else None
    return match[1] if match else None


def _runtime(value: list, name: str) -> list:
    """A parameter's argument known only at run time (an id from an earlier response, a CLI argument): in the URL it
    is the parameter's template variable `{name}`, as for a request extractor (R-RQ-39); anything read stays."""
    return [Param(name)] if value and all(isinstance(part, Unknown) for part in value) else value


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
    for position, part in enumerate(parts):       # reqwest never sends a #fragment: it and all after it go
        if isinstance(part, Literal) and "#" in part.text:
            parts = parts[:position] + [Literal(part.text.split("#", 1)[0])]
            break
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


def _join(*parts: str) -> str:
    return "::".join(part for part in parts if part)


def _peel(text: str | None) -> str:
    """A declared type without references, lifetimes and wrappers: &'static Arc<Client> -> Client."""
    text = re.sub(r"\s+", " ", text or "").strip()
    for _ in range(8):
        stripped = re.sub(r"^(?:&\s*|'\w+\s*|mut\s+|dyn\s+)", "", text)
        if stripped != text:
            text = stripped
            continue
        match = re.fullmatch(r"([\w:]+)\s*<(.*)>", text)
        if match and match[1].rsplit("::", 1)[-1] in TYPE_WRAPPERS:
            depth, first = 0, ""
            for char in match[2]:
                if char == "," and depth == 0:
                    break
                depth += char in "<([" and 1 or (-1 if char in ">)]" else 0)
                first += char
            text = first.strip()
            continue
        break
    return text


def _merge(kinds: list, label: str) -> Kind | None:
    """Keep each possible request paired with its own method, URL and construction site."""
    real = [kind for kind in kinds if kind is not None]
    if not real or len({kind.what for kind in real}) != 1:
        return None
    first = real[0]
    if first.what in ("client", "client-builder"):
        return first if len(real) == len(kinds) else None
    options = []
    for kind in kinds:
        if kind is None or kind.req is None:
            requests = [Req(None, [_unknown(f"{label}: a branch gives a request this scan does not read")],
                            blocking=first.blocking)]
        else:
            requests = kind.requests()
        for req in requests:
            if req not in options:
                options.append(req)
    return Kind(first.what, first.blocking, options[0], tuple(options[1:]))


class Crate:
    """The declarations of one crate the reader follows across files: modules, uses, consts and statics, functions,
    structs, their fields and initializers, type aliases."""

    def __init__(self, sources: list[Source], aliases: set[str], directory: str = ".", name: str | None = None):
        self.sources = sources
        self.elsewhere: list[bytes] = []        # the other .rs files of the scan (bin targets, other crates)
        self.aliases = aliases
        self.directory = directory
        self.name = (name or "").replace("-", "_")
        self.consts: dict[str, list] = {}       # module path::NAME (impl consts: ::Type::NAME) -> [(src, value, type)]
        self.functions: dict[str, list] = {}    # name -> [(src, function_item)]
        self.free: dict[str, list] = {}         # module path::name (a fn inside a fn: fn@file@start::name) -> [(src, fn)]
        self.methods: dict[tuple, list] = {}    # (struct key, name) -> [(src, fn)]
        self.fields: dict[str, list] = {}       # field -> [(src, struct key, type text)]
        self.derives: dict[str, str] = {}       # struct / enum key (module path::Name) -> its attributes' text
        self.inits: dict[tuple, list] = {}      # (struct key, field) -> [(src, value node)]
        self.type_aliases: dict[str, list] = {}  # name -> [(src, type text)]
        self.blocking_used = False
        self._bindings: dict = {}
        self._sites: dict = {}
        self._macros: dict = {}
        self._pending: list = []                # struct literals and functions: keyed once every struct is known
        for src in sources:
            src.module = self._file_module(src.path)
        for src in sources:
            self._read(src)
        for src, node in self._pending:
            self._place(src, node)

    # ---------- declarations ----------

    def _file_module(self, path: str) -> str:
        """The module path of a file: src/config.rs and src/config/mod.rs are `config`, src/main.rs and src/lib.rs the
        root; a binary under src/bin and a file outside src are roots of their own."""
        rel = path if self.directory == "." else path[len(self.directory) + 1:]
        if rel.startswith("src/bin/"):
            return f"<{rel.split('/')[2].removesuffix('.rs')}>"
        if not rel.startswith("src/"):
            return f"<{rel}>"
        parts = rel[4:].removesuffix(".rs").split("/")
        parts = parts[:-1] if parts[-1] == "mod" else parts
        return "" if parts in (["main"], ["lib"]) else "::".join(parts)

    def module_of(self, src: Source, node: Node | None) -> str:
        names = []
        while node is not None:
            if node.type == "mod_item":
                names.append(src.text(node.child_by_field_name("name")))
            node = node.parent
        return _join(src.module, *reversed(names))

    def impl_type(self, src: Source, node: Node | None) -> str | None:
        while node is not None and node.type != "impl_item":
            node = node.parent
        if node is None:
            return None
        return re.sub(r"<.*", "", src.text(node.child_by_field_name("type"))).rsplit("::", 1)[-1] or None

    def impl_key(self, src: Source, node: Node | None) -> str | None:
        """The struct / enum key of the impl `node` stands in (`impl Api` in module m -> m::Api)."""
        while node is not None and node.type != "impl_item":
            node = node.parent
        if node is None:
            return None
        return self._struct_key(Scope(src, None, node.start_byte, self.module_of(src, node)),
                                src.text(node.child_by_field_name("type")))

    def _place(self, src: Source, node: Node) -> None:
        """Key a struct literal's field values and a function by the struct / module they belong to."""
        if node.type == "struct_expression":
            struct = self._struct_key(Scope(src, _function_of(node), node.start_byte, self.module_of(src, node)),
                                      src.text(node.child_by_field_name("name")))
            body = node.child_by_field_name("body")
            for item in (body.named_children if body is not None and struct else []):
                if item.type in ("field_initializer", "shorthand_field_initializer"):
                    name = src.text(item.child_by_field_name("field") or item.named_children[0])
                    value = item.child_by_field_name("value") or item.named_children[0]
                    self.inits.setdefault((struct, name), []).append((src, value))
            return
        name = src.text(node.child_by_field_name("name"))
        holder = node.parent.parent if node.parent is not None and node.parent.type == "declaration_list" else None
        if holder is not None and holder.type == "impl_item":
            owner = self.impl_key(src, node)
            if owner:
                self.methods.setdefault((owner, name), []).append((src, node))
        elif holder is None or holder.type == "mod_item":
            outer = _function_of(node.parent)
            key = f"fn@{src.path}@{outer.start_byte}::{name}" if outer is not None else \
                _join(self.module_of(src, node), name)
            self.free.setdefault(key, []).append((src, node))

    def _read(self, src: Source) -> None:
        for node in walk(src.root):
            kind = node.type
            if kind == "use_declaration":
                function = _function_of(node)
                where = self.module_of(src, node) + (f"@fn{function.start_byte}" if function is not None else "")
                self._uses(src, node.child_by_field_name("argument"), "", where)
            elif kind in ("const_item", "static_item"):
                name = src.text(node.child_by_field_name("name"))
                function = _function_of(node)
                owner = self.impl_type(src, node) if node.parent is not None and \
                    node.parent.parent is not None and node.parent.parent.type == "impl_item" else None
                key = f"fn@{src.path}@{function.start_byte}::{name}" if function is not None else \
                    _join(self.module_of(src, node), owner or "", name)
                self.consts.setdefault(key, []).append(
                    (src, node.child_by_field_name("value"), src.text(node.child_by_field_name("type"))))
            elif kind == "macro_invocation" and src.text(node.child_by_field_name("macro")).endswith("lazy_static"):
                for name, type_text in re.findall(r"static\s+ref\s+(\w+)\s*:\s*([^=]+?)\s*=", src.text(node)):
                    self.consts.setdefault(_join(self.module_of(src, node), name), []).append((src, None, type_text))
            elif kind == "function_item":
                self.functions.setdefault(src.text(node.child_by_field_name("name")), []).append((src, node))
                self._pending.append((src, node))
            elif kind in ("struct_item", "enum_item"):
                key = _join(self.module_of(src, node), src.text(node.child_by_field_name("name")))
                attributes, previous = [], node.prev_named_sibling
                while previous is not None and previous.type == "attribute_item":
                    attributes.append(src.text(previous))
                    previous = previous.prev_named_sibling
                self.derives[key] = " ".join(attributes)
                body = node.child_by_field_name("body")
                for declaration in (body.named_children if body is not None and kind == "struct_item" else []):
                    if declaration.type == "field_declaration":
                        self.fields.setdefault(src.text(declaration.child_by_field_name("name")), []).append(
                            (src, key, src.text(declaration.child_by_field_name("type"))))
            elif kind == "struct_expression":
                self._pending.append((src, node))
            elif kind == "type_item" and not (node.parent is not None and node.parent.parent is not None and
                                               node.parent.parent.type in ("impl_item", "trait_item")):
                # an associated type (`type Params = Params;` in an impl) is no alias the module's paths go through
                self.type_aliases.setdefault(src.text(node.child_by_field_name("name")), []).append(
                    (src, src.text(node.child_by_field_name("type"))))
            elif kind == "attribute_item" and TEST_ATTRIBUTE.match(src.text(node)):
                item = node.next_named_sibling
                while item is not None and item.type in ("attribute_item", "line_comment", "block_comment"):
                    item = item.next_named_sibling
                if item is not None:
                    src.excluded.append((item.start_byte, item.end_byte))

    def _uses(self, src: Source, node: Node | None, prefix: str, where: str) -> None:
        if node is None:
            return
        join = (lambda tail: f"{prefix}::{tail}" if prefix else tail)
        kind, named = node.type, None
        if kind in ("identifier", "scoped_identifier", "crate", "super"):
            path = join(src.text(node))
            named = path.rsplit("::", 1)[-1], path
        elif kind == "self":
            named = prefix.rsplit("::", 1)[-1], prefix
        elif kind == "use_as_clause":
            named = src.text(node.child_by_field_name("alias")), join(src.text(node.child_by_field_name("path")))
        elif kind == "scoped_use_list":
            path = node.child_by_field_name("path")
            self._uses(src, node.child_by_field_name("list"), join(src.text(path)) if path is not None else prefix,
                       where)
        elif kind == "use_list":
            for child in node.named_children:
                self._uses(src, child, prefix, where)
        elif kind == "use_wildcard":
            glob = join(src.text(node).removesuffix("*").rstrip(":"))
            src.globs.append(glob)
            src.scoped_globs.setdefault(where, []).append(glob)
        if named:
            src.uses[named[0]] = named[1]
            src.scoped.setdefault(where, {})[named[0]] = named[1]

    def _use_table(self, scope: Scope) -> tuple[dict, list]:
        """The `use` names and globs in force at `scope`: its module's, and its function's own."""
        uses = dict(scope.src.scoped.get(scope.module, {}))
        globs = list(scope.src.scoped_globs.get(scope.module, []))
        if scope.function is not None:
            where = f"{scope.module}@fn{scope.function.start_byte}"
            uses.update(scope.src.scoped.get(where, {}))
            globs += scope.src.scoped_globs.get(where, [])
        return uses, globs

    def _item_keys(self, scope: Scope, text: str) -> list[str]:
        """The crate keys a path names at `scope`, in Rust's order: a `use` of its first segment, the module's own
        item, glob uses; a longer path relative to the module, then the crate root."""
        parts = [part for part in re.sub(r"\s+|::<.*?>|<.*", "", text).split("::") if part]
        if not parts:
            return []
        uses, globs = self._use_table(scope)
        if parts[0] not in ("crate", "self", "super", "Self") and parts[0] in uses:
            expanded = [part for part in uses[parts[0]].split("::") if part] + parts[1:]
            if expanded != parts:
                return self._paths(scope, expanded)
        if len(parts) == 1:
            return [_join(scope.module, parts[0])] + [
                _join(key, parts[0]) for glob in globs
                for key in self._paths(scope, [part for part in glob.split("::") if part])]
        return self._paths(scope, parts)

    def _struct_key(self, scope: Scope, text: str | None) -> str | None:
        """The struct / enum of the crate a type path names at `scope`, None when it is not one of the crate's."""
        name = re.sub(r"<.*", "", _peel(text)).strip()
        if name == "Self":
            return self.impl_key(scope.src, scope.function)
        return next((key for key in self._item_keys(scope, name) if key in self.derives), None) if name else None

    def canon(self, src: Source, text: str, depth: int = 0) -> str:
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
            elif depth < 4 and self._alias(src, head) is not None and "<" not in self._alias(src, head)[1]:
                alias_src, alias = self._alias(src, head)
                parts = self.canon(alias_src, alias, depth + 1).split("::") + parts[1:]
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
        """(client | client-builder | builder | request | url, blocking) a declared type is, through references and
        wrappers (Arc<Client>, OnceLock<Client>, &'static Client, Result<RequestBuilder, E>); HashMap<_, Client> is
        not a client."""
        peeled = _peel(text)
        if not peeled:
            return None
        path = self.canon(src, peeled)
        for table, what in ((CLIENTS, "client"), (CLIENT_BUILDERS, "client-builder"),
                            (REQUEST_BUILDERS, "builder"), (REQUESTS, "request")):
            if path in table:
                return what, table[path]
        if path in URLS:
            return "url", False
        if re.fullmatch(r"\w+", peeled) and self._alias(src, peeled) is not None and depth < 4:
            return self.type_kind(*self._alias(src, peeled), depth + 1)
        return None

    def _alias(self, src: Source, name: str) -> tuple | None:
        """(src, type text) of `type name = ..` as `src` sees it: the one of its own file, else the crate's only one
        (several in other files: not chosen among)."""
        found = self.type_aliases.get(name, [])
        own = [item for item in found if item[0] is src]
        return own[0] if len(own) == 1 else found[0] if len(found) == 1 and not own else None

    def _request_type(self, src: Source, text: str | None) -> bool:
        """A request extractor of a web framework (axum Path / Query / Json, actix web::Path ...)."""
        path = self.canon(src, re.sub(r"<.*", "", (text or "").strip()).lstrip("&").strip())
        parts = path.split("::")
        return len(parts) > 1 and parts[-1] in EXTRACTORS and parts[0] in FRAMEWORKS

    # ---------- consts ----------

    def _paths(self, scope: Scope, parts: list[str]) -> list[str]:
        """The crate keys a path written in `scope` may name: relative to its module (2018), else the crate root."""
        module = scope.module.split("::") if scope.module else []
        root = module[:1] if module and module[0].startswith("<") else []
        first = parts[0]
        if first in ("crate", self.name) and first:
            return [_join(*root, *parts[1:])]
        if first == "self":
            return [_join(*module, *parts[1:])]
        if first == "super":
            rest = list(parts)
            while rest and rest[0] == "super":
                module, rest = module[:-1], rest[1:]
            return [_join(*module, *rest)]
        if first == "Self":
            owner = self.impl_type(scope.src, scope.function)
            return [_join(*module, owner, *parts[1:])] if owner else []
        return list(dict.fromkeys([_join(*module, *parts), _join(*root, *parts)]))

    def const(self, scope: Scope, text: str, used: bool = False):
        """(src, value, type) of the const / static a name or path stands for in `scope`: a const of the function, of
        its module, a `use` of one, a glob use naming one; a reason (str) when it cannot be told; None when none."""
        parts = [part for part in re.sub(r"\s+|::<.*?>", "", text).split("::") if part]
        if not parts:
            return None
        uses, globs = self._use_table(scope)
        if len(parts) == 1:
            name = parts[0]
            if scope.function is not None and not used:
                local = self._local_const(scope, name)
                if local is not None:
                    return local
            found = self.consts.get(_join(scope.module, name))
            if found:
                return found[0] if len(found) == 1 else f"{name} is declared twice in one module"
            if name in uses and not used:
                return self.const(scope, uses[name], True)
            hits, foreign = [], []
            for glob in globs:
                keys = [key for key in self._paths(scope, glob.split("::")) if key in self._modules()]
                found = [self.consts[_join(key, name)][0] for key in keys if _join(key, name) in self.consts]
                hits += found[:1]
                foreign += [] if keys else [glob]
            if len(hits) == 1 and not foreign:
                return hits[0]
            if hits or foreign:
                return f"{name} may come from a glob use ({', '.join(foreign + ['several modules'] * (len(hits) > 1))})" \
                       "; which value it has is not read"
            return None
        if parts[0] in uses and not used and parts[0] not in ("crate", "self", "super", "Self"):
            return self.const(scope, "::".join([uses[parts[0]], *parts[1:]]), True)   # `use x as cfg`: cfg::URL
        for key in self._paths(scope, parts):
            if key in self.consts:
                return self.consts[key][0] if len(self.consts[key]) == 1 else f"{key} is declared twice"
        return None

    def _local_const(self, scope: Scope, name: str):
        """The const of the function visible at scope.at: the one of the innermost block holding it."""
        visible = []
        for item in self.consts.get(f"fn@{scope.src.path}@{scope.function.start_byte}::{name}", []):
            block = item[1].parent.parent if item[1] is not None and item[1].parent is not None else None
            if block is not None and block.start_byte <= scope.at < block.end_byte:
                visible.append((block.end_byte - block.start_byte, item))
        visible.sort(key=lambda entry: entry[0])
        if len(visible) > 1 and visible[0][0] == visible[1][0]:
            return f"{name} is declared twice in one block"
        return visible[0][1] if visible else None

    def _modules(self) -> set[str]:
        if not hasattr(self, "_module_set"):
            found = set()
            for key in self.consts:
                parts = key.split("::")[:-1]
                for end in range(len(parts) + 1):
                    found.add("::".join(parts[:end]))
            for src in self.sources:
                parts = src.module.split("::") if src.module else []
                for end in range(len(parts) + 1):
                    found.add("::".join(parts[:end]))
            self._module_set = found
        return self._module_set

    # ---------- names ----------

    def bindings(self, src: Source, function: Node | None) -> tuple[list[Binding], dict[str, Parameter], list[Shadow]]:
        key = (src.path, function.start_byte if function is not None else -1)
        if key in self._bindings:
            return self._bindings[key]
        lets, params, shadows = [], {}, []
        if function is not None:
            index = 0
            for parameter in (function.child_by_field_name("parameters") or function).named_children:
                if parameter.type != "parameter":
                    continue
                pattern, type_text = parameter.child_by_field_name("pattern"), \
                    src.text(parameter.child_by_field_name("type"))
                wrapper = src.text(pattern.child_by_field_name("type")) \
                    if pattern is not None and pattern.type == "tuple_struct_pattern" else None
                request = self._request_type(src, wrapper or type_text)
                for name in _pattern_names(src, pattern):
                    params[name] = Parameter(name, type_text, request, index)
                index += 1
            for node in walk(function.child_by_field_name("body") or function, ("function_item",)):
                if node.type == "let_declaration":
                    self._let(src, node, lets)
                elif node.type == "closure_expression" and node.child_by_field_name("parameters") is not None:
                    for parameter in node.child_by_field_name("parameters").named_children:
                        pattern = parameter.child_by_field_name("pattern") if parameter.type == "parameter" \
                            else parameter
                        type_text = src.text(parameter.child_by_field_name("type")) \
                            if parameter.type == "parameter" else None
                        shadows += [Shadow(name, node.start_byte, node.end_byte, type_text)
                                    for name in _pattern_names(src, pattern)]
                elif node.type in ("for_expression", "match_arm", "let_condition"):
                    pattern = node.child_by_field_name("pattern")
                    area = node.child_by_field_name("body") if node.type == "for_expression" else \
                        node if node.type == "match_arm" else node.parent
                    if area is not None:
                        shadows += [Shadow(name, area.start_byte, area.end_byte, None)
                                    for name in _pattern_names(src, pattern)]
        self._bindings[key] = (lets, params, shadows)
        return lets, params, shadows

    def _let(self, src: Source, node: Node, lets: list) -> None:
        pattern, value = node.child_by_field_name("pattern"), node.child_by_field_name("value")
        type_text = src.text(node.child_by_field_name("type")) or None
        block = (node.parent.start_byte, node.parent.end_byte) if node.parent is not None else (0, 0)
        if pattern is None:
            return
        inner = pattern.named_children if pattern.type == "tuple_struct_pattern" else []
        if node.child_by_field_name("alternative") is not None and len(inner) == 2 and \
                src.text(inner[0]) in ("Ok", "Some") and inner[1].type == "identifier":
            pattern = inner[1]                     # let Ok(c) = Client::builder().build() else { .. } (R-RQ-10)
        if pattern.type == "identifier":
            lets.append(Binding(src.text(pattern), value, node.start_byte, node.end_byte, block, None, type_text))
        elif pattern.type == "tuple_pattern" and all(item.type == "identifier" for item in pattern.named_children):
            for position, item in enumerate(pattern.named_children):
                lets.append(Binding(src.text(item), value, node.start_byte, node.end_byte, block, position))
        else:
            lets += [Binding(name, None, node.start_byte, node.end_byte, block, pattern=True)
                     for name in _pattern_names(src, pattern)]

    def lookup(self, scope: Scope, name: str):
        """("arg", (node, scope)) | ("let", Binding) | ("shadow", Shadow) | ("param", Parameter) |
        ("const", (src, value, type)) | ("reason", text) | None: the latest let whose block encloses the place, unless a
        closure parameter or pattern inside it binds the name again."""
        if scope.args and name in scope.args:
            return "arg", scope.args[name]
        lets, params, shadows = self.bindings(scope.src, scope.function)
        found = [binding for binding in lets if binding.name == name and binding.end <= scope.at and
                 binding.block[0] <= scope.at <= binding.block[1]]
        let = max(found, key=lambda binding: binding.start) if found else None
        inner = [shadow for shadow in shadows if shadow.name == name and shadow.start <= scope.at < shadow.end]
        shadow = max(inner, key=lambda item: item.start) if inner else None
        if shadow is not None and (let is None or shadow.start > let.start):
            key = (shadow.start, name)
            if scope.closure_args and key in scope.closure_args:
                return "arg", scope.closure_args[key]
            return "shadow", shadow
        if let is not None:
            return "let", let
        if name in params:
            return "param", params[name]
        found = self.const(scope, name)
        if isinstance(found, str):
            return "reason", found
        return ("const", found) if found is not None else None

    def call_sites(self, function: Node, src: Source) -> tuple[list, list]:
        """([(src, call node)] proven to call `function`, ["file:line"] of calls that may: same name and argument
        count, a receiver whose type is not known, a path that is not resolved, a call inside a macro). A method's
        call counts only on a receiver of its impl's type (`api.fetch(..)`, `Api::fetch(&api, ..)`, `Self::..`);
        the function's own body is not a call site."""
        key = (src.path, function.start_byte)
        if key in self._sites:
            return self._sites[key]
        name = src.text(function.child_by_field_name("name"))
        parameters = (function.child_by_field_name("parameters") or function).named_children
        count = sum(1 for item in parameters if item.type == "parameter")
        has_self = any(item.type == "self_parameter" for item in parameters)
        proven, maybe, unread = [], [], []
        called = re.compile(rb"\b" + re.escape(name.encode()) + rb"\s*\(")
        for other in self.sources:
            # calls inside join! / format! / info! ... are read like the others; a macro whose body is not read
            # (select!, a crate's own macro) and that names the function is a call that may be
            for node, shift, macro in self._call_nodes(other, unread, called):
                outer = macro if macro is not None else node
                at = f"{other.path}:{other.line(node.start_byte + shift)}"
                if other.in_test(outer.start_byte) or \
                        (other is src and function.start_byte <= outer.start_byte < function.end_byte):
                    continue
                callee = node.child_by_field_name("function")
                if callee is not None and callee.type == "generic_function":
                    callee = callee.child_by_field_name("function")
                if callee is None:
                    continue
                method = callee.type == "field_expression"
                text = other.text(callee.child_by_field_name("field")) if method else \
                    other.text(callee).rsplit("::", 1)[-1]
                if text != name or (method and not has_self) or \
                        len(_args(node)) != (count if method else count + has_self):
                    continue
                site = Scope(other, _function_of(outer), outer.start_byte, self.module_of(other, outer), depth=1)
                found = self._callee(site, node)
                if isinstance(found, tuple) and _same(found[1], function) and found[0] is src:
                    proven.append((other, node, site, at, node.start_byte + shift))
                elif isinstance(found, str):
                    maybe.append(at)
            maybe += [f"{other.path}:{other.line(start)}" for _, start in unread if not other.in_test(start) and
                      not (other is src and function.start_byte <= start < function.end_byte)]
            unread.clear()
        self._sites[key] = proven, maybe
        return proven, maybe

    def _callee(self, scope: Scope, call: Node):
        """(src, function_item) of the crate a call calls, a reason (str) when it may be one of the crate's but which
        is not known, None when it is none of the crate's (HashMap::get, reqwest's own, another crate's)."""
        src = scope.src
        function = call.child_by_field_name("function")
        if function is not None and function.type == "generic_function":
            function = function.child_by_field_name("function")
        if function is None:
            return None
        where = f"{src.path}:{src.line(call.start_byte)}"

        def one(found: list, label: str):
            return found[0] if len(found) == 1 else                 (f"{label} is defined {len(found)} times; which one is called at {where} is not known" if found else None)
        if function.type == "field_expression":
            name = src.text(function.child_by_field_name("field"))
            owner = self._owner_type(function.child_by_field_name("value"), scope)
            if owner is not None and not owner.startswith("~"):
                return one(self.methods.get((owner, name), []), f"{owner}::{name}")
            if owner is not None:
                return None
            types = sorted({key for (key, method), _ in self.methods.items() if method == name})
            return f"{name} is a method of {', '.join(types)}; the type of its receiver at {where} is not known" \
                if types else None
        text = re.sub(r"\s+|::<.*?>", "", src.text(function))
        head, _, name = text.rpartition("::")
        if head:
            owner = self._struct_key(scope, head)
            if owner is not None:
                return one(self.methods.get((owner, name), []), f"{owner}::{name}")
        elif scope.function is not None:
            local = self.free.get(f"fn@{src.path}@{scope.function.start_byte}::{name}")
            if local:
                return one(local, name)
        for key in self._item_keys(scope, text):
            if key in self.free:
                return one(self.free[key], key)
        return None

    def bind(self, src: Source, function: Node, site_src: Source, call: Node, caller: Scope) -> dict:
        """parameter -> (argument, caller scope) of one call of `function`."""
        _, params, _ = self.bindings(src, function)
        has_self = any(child.type == "self_parameter" for child in
                       (function.child_by_field_name("parameters") or function).named_children)
        callee = call.child_by_field_name("function")
        offset = 1 if has_self and callee is not None and callee.type != "field_expression" else 0
        args = _args(call)
        return {name: (args[item.index + offset], caller) for name, item in params.items()
                if item.index + offset < len(args)}

    def argument(self, scope: Scope, parameter: Parameter):
        """(argument node, caller scope) of a parameter when its function is called from exactly one place, else the
        reason it cannot be told (a str). The sending function's own parameters are expanded per call site instead."""
        if scope.function is None:
            return f"{parameter.name} is not known"
        name = scope.src.text(scope.function.child_by_field_name("name"))
        if scope.expand is not None and scope.top == scope.function.start_byte:
            scope.expand.append(parameter.name)
            return f"{parameter.name} is a parameter of fn {name}"
        sites, maybe = self.call_sites(scope.function, scope.src)
        if maybe:
            return f"{parameter.name} is a parameter of fn {name}, which may be called at {', '.join(maybe[:3])} " \
                   "where this scan cannot tell"
        if not sites and self._named_once(name):    # an entry point: its argument is a runtime value (R-RQ-31)
            return Uncalled(f"{parameter.name} is a parameter of fn {name}, called from no place in this crate")
        if not sites:                       # named elsewhere (handed on as a value, a bin target, another crate)
            return f"{parameter.name} is a parameter of fn {name}, called from no place this scan reads"
        if len(sites) != 1:
            return f"{parameter.name} is a parameter of fn {name}, called from {len(sites)} places"
        src, call, site, _, _ = sites[0]
        args = self.bind(scope.src, scope.function, src, call, replace(site, depth=scope.depth + 1, notes=scope.notes))
        return args[parameter.name] if parameter.name in args else f"{parameter.name} is not passed"

    def _named_once(self, name: str) -> bool:
        """The function's name is written nowhere but its definition: in no source of the crate and in no other .rs
        file of the scan (self.elsewhere), so nothing hands it on or calls it."""
        word = re.compile(rb"\b" + re.escape(name.encode()) + rb"\b")
        return sum(len(word.findall(src.data)) for src in self.sources) + \
            sum(len(word.findall(text)) for text in self.elsewhere) <= 1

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

    def _definite(self, node: Node, scope: Scope) -> bool:
        """A statement every path to the use runs: it stands in a block that encloses the use."""
        statement = node
        while statement.parent is not None and statement.parent.type not in ("block",):
            if statement.parent.type in ("closure_expression", "if_expression", "match_arm", "for_expression",
                                         "while_expression", "loop_expression"):
                return False
            statement = statement.parent
        block = statement.parent
        return block is not None and block.start_byte <= scope.at <= block.end_byte

    def _assignments(self, binding: Binding, scope: Scope) -> list[Node]:
        """`name = value` of this let between it and the use (block scoped)."""
        found = []
        for node in walk(scope.function) if scope.function is not None else []:
            if node.type == "assignment_expression" and binding.end <= node.start_byte < scope.at and \
                    scope.src.text(node.child_by_field_name("left")) == binding.name:
                again = self.lookup(replace(scope, at=node.start_byte, args=None), binding.name)
                if again and again[0] == "let" and again[1].start == binding.start:
                    found.append(node)
        return found

    # ---------- clients, builders, requests ----------

    def kind(self, node: Node | None, scope: Scope) -> Kind | None:
        if node is None or scope.depth > MAX_DEPTH:
            return None
        scope = replace(scope, depth=scope.depth + 1)
        node = _strip(node)
        while node is not None and node.type == "await_expression" and node.named_children:
            node = _strip(node.named_children[0])          # self.rb_for(u).await?: what the async fn returns
        if node is None:
            return None
        kind, src = node.type, scope.src
        if kind in ("identifier", "self"):
            return self._kind_name(src.text(node), scope)
        if kind == "scoped_identifier":
            path = self.canon(src, src.text(node))
            head, _, last = path.rpartition("::")
            if head in CLIENTS and last in ("new", "default"):          # Lazy::new(Client::new)
                return Kind("client", CLIENTS[head])
            found = self.const(scope, src.text(node))
            return self._kind_const(found, scope) if found is not None and not isinstance(found, str) else None
        if kind == "field_expression":
            name = src.text(node.child_by_field_name("field"))
            struct = self._owner(node.child_by_field_name("value"), scope)
            found = {self.type_kind(item_src, type_text) for item_src, owner, type_text in self.fields.get(name, [])
                     if owner == struct}
            if struct is not None and len(found) == 1 and None not in found:
                what, blocking = found.pop()
                return Kind(what, blocking) if what in ("client", "client-builder") else None
            if struct is None and any((self.type_kind(item_src, type_text) or ("",))[0] == "client"
                                      for item_src, _, type_text in self.fields.get(name, [])):
                scope.notes.append(f"field {name}: owner type not known, so it is not proven to be a reqwest Client")
            return None
        if kind == "closure_expression":
            return _merge([self.kind(value, scope) for value in _values(node.child_by_field_name("body"))],
                          "the closure")
        if kind == "block":
            return self.kind(_tail(node), scope)
        if kind in ("if_expression", "match_expression"):
            branches = [branch for branch in _branches(node) if not _diverges(src, branch)]
            return _merge([self.kind(branch, scope) if branch is not None else None for branch in branches],
                          f"the {kind.split('_')[0]} at line {src.line(node.start_byte)}")
        if kind == "call_expression":
            return self._kind_call(node, scope)
        return None

    def _kind_const(self, item: tuple, scope: Scope) -> Kind | None:
        item_src, value, type_text = item
        declared = self.type_kind(item_src, type_text) if type_text else None
        if declared:
            return Kind(*declared) if declared[0] in ("client", "client-builder") else None
        return self.kind(value, Scope(item_src, None, 0, self.module_of(item_src, value), None, scope.depth + 1,
                                      scope.notes)) if value is not None else None

    def _kind_name(self, name: str, scope: Scope) -> Kind | None:
        found = self.lookup(scope, name)
        if found is None:
            return None
        how, item = found
        if how == "arg":
            found = self.kind(item[0], replace(item[1], depth=scope.depth, notes=scope.notes))
            parameter = self.bindings(scope.src, scope.function)[1].get(name)
            declared = self.type_kind(scope.src, parameter.type) if found is None and parameter else None
            # the argument is not read (x.inner of another crate): the parameter's declared client type is proof
            return Kind(*declared) if declared and declared[0] in ("client", "client-builder") else found
        if how == "shadow":
            declared = self.type_kind(scope.src, item.type) if item.type else None
            if declared and declared[0] in ("client", "client-builder"):
                return Kind(*declared)
            scope.notes.append(f"{name} is bound by a closure or pattern without a declared reqwest type")
            return None
        if how == "let":
            return self._kind_let(item, scope)
        if how == "param":
            declared = self.type_kind(scope.src, item.type)
            if declared is None:
                return None
            if declared[0] in ("client", "client-builder"):
                return Kind(*declared)
            if declared[0] in ("builder", "request"):
                argument = self.argument(scope, item)
                if not isinstance(argument, str):
                    return self.kind(argument[0], replace(argument[1], notes=scope.notes))
                return Kind(declared[0], declared[1], Req(None, [_unknown(f"the request is {argument}")],
                                                          blocking=declared[1]))
            return None
        if how == "const":
            return self._kind_const(item, scope)
        return None

    def _kind_let(self, binding: Binding, scope: Scope) -> Kind | None:
        declared = self.type_kind(scope.src, binding.type) if binding.type else None
        if declared and declared[0] == "client":
            return Kind("client", declared[1])
        here = replace(scope, at=binding.start)
        options = [self.kind(binding.value, here)] if binding.value is not None else []
        if binding.index is not None:
            found = options[0] if options else None
            if found is None or found.what != "split":
                return None
            return Kind("client", found.blocking) if binding.index == 0 else replace(found, what="request")
        for node in self._assignments(binding, scope):
            other = self.kind(node.child_by_field_name("right"), replace(scope, at=node.start_byte))
            options = [other] if self._definite(node, scope) else options + [other]
        found = _merge(options, f"{binding.name} (reassigned)") if options else None
        if found is not None and found.what == "request":
            return found.map_requests(lambda req: self._request_changes(binding, scope, req))
        return found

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
                    return self._method_request("builder", args[0], args[1], scope, found.blocking)
                return found if method in THROUGH or (method == "get" and not args) else None
            if found.what == "client-builder":
                return Kind("client", found.blocking) if method == "build" else found
            if found.what == "builder":
                if method == "query" and args:
                    pairs, reason = self._query(args[0], scope)
                    return found.map_requests(lambda req: replace(
                        req, url=_with_query(req.url, pairs), reasons=req.reasons + ([reason] if reason else [])))
                if method in MODIFIERS or method in THROUGH:
                    return found
                if method in ("build", "build_split"):
                    return replace(found, what="request" if method == "build" else "split")
                return None
            return found if method in THROUGH else None
        picked = self._request_functions(function, scope)
        if picked:                                  # Client::get(&c, u), g(&c, u) with g = if x { Client::get } ..
            label = f"the request function {src.text(function)}" if function.type == "identifier" else \
                f"the request function at line {src.line(function.start_byte)}"
            return _merge([self._function_request(blocking, verb, args, scope) for blocking, verb in picked], label)
        path = self.canon(src, src.text(function))
        head, _, last = path.rpartition("::")
        if head in CLIENTS and last in ("new", "default"):
            return Kind("client", CLIENTS[head])
        if head in CLIENTS and last == "builder":
            return Kind("client-builder", CLIENTS[head])
        if head in CLIENT_BUILDERS and last in ("new", "default"):
            return Kind("client-builder", CLIENT_BUILDERS[head])
        if head in REQUESTS and last == "new" and len(args) == 2:
            return self._method_request("request", args[0], args[1], scope, REQUESTS[head])
        if args and (path in WRAPPERS or head.rsplit("::", 1)[-1] in WRAPPERS | {"Lazy", "LazyLock", "OnceCell"}):
            return self.kind(args[0], scope)                        # Arc::new(c), Some(c), Lazy::new(|| ..)
        return self._helper(last or path, node, args, scope, False) if (last or path) not in NOT_HELPERS else None

    def _request_functions(self, node: Node | None, scope: Scope, depth: int = 0) -> list | None:
        """[(blocking, verb)] a request function named as a value stands for: Client::get, a let holding one, an if /
        match picking one per branch; None when it is anything else."""
        node, src = _strip(node), scope.src
        if node is None or depth > 4:
            return None
        if node.type == "scoped_identifier":
            head, _, last = self.canon(src, src.text(node)).rpartition("::")
            return [(CLIENTS[head], last)] if head in CLIENTS and (last in VERBS or last == "request") else None
        if node.type == "identifier":
            found = self.lookup(scope, src.text(node))
            if found and found[0] == "let" and found[1].value is not None and not self._assignments(found[1], scope):
                return self._request_functions(found[1].value, replace(scope, at=found[1].start), depth + 1)
            return None
        if node.type == "block":
            return self._request_functions(_tail(node), scope, depth + 1)
        if node.type in ("if_expression", "match_expression"):
            found = [self._request_functions(branch, scope, depth + 1) for branch in _branches(node)
                     if branch is None or not _diverges(src, branch)]
            return None if not found or any(item is None for item in found) else [one for item in found for one in item]
        return None

    def _function_request(self, blocking: bool, verb: str, args: list, scope: Scope) -> Kind | None:
        """The builder Client::verb(&client, url) / Client::request(&client, method, url) gives."""
        if verb in VERBS and len(args) == 2:
            return Kind("builder", blocking, self._req(verb.upper(), None, args[1], scope, blocking))
        if verb == "request" and len(args) == 3:
            return self._method_request("builder", args[1], args[2], scope, blocking)
        return None

    def _helper(self, name: str, node: Node, args: list, scope: Scope, method_call: bool) -> Kind | None:
        """A function of the crate returning a client, a builder or a request (R-RQ-17); its parameters take this
        call's arguments. The function is the one the call names (its path, its receiver's type); when that is not
        known and one of the candidates returns a reqwest type, an issue says so."""
        found = self._callee(scope, node)
        if isinstance(found, str):
            if any(self.type_kind(item_src, item_src.text(item.child_by_field_name("return_type")))
                   for item_src, item in self.functions.get(name, [])):
                scope.notes.append(found)
            return None
        if found is None:
            return None
        src, function = found
        declared = self.type_kind(src, src.text(function.child_by_field_name("return_type")))
        if declared is None or declared[0] == "url":
            return None
        if declared[0] in ("client", "client-builder"):
            return Kind(*declared)
        callee = Scope(src, function, function.end_byte, self.module_of(src, function),
                       self.bind(src, function, scope.src, node, scope), scope.depth + 1, scope.notes)
        values = [value for value in _values(function.child_by_field_name("body")) if not _diverges(src, value)]
        return _merge([self.kind(value, callee) for value in values], f"fn {name}")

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
                if target is None or target.type != "field_expression" or \
                        scope.src.text(target.child_by_field_name("value")) != binding.name:
                    continue
                changed = scope.src.text(target.child_by_field_name("field"))
                right = node.child_by_field_name("right")
                where = f"{binding.name}.{changed}() at line {scope.src.line(node.start_byte)}"
                definite = self._definite(node, scope)
                if changed == "method_mut":
                    verb, reason = self.method(right, replace(scope, at=node.start_byte))
                    if not definite and verb != req.method:
                        verb, reason = None, f"{where} changes the method in a branch"
                    req = replace(req, method=verb, reasons=req.reasons + ([reason] if reason else []))
                elif changed == "url_mut":
                    new = self._req(req.method, None, right, replace(scope, at=node.start_byte), req.blocking)
                    if not definite and (new.url, new.base) != (req.url, req.base):
                        new = replace(req, url=[_unknown(f"{where} changes the URL in a branch")], base=None,
                                      join="append")
                    req = replace(new, reasons=req.reasons + new.reasons)
            elif node.type == "field_expression" and scope.src.text(node.child_by_field_name("field")) == "url_mut" \
                    and scope.src.text(node.child_by_field_name("value")) == binding.name and \
                    node.parent is not None and node.parent.parent is not None and \
                    node.parent.parent.type == "field_expression":
                req = replace(req, url=[_unknown(f"{binding.name}.url_mut() at line {scope.src.line(node.start_byte)} "
                                                 "changes the URL in a way this scan does not read")],
                              base=None, join="append")
        return req

    def _req(self, method: str | None, reason: str | None, url_node: Node | None, scope: Scope, blocking: bool) -> Req:
        url, base, join = self.url(url_node, scope) if url_node is not None else ([Unknown("no URL")], None, "append")
        parent = url_node.parent if url_node is not None else None
        builder = parent.parent if parent is not None else None
        location = Location(scope.src.path, scope.src.line(builder.start_byte), builder.start_byte) if builder else None
        return Req(method, url, base, join, blocking, [reason] if reason else [], location)

    def _method_request(self, what, method, url, scope, blocking):
        options = [Kind(what, blocking, self._req(verb, reason, url, scope, blocking))
                   for verb, reason in self._methods(method, scope)]
        return _merge(options, "the request method")

    def method(self, node, scope):
        values = self._methods(node, scope)
        return values[0] if len(values) == 1 else (None, "the method differs by branch")

    def _methods(self, node: Node | None, scope: Scope) -> list[tuple[str | None, str | None]]:
        """Method::PATCH, Method::from_bytes(b"PURGE"), "GET".parse::<Method>() (R-RQ-13); (None, reason) otherwise."""
        src = scope.src
        node = _strip(node)
        if node is None or scope.depth > MAX_DEPTH:
            return [(None, "method is not known")]
        text = src.text(node)
        if node.type == "scoped_identifier" and re.fullmatch(r"(?:\w+::)*Method::[A-Z]+", text):
            return [(text.rsplit("::", 1)[-1], None)]
        deeper = replace(scope, depth=scope.depth + 1)
        if node.type == "call_expression":
            function = node.child_by_field_name("function")
            if function is not None and function.type == "generic_function":
                function = function.child_by_field_name("function")
            field = src.text(function.child_by_field_name("field"))                 if function is not None and function.type == "field_expression" else None
            if field in ("unwrap", "expect"):
                return self._methods(function.child_by_field_name("value"), deeper)
            # "PURGE".parse::<Method>(), Method::from_bytes(b"PURGE"): only a literal written there is a method
            verb = _verb(src, function.child_by_field_name("value")) if field == "parse" else                 _verb(src, _args(node)[0]) if field is None and function is not None and _args(node) and                 src.text(function).rsplit("::", 1)[-1] in ("from_bytes", "from_str", "try_from") else None
            if verb:
                return [(verb, None)]
        if node.type in ("if_expression", "match_expression"):
            return list(dict.fromkeys(option for branch in _branches(node)
                                      if branch is not None and not _diverges(src, branch)
                                      for option in self._methods(branch, deeper))) or [(None, "no returning method")]
        if node.type == "block":
            return self._methods(_tail(node), deeper)
        if node.type == "identifier":
            found = self.lookup(scope, text)
            if found and found[0] == "let" and found[1].value is not None and not self._assignments(found[1], scope):
                return self._methods(found[1].value, replace(deeper, at=found[1].start))
            if found and found[0] == "arg":
                return self._methods(found[1][0], replace(found[1][1], depth=scope.depth + 1, notes=scope.notes))
            if found and found[0] == "const" and found[1][1] is not None:
                return self._methods(found[1][1], Scope(found[1][0], None, 0, self.module_of(found[1][0], found[1][1]),
                                                      None, scope.depth + 1, scope.notes))
            if found and found[0] == "param":
                argument = self.argument(scope, found[1])
                if not isinstance(argument, str):
                    return self._methods(argument[0], replace(argument[1], notes=scope.notes))
                return [(None, f"method is runtime value: {text}; {argument}")]
        return [(None, f"method is runtime value: {safe_text(text[:60])}")]

    def _query(self, node: Node | None, scope: Scope) -> tuple[list, str | None]:
        """.query(&[("page", p), ("api_key", k)]) -> ([(key, fragment)], reason when part of it is not read): a
        sensitive key's value is never kept."""
        original = node
        node = _strip(node)
        if node is not None and node.type == "identifier":
            found = self.lookup(scope, scope.src.text(node))
            node = _strip(found[1].value) if found and found[0] == "let" else None
        if node is not None and node.type == "macro_invocation":
            items = self.macro_args(scope.src, node)
        elif node is not None and node.type == "tuple_expression":
            items = [node]
        elif node is not None and node.type == "array_expression":
            items = node.named_children
        else:
            return [], f"the query {safe_text(scope.src.text(original)[:60])} is not read"
        pairs, missed = [], False
        for item in items:
            parts = item.named_children if item.type == "tuple_expression" else []
            key = _string(scope.src, _strip(parts[0])) if len(parts) == 2 else None
            if not key:
                missed = True
                continue
            value = _string(scope.src, _strip(parts[1]))
            if value is None and _strip(parts[1]).type == "integer_literal":
                value = scope.src.text(_strip(parts[1]))
            pairs.append((key, Literal(REDACTED) if SENSITIVE_QUERY.search(key) else
                          Literal(value) if value is not None else Param(key)))
        return pairs, ("a query pair without a literal name is not read" if missed else None)

    # ---------- URL values ----------

    def _is_url(self, node: Node | None, scope: Scope) -> bool:
        node = _strip(node)
        if node is None or scope.depth > MAX_DEPTH:
            return False
        src = scope.src
        deeper = replace(scope, depth=scope.depth + 1)
        if node.type == "call_expression":
            function = node.child_by_field_name("function")
            if function is not None and function.type == "generic_function":
                return "Url" in src.text(function.child_by_field_name("type_arguments"))
            if function is not None and function.type == "field_expression":
                method = src.text(function.child_by_field_name("field"))
                return method in ("join", "clone", "unwrap", "expect", "to_owned", "into", "as_ref", "borrow") and \
                    self._is_url(function.child_by_field_name("value"), deeper)
            return self.canon(src, src.text(function)).rsplit("::", 1)[0] in URLS
        if node.type == "identifier":
            found = self.lookup(scope, src.text(node))
            if found is None:
                return False
            if found[0] == "let":
                return (self.type_kind(src, found[1].type) or ("",))[0] == "url" or \
                    self._is_url(found[1].value, replace(deeper, at=found[1].start))
            if found[0] in ("param", "shadow"):
                return (self.type_kind(src, found[1].type) or ("",))[0] == "url"
            if found[0] == "arg":
                return self._is_url(found[1][0], replace(found[1][1], depth=scope.depth + 1))
            if found[0] == "const":
                return (self.type_kind(found[1][0], found[1][2]) or ("",))[0] == "url"
            return False
        if node.type == "field_expression":
            struct = self._owner(node.child_by_field_name("value"), scope)
            return struct is not None and any((self.type_kind(item_src, text) or ("",))[0] == "url"
                                              for item_src, owner, text in
                                              self.fields.get(src.text(node.child_by_field_name("field")), [])
                                              if owner == struct)
        return False

    def url(self, node: Node | None, scope: Scope) -> tuple[list, list | None, str]:
        """(url fragments, base fragments, join) of a request URL: `base.join(path)` keeps its base for an RFC 3986
        join (R-RQ-36), anything else is one fragment list."""
        node = _strip(node)
        src = scope.src
        if node is not None and node.type == "identifier" and scope.depth <= MAX_DEPTH:
            found = self.lookup(scope, src.text(node))
            if found and found[0] == "let" and found[1].value is not None and self._is_url(node, scope) and \
                    not list(self._changes(found[1], scope)):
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
            found = self.const(scope, src.text(node))
            if isinstance(found, str):
                return [_unknown(found)]
            return self._const_value(found, scope) if found is not None else \
                [_unknown(f"value of {src.text(node)} is not known")]
        if kind == "field_expression":
            return self._field(node, scope)
        if kind == "binary_expression" and src.text(node.child_by_field_name("operator")) == "+":
            return _joined(self.fragments(node.child_by_field_name("left"), scope) +
                           self.fragments(node.child_by_field_name("right"), scope))
        if kind == "macro_invocation":
            return self._macro(node, scope)
        if kind == "match_expression" and self._option_env(node, scope) is not None:
            return [self._option_env(node, scope)]
        if kind in ("if_expression", "match_expression"):
            return self._one_of([branch for branch in _branches(node) if not _diverges(src, branch)], scope,
                                f"value differs by branch at line {src.line(node.start_byte)}")
        if kind == "block":
            return self.fragments(_tail(node), scope)
        if kind == "closure_expression":
            return self._one_of(_values(node.child_by_field_name("body")), scope, "the closure gives several values")
        if kind == "call_expression":
            return self._call_value(node, scope)
        return [_unknown(f"{kind} is not a static value")]

    def _one_of(self, nodes: list, scope: Scope, reason: str) -> list:
        """The value several branches give: theirs when they all agree, else Unknown."""
        values = [self.fragments(node, scope) if node is not None else [Unknown("a branch gives no value")]
                  for node in nodes]
        return values[0] if values and all(value == values[0] for value in values) else [_unknown(reason)]

    def _const_value(self, item: tuple, scope: Scope) -> list:
        item_src, value, _ = item
        if value is None:
            return [Unknown("a static without a value this scan reads")]
        return self.fragments(value, Scope(item_src, None, 0, self.module_of(item_src, value), None, scope.depth + 1,
                                           scope.notes))

    def _name(self, name: str, scope: Scope) -> list:
        found = self.lookup(scope, name)
        if found is None:
            return [_unknown(f"value of {name} is not known")]
        how, item = found
        if how == "arg":
            value = self.fragments(item[0], replace(item[1], depth=scope.depth, notes=scope.notes))
            return _runtime(value, name)
        if how == "reason":
            return [_unknown(item)]
        if how == "shadow":
            return [_unknown(f"{name} is bound by a closure or pattern; its value is not read")]
        if how == "let":
            if item.pattern:
                return [_unknown(f"{name} is bound by a destructuring pattern; its value is not read")]
            if item.index is not None:
                return [_unknown(f"{name} is bound by a tuple pattern; its value is not read")]
            value = self.fragments(item.value, replace(scope, at=item.start)) if item.value is not None else \
                [Literal("")]
            return self._mutated(value, item, scope, declared=item.value is not None)
        if how == "param":
            if item.request:
                return [Param(name)]
            argument = self.argument(scope, item)
            if isinstance(argument, Uncalled):
                return [Param(name)]
            if isinstance(argument, str):
                return [_unknown(argument)]
            return _runtime(self.fragments(argument[0], replace(argument[1], depth=scope.depth, notes=scope.notes)),
                            name)
        return self._const_value(item, scope)

    def _changes(self, binding: Binding, scope: Scope):
        """(order, node, what) of the statements changing a let between it and the use: =, +=, push_str, push,
        set_path, query_pairs_mut().append_pair, path_segments_mut() push / pop / pop_if_empty / clear / extend."""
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
                order = function.child_by_field_name("field").start_byte
                if method in ("push_str", "push", "set_path") and chain == binding.name:
                    found.append((order, node, method))
                elif method == "append_pair" and "query_pairs_mut" in chain:
                    found.append((order, node, method))
                elif method in ("push", "pop", "pop_if_empty", "clear", "extend") and "path_segments_mut" in chain:
                    found.append((order, node, "segments:" + method))
        for order, node, what in sorted(found, key=lambda item: item[0]):
            again = self.lookup(replace(scope, at=node.start_byte, args=None), binding.name)
            if again and again[0] == "let" and again[1].start == binding.start:
                yield order, node, what

    def _mutated(self, value: list, binding: Binding, scope: Scope, declared: bool = True) -> list:
        query = []
        for _, node, what in self._changes(binding, scope):
            here = replace(scope, at=node.start_byte)
            if not self._definite(node, scope):
                value, query = [_unknown(f"{binding.name} is changed in a branch at line "
                                         f"{scope.src.line(node.start_byte)}")], []
                continue
            args = _args(node)
            if what == "=":
                value, query = self.fragments(node.child_by_field_name("right"), here), []
            elif what in ("+=", "push_str", "push"):
                added = node.child_by_field_name("right") if what == "+=" else (args[0] if args else None)
                value = value + self.fragments(added, here)
            elif what == "set_path" and args:
                literal = _literal(_joined(value))
                if literal is not None and "://" in literal:
                    parts = urlsplit(literal)
                    path = self.fragments(args[0], here)
                    lead = [] if isinstance(path[0], Literal) and path[0].text.startswith("/") else [Literal("/")]
                    value = [Literal(f"{parts.scheme}://{parts.netloc}")] + lead + path +                         ([Literal(f"?{parts.query}")] if parts.query else [])    # Url keeps the query
                else:
                    value, query = [Unknown("set_path on a URL whose address is not known")], []
            elif what == "append_pair" and len(args) == 2:
                key = _string(scope.src, _strip(args[0]))
                if key:
                    literal = _string(scope.src, _strip(args[1]))
                    query.append((key, Literal(REDACTED) if SENSITIVE_QUERY.search(key) else
                                  Literal(literal) if literal is not None else Param(key)))
                else:
                    value = [Unknown("append_pair with a name that is not a literal")]
            elif what.startswith("segments:"):
                value = self._segments(value, what.split(":", 1)[1], args, here)
        return _with_query(_joined(value), query)

    def _segments(self, value: list, op: str, args: list, scope: Scope) -> list:
        """Url::path_segments_mut() on a URL known so far: a trailing empty segment stays unless pop_if_empty();
        push percent-encodes what would leave the segment ('/', '%', '?', '#', ...)."""
        literal = _literal(value)
        if literal is None or "://" not in literal:
            return [Unknown("path_segments_mut on a URL whose path is not known")]
        parts = urlsplit(literal)
        segments = parts.path[1:].split("/") if parts.path not in ("", "/") else []    # path "/" has no segment
        if op == "pop_if_empty" and segments and segments[-1] == "":
            segments.pop()
        elif op == "pop" and segments:
            segments.pop()
        elif op == "clear":
            segments = []
        elif op in ("push", "extend"):
            items = [args[0]] if op == "push" and args else \
                (_strip(args[0]).named_children if args and _strip(args[0]).type == "array_expression" else None)
            if items is None:
                return [Unknown("path_segments_mut().extend of values this scan does not read")]
            for item in items:
                segment = _literal(self.fragments(item, scope))
                if segment is None:
                    return [Unknown("path_segments_mut().push of a value this scan does not read")]
                if segment not in (".", ".."):                   # Url skips them
                    segments.append(quote(segment, safe=SEGMENT_SAFE))
        rebuilt = f"{parts.scheme}://{parts.netloc}/" + "/".join(segments)
        return [Literal(rebuilt + (f"?{parts.query}" if parts.query else ""))]      # a #fragment is never sent

    def _owner(self, node: Node | None, scope: Scope) -> str | None:
        """The struct (key) of the crate a field or method is read from, when its type is proven."""
        found = self._owner_type(node, scope)
        return found if found is not None and not found.startswith("~") else None

    def _owner_type(self, node: Node | None, scope: Scope) -> str | None:
        """The type of a value when it is proven: a struct / enum key of the crate, "~path" for a type outside the
        crate (std, a used crate: HashMap, reqwest::Client), None when not known (a generic parameter, a dyn / impl
        trait, an unresolved name). self (the impl), a typed parameter, let, const or closure parameter, a struct
        literal, a field of a known struct, a call site's argument, the declared return type of the crate's function a
        call calls (`Api::new(c)` -> Self)."""
        node = _strip(node)
        while node is not None and node.type == "await_expression":
            node = _strip(node.named_children[0] if node.named_children else None)
        if node is None or scope.depth > MAX_DEPTH:
            return None
        src, type_text, where = scope.src, None, scope
        deeper = replace(scope, depth=scope.depth + 1)
        if node.type == "self":
            return self.impl_key(src, scope.function)
        if node.type == "struct_expression":
            type_text = src.text(node.child_by_field_name("name"))
        elif node.type == "call_expression":
            found = self._callee(scope, node)
            if isinstance(found, tuple):
                function_src, function = found
                return self._type_owner(Scope(function_src, function, function.start_byte,
                                              self.module_of(function_src, function), depth=scope.depth + 1),
                                        function_src.text(function.child_by_field_name("return_type")))
            kind = self.kind(node, deeper) if found is None else None
            return f"~reqwest::{kind.what}" if kind is not None else None
        elif node.type == "identifier":
            found = self.lookup(scope, src.text(node))
            if found and found[0] in ("param", "shadow"):
                type_text = found[1].type
            elif found and found[0] == "let":
                value = _strip(found[1].value)
                if found[1].type:
                    type_text = found[1].type
                elif value is not None and found[1].index is None and not found[1].pattern:
                    return self._owner_type(value, replace(deeper, at=found[1].start))
            elif found and found[0] == "arg":
                return self._owner_type(found[1][0], replace(found[1][1], depth=scope.depth + 1))
            elif found and found[0] == "const":
                type_text = found[1][2]
                where = Scope(found[1][0], None, 0, self.module_of(found[1][0], found[1][1]))
        elif node.type == "field_expression":
            struct = self._owner(node.child_by_field_name("value"), deeper)
            name = src.text(node.child_by_field_name("field"))
            types = {(item_src, text) for item_src, owner, text in self.fields.get(name, []) if owner == struct}
            if struct is None or len(types) != 1:
                return None
            item_src, type_text = types.pop()
            where = Scope(item_src, None, 0, struct.rpartition("::")[0])
        return self._type_owner(where, type_text)

    def _type_owner(self, where: Scope, type_text: str | None, depth: int = 0) -> str | None:
        """A declared type as _owner_type gives it: through &, Arc, Box, Option, Result and the crate's type aliases."""
        head = re.sub(r"\s+", " ", type_text or "").strip()
        for _ in range(8):                             # &, &mut, Box<>, Arc<>, Rc<> around the type itself
            inner = re.sub(r"^&\s*(?:'\w+\s*)?(?:mut\s+)?", "", head)
            boxed = re.fullmatch(r"(?:[\w:]*::)?(?:Box|Arc|Rc)\s*<(.*)>", inner)
            inner = boxed[1].strip() if boxed else inner
            if inner == head:
                break
            head = inner
        if not type_text or re.match(r"(?:dyn|impl)\b", head):
            return None                                # a trait object: any type implementing it
        peeled = re.sub(r"<.*", "", _peel(type_text)).strip()
        if not peeled or peeled == "_":
            return None
        key = self._struct_key(where, peeled)
        if key is not None:
            return key
        alias = self._alias(where.src, peeled) if "::" not in peeled else None
        if alias is not None:
            return self._type_owner(Scope(alias[0], None, 0, alias[0].module), alias[1], depth + 1) \
                if depth < 4 else None
        return "~" + (self.canon(where.src, peeled) or peeled) if self._outside(where, peeled) else None

    def _outside(self, scope: Scope, path: str) -> bool:
        """A type path that names something outside the crate: std's prelude, std / core / alloc, a `use` of another
        crate, a path starting with another crate's name (not a generic parameter, a crate trait, an unknown name)."""
        parts = [part for part in path.split("::") if part]
        if not parts:
            return False
        uses, _ = self._use_table(scope)
        if parts[0] in uses:
            parts = [part for part in uses[parts[0]].split("::") if part] + parts[1:]
            if len(parts) == 1:
                return False
        elif len(parts) == 1:
            return parts[0] in PRELUDE_TYPES
        return parts[0] not in ("crate", "self", "super", "Self", self.name) and parts[0] not in self._modules()

    def _field(self, node: Node, scope: Scope) -> list:
        """cfg.payment_url: a request extractor's field (Param), envy (EnvRef), the struct literals that set it, or
        Unknown naming the config struct (R-RQ-38)."""
        src = scope.src
        name = src.text(node.child_by_field_name("field"))
        owner = _strip(node.child_by_field_name("value"))
        if owner is not None and owner.type == "identifier":
            found = self.lookup(scope, src.text(owner))
            if found and found[0] == "param" and found[1].request:
                return [Param(name)]
            if found and found[0] == "let" and found[1].value is not None:
                envy = re.search(r"envy::(?:prefixed\(\s*\"([^\"]*)\"\s*\)\s*\.\s*)?from_env\b", src.text(found[1].value))
                if envy:
                    return [EnvRef((envy[1] or "") + name.upper())]
        struct = self._owner(owner, scope)
        if struct is None:
            return [_unknown(f"field {name}: owner type not known")]
        inits = self.inits.get((struct, name), [])
        if inits:
            values = [self.fragments(value, Scope(item_src, _function_of(value), value.start_byte,
                                                  self.module_of(item_src, value), None, scope.depth + 1, scope.notes))
                      for item_src, value in inits[:4]]
            if len(inits) <= 4 and all(item == values[0] for item in values):
                return values[0]
            return [_unknown(f"field {struct}.{name} is set to different values in several places")]
        if struct and "Deserialize" in self.derives.get(struct, ""):
            return [_unknown(f"config struct field: {struct}.{name}")]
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
            return [self._build_env(name, _string(src, args[0]) if args else None, None)]
        return [_unknown(f"value of {name}! is not static")]

    def _build_env(self, macro: str, key: str | None, default: str | None) -> Unknown:
        """env! / option_env! are fixed when the crate is compiled: never the deployment's runtime value (R-RQ-34/35)."""
        if not key:
            return Unknown(f"{macro}! without a literal name")
        default = self._env_default(key, default).default   # as ir/sanitize keeps it: a secret is REDACTED
        fallback = f" (fallback {default!r} when it was unset)" if default is not None else ""
        return _unknown(f"{macro}!({key}) is fixed at build time{fallback}; the build value is not known")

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
            key, _, spec = placeholder[1:-1].partition(":")
            key, argument = key.strip(), None
            if key == "" or key.isdigit():
                position = int(key) if key else index
                index += not key
                argument = positional[position] if position < len(positional) else None
                value = self.fragments(argument, scope) if argument is not None else \
                    [Unknown("format! argument missing")]
            elif key in named:
                argument = named[key]
                value = self.fragments(argument, scope)
            else:                                      # captured from the scope: format!("{base}/x")
                value = self._name(key, scope)
            # a spec changes the text ({:>8}, {:x}, {:?} quotes a string); {:?} of an integer is the integer
            if spec and not (spec == "?" and self._integer(argument, key, scope)):
                value = [_unknown(f"format! spec {{:{spec}}} changes how the value is written; it is not read")]
            out += value
        return _joined(out)

    def _integer(self, node: Node | None, name: str, scope: Scope) -> bool:
        """An integer literal, or a name whose declared type is an integer (u32, Path<u32>)."""
        node = _strip(node)
        if node is not None and node.type == "integer_literal":
            return True
        if node is not None:
            name = scope.src.text(node) if node.type == "identifier" else ""
        found = self.lookup(scope, name) if name else None
        type_text = found[1].type if found and found[0] in ("param", "let", "shadow") else None
        if found and found[0] == "arg":                # a call site's value of a parameter: its declared type
            type_text = getattr(self.bindings(scope.src, scope.function)[1].get(name), "type", None)
        return bool(type_text) and re.fullmatch(r"&?\s*(?:[\w:]+\s*<\s*)?[ui](?:8|16|32|64|128|size)\s*>?",
                                                type_text.strip()) is not None

    def _option_env(self, node: Node, scope: Scope):
        """match option_env!("X") { Some(v) => v, None => "d" } (R-RQ-35): Unknown with its fallback."""
        value = _strip(node.child_by_field_name("value"))
        if value is None or value.type != "macro_invocation" or \
                not scope.src.text(value.child_by_field_name("macro")).endswith("option_env"):
            return None
        args = self.macro_args(scope.src, value)
        default = None
        for arm in walk(node.child_by_field_name("body") or node):
            if arm.type == "match_arm" and scope.src.text(arm.child_by_field_name("pattern")).strip() == "None":
                default = _literal(self.fragments(arm.child_by_field_name("value"), scope))
        return self._build_env("option_env", _string(scope.src, args[0]) if args else None, default)

    def _env_default(self, name: str, default: str | None) -> EnvRef:
        """A source default as ir/sanitize keeps a deployment value: a URL without credentials, a secret's REDACTED."""
        return EnvRef(name, safe_env({name: (default, None)})["env:" + name] if default is not None else None)

    def _env(self, node: Node, scope: Scope):
        """std::env::var("X") with .unwrap() / .expect() / ? / .ok() / .unwrap_or(d) / .unwrap_or_else(|_| d) /
        .unwrap_or_default() (R-RQ-33) -> EnvRef; option_env!("X").unwrap_or(d) -> Unknown (build time)."""
        src, default, current = scope.src, None, node
        while current is not None:
            if current.type == "macro_invocation" and src.text(current.child_by_field_name("macro")).endswith("option_env"):
                args = self.macro_args(src, current)
                return self._build_env("option_env", _string(src, args[0]) if args else None, default)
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
                if key is None and args:
                    # a helper's parameter (`fn required(name: &str) { env::var(name)... }`): the caller's literal
                    key = _literal(self.fragments(_strip(args[0]), scope))
                return self._env_default(key, default) if key else None
            return None
        return None

    def _trim(self, method: str, inner: list, args: list, src: Source) -> list:
        """.trim_end_matches('/') and the other trims: applied to the literal at that end; an environment variable at
        that end keeps the trim, applied to the value the deployment sets (EnvRef.trims); any other value known only
        at deployment cannot be trimmed here, so the result is Unknown."""
        if args:
            chars = _string(src, _strip(args[0]))
            if chars is None and _strip(args[0]).type == "char_literal":
                chars = src.text(_strip(args[0]))[1:-1]
            if chars is None:
                return [_unknown(f".{method}() with a pattern this scan does not read")]
        else:
            chars = None
        side = TRIMS[method]
        literal = _literal(inner)

        def cut(text: str, end: bool) -> str:
            if chars is None:
                return text.rstrip() if end else text.lstrip()
            while chars and (text.endswith(chars) if end else text.startswith(chars)):
                text = text[:-len(chars)] if end else text[len(chars):]
            return text
        if literal is not None:
            text = cut(literal, True) if side in ("end", "both") else literal
            return [Literal(cut(text, False) if side in ("start", "both") else text)]
        out = list(inner)
        for end in ([True] if side == "end" else [False] if side == "start" else [True, False]):
            edge = out[-1] if end else out[0]
            if isinstance(edge, EnvRef) and (chars is None or chars):
                # the deployed value with the cut applied when it is read (an origin's trailing "/", R-RQ-33)
                default = cut(edge.default, end) if edge.default is not None else None
                out[-1 if end else 0] = replace(edge, default=default,
                                                trims=edge.trims + (("end" if end else "start", chars or ""),))
                continue
            trimmed = cut(edge.text, end) if isinstance(edge, Literal) else ""
            if not trimmed:
                return [_unknown(f".{method}() of a value known only at deployment")]
            out[-1 if end else 0] = Literal(trimmed)
        return out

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
            if method in TRIMS:
                return self._trim(method, self.fragments(receiver, scope), args, src)
            return [_unknown(f"value of a call to .{method}() is not static")]
        path = self.canon(src, src.text(function))
        last = path.rsplit("::", 1)[-1]
        if path in ("String::from", "str::to_string", "String::from_str") or \
                path.rsplit("::", 1)[0] in URLS and last in ("parse", "from_str"):
            return self.fragments(args[0], scope) if args else [Unknown("no value")]
        if path == "String::new":
            return [Literal("")]
        found = self._callee(scope, node)          # the crate's fn the path names, never one of the same last name
        if isinstance(found, str):
            return [_unknown(found)]
        if found is not None and last not in NOT_HELPERS:          # fn base_url() -> String { env::var(..)... }
            item_src, item = found
            callee = Scope(item_src, item, item.end_byte, self.module_of(item_src, item),
                           self.bind(item_src, item, src, node, scope), scope.depth + 1, scope.notes)
            values = [value for value in _values(item.child_by_field_name("body")) if not _diverges(item_src, value)]
            return self._one_of(values, callee, f"fn {last} returns different values")
        return [_unknown(f"value of a call to {src.text(function)[:80]} is not static")]

    # ---------- sends ----------

    def _send(self, node: Node, scope: Scope) -> tuple[Kind | None, bool]:
        """(the request a call sends, whether the call is a send / execute / reqwest::get at all)."""
        src, args = scope.src, _args(node)
        function = node.child_by_field_name("function")
        if function is None:
            return None, False
        if function.type == "field_expression":
            method = src.text(function.child_by_field_name("field"))
            receiver = function.child_by_field_name("value")
            if method == "send" and not args:
                found = self.kind(receiver, scope)
                return (found if found is not None and found.what == "builder" else None), True
            if method == "execute" and len(args) == 1:
                client = self.kind(receiver, scope)
                request = self.kind(args[0], scope)
                if client is None or client.what != "client":
                    # a reqwest Request handed to a client not proven reqwest's: an issue, not silence
                    return None, request is not None and request.what == "request"
                return (request if request is not None and request.what == "request" else
                        Kind("request", client.blocking, Req(None, [Unknown("the request executed is not known")],
                                                             blocking=client.blocking))), True
            return None, False
        path = self.canon(src, src.text(function))
        if path in GETS:
            return Kind("builder", GETS[path], self._req("GET", None, args[0] if args else None, scope, GETS[path])), True
        return None, False

    def _uses_reqwest(self, src: Source) -> bool:
        """The file names reqwest (or a rename of it) as a path or a use: `reqwest::`, `http::Client`, `use http`."""
        if not hasattr(self, "_named"):
            names = b"|".join(re.escape(alias.encode()) for alias in sorted(self.aliases | {"reqwest"}))
            self._named = re.compile(rb"\b(?:" + names + rb")\s*::|\b(?:use|extern\s+crate)\s+(?:" + names + rb")\b")
        return bool(self._named.search(src.data))

    def _shaped(self, node: Node, scope: Scope) -> str | None:
        """Why a `.send()` / `.execute(..)` not read is still a likely reqwest request (an issue), None when nothing
        says so (aws-sdk's put_object().send(), octocrab's list().send()): in a file that uses reqwest, a chain from
        a client through a verb or request(..) (x.get(url).header(..)), directly or in the let the receiver names,
        or a receiver declared a reqwest RequestBuilder / Request; an execute(..) of a reqwest Request."""
        src = scope.src
        if not self._uses_reqwest(src):
            return None
        function = node.child_by_field_name("function")
        receiver = _strip(function.child_by_field_name("value"))
        if src.text(function.child_by_field_name("field")) == "execute":
            return f"the client {src.text(receiver)[:60]} is not proven to be a reqwest Client (no declared reqwest " \
                   "type)"
        return self._shape(receiver, scope, 0)

    def _shape(self, current: Node | None, scope: Scope, depth: int) -> str | None:
        src = scope.src
        while current is not None and current.type == "call_expression":
            function = current.child_by_field_name("function")
            # a crate function (or one of several candidates) declared to return a reqwest request
            found = self._callee(scope, current)
            name = re.split(r"::|\.", src.text(function))[-1].strip() if function is not None else ""
            candidates = [found] if isinstance(found, tuple) else \
                self.functions.get(name, []) if isinstance(found, str) else []
            if any((self.type_kind(item_src, item_src.text(item.child_by_field_name("return_type"))) or ("",))[0]
                   in ("builder", "request") for item_src, item in candidates):
                return f"{src.text(function)[:60]}(..) returns a reqwest request this scan does not read"
            if function is None or function.type != "field_expression":
                break
            method, args = src.text(function.child_by_field_name("field")), _args(current)
            if (method in VERBS and len(args) == 1) or (method == "request" and len(args) == 2):
                return f"the client {src.text(function.child_by_field_name('value'))[:60]} is not proven to be a " \
                       "reqwest Client (no declared reqwest type)"
            current = _strip(function.child_by_field_name("value"))
        if current is None or current.type != "identifier" or depth > 4:
            return None
        name = src.text(current)
        found = self.lookup(scope, name)
        if found and found[0] in ("let", "param", "shadow") and \
                (self.type_kind(src, found[1].type) or ("",))[0] in ("builder", "request"):
            return f"{name} is declared a reqwest request, but its value is not read"
        if found and found[0] == "let" and found[1].value is not None:
            return self._shape(_strip(found[1].value), replace(scope, at=found[1].start), depth + 1)
        return None

    def _closure_sites(self, outer, scope):
        """Direct invocations of the lexical let-bound closure containing this send. None for other callables."""
        closure = outer.parent
        while closure is not None and closure.type not in ("function_item", "closure_expression"):
            closure = closure.parent
        if closure is None or closure.type != "closure_expression":
            return None
        declaration = closure.parent
        if declaration is None or declaration.type != "let_declaration":
            return None  # inline callback; the surrounding iterator or combinator controls invocation
        pattern = declaration.child_by_field_name("pattern")
        if pattern is None or pattern.type != "identifier":
            return None
        name = scope.src.text(pattern)
        parameters = closure.child_by_field_name("parameters").named_children
        body = closure.child_by_field_name("body")
        deferred = body.type == "async_block" or any(child.type == "async" for child in closure.children)
        sites = []
        for call in walk(declaration.parent, ("function_item",)):
            if call.type != "call_expression" or call.start_byte < declaration.end_byte:
                continue
            callee = call.child_by_field_name("function")
            if callee is None or callee.type != "identifier" or scope.src.text(callee) != name:
                continue
            caller = replace(scope, at=call.start_byte, expand=None, notes=[])
            binding = self.lookup(caller, name)
            if not binding or binding[0] != "let" or binding[1].start != declaration.start_byte:
                continue
            if self._assignments(binding[1], caller):
                continue
            args = {}
            for param, argument in zip(parameters, _args(call)):
                declared = param.child_by_field_name("pattern") if param.type == "parameter" else param
                if declared is not None and declared.type == "identifier":
                    args[(closure.start_byte, scope.src.text(declared))] = (argument, caller)
            sites.append((replace(scope, closure_args=args, notes=[], expand=[]), call, caller, deferred))
        return sites

    def requests(self, src: Source, service: str, ledger: Ledger, issues: list) -> None:
        """Read each send using the arguments of the invocation that supplies its request."""
        unread: list = []
        for node, shift, macro in self._call_nodes(src, unread):
            start = node.start_byte + shift
            if src.in_test(start):
                continue
            callee = node.child_by_field_name("function")
            if callee is None:
                continue
            if callee.type == "field_expression":
                if src.text(callee.child_by_field_name("field")) not in ("send", "execute"):
                    continue
            elif self.canon(src, src.text(callee)) not in GETS:
                continue
            outer = macro if macro is not None else node
            function = _function_of(outer)
            scope = Scope(src, function, outer.start_byte, self.module_of(src, outer),
                          top=function.start_byte if function is not None else None, expand=[])
            closure_sites = self._closure_sites(outer, scope)
            for bound, invocation, caller, deferred in (closure_sites if closure_sites is not None else
                                                        [(scope, None, None, False)]):
                if deferred and not self._sent(invocation, caller, None):
                    continue
                found, candidate = self._send(node, bound)
                if found is None:
                    shape = self._shaped(node, bound) if candidate else None
                    if shape is not None or (candidate and bound.notes):
                        method = src.text(callee.child_by_field_name("field"))
                        reasons = list(dict.fromkeys(bound.notes)) or [shape]
                        issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": "/edges", "detail": safe_text(
                            f"a .{method}() at {src.path}:{src.line(start)} is not read as a reqwest request: "
                            + "; ".join(reasons))})
                    continue
                if not found.blocking and not self._sent(node, bound, macro):
                    continue
                if invocation is not None and not found.blocking and not self._sent(invocation, caller, None):
                    continue
                if found.blocking:
                    self.blocking_used = True
                    if function is not None and any(child.type == "function_modifiers" and "async" in src.text(child)
                                                    for child in function.children):
                        issues.append({"code": "REQWEST_NOTE", "at": "/edges", "detail":
                                       f"reqwest blocking request at {src.path}:{src.line(start)} runs inside an "
                                       "async function, where reqwest panics"})
                origin = Location(src.path, src.line(invocation.start_byte), invocation.start_byte) if invocation else None
                runs = [(found, bound, (origin,) if origin else ())]
                if bound.expand:
                    sites, maybe = self.call_sites(function, src)
                    runs = []
                    name = src.text(function.child_by_field_name("name"))
                    if not sites:
                        again = replace(bound, expand=None, notes=[])
                        runs.append((self._send(node, again)[0], again, (origin,) if origin else ()))
                    for site_src, call, site, _, byte in sites:
                        if any(child.type == "function_modifiers" and "async" in src.text(child)
                               for child in function.children) and not self._sent(call, site, None):
                            continue
                        again = replace(bound, args=self.bind(src, function, site_src, call, site), expand=None, notes=[])
                        location = Location(site_src.path, site_src.line(byte), byte)
                        runs.append((self._send(node, again)[0], again, (origin, location) if origin else (location,)))
                    for at in maybe if sites else []:
                        issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": "/edges", "detail": safe_text(
                            f"reqwest request at {src.path}:{src.line(start)}: fn {name} may also be called at {at}, "
                            "where this scan cannot tell (receiver type not known, or inside a macro); "
                            "that call's request is not read")})
                for option, context, sites in runs:
                    if option is None:
                        issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": "/edges", "detail":
                                       f"reqwest request at {src.path}:{src.line(start)}: the call site's "
                                       "request builder is not known"})
                        continue
                    for index, req in enumerate(option.requests()):
                        self._record(src, start, req, context, service, ledger, issues, sites, index,
                                     bool(option.alternatives))
        for name, start in unread:
            if not src.in_test(start):
                issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": "/edges",
                               "detail": f"{name}! at {src.path}:{src.line(start)} may send requests this scan does "
                                         "not read (its body is not an expression list)"})

    def _call_nodes(self, src: Source, unread: list, holds: re.Pattern = SEND_TEXT):
        """(call node, byte shift to the file, macro node) of the file's calls, and of the calls macros carry; a macro
        whose body is not read (select!, a crate's own macro) and whose text matches `holds` goes to unread."""
        def visit(root, shift, macro):
            for node in walk(root):
                name = src.text(node.child_by_field_name("macro")).rsplit("::", 1)[-1] \
                    if node.type == "macro_invocation" else None
                if node.type == "call_expression":
                    yield node, shift, macro
                elif node.type == "macro_definition" and (holds.search(node.text) or holds is SEND_TEXT and (
                        self._uses_reqwest(src) and self._named.search(node.text))):
                    # macro_rules! bodies are tokens: a request written in one is not read (review of #165)
                    unread.append(("macro_rules", node.start_byte + shift))
                elif name is not None and name not in EXPRESSION_MACROS and holds.search(node.text):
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

    def _sent(self, node: Node, scope: Scope, macro: Node | None) -> bool:
        """An async request runs when its future is awaited, handed to another call or to join! / vec!, or returned;
        a future dropped in a statement, kept in a let never used again, or only printed is never polled (R-RQ-18)."""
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
        if parent.type == "arguments" and parent.parent is not None and macro is not None and \
                scope.src.text(parent.parent.child_by_field_name("function")) == "__sade":
            return scope.src.text(macro.child_by_field_name("macro")).rsplit("::", 1)[-1] in SENT_MACROS
        if parent.type == "arguments" and parent.parent is not None and scope.src.text(
                parent.parent.child_by_field_name("function")) in ("drop", "std::mem::drop", "core::mem::drop"):
            return False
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
                if item.type != "identifier" or item.start_byte < parent.end_byte or scope.src.text(item) != name:
                    continue
                call = item.parent.parent if item.parent is not None else None
                if call is not None and call.type == "call_expression" and \
                        scope.src.text(call.child_by_field_name("function")) in ("drop", "std::mem::drop"):
                    continue
                again = self.lookup(replace(scope, at=item.start_byte, args=None), name)
                if again and again[0] == "let" and again[1].start == parent.start_byte:
                    return True
            return False
        return True

    def _record(self, src: Source, start: int, req: Req, scope: Scope, service: str, ledger: Ledger,
                issues: list, sites: tuple, index: int, conditional: bool) -> None:
        url, base = list(req.url), req.base
        if req.join == "rfc3986" and base is not None and resolve(base, ledger.settings(service)).text is None:
            first = url[0].text if url and isinstance(url[0], Literal) else None
            if base and isinstance(base[-1], Literal) and base[-1].text.endswith("/") and first is not None and                     not re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*:|[/?#.]", first):
                # RFC 3986 5.2: a relative path joined to a base ending in "/" is appended to it, whatever the
                # deployed origin is (`Url::parse(&format!("{}/", base))?.join("api/v1/x")`)
                url = [*base, *url]
            else:
                url = [Unknown("Url::join with unresolved base: trailing slash unknown"), *url]
        url = _scrub(_joined(url))
        base = _scrub(base) if base is not None else None
        reasons = list(dict.fromkeys(safe_text(reason) for reason in req.reasons + scope.notes))
        unknown = next((part for part in url if isinstance(part, Unknown)), None)
        status = Status(UNRESOLVED, unknown.reason) if unknown else \
            Status(PARTIAL, "; ".join(reasons)) if reasons else Status()
        where = Location(src.path, src.line(start), start)
        suffix = "".join(f"@{site.file}:{site.start_byte}" for site in sites)
        if conditional:
            suffix += f"#{index}"
        opaque = (not conditional and req.construction is None and req.method is None and base is None
                  and all(isinstance(part, Unknown) for part in url))
        if opaque:
            # Different wrappers can forward an opaque Request to one transport. Without separately
            # identified builders these are caller evidence for the same unresolved send site.
            suffix = ""
        evidence = []
        if conditional or sites:
            for site in (req.construction, *sites):
                if site and (site.file, site.line) != (where.file, where.line) and site not in evidence:
                    evidence.append(site)
        call = ledger.call(Call(f"{service}:{src.path}:{start}:-{suffix}", service, "rust", where, req.method, url,
                                "reqwest", base=base, status=status, join=req.join, conditional=conditional))
        for location in evidence:
            if location not in call.evidence:
                call.evidence.append(location)
        site = f" (for the call at {sites[-1].file}:{sites[-1].line})" if sites else ""
        for reason in reasons:
            issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": "/edges",
                           "detail": f"reqwest request at {src.path}:{where.line}{site}: {reason}"})
