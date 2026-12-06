"""Rust (behind SADE_LANG_RUST): outbound HTTP requests sent with reqwest, as shared-IR Call facts (stage 2).

A crate whose Cargo.toml names reqwest is a service (its node comes from here: the shared IR draws its calls from it,
ir/output.py). A request counts when it is sent: a builder chain ending in .send() (client.get(url)...send()), or
reqwest::get / reqwest::blocking::get. A builder that is never sent is not a request. The URL is read from string
literals, consts, format! with literal or variable arguments, and std::env::var("X") (with its unwrap_or default);
anything else stays Unknown with the reason. No Rust API (axum, actix) is listed: Rust services have no Inventory rows.
Every value passes through ir/sanitize before it is recorded.
Not yet read (stage 4): Url::join, clients kept in struct fields built elsewhere, middleware clients, request helpers
returning builders.
"""

import posixpath
import re
import tomllib
from dataclasses import dataclass, field

import tree_sitter_rust
from tree_sitter import Language, Node, Parser

from sade_code_worker.pyrs_sources import REQWEST, RUST_EXCLUDED, unsupported_dependencies
from sade_code_worker.scan.ir.facts import Call, EnvRef, Ledger, Literal, Location, Param, Status, Unknown, UNRESOLVED
from sade_code_worker.scan.ir.sanitize import safe_env, safe_text
from sade_code_worker.scan.model import Analysis
from sade_code_worker.scan.node.detect import NodePackage
from sade_code_worker.scan.node.settings import resolve_services

PARSER = Parser(Language(tree_sitter_rust.language()))
VERBS = {"get", "post", "put", "patch", "delete", "head"}
PASS_THROUGH = {"to_string", "to_owned", "clone", "as_str", "into", "as_ref", "borrow"}
MAX_DEPTH = 8


@dataclass
class Crate:
    directory: str
    manifest: str
    name: str | None = None
    name_line: int = 1
    files: dict[str, "RustFile"] = field(default_factory=dict)


@dataclass
class RustFile:
    path: str
    source: bytes
    root: Node
    consts: dict[str, Node] = field(default_factory=dict)

    def text(self, node: Node | None) -> str:
        return node.text.decode("utf-8", "replace") if node is not None else ""

    def line(self, node: Node) -> int:
        return node.start_point[0] + 1


def walk(node: Node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def reqwest_crates(files: dict[str, str], scan_root: str | None) -> list[Crate]:
    """Crates whose Cargo.toml names reqwest (a workspace's own manifest included when it has a [package])."""
    crates = []
    for path, text in sorted(files.items()):
        if posixpath.basename(path) != "Cargo.toml" or not REQWEST.search(text):
            continue
        if scan_root and not path.startswith(scan_root.rstrip("/") + "/"):
            continue
        if any(part in RUST_EXCLUDED for part in path.split("/")[:-1]):
            continue
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            data = {}
        package = data.get("package") if isinstance(data.get("package"), dict) else None
        if package is None:
            continue                                   # a workspace root only shares versions
        crate = Crate(posixpath.dirname(path) or ".", path)
        name = package.get("name")
        crate.name = name if isinstance(name, str) and name.strip() else None
        match = re.search(r"(?m)^\s*name\s*=", text)
        crate.name_line = text.count("\n", 0, match.start()) + 1 if match else 1
        crates.append(crate)
    return crates


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", value).strip("_")


def service_node_id(directory: str, name: str) -> str:
    return "service_" + _slug(directory + "_" + name)


def analyze_rust(files: dict[str, str], compose, *, scan_root: str | None = None,
                 taken_names: set[str] | frozenset = frozenset(), compose_issues: bool = True) -> Analysis:
    crates = reqwest_crates(files, scan_root)
    inventory_issues: list[dict] = []
    flow_issues: list[dict] = list(compose.issues) if compose_issues else []
    flow_issues += [{"code": "FRAMEWORK_UNSUPPORTED", "at": "/edges",
                     "detail": f"{found['name']} is a dependency of {found['manifest']} "
                               f"({found['manifest']}:{found['line']}); its HTTP calls are not listed"}
                    for found in unsupported_dependencies(files, scan_root, "rust")]
    packages = [NodePackage(crate.directory, crate.manifest, {"name": crate.name} if crate.name else {})
                for crate in crates]
    services = resolve_services(packages, files, compose, None, scan_root, taken_names, suffix="-rust")
    ledger = Ledger()
    nodes: dict[str, dict] = {}
    for crate in crates:
        settings = services[crate.directory]
        ledger.config(settings.name, "name", settings.name)
        ledger.config(settings.name, "language", "rust")
        ledger.config(settings.name, "directory", crate.directory)
        if settings.compose is not None:
            ledger.config(settings.name, "host", settings.compose.key)
        for port in settings.ports or []:
            ledger.config(settings.name, "port", port)
        for key, value in safe_env(settings.env).items():
            ledger.config(settings.name, key, value)
        evidence = settings.name_source if settings.name_source and settings.name_source.get("file") else \
            {"file": crate.manifest, "line": crate.name_line}
        nodes.setdefault(service_node_id(crate.directory, settings.name),
                         {"kind": "service", "name": settings.name, "evidence": [evidence]})
        for path, text in sorted(files.items()):
            if not path.endswith(".rs") or not (crate.directory == "." or path.startswith(crate.directory + "/")):
                continue
            if any(part in RUST_EXCLUDED for part in path.split("/")[:-1]):
                continue
            # a nested crate's files are its own
            if any(other is not crate and other.directory != crate.directory and
                   (crate.directory == "." or other.directory.startswith(crate.directory + "/")) and
                   path.startswith(other.directory + "/") for other in crates):
                continue
            source = text.encode("utf-8")
            file = RustFile(path, source, PARSER.parse(source).root_node)
            if file.root.has_error:
                flow_issues.append({"code": "RUST_PARSE", "at": "/edges",
                                    "detail": f"{path} has syntax the parser could not read in part; requests in it "
                                              "may be missing"})
            for node in file.root.named_children:
                if node.type in ("const_item", "static_item"):
                    name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
                    if name is not None and value is not None:
                        file.consts[file.text(name)] = value
            try:
                _requests(file, settings.name, ledger)
            except Exception as error:                 # noqa: BLE001 - one file's reader bug, the others stay
                flow_issues.append({"code": "RUST_ANALYSIS_FAILED", "at": "/edges",
                                    "detail": f"Rust analysis of {path} failed and its requests are missing: "
                                              f"{type(error).__name__}: "
                                              f"{safe_text(str(error).splitlines()[0][:200]) if str(error) else ''}"})
        if settings.name_taken is not None:
            inventory_issues.append({"code": "SERVICE_NAME_FALLBACK", "at": "/apis",
                                     "detail": f"Another service of the scan is already named {settings.name_taken}; "
                                               f"using the folder path {settings.name} for the crate in "
                                               f"{crate.directory}"})
    analysis = Analysis([], {}, nodes, [], inventory_issues, flow_issues)
    analysis.ir_ledger = ledger
    return analysis


def _function_of(node: Node) -> Node | None:
    while node is not None and node.type not in ("function_item", "closure_expression"):
        node = node.parent
    while node is not None and node.type == "closure_expression":   # a closure reads its function's bindings
        outer = node.parent
        while outer is not None and outer.type != "function_item":
            outer = outer.parent
        node = outer if outer is not None else node
        break
    return node


def _bindings(file: RustFile, function: Node | None) -> tuple[dict, dict]:
    """(let name -> value, parameter name -> type text) of a function; a name bound twice is unknown (None)."""
    lets, params = {}, {}
    if function is None:
        return lets, params
    for parameter in (function.child_by_field_name("parameters") or function).named_children:
        if parameter.type == "parameter":
            pattern = parameter.child_by_field_name("pattern")
            params[file.text(pattern).removeprefix("mut ")] = file.text(parameter.child_by_field_name("type"))
    for node in walk(function.child_by_field_name("body") or function):
        if node.type == "let_declaration":
            pattern, value = node.child_by_field_name("pattern"), node.child_by_field_name("value")
            if pattern is not None and value is not None:
                name = file.text(pattern).removeprefix("mut ").strip()
                lets[name] = None if name in lets else value
    return lets, params


def _requests(file: RustFile, service: str, ledger: Ledger) -> None:
    for node in walk(file.root):
        if node.type != "call_expression":
            continue
        function = node.child_by_field_name("function")
        if function is None:
            continue
        text = file.text(function)
        if function.type == "scoped_identifier" and re.fullmatch(r"(?:::)?reqwest(?:::blocking)?::get", text):
            arguments = (node.child_by_field_name("arguments") or node).named_children
            _record(file, service, ledger, node, "GET", arguments[0] if arguments else None, function)
            continue
        if function.type != "field_expression" or file.text(function.child_by_field_name("field")) != "send":
            continue
        chain = function.child_by_field_name("value")
        while chain is not None and chain.type == "call_expression":
            inner = chain.child_by_field_name("function")
            if inner is None or inner.type != "field_expression":
                break
            verb = file.text(inner.child_by_field_name("field"))
            arguments = (chain.child_by_field_name("arguments") or chain).named_children
            if verb in VERBS and _reqwest_client(file, inner.child_by_field_name("value")):
                _record(file, service, ledger, chain, verb.upper(), arguments[0] if arguments else None, chain)
                break
            if verb == "request" and len(arguments) >= 2 and _reqwest_client(file, inner.child_by_field_name("value")):
                method = re.search(r"Method::([A-Z]+)$", file.text(arguments[0]))
                _record(file, service, ledger, chain, method.group(1) if method else None, arguments[1], chain)
                break
            chain = inner.child_by_field_name("value")


def _reqwest_client(file: RustFile, receiver: Node | None) -> bool:
    """A receiver that is a reqwest Client: Client::new() / Client::builder()...build(), a binding or parameter of that
    type, or a field named like a client. reqwest-middleware clients are a different library (not read)."""
    if receiver is None:
        return False
    text = file.text(receiver)
    if "Middleware" in text:
        return False
    if re.search(r"(?:reqwest::(?:blocking::)?)?Client::(?:new|builder)\b", text):
        return True
    if receiver.type == "identifier":
        lets, params = _bindings(file, _function_of(receiver))
        name = text
        if name in params:
            return "Client" in params[name] and "Middleware" not in params[name]
        if lets.get(name) is not None:
            return _reqwest_client(file, lets[name])
        return "Client" in file.text(file.root) and "reqwest" in file.text(file.root) and "client" in name.lower()
    if receiver.type == "field_expression":
        return "client" in file.text(receiver.child_by_field_name("field")).lower()
    if receiver.type in ("reference_expression", "try_expression", "parenthesized_expression"):
        return _reqwest_client(file, receiver.named_children[-1] if receiver.named_children else None)
    return False


def _record(file: RustFile, service: str, ledger: Ledger, node: Node, method: str | None, url_node: Node | None,
            start: Node) -> None:
    lets, params = _bindings(file, _function_of(node))
    url = _fragments(file, url_node, lets, params, 0) if url_node is not None else [Unknown("no URL")]
    unknown = next((part for part in url if isinstance(part, Unknown)), None)
    where = Location(file.path, file.line(start), start.start_byte)
    ledger.call(Call(f"{service}:{file.path}:{start.start_byte}:-", service, "rust", where, method, url, "reqwest",
                     status=Status(UNRESOLVED, unknown.reason) if unknown else Status()))


def _string(file: RustFile, node: Node) -> str | None:
    if node.type in ("string_literal", "raw_string_literal"):
        return "".join(file.text(child) for child in node.named_children if child.type == "string_content")
    return None


def _joined(parts: list) -> list:
    out: list = []
    for item in parts:
        if isinstance(item, Literal) and out and isinstance(out[-1], Literal):
            out[-1] = Literal(out[-1].text + item.text)
        else:
            out.append(item)
    return out


def _fragments(file: RustFile, node: Node | None, lets: dict, params: dict, depth: int) -> list:
    if node is None:
        return [Unknown("no value")]
    if depth > MAX_DEPTH:
        return [Unknown("value is too deeply nested")]
    text = _string(file, node)
    if text is not None:
        return [Literal(safe_text(text))]
    kind = node.type
    if kind in ("integer_literal", "boolean_literal"):
        return [Literal(file.text(node))]
    if kind in ("reference_expression", "parenthesized_expression", "try_expression", "await_expression"):
        inner = node.child_by_field_name("value") or (node.named_children[0] if node.named_children else None)
        return _fragments(file, inner, lets, params, depth + 1)
    if kind == "identifier":
        name = file.text(node)
        if name in lets:
            return _fragments(file, lets[name], {**lets, name: None}, params, depth + 1) if lets[name] is not None \
                else [Unknown(f"{name} is bound more than once")]
        if name in params:
            return [Param(name)]
        if name in file.consts:
            return _fragments(file, file.consts[name], {}, {}, depth + 1)
        return [Unknown(f"value of {name} is not known")]
    if kind == "macro_invocation" and file.text(node.child_by_field_name("macro")) in ("format", "std::format"):
        return _format(file, node, lets, params, depth)
    if kind == "call_expression":
        function = node.child_by_field_name("function")
        arguments = (node.child_by_field_name("arguments") or node).named_children
        env = _env_read(file, node)
        if env is not None:
            return [env]
        if function is not None and function.type == "field_expression":
            field_name = file.text(function.child_by_field_name("field"))
            if field_name in PASS_THROUGH:
                return _fragments(file, function.child_by_field_name("value"), lets, params, depth + 1)
        if function is not None and file.text(function) in ("String::from", "str::to_string") and arguments:
            return _fragments(file, arguments[0], lets, params, depth + 1)
        return [Unknown(f"value of a call to {file.text(function)[:80]} is not static")]
    return [Unknown(f"{kind} is not a static value")]


def _env_read(file: RustFile, node: Node) -> EnvRef | None:
    """std::env::var("X") with .unwrap() / .expect() / ? / .unwrap_or("d".to_string()) / .unwrap_or_else(|_| "d"...)."""
    default, current = None, node
    while current.type == "call_expression":
        function = current.child_by_field_name("function")
        arguments = (current.child_by_field_name("arguments") or current).named_children
        if function is None:
            return None
        if function.type == "field_expression":
            name = file.text(function.child_by_field_name("field"))
            if name in ("unwrap_or", "unwrap_or_else") and arguments:
                value = arguments[0]
                if value.type == "closure_expression":
                    value = value.child_by_field_name("body")
                literal = _fragments(file, value, {}, {}, MAX_DEPTH - 2) if value is not None else []
                default = literal[0].text if len(literal) == 1 and isinstance(literal[0], Literal) else None
            elif name not in ("unwrap", "expect", "ok", "unwrap_or_default", *PASS_THROUGH):
                return None
            current = function.child_by_field_name("value")
            while current is not None and current.type == "try_expression":
                current = current.named_children[0] if current.named_children else None
            if current is None:
                return None
            continue
        if re.fullmatch(r"(?:::)?(?:std::)?env::var|dotenvy?::var|var", file.text(function)) and arguments:
            key = _string(file, arguments[0])
            return EnvRef(key, default) if key else None
        return None
    return None


def _format(file: RustFile, node: Node, lets: dict, params: dict, depth: int) -> list:
    """format!("{}/items/{id}", base): the format string's literal parts, each placeholder replaced by its argument."""
    tree = next((child for child in node.children if child.type == "token_tree"), None)
    tokens = [child for child in (tree.children if tree is not None else []) if child.type not in ("(", ")")]
    if not tokens or tokens[0].type not in ("string_literal", "raw_string_literal"):
        return [Unknown("format! without a literal format string")]
    pattern = _string(file, tokens[0]) or ""
    positional, named, current = [], {}, []
    for token in tokens[1:] + [None]:
        if token is None or token.type == ",":
            if current:
                if len(current) >= 3 and current[1].type == "=":
                    named[file.text(current[0])] = current[2] if len(current) == 3 else None
                else:
                    positional.append(current[0] if len(current) == 1 else None)
            current = []
        else:
            current.append(token)
    out, index = [], 0
    for literal, placeholder in re.findall(r"((?:[^{}]|\{\{|\}\})*)(\{[^{}]*\}|$)", pattern):
        if literal:
            out.append(Literal(safe_text(literal.replace("{{", "{").replace("}}", "}"))))
        if not placeholder:
            continue
        key = placeholder[1:-1].split(":", 1)[0]
        if key == "":
            argument, index = (positional[index] if index < len(positional) else None), index + 1
        elif key.isdigit():
            argument = positional[int(key)] if int(key) < len(positional) else None
        elif key in named:
            argument = named[key]
        else:                                          # an inline identifier: format!("{base}/x")
            out += _fragments(file, _Named(key), lets, params, depth + 1) if key in lets or key in params \
                or key in file.consts else [Unknown(f"value of {key} is not known")]
            continue
        out += _fragments(file, argument, lets, params, depth + 1) if argument is not None else \
            [Unknown("a format! argument is not a single name")]
    return _joined(out)


class _Named:
    """An identifier read from inside a format string (no node of its own in the tree)."""
    type = "identifier"

    def __init__(self, name: str):
        self.name = name
        self.text = name.encode()
        self.named_children = []
