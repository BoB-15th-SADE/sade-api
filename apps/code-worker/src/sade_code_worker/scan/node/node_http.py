"""Built-in http / https servers: http.createServer((req, res) => …) that route by comparing req.method and req.url.

Best effort, by design: only branches whose condition compares the method and / or the URL path with string literals
are APIs —
    if (req.method === 'GET' && req.url === '/health') …
    const { method, url } = req;  if (url === '/orders' && method === 'POST') …
    const { pathname } = new URL(req.url, base);  switch (pathname) { case '/a': … }
    if (req.url.startsWith('/files/')) …           (prefix: path '/files/{path}' is not guessed -> unresolved)
A handler that answers requests through anything else (a router object, a computed table, a regex) leaves
API_MAPPING_UNRESOLVED: its APIs are not guessed.
"""

import re

from tree_sitter import Language, Node, Parser
import tree_sitter_javascript
import tree_sitter_typescript

_JS = Parser(Language(tree_sitter_javascript.language()))
_TS = Parser(Language(tree_sitter_typescript.language_typescript()))
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
HTTP_MODULE = re.compile(r"""^['"](?:node:)?https?['"]$""")


def _text(node: Node | None, src: bytes) -> str:
    return src[node.start_byte:node.end_byte].decode("utf-8", "replace") if node is not None else ""


def _string(node: Node | None, src: bytes) -> str | None:
    if node is None or node.type not in ("string", "template_string"):
        return None
    raw = _text(node, src)
    if node.type == "template_string" and "${" in raw:
        return None
    return raw[1:-1]


def _walk(node: Node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


class _Server:
    def __init__(self, file: str, src: bytes, root: Node):
        self.file, self.src, self.root = file, src, root
        self.ops: list[dict] = []
        self.issues: list[dict] = []

    def http_names(self) -> set[str]:
        """Local names bound to the http / https module (require or import), plus `createServer` imported by name."""
        names = set()
        for node in _walk(self.root):
            if node.type == "variable_declarator":
                value = node.child_by_field_name("value")
                name = node.child_by_field_name("name")
                if value is not None and value.type == "call_expression" and _text(value.child_by_field_name("function"), self.src) == "require":
                    args = value.child_by_field_name("arguments")
                    first = args.named_children[0] if args is not None and args.named_children else None
                    if first is not None and HTTP_MODULE.match(_text(first, self.src)):
                        if name is not None and name.type == "identifier":
                            names.add(_text(name, self.src))
                        elif name is not None and name.type == "object_pattern" and "createServer" in _text(name, self.src):
                            names.add("")
            elif node.type == "import_statement":
                source = node.child_by_field_name("source")
                if source is not None and HTTP_MODULE.match(_text(source, self.src)):
                    clause = _text(node, self.src)
                    match = re.search(r"import\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)", clause)
                    if match and match.group(1) not in ("type",):
                        names.add(match.group(1))
                    if "createServer" in clause:
                        names.add("")
        return names

    def servers(self) -> list[Node]:
        names = self.http_names()
        if not names:
            return []
        handlers = []
        for node in _walk(self.root):
            if node.type != "call_expression":
                continue
            fn = node.child_by_field_name("function")
            callee = _text(fn, self.src)
            owner, _, method = callee.rpartition(".")
            if method != "createServer" or owner not in names:
                continue
            args = node.child_by_field_name("arguments")
            handler = next((arg for arg in (args.named_children if args else []) if arg.type in (
                "arrow_function", "function_expression", "function", "identifier")), None)
            if handler is not None and handler.type == "identifier":
                handler = self._function(_text(handler, self.src))
            if handler is not None:
                handlers.append((node, handler))
        return handlers

    def _function(self, name: str) -> Node | None:
        """A function declared in this file under `name`; an identifier bound to anything else (an Express app)
        is not a raw request handler."""
        for node in _walk(self.root):
            if node.type == "function_declaration" and _text(node.child_by_field_name("name"), self.src) == name:
                return node
            if node.type == "variable_declarator" and _text(node.child_by_field_name("name"), self.src) == name:
                value = node.child_by_field_name("value")
                if value is not None and value.type in ("arrow_function", "function_expression", "function"):
                    return value
        return None

    def extract(self, call: Node, handler: Node) -> None:
        params = handler.child_by_field_name("parameters")
        names = [child for child in (params.named_children if params else []) if child.type != "comment"]
        if not names:
            return
        request = _text(names[0].child_by_field_name("pattern") or names[0], self.src).split(":")[0].strip()
        method_vars, url_vars = {f"{request}.method"}, {f"{request}.url"}
        body = handler.child_by_field_name("body")
        if body is None:
            return
        for node in _walk(body):
            if node.type == "variable_declarator":
                name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
                value_text = _text(value, self.src).replace(" ", "")
                if name is not None and name.type == "object_pattern" and value_text == request:
                    for prop in name.named_children:
                        key = _text(prop, self.src).split(":")[0].strip()
                        local = _text(prop, self.src).split(":")[-1].strip()
                        if key == "method":
                            method_vars.add(local)
                        elif key == "url":
                            url_vars.add(local)
                elif name is not None and name.type == "identifier":
                    local = _text(name, self.src)
                    if value_text in method_vars:
                        method_vars.add(local)
                    elif value_text in url_vars or re.fullmatch(
                            r"(?:newURL|url\.parse|parse)\((?:" + "|".join(map(re.escape, url_vars)) + r")(?:,.*)?\)\.pathname",
                            value_text):
                        url_vars.add(local)
                    elif re.fullmatch(r"(?:newURL|url\.parse|parse)\((?:" + "|".join(map(re.escape, url_vars)) + r")(?:,.*)?\)",
                                      value_text):
                        url_vars.add(local + ".pathname")
                elif name is not None and name.type == "object_pattern" and re.fullmatch(
                        r"(?:newURL|url\.parse|parse)\((?:" + "|".join(map(re.escape, url_vars)) + r")(?:,.*)?\)", value_text):
                    if any(_text(prop, self.src).split(":")[0].strip() == "pathname" for prop in name.named_children):
                        url_vars.add(next(_text(prop, self.src).split(":")[-1].strip() for prop in name.named_children
                                          if _text(prop, self.src).split(":")[0].strip() == "pathname"))
        found = self._branches(self._statements(body), method_vars, url_vars, None, None)
        responds = any(node.type == "call_expression" and re.search(r"\.(?:end|writeHead|write)$", _text(
            node.child_by_field_name("function"), self.src)) for node in _walk(body))
        where = f"{self.file}:{call.start_point.row + 1}"
        if not found and responds:
            self.issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                                "detail": f"{where}: http.createServer handler does not route by comparing "
                                          f"req.method / req.url with literals; its APIs are not listed"})
        for method, path, node in found:
            if path is None:
                self.issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                                    "detail": f"{self.file}:{node.start_point.row + 1}: request path is matched by "
                                              f"something other than a literal; the API is not listed"})
                continue
            self.ops.append({"method": method or "ALL", "path": path,
                             "source": {"file": self.file, "line": node.start_point.row + 1},
                             "handler": "(inline handler)", "framework": "node-http",
                             "parameters": [], "request_bodies": {}, "responses": self._responses(node),
                             "access": {"wrappers": []}, "diagnostics": []})

    def _responses(self, branch: Node) -> dict:
        if branch.type == "if_statement":          # the branch's own block, not its else
            branch = branch.child_by_field_name("consequence") or branch
        statuses = set()
        for node in _walk(branch):
            if node.type == "call_expression" and _text(node.child_by_field_name("function"), self.src).endswith(".writeHead"):
                args = node.child_by_field_name("arguments")
                first = args.named_children[0] if args and args.named_children else None
                if first is not None and first.type == "number":
                    statuses.add(_text(first, self.src))
            if node.type == "assignment_expression" and _text(node.child_by_field_name("left"), self.src).endswith(".statusCode"):
                right = node.child_by_field_name("right")
                if right is not None and right.type == "number":
                    statuses.add(_text(right, self.src))
        return {status: [{"media_type": None, "schema": {"x-sade-unknown": "response body written with res.end"}}]
                for status in sorted(statuses)}

    def _compare(self, node: Node, method_vars, url_vars):
        """(method, path, prefix?) a condition fixes; method / path None when the condition does not fix it."""
        method = path = None
        prefix = False
        for part in self._conjuncts(node):
            if part.type == "binary_expression" and _text(part.child_by_field_name("operator"), self.src) in ("===", "=="):
                left, right = part.child_by_field_name("left"), part.child_by_field_name("right")
                for subject, literal in ((left, right), (right, left)):
                    value = _string(literal, self.src)
                    key = _text(subject, self.src).replace(" ", "")
                    if value is None:
                        continue
                    if key in method_vars and value.upper() in METHODS:
                        method = value.upper()
                    elif key in url_vars and value.startswith("/"):
                        path = value
            elif part.type == "call_expression":
                fn = _text(part.child_by_field_name("function"), self.src).replace(" ", "")
                owner, _, call = fn.rpartition(".")
                if owner in url_vars and call in ("startsWith", "match", "test", "includes"):
                    prefix = True
                elif call == "test" and any(var in _text(part.child_by_field_name("arguments"), self.src) for var in url_vars):
                    prefix = True
        return method, path, prefix

    def _conjuncts(self, node: Node) -> list[Node]:
        while node is not None and node.type == "parenthesized_expression":
            node = node.named_children[0] if node.named_children else None
        if node is None:
            return []
        if node.type == "binary_expression" and _text(node.child_by_field_name("operator"), self.src) == "&&":
            return self._conjuncts(node.child_by_field_name("left")) + self._conjuncts(node.child_by_field_name("right"))
        return [node]

    def _statements(self, node: Node | None) -> list[Node]:
        if node is None:
            return []
        if node.type in ("statement_block", "else_clause"):
            return list(node.named_children)
        if node.type == "switch_case":
            value = node.child_by_field_name("value")
            return [child for child in node.named_children if child != value]
        return [node]

    def _branches(self, statements: list[Node], method_vars, url_vars, method, path) -> list[tuple]:
        found = []
        for node in statements:
            if node.type == "if_statement":
                cond_method, cond_path, prefix = self._compare(node.child_by_field_name("condition"), method_vars, url_vars)
                next_method, next_path = cond_method or method, cond_path or path
                consequence = node.child_by_field_name("consequence")
                if prefix and cond_path is None:
                    found.append((next_method, None, node))
                elif cond_method or cond_path:
                    inner = self._branches(self._statements(consequence), method_vars, url_vars, next_method, next_path)
                    if inner:
                        found.extend(inner)
                    elif next_path is not None:
                        found.append((next_method, next_path, node))
                else:                       # a condition about something else (auth, CORS): read inside it
                    found.extend(self._branches(self._statements(consequence), method_vars, url_vars, method, path))
                found.extend(self._branches(self._statements(node.child_by_field_name("alternative")),
                                            method_vars, url_vars, method, path))
            elif node.type == "switch_statement":
                subject = _text(node.child_by_field_name("value"), self.src).strip("() ").replace(" ", "")
                is_url, is_method = subject in url_vars, subject in method_vars
                if not (is_url or is_method):
                    continue
                for case in node.child_by_field_name("body").named_children:
                    value = _string(case.child_by_field_name("value"), self.src) if case.type == "switch_case" else None
                    if value is None:
                        continue
                    case_method = value.upper() if is_method and value.upper() in METHODS else method
                    case_path = value if is_url and value.startswith("/") else path
                    inner = self._branches(self._statements(case), method_vars, url_vars, case_method, case_path)
                    if inner:
                        found.extend(inner)
                    elif case_path is not None:
                        found.append((case_method, case_path, case))
            elif node.type == "statement_block":
                found.extend(self._branches(list(node.named_children), method_vars, url_vars, method, path))
        return found


def extract(files: dict[str, str], service_of) -> tuple[list[dict], list[dict]]:
    """(engine-shaped operations, issues) for the built-in http servers of `files`."""
    ops, issues = [], []
    for path, text in sorted(files.items()):
        if not re.search(r"\.(?:[cm]?js|[cm]?ts)$", path) or "createServer" not in text:
            continue
        src = text.encode("utf-8")
        parser = _TS if re.search(r"\.[cm]?ts$", path) else _JS
        server = _Server(path, src, parser.parse(src).root_node)
        for call, handler in server.servers():
            server.extract(call, handler)
        for op in server.ops:
            op["service"] = service_of(path)
        ops.extend(server.ops)
        issues.extend(server.issues)
    return ops, issues
