"""API history (7, api_provenance) for JavaScript / TypeScript handlers: which declaration is "the same API" in an
older version of the file, and what its route is there.

The Java identity is (enclosing classes, method name) with the class and method mapping annotations as the route.
For Node.js:
  NestJS   a method with a route decorator: identity (enclosing class names, method name), route = the class
           @Controller(...) and the method's @Get/@Post/... decorators
  Express  a route registration call (app.get('/x', …), router.route('/x').post(…)): identity (receiver text, the
           HTTP method, the path literal), route = that HTTP method and path
The fingerprint is the declaration's own text, so a change of the handler body counts as a change of the API, like
a change of a Java method body.
Returns (identity, fingerprint, routes) like spring_boot.history.method_identity, or None when the file does not parse or
the declaration is not unique.
"""

from tree_sitter import Language, Parser
import tree_sitter_javascript
import tree_sitter_typescript

_JS = Parser(Language(tree_sitter_javascript.language()))
_TS = Parser(Language(tree_sitter_typescript.language_typescript()))
_TSX = Parser(Language(tree_sitter_typescript.language_tsx()))
VERBS = {"get", "post", "put", "patch", "delete", "options", "head", "all"}
NEST_ROUTES = {"Get", "Post", "Put", "Patch", "Delete", "Options", "Head", "All"}


def _text(node, data: bytes) -> str:
    return data[node.start_byte:node.end_byte].decode("utf-8", "replace") if node is not None else ""


def _walk(node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def _decorators(node, data):
    found = [child for child in node.children if child.type == "decorator"]
    previous = node.prev_sibling
    while previous is not None and previous.type in ("decorator", "comment"):
        if previous.type == "decorator":
            found.insert(0, previous)
        previous = previous.prev_sibling
    if node.parent is not None and node.parent.type == "export_statement":
        found = [child for child in node.parent.children if child.type == "decorator"] + found
    result = []
    for decorator in found:
        inner = decorator.named_children[0] if decorator.named_children else None
        function = inner.child_by_field_name("function") if inner is not None and inner.type == "call_expression" else inner
        result.append((_text(function, data).rsplit(".", 1)[-1], _text(decorator, data)))
    return result


def route_identity(source: str, *, line: int | None = None, handler: str | None = None,
                   identity: tuple | None = None):
    data = source.encode("utf-8")
    parser = _JS
    if "interface " in source or ": string" in source or "@Controller" in source or "import type" in source:
        parser = _TS
    root = parser.parse(data).root_node
    if root.has_error and parser is _TS:
        root = _TSX.parse(data).root_node
    if root.has_error:
        root = _JS.parse(data).root_node
        if root.has_error:
            return None
    matches = []
    for node in _walk(root):
        if node.type == "method_definition":
            decorators = _decorators(node, data)
            method_routes = tuple((name, raw) for name, raw in decorators if name in NEST_ROUTES)
            if not method_routes:
                continue
            if line is not None and not any(_line_of(raw_node) == line for raw_node in _decorator_nodes(node)) \
                    and node.start_point.row + 1 != line:
                continue
            classes = []
            parent = node.parent
            while parent is not None:
                if parent.type in ("class_declaration", "class", "abstract_class_declaration"):
                    classes.append(parent)
                parent = parent.parent
            if not classes:
                continue
            name = _text(node.child_by_field_name("name"), data)
            if handler is not None and name != handler:
                continue
            key = ("nest", tuple(_text(item.child_by_field_name("name"), data) for item in reversed(classes)), name)
            if identity is not None and key != identity:
                continue
            class_routes = tuple((n, raw) for item in classes for n, raw in _decorators(item, data) if n == "Controller")
            matches.append((key, repr(class_routes) + _text(node, data), (class_routes, method_routes)))
        elif node.type == "call_expression":
            function = node.child_by_field_name("function")
            if function is None or function.type != "member_expression":
                continue
            verb = _text(function.child_by_field_name("property"), data)
            if verb not in VERBS:
                continue
            if line is not None and node.start_point.row + 1 != line:
                continue
            receiver = function.child_by_field_name("object")
            arguments = node.child_by_field_name("arguments")
            first = arguments.named_children[0] if arguments is not None and arguments.named_children else None
            path = _text(first, data) if first is not None and first.type in ("string", "template_string") else None
            if path is None and receiver is not None and receiver.type == "call_expression":
                # router.route('/x').get(…): the path is the route() argument
                inner = receiver.child_by_field_name("arguments")
                head = inner.named_children[0] if inner is not None and inner.named_children else None
                path = _text(head, data) if head is not None and head.type == "string" else None
            if path is None:
                continue
            key = ("express", _text(receiver, data).split("(")[0], verb, path)
            if identity is not None and key != identity:
                continue
            statement = node
            while statement.parent is not None and statement.parent.type not in ("program", "statement_block"):
                statement = statement.parent
            matches.append((key, _text(statement, data), ((), ((verb, path),))))
    return matches[0] if len(matches) == 1 else None


def _decorator_nodes(node):
    found = [child for child in node.children if child.type == "decorator"]
    previous = node.prev_sibling
    while previous is not None and previous.type in ("decorator", "comment"):
        if previous.type == "decorator":
            found.append(previous)
        previous = previous.prev_sibling
    return found


def _line_of(node) -> int:
    return node.start_point.row + 1
