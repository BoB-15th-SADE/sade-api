"""Functional routes: RouterFunctions.route()...build(), route(predicate, handler)[.andRoute ..] and nest(..),
for WebFlux and WebMvc.fn. Paths come from literals and constants; a definition that cannot be read
statically is reported, never guessed."""

import re
from dataclasses import dataclass, field, replace

from tree_sitter import Node

from .java_mapping import JavaClass, JavaMethod, JavaSymbols, _join_path, _resolve_class, _text, _walk
from .route_mounts import apply_mounts, find_mounts

_VERBS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
_CONDITIONS = ("accept", "contentType", "headers", "queryParam", "param", "pathExtension", "all", "attribute")
_IGNORED = ("build", "before", "after", "filter", "onError", "withAttribute", "withAttributes", "resources")
_PACKAGE = re.compile(rb"org\.springframework\.web\.(?:reactive|servlet)\.function|org\.springdoc\.(?:webflux|webmvc)\.core\.fn")
_DOCUMENTED = "SpringdocRouteBuilder"   # springdoc-openapi's builder: RouterFunctions.route() with an operation consumer


def _documented_args(name: str, args: list[Node]) -> list[Node]:
    """The arguments of a SpringdocRouteBuilder call without its trailing operation consumer (Consumer<Builder>).

    springdoc-openapi 1.x to 3.x: GET..OPTIONS(handler | pattern, handler | predicate, handler | pattern, predicate,
    handler; ops), path(pattern, supplier | builder consumer, ops), add(router, ops), and nest(predicate, supplier |
    builder consumer, ops) in 1.x but nest(predicate, supplier | builder consumer) without one from 2.x on."""
    if name in _VERBS and 2 <= len(args) <= 4 or name in ("path", "nest") and len(args) == 3 or \
            name == "add" and len(args) == 2:
        return args[:-1]
    return args


@dataclass
class FunctionalRoute:
    owner: JavaClass             # the class that declares the route
    method: str                  # HTTP method, or "*" when the predicate does not restrict it
    path: str
    line: int
    handler: tuple[JavaClass, JavaMethod]   # the handler method, or the lambda wrapped as a method
    conditions: list[str] = field(default_factory=list)
    loops: list[dict] = field(default_factory=list)   # Kotlin DSL loops the route is registered in, outermost first
    via: str = ""                # the method of the owner the route is read from (Java): where a mount finds it
    mount: dict | None = None    # the prefix project code mounts this method's routes under (route_mounts.py)


@dataclass
class _State:
    owner: JavaClass
    prefix: str
    methods: list[str] | None
    conditions: list[str]
    variables: dict[str, str]
    documented: bool = False     # springdoc's SpringdocRouteBuilder: every builder call ends with an operation consumer
    loops: tuple[dict, ...] = ()  # Kotlin DSL loops around the route: {variable, over, line}; the variable is a path variable


def _args(call: Node) -> list[Node]:
    args = call.child_by_field_name("arguments")
    return [item for item in args.named_children if "comment" not in item.type] if args else []


def _chain(node: Node, source: bytes) -> tuple[Node | None, list[tuple[str, list[Node], Node]]]:
    calls, current = [], node
    while current is not None and current.type == "method_invocation":
        calls.append(current)
        current = current.child_by_field_name("object")
    # the line of each call is the line of its name: in a chain, the call node starts where the chain starts
    return current, [(_text(call.child_by_field_name("name"), source), _args(call), call.child_by_field_name("name"))
                     for call in reversed(calls)]


def _combine(left, right, operator):
    if operator == "or":
        return left + right
    out = []
    for left_path, left_methods, left_conditions in left:
        for right_path, right_methods, right_conditions in right:
            if left_path is not None and right_path is not None:
                return None          # two path patterns on one request are not combined here
            methods = (left_methods if right_methods is None else right_methods if left_methods is None
                       else [item for item in left_methods if item in right_methods])
            out.append((left_path if left_path is not None else right_path, methods, left_conditions + right_conditions))
    return out


def _allowed(methods: list[str] | None, outer: list[str] | None) -> list[str] | None:
    """The HTTP methods a route answers: its own predicate's, narrowed by the enclosing nest's."""
    if methods is None:
        return outer
    return methods if outer is None else [item for item in methods if item in outer]


def _full_path(prefix: str, path: str | None) -> str:
    return re.sub(r"\{\*([^}]+)\}", r"{\1}", _join_path(prefix, path or ""))   # {*path} catch-all


def _nested(state: _State, alternative) -> _State:
    path, methods, conditions = alternative
    allowed = methods if state.methods is None else [item for item in state.methods if methods is None or item in methods]
    return _State(state.owner, _join_path(state.prefix, path) if path else state.prefix, allowed,
                  state.conditions + conditions, state.variables, state.documented, state.loops)


class _Reader:
    def __init__(self, owner: JavaClass, classes: dict, constants: JavaSymbols):
        self.owner, self.classes, self.constants = owner, classes, constants
        self.source = owner.source
        self.routes: list[FunctionalRoute] = []
        self.problems: list[tuple[int, str]] = []
        self.followed: set[str] = set()       # helper methods of the owner read through this method
        self.following: list[str] = []

    def origin(self, bottom: Node | None, name: str) -> str | None:
        """Which class a route()/nest() call comes from: RouterFunctions, SpringdocRouteBuilder, or None."""
        return _origin(self.owner, bottom, name, self.source)

    def starts(self, bottom: Node | None, first: tuple[str, list[Node], Node]) -> bool:
        name, args, _ = first
        if self.origin(bottom, name) is None:
            return False
        return name in ("route", "nest") and (len(args) in (0, 2) if name == "route" else len(args) == 2)

    def helper(self, node: Node) -> list[Node] | None:
        """`helper()` / `this.helper()`: a no-argument method of the owner. Its returned expressions, read in the
        caller's nest; None when the call is not one."""
        if node.type != "method_invocation" or _args(node):
            return None
        receiver = node.child_by_field_name("object")
        if receiver is not None and receiver.type != "this":
            return None
        name = _text(node.child_by_field_name("name"), self.source)
        candidates = [item for item in self.owner.methods.get(name, []) if not item.params]
        body = candidates[0].node.child_by_field_name("body") if len(candidates) == 1 else None
        if body is None or name in self.following:
            return None
        self.followed.add(name)
        return [item.named_children[0] for item in _walk(body) if item.type == "return_statement" and item.named_children
                and _return_scope(item) == candidates[0].node]

    def follow(self, node: Node, state: _State, read) -> bool:
        expressions = self.helper(node)
        if expressions is None:
            return False
        self.following.append(_text(node.child_by_field_name("name"), self.source))
        try:
            for expression in expressions:
                read(expression, state)
        finally:
            self.following.pop()
        return True

    def text(self, node: Node, limit: int = 80) -> str:
        return _text(node, self.source)[:limit]

    def constant(self, node: Node) -> str | None:
        return self.constants.value(node, self.source, self.owner)

    def handler(self, node: Node, state: _State) -> tuple[JavaClass, JavaMethod] | None:
        if node.type == "lambda_expression":
            return self.owner, JavaMethod(f"lambda@{node.start_point.row + 1}", "", node, [], [])
        if node.type != "method_reference" or len(node.named_children) < 2:
            return None
        receiver, name = node.named_children[0], _text(node.named_children[-1], self.source)
        if receiver.type == "this":
            target = self.owner
        else:
            receiver_text = _text(receiver, self.source)
            target = _resolve_class(self.classes, self.owner, state.variables.get(receiver_text, receiver_text))
        candidates = target.methods.get(name, []) if target else []
        if len(candidates) > 1:
            candidates = [item for item in candidates if len(item.params) == 1]
        if len(candidates) > 1:     # handle(ServerRequest) next to an overload handle(String)
            candidates = [item for item in candidates if re.search(r"\bServerRequest$", item.params[0][1])]
        return (target, candidates[0]) if len(candidates) == 1 else None

    def add(self, state: _State, alternative, handler_node: Node, line: int) -> None:
        path, methods, conditions = alternative
        handler = self.handler(handler_node, state)
        if handler is None:
            self.problems.append((line, f"route handler `{self.text(handler_node)}` is not resolved"))
            return
        allowed = _allowed(methods, state.methods)
        full = _full_path(state.prefix, path)
        for method in allowed if allowed is not None else ["*"]:
            self.routes.append(FunctionalRoute(self.owner, method, full, line, handler, state.conditions + conditions))

    def nested(self, state: _State, alternative) -> _State:
        return _nested(state, alternative)

    def predicate(self, node: Node):
        """RequestPredicate -> [(path or None, methods or None, conditions)]; None when not statically known."""
        if node.type == "parenthesized_expression":
            return self.predicate(node.named_children[0])
        if node.type != "method_invocation":
            return None
        name = _text(node.child_by_field_name("name"), self.source)
        receiver = node.child_by_field_name("object")
        args = _args(node)
        if receiver is not None and _text(receiver, self.source).rsplit(".", 1)[-1] != "RequestPredicates":
            left = self.predicate(receiver)
            if name not in ("and", "or") or left is None or len(args) != 1:
                return None
            right = self.predicate(args[0])
            return None if right is None else _combine(left, right, name)
        if name in _VERBS and len(args) == 1:
            path = self.constant(args[0])
            return [(path, [name], [])] if path is not None else None
        if name == "path" and len(args) == 1:
            path = self.constant(args[0])
            return [(path, None, [])] if path is not None else None
        if name == "method":
            methods = re.findall(r"HttpMethod\.([A-Z]+)", " ".join(_text(item, self.source) for item in args))
            return [(None, methods, [])] if methods and len(methods) == len(args) else None
        if name in _CONDITIONS:
            return [(None, None, [_text(node, self.source)])]
        return None

    def router(self, node: Node, state: _State) -> None:
        """A RouterFunction expression: route()...build(), route(pred, h)[.andRoute ..], nest(pred, rf)."""
        line = node.start_point.row + 1
        if node.type == "parenthesized_expression":
            return self.router(node.named_children[0], state)
        bottom, calls = _chain(node, self.source) if node.type == "method_invocation" else (None, [])
        if not calls or not self.starts(bottom, calls[0]):
            if self.follow(node, state, self.router):     # return route()...build() in a helper of the class
                return
            self.problems.append((line, f"RouterFunction from `{self.text(node)}` is not read statically"))
            return
        name, args, first = calls[0]
        if name == "route" and not args:
            return self.builder(calls[1:], replace(state, documented=self.origin(bottom, name) == _DOCUMENTED))
        for call_name, call_args, call in [("andRoute" if name == "route" else "andNest", args, first), *calls[1:]]:
            call_line = call.start_point.row + 1
            if call_name in ("andRoute", "andNest") and len(call_args) == 2:
                alternatives = self.predicate(call_args[0])
                if alternatives is None:
                    self.problems.append((call_line, f"route predicate `{self.text(call_args[0])}` is not read statically"))
                    continue
                for alternative in alternatives:
                    if call_name == "andRoute":
                        self.add(state, alternative, call_args[1], call_line)
                    else:
                        self.router(call_args[1], self.nested(state, alternative))
            elif call_name in ("and", "andOther") and len(call_args) == 1:
                self.router(call_args[0], state)
            elif call_name not in _IGNORED:
                self.problems.append((call_line, f"RouterFunction call .{call_name}() is not read statically"))

    def builder(self, calls, state: _State) -> None:
        for name, args, call in calls:
            line = call.start_point.row + 1
            if state.documented:
                args = _documented_args(name, args)   # .GET(path, handler, ops -> ops.operationId(..))
            if name in _VERBS and 1 <= len(args) <= 3:
                if len(args) == 1:
                    self.add(state, ("", [name], []), args[0], line)
                    continue
                if len(args) == 2 and args[0].type == "method_invocation":
                    found = self.predicate(args[0])
                    alternatives = None if found is None else [
                        (path, [name] if methods is None else [item for item in methods if item == name], conditions)
                        for path, methods, conditions in found]
                else:
                    path = self.constant(args[0])
                    conditions = [_text(args[1], self.source)] if len(args) == 3 else []
                    alternatives = [(path, [name], conditions)] if path is not None else None
                if alternatives is None:
                    self.problems.append((line, f".{name}({self.text(args[0], 60)}, ..) path is not a constant"))
                    continue
                for alternative in alternatives:
                    self.add(state, alternative, args[-1], line)
            elif name == "route" and len(args) == 2:
                alternatives = self.predicate(args[0])
                if alternatives is None:
                    self.problems.append((line, f"route predicate `{self.text(args[0])}` is not read statically"))
                    continue
                for alternative in alternatives:
                    self.add(state, alternative, args[1], line)
            elif name in ("path", "nest") and len(args) == 2:
                if name == "path":
                    path = self.constant(args[0])
                    alternatives = [(path, None, [])] if path is not None else None
                else:
                    alternatives = self.predicate(args[0])
                if alternatives is None:
                    self.problems.append((line, f".{name}({self.text(args[0], 60)}, ..) is not read statically"))
                    continue
                for alternative in alternatives:
                    self.nested_builder(args[1], self.nested(state, alternative))
            elif name == "add" and len(args) == 1:
                self.router(args[0], state)
            elif name not in _IGNORED:
                self.problems.append((line, f"RouterFunctions.Builder call .{name}() is not read statically"))

    def builder_variable(self, name: str, body: Node, state: _State) -> None:
        """Builder b = route(); b.GET(..); b.path(..); return b.build(): the statements on the variable in this method.
        The builder handed to another method is reported, not followed."""
        for node in _walk(body):
            if node.type == "expression_statement" and node.named_children and node.named_children[0].type == "method_invocation":
                bottom, calls = _chain(node.named_children[0], self.source)
                if bottom is not None and _text(bottom, self.source) == name:
                    self.builder(calls, state)
            elif node.type == "argument_list" and any(_text(item, self.source) == name for item in node.named_children):
                self.problems.append((node.start_point.row + 1,
                                      f"route builder `{name}` passed to `{self.text(node.parent)}` is not read statically"))

    def nested_builder(self, node: Node, state: _State) -> None:
        """The builder consumer `b -> b.GET(..)..` (expression or block body) or a supplier `() -> route()...build()`."""
        if node.type != "lambda_expression":
            if self.follow(node, state, self.nested_builder):    # a helper of the class that returns the supplier
                return
            self.problems.append((node.start_point.row + 1, f"nested routes from `{self.text(node)}` are not read statically"))
            return
        params = node.child_by_field_name("parameters")
        names = re.findall(r"\w+", _text(params, self.source)) if params else []
        body = node.child_by_field_name("body")
        if names:
            # the builder a nest or path consumer gets is RouterFunctions.Builder, also under SpringdocRouteBuilder
            state = replace(state, documented=False)
        if not names:
            expressions = [body] if body.type != "block" else [
                item.named_children[0] for item in body.named_children if item.type == "return_statement" and item.named_children]
            for expression in expressions:
                self.router(expression, state)
            return
        expressions = [body] if body.type != "block" else [
            item.named_children[0] for item in body.named_children if item.type == "expression_statement" and item.named_children]
        for expression in expressions:
            bottom, calls = _chain(expression, self.source) if expression.type == "method_invocation" else (None, [])
            if bottom is None or _text(bottom, self.source) != names[-1]:
                self.problems.append((expression.start_point.row + 1,
                                      f"nested route statement `{self.text(expression)}` is not read statically"))
                continue
            self.builder(calls, state)


def functional_routes(classes: dict, constants: JavaSymbols) -> tuple[list[FunctionalRoute], list[tuple[JavaClass, int, str]]]:
    routes, problems = [], []
    mounts = find_mounts(classes)
    # a class that mounts the routers of other beans, and the methods that build it, return routes read elsewhere
    mounting = {mount.owner.name for mount in mounts}
    mount_sites = {(mount.owner.file, mount.line) for mount in mounts}     # read by route_mounts, not here
    for owner in classes.values():
        if owner.language == "kotlin":
            try:
                found, unresolved = _kotlin_routes(owner, classes, constants)
            except Exception as error:       # a class the reader fails on is reported; the other classes are read
                found, unresolved = [], [(owner.line, f"Kotlin router DSL in {owner.name} is not read "
                                                      f"({type(error).__name__})")]
            routes.extend(found)
            problems.extend((owner, line, reason) for line, reason in unresolved)
            continue
        if not _PACKAGE.search(owner.source):
            continue
        readers: list[tuple[JavaMethod, _Reader]] = []
        for methods in owner.methods.values():
            for method in methods:
                body = method.node.child_by_field_name("body")
                if body is None:
                    continue
                reader = _Reader(owner, classes, constants)
                variables = {**owner.fields, **{name: kind for name, kind, _ in method.params}}
                state = _State(owner, "", None, [], {name: kind.split("<", 1)[0] for name, kind in variables.items()})
                for node in _walk(body):
                    if node.type != "method_invocation":
                        continue
                    parent = node.parent
                    if parent is not None and parent.type == "method_invocation" and parent.child_by_field_name("object") == node:
                        continue           # not the top of a call chain
                    bottom, calls = _chain(node, owner.source)
                    if calls and reader.starts(bottom, calls[0]) and not _inside_router(node, owner):
                        reader.router(node, state)
                        if [call[:2] for call in calls] == [("route", [])] and node.parent.type == "variable_declarator":
                            reader.builder_variable(_text(node.parent.child_by_field_name("name"), owner.source), body, state)
                for route in reader.routes:
                    route.via = method.name
                readers.append((method, reader))
        # a helper another router method nests (`nest(path("/a"), helper())`) is read there, under that nest
        followed = {name for _, reader in readers for name in reader.followed}
        for method, reader in readers:
            if method.name in followed and not method.params and not any(name == "Bean" for name, _, _ in method.annotations):
                continue
            routes.extend(reader.routes)
            problems.extend((owner, line, reason) for line, reason in reader.problems
                            if (owner.file, line) not in mount_sites)
            if not reader.routes and not reader.problems and _returns_router(method, owner.source) and owner.name not in mounting and \
                    not any(f"new {name}(" in _text(method.node, owner.source) for name in mounting):
                # a RouterFunction method whose routes the reader does not see: say so, an empty result is not "no API"
                problems.append((owner, method.node.start_point.row + 1,
                                 f"RouterFunction returned by {owner.name}.{method.name}() has no route call the reader "
                                 "recognises; its routes are not read statically"))
    routes, unresolved = apply_mounts(routes, classes, constants, mounts)
    return routes, problems + unresolved


def _returns_router(method: JavaMethod, source: bytes) -> bool:
    """A method that returns a RouterFunction and registers routes in its body: route(), nest() or a verb call."""
    if not re.match(r"(?:[\w.]+\.)?RouterFunction\b", method.returns or ""):
        return False
    body = method.node.child_by_field_name("body")
    return body is not None and any(
        item.type == "method_invocation" and
        _text(item.child_by_field_name("name"), source) in ("route", "nest", "andRoute", "andNest", *_VERBS)
        for item in _walk(body))


def _return_scope(node: Node) -> Node | None:
    """The method, constructor or lambda a return statement returns from."""
    parent = node.parent
    while parent is not None and parent.type not in ("method_declaration", "constructor_declaration", "lambda_expression"):
        parent = parent.parent
    return parent


def _origin(owner: JavaClass, bottom: Node | None, name: str, source: bytes) -> str | None:
    """RouterFunctions.route()/nest(), SpringdocRouteBuilder.route(), or the same names imported statically."""
    if bottom is not None:
        written = _text(bottom, source).rsplit(".", 1)[-1]
        return written if written in ("RouterFunctions", _DOCUMENTED) else None
    for holder in ("RouterFunctions", _DOCUMENTED):
        if holder == _DOCUMENTED and name != "route":     # SpringdocRouteBuilder has one static method: route()
            continue
        if any(item.endswith(f"{holder}.{name}") for item in owner.static_imports.get(name, [])) or \
                any(item.endswith(f"{holder}.*") for item in owner.static_imports.get("*", [])):
            return holder
    return None


def _kotlin_routes(owner: JavaClass, classes: dict,
                   constants: JavaSymbols) -> tuple[list[FunctionalRoute], list[tuple[int, str]]]:
    """Spring Kotlin router/coRouter DSL, read from Kotlin call and lambda nodes.

    A router is read where it is written: a function body, a property initializer or getter, or a top-level
    property of the file. Every DSL statement that may add a route is either read or reported."""
    from sade_code_worker.scan.spring_boot.kotlin_native import _parameter, child, text, walk
    from sade_code_worker.scan.spring_boot.kotlin_native import this_scopes as kotlin_this_scopes

    routes: list[FunctionalRoute] = []
    problems: list[tuple[int, str]] = []
    spring_functions = {
        "org.springframework.web.reactive.function.server.router",
        "org.springframework.web.reactive.function.server.coRouter",
        "org.springframework.web.servlet.function.router",
    }
    imported = {local_name for local_name, qualified_name in owner.imports.items()
                if qualified_name in spring_functions}
    if "org.springframework.web.reactive.function.server" in owner.wildcard_imports:
        imported.update(name for name in ("router", "coRouter") if name not in owner.imports)
    if "org.springframework.web.servlet.function" in owner.wildcard_imports and "router" not in owner.imports:
        imported.add("router")
    if not imported or owner.node is None:
        return routes, problems
    source = owner.source
    read: set[tuple[int, int]] = set()         # byte spans of the router calls already read

    def written(node, limit=None):
        value = text(node, source)
        return value if limit is None else " ".join(value.split())[:limit]

    def arguments(node):
        args = child(node, "value_arguments")
        return [part.named_children[-1] for part in args.named_children
                if part.type == "value_argument" and part.named_children] if args else []

    def router_lambda(node):
        """The DSL lambda of `router { }` / `coRouter { }` (an imported Spring function), else None."""
        if node.type != "call_expression" or not node.named_children:
            return None
        if written(node.named_children[0]) not in imported:
            return None
        return child(node, "annotated_lambda")

    def statements(node):
        body = child(node, "lambda_literal") if node.type == "annotated_lambda" else node
        return [item for item in (body.named_children if body else ())
                if item.type != "lambda_parameters" and "comment" not in item.type]

    def adds_routes(node):
        """Whether a statement the reader does not follow could add routes: a verb, nest or add call in it."""
        for item in walk(node):
            if item.type == "call_expression" and item.named_children:
                callee = written(item.named_children[0])
                if callee.rsplit(".", 1)[-1] in (*_VERBS, "nest") or callee == "add":
                    return True
        return False

    def path_value(node, state=None):
        # a loop variable in the path ("/$year") stays a path variable ({year}): one route template for the loop
        bindings = {item["variable"]: "{" + item["variable"] + "}" for item in state.loops} if state else None
        return constants.kotlin_value(node, source, owner, bindings=bindings or None)

    def predicate(node, state=None):
        """A DSL RequestPredicate -> [(path or None, methods or None, conditions)]; None when not statically known."""
        if node.type == "parenthesized_expression" and node.named_children:
            return predicate(node.named_children[0], state)
        if node.type == "infix_expression" and len(node.named_children) == 3:
            left, operator, right = node.named_children
            if written(operator) not in ("and", "or"):
                return None
            first, second = predicate(left, state), predicate(right, state)
            return None if first is None or second is None else _combine(first, second, written(operator))
        if node.type == "call_expression" and node.named_children and child(node, "annotated_lambda") is None:
            name = written(node.named_children[0])
            args = arguments(node)
            if name in _VERBS and len(args) == 1:
                path = path_value(args[0], state)
                return [(path, [name], [])] if path is not None else None
            if name == "path" and len(args) == 1:
                path = path_value(args[0], state)
                return [(path, None, [])] if path is not None else None
            if name == "method" and args:
                methods = re.findall(r"HttpMethod\.([A-Z]+)", " ".join(written(item) for item in args))
                return [(None, methods, [])] if len(methods) == len(args) else None
            if name in _CONDITIONS:
                return [(None, None, [written(node, 160)])]
            return None
        path = path_value(node, state)          # "/api" and accept(..): a string is a path predicate
        return [(path, None, [])] if path is not None else None

    def handler(node, state):
        """A handler reference or lambda -> (class, method); None when it is not resolved."""
        if node.type in ("annotated_lambda", "lambda_literal"):
            body = child(node, "lambda_literal") if node.type == "annotated_lambda" else node
            return owner, JavaMethod(f"lambda@{body.start_point.row + 1}", "void", body, [], [],
                                     captured_types=dict(state.variables),
                                     this_scopes=kotlin_this_scopes(body, source))
        receiver, separator, name = written(node).rpartition("::")
        receiver, name = receiver.strip(), name.strip()
        if not separator or not re.fullmatch(r"\w+", name):
            return None
        bound = re.fullmatch(r"this@(\w+)", receiver)
        if receiver in ("", "this") or bound and bound[1] == owner.name:
            targets = [owner]
            if not receiver:                    # ::fn: a member, else a top-level function of the file or package
                holders = [item for item in classes.values() if item.kind == "kotlin_file" and item is not owner
                           and item.module == owner.module and item.package == owner.package and name in item.methods]
                same_file = [item for item in holders if item.file == owner.file]
                targets.extend(same_file or (holders if len(holders) == 1 else []))
        elif bound:
            targets = [_resolve_class(classes, owner, bound[1])]
        elif re.fullmatch(r"\w+", receiver) and receiver in state.variables:
            targets = [_resolve_class(classes, owner, state.variables[receiver])]
        else:
            targets = []
        for target in targets:
            candidates = target.methods.get(name, []) if target else []
            if len(candidates) > 1:
                candidates = [item for item in candidates if len(item.params) == 1]
            if len(candidates) == 1:
                return target, candidates[0]
            if candidates:
                return None
        return None

    def add(state, alternatives, handler_node, verb, line, label):
        found = handler(handler_node, state) if handler_node is not None else None
        if found is None:
            text_of = written(handler_node, 80) if handler_node is not None else "(none)"
            problems.append((line, f"Kotlin {label} handler `{text_of}` is not resolved"))
            return
        added = set()
        for path, methods, conditions in alternatives:
            if path is None and not state.prefix:
                problems.append((line, f"Kotlin {label} route has no known path"))
                continue
            allowed = _allowed(_allowed([verb] if verb else None, methods), state.methods)
            for method in allowed if allowed is not None else ["*"]:
                full = _full_path(state.prefix, path)
                if (method, full) in added:     # (GET("") or GET("/")): one route
                    continue
                added.add((method, full))
                routes.append(FunctionalRoute(owner, method, full, line, found, [*state.conditions, *conditions],
                                              list(state.loops)))

    def verb_route(name, args, trailing, state, line):
        handler_node = trailing if trailing is not None else (args[-1] if args else None)
        matchers = args if trailing is not None else args[:-1]
        if handler_node is None or not matchers:
            # GET { } / GET(::h): every GET under the enclosing nest; its path is the nest's own pattern
            if handler_node is not None and state.prefix:
                return add(state, [("", None, [])], handler_node, name, line, name)
            problems.append((line, f"Kotlin {name} route has no path"))
            return
        if len(matchers) > 2:
            problems.append((line, f"Kotlin {name} route arguments are not read statically"))
            return
        alternatives = predicate(matchers[0], state)
        if alternatives is None:
            problems.append((line, f"Kotlin {name} path is not a constant"))
            return
        if len(matchers) == 2:              # GET(path, predicate, handler)
            extra = predicate(matchers[1], state)
            alternatives = (_combine(alternatives, extra, "and") if extra is not None else
                            [(path, methods, [*conditions, written(matchers[1], 160)])
                             for path, methods, conditions in alternatives])
            if alternatives is None:
                problems.append((line, f"Kotlin {name} route has two path patterns"))
                return
        add(state, alternatives, handler_node, name, line, name)

    def route_body(lam, state):
        for statement in statements(lam):
            route_statement(statement, state)

    def loop_names(declaration):
        """`year` / `(id, name)` of a for statement or lambda parameter list -> its names; None for other shapes."""
        if declaration is None:
            return ["it"]                       # forEach { GET("/$it") .. }: the implicit parameter
        if declaration.type == "lambda_parameters":
            parts = declaration.named_children
            return loop_names(parts[0]) if len(parts) == 1 else None
        if declaration.type == "variable_declaration":
            name = child(declaration, "identifier")
            return [written(name)] if name is not None else None
        if declaration.type == "multi_variable_declaration":
            names = [loop_names(item) for item in declaration.named_children if item.type == "variable_declaration"]
            return [name for item in names for name in item] if names and None not in names else None
        return None

    def loop_body(statement, names, over, body, state):
        """Routes registered in a loop: read once, the loop variable kept as a path variable ("/$year" -> /{year})."""
        loops = [{"variable": name, "over": written(over, 160), "line": statement.start_point.row + 1} for name in names]
        loop_state = replace(state, loops=(*state.loops, *loops))
        if body.type == "annotated_lambda":
            return route_body(body, loop_state)
        for item in (statements(body) if body.type in ("block", "control_structure_body") else [body]):
            route_statement(item, loop_state)

    def route_statement(statement, state):
        line = statement.start_point.row + 1
        if statement.type == "if_expression" and statement.named_children:
            # if (c) { GET(..) } [else ..]: the route is registered only when c holds; the condition is kept with it
            condition, *branches = statement.named_children
            shown = written(condition, 160)
            for index, branch in enumerate(branches):
                marker = f"if ({shown})" if index == 0 else f"if (!({shown}))"
                branch_state = replace(state, conditions=[*state.conditions, marker])
                for item in (statements(branch) if branch.type in ("block", "control_structure_body") else [branch]):
                    route_statement(item, branch_state)
            return
        if statement.type == "when_expression":
            # when (x) { 1 -> GET(..) else -> .. }: as with if, each branch's routes keep that branch's condition
            subject = child(statement, "when_subject")
            head = f"when {written(subject, 80)} " if subject is not None else "when "
            for entry in statement.named_children:
                parts = [item for item in entry.named_children if "comment" not in item.type]
                if entry.type != "when_entry" or not parts:
                    continue
                *tests, body = parts
                branch_state = replace(state, conditions=[
                    *state.conditions, head + (", ".join(written(item, 80) for item in tests) or "else")])
                for item in (statements(body) if body.type in ("block", "control_structure_body") else [body]):
                    route_statement(item, branch_state)
            return
        if statement.type == "for_statement":
            # for (year in 2012..2024) { GET("/$year") { .. } }
            parts = [item for item in statement.named_children if "comment" not in item.type]
            names = loop_names(parts[0]) if len(parts) == 3 else None
            if names is not None:
                # a loop that registers nothing (logging, setup) is not a route problem
                return loop_body(statement, names, parts[1], parts[2], state) if adds_routes(statement) else None
        if statement.type != "call_expression" or not statement.named_children:
            if adds_routes(statement):
                problems.append((line, f"Kotlin router DSL statement `{written(statement, 80)}` is not read statically"))
            return
        callee = statement.named_children[0]
        trailing = child(statement, "annotated_lambda")
        argument_call = statement
        if callee.type == "call_expression" and trailing is not None:
            argument_call, callee = callee, callee.named_children[0] if callee.named_children else None
            if callee is None:
                return
        args = arguments(argument_call)
        name = written(callee).rsplit(".", 1)[-1] if callee.type in ("identifier", "navigation_expression") else None
        if name in ("forEach", "onEach") and callee.type == "navigation_expression" and trailing is not None and \
                argument_call is statement and callee.named_children:
            # (2012..2024).forEach { year -> GET("/$year") { .. } }, Kind.values().forEach { GET("/${it.name}") .. }
            lam = child(trailing, "lambda_literal")
            names = loop_names(child(lam, "lambda_parameters") if lam is not None else None)
            if names is not None:
                return loop_body(statement, names, callee.named_children[0], trailing, state) if adds_routes(statement) else None
        if name == "nest" and trailing is not None:
            receiver = callee.named_children[0] if callee.type == "navigation_expression" else (args[0] if args else None)
            alternatives = predicate(receiver, state) if receiver is not None else None
            if alternatives is None:
                problems.append((line, f"Kotlin nest path or predicate `{written(receiver, 80) if receiver else ''}` "
                                       "is not known"))
                return
            for alternative in alternatives:
                route_body(trailing, _nested(state, alternative))
            return
        if name in _VERBS and callee.type == "identifier":
            return verb_route(name, args, trailing, state, line)
        if name is None or argument_call is not statement and name in (*_CONDITIONS, "path", "method"):
            # (GET("/a") or GET("/b")) { .. }, "/p" { .. }, accept(X) { .. }: a request predicate invoked with a handler
            matcher = callee if argument_call is statement else argument_call
            alternatives = predicate(matcher, state)
            handler_node = trailing if trailing is not None else (args[0] if len(args) == 1 else None)
            if alternatives is None:
                problems.append((line, f"Kotlin route predicate `{written(matcher, 80)}` is not read statically"))
                return
            return add(state, alternatives, handler_node, None, line, "route")
        if name == "add" and len(args) == 1 and (inner := router_lambda(args[0])) is not None:
            read.add((args[0].start_byte, args[0].end_byte))
            return route_body(inner, state)
        if name in _IGNORED:
            return
        if callee.type == "identifier" or adds_routes(statement):
            problems.append((line, f"Kotlin router DSL call {name or written(callee, 40)} is not read statically"))

    ctor = child(owner.node, "primary_constructor") if owner.kind != "kotlin_file" else None
    parameters = child(ctor, "class_parameters")
    ctor_types = {}
    for param in parameters.named_children if parameters else ():
        if param.type == "class_parameter":
            pname, ptype, _ = _parameter(param, source)
            if pname:
                ctor_types[pname] = ptype

    def read_routers(node, variables):
        state = _State(owner, "", None, [], variables)
        for item in walk(node):
            if (item.start_byte, item.end_byte) in read:
                continue
            lam = router_lambda(item)
            if lam is not None:
                read.add((item.start_byte, item.end_byte))
                route_body(lam, state)

    for methods in owner.methods.values():
        for method in methods:
            body = child(method.node, "function_body")
            if body is not None:
                read_routers(body, {**owner.fields, **{name: kind for name, kind, _ in method.params}})
    # val route = coRouter { .. } (or a getter): the property belongs to the class, its initializer sees the constructor
    body = owner.node if owner.kind == "kotlin_file" else child(owner.node, "class_body", "enum_class_body")
    companion = child(body, "companion_object") if body is not None else None
    for group in (body, child(companion, "class_body")):
        for member in group.named_children if group is not None else ():
            if member.type == "property_declaration":
                read_routers(member, {**ctor_types, **owner.fields})

    # Anything left (an init block, a secondary constructor, a top-level property of a file with no top-level
    # function) is reported, so a router is never dropped without a word.
    def unread(node):
        for item in node.named_children:
            if item.type in ("class_declaration", "object_declaration") or (item.start_byte, item.end_byte) in read:
                continue
            if router_lambda(item) is not None:
                read.add((item.start_byte, item.end_byte))
                problems.append((item.start_point.row + 1,
                                 f"Kotlin {written(item.named_children[0])} {{ }} outside a function or property "
                                 "is not read statically"))
            unread(item)

    unread(owner.node)
    root = owner.node.parent
    if owner.kind != "kotlin_file" and root is not None and root.type == "source_file" and \
            next((item for item in root.named_children if item.type in ("class_declaration", "object_declaration")),
                 None) == owner.node and \
            not any(item.kind == "kotlin_file" and item.file == owner.file for item in classes.values()):
        # no file holder: the first top-level class reports the file's top-level router properties
        for member in root.named_children:
            if member.type == "property_declaration" and any(router_lambda(item) is not None for item in walk(member)):
                problems.append((member.start_point.row + 1,
                                 "Kotlin router in a top-level property is not read statically"))
    return routes, problems


def _inside_router(node: Node, owner: JavaClass) -> bool:
    """A route() call nested in another router expression is read by that expression."""
    parent = node.parent
    while parent is not None and parent.type not in ("method_declaration", "constructor_declaration"):
        if parent.type == "method_invocation":
            bottom, calls = _chain(parent, owner.source)
            if calls and calls[0][0] in ("route", "nest") and (
                    bottom is None or _origin(owner, bottom, calls[0][0], owner.source) is not None):
                return True
        parent = parent.parent
    return False
