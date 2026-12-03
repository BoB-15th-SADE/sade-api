"""Functional routes: RouterFunctions.route()...build(), route(predicate, handler)[.andRoute ..] and nest(..),
for WebFlux and WebMvc.fn. Paths come from literals and constants; a definition that cannot be read
statically is reported, never guessed."""

import re
from dataclasses import dataclass, field, replace

from tree_sitter import Node

from .java_mapping import JavaClass, JavaMethod, JavaSymbols, _join_path, _resolve_class, _text, _walk

_VERBS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
_CONDITIONS = ("accept", "contentType", "headers", "queryParam", "param", "pathExtension", "all", "attribute")
_IGNORED = ("build", "before", "after", "filter", "onError", "withAttribute", "withAttributes", "resources")
_PACKAGE = re.compile(rb"org\.springframework\.web\.(?:reactive|servlet)\.function|org\.springdoc\.(?:webflux|webmvc)\.core\.fn")
_DOCUMENTED ="SpringdocRouteBuilder"   # springdoc-openapi's builder: RouterFunctions.route() with an operation consumer


@dataclass
class FunctionalRoute:
    owner: JavaClass             # the class that declares the route
    method: str                  # HTTP method, or "*" when the predicate does not restrict it
    path: str
    line: int
    handler: tuple[JavaClass, JavaMethod]   # the handler method, or the lambda wrapped as a method
    conditions: list[str] = field(default_factory=list)


@dataclass
class _State:
    owner: JavaClass
    prefix: str
    methods: list[str] | None
    conditions: list[str]
    variables: dict[str, str]
    documented: bool = False     # springdoc's SpringdocRouteBuilder: every builder call ends with an operation consumer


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


class _Reader:
    def __init__(self, owner: JavaClass, classes: dict, constants: JavaSymbols):
        self.owner, self.classes, self.constants = owner, classes, constants
        self.source = owner.source
        self.routes: list[FunctionalRoute] = []
        self.problems: list[tuple[int, str]] = []

    def starts(self, bottom: Node | None, first: tuple[str, list[Node], Node]) -> bool:
        name, args, _ = first
        if bottom is not None:
            if _text(bottom, self.source).rsplit(".", 1)[-1] not in ("RouterFunctions", _DOCUMENTED):
                return False
        elif not any(item.endswith("RouterFunctions." + name) for item in self.owner.static_imports.get(name, [])) and \
                not any(item.endswith("RouterFunctions.*") for item in self.owner.static_imports.get("*", [])):
            return False
        return name in ("route", "nest") and (len(args) in (0, 2) if name == "route" else len(args) == 2)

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
        return (target, candidates[0]) if len(candidates) == 1 else None

    def add(self, state: _State, alternative, handler_node: Node, line: int) -> None:
        path, methods, conditions = alternative
        handler = self.handler(handler_node, state)
        if handler is None:
            self.problems.append((line, f"route handler `{self.text(handler_node)}` is not resolved"))
            return
        allowed = methods if methods is not None else state.methods
        if methods is not None and state.methods is not None:
            allowed = [item for item in methods if item in state.methods]
        full = re.sub(r"\{\*([^}]+)\}", r"{\1}", _join_path(state.prefix, path or ""))   # {*path} catch-all
        for method in allowed if allowed is not None else ["*"]:
            self.routes.append(FunctionalRoute(self.owner, method, full, line, handler, state.conditions + conditions))

    def nested(self, state: _State, alternative) -> _State:
        path, methods, conditions = alternative
        allowed = methods if state.methods is None else [item for item in state.methods if methods is None or item in methods]
        return _State(state.owner, _join_path(state.prefix, path) if path else state.prefix, allowed,
                      state.conditions + conditions, state.variables, state.documented)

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
            self.problems.append((line, f"RouterFunction from `{self.text(node)}` is not read statically"))
            return
        name, args, first = calls[0]
        if name == "route" and not args:
            documented = bottom is not None and _text(bottom, self.source).rsplit(".", 1)[-1] == _DOCUMENTED
            return self.builder(calls[1:], replace(state, documented=True) if documented else state)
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
            if state.documented and name in (*_VERBS, "route", "path", "nest") and len(args) >= 2:
                args = args[:-1]                 # .GET(path, handler, ops -> ops.operationId(..)): the doc consumer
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
            self.problems.append((node.start_point.row + 1, f"nested routes from `{self.text(node)}` are not read statically"))
            return
        params = node.child_by_field_name("parameters")
        names = re.findall(r"\w+", _text(params, self.source)) if params else []
        body = node.child_by_field_name("body")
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
    for owner in classes.values():
        if owner.language == "kotlin":
            found, unresolved = _kotlin_routes(owner, classes)
            routes.extend(found)
            problems.extend((owner, line, reason) for line, reason in unresolved)
            continue
        if not _PACKAGE.search(owner.source):
            continue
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
                routes.extend(reader.routes)
                problems.extend((owner, line, reason) for line, reason in reader.problems)
    return routes, problems


def _kotlin_routes(owner: JavaClass, classes: dict) -> tuple[list[FunctionalRoute], list[tuple[int, str]]]:
    """Spring Kotlin router/coRouter DSL, read from Kotlin call and lambda nodes."""
    from sade_code_worker.scan.spring_boot.kotlin_native import calls, child, text, walk
    from sade_code_worker.scan.spring_boot.kotlin_native import this_scopes as kotlin_this_scopes

    routes, problems = [], []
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
    if not imported:
        return routes, problems

    def arguments(node):
        args = child(node, "value_arguments")
        return [part.named_children[-1] for part in args.named_children
                if part.type == "value_argument" and part.named_children] if args else []

    def literal(node):
        if node is None or node.type != "string_literal":
            return None
        values = re.findall(r'"((?:\\.|[^"\\])*)"', text(node, owner.source))
        return values[0] if len(values) == 1 and "$" not in values[0] else None

    def condition_call(node):
        return node is not None and node.type == "call_expression" and bool(node.named_children) and \
            text(node.named_children[0], owner.source) in _CONDITIONS

    def route_body(lam, method, prefix="", conditions=()):
        body = child(lam, "lambda_literal") if lam.type == "annotated_lambda" else lam
        if body is None:
            return
        for statement in body.named_children:
            if statement.type != "call_expression":
                continue
            callee = next(iter(statement.named_children), None)
            if callee is None:
                continue
            trailing = child(statement, "annotated_lambda")
            argument_call = statement
            if callee.type == "call_expression" and trailing is not None:
                argument_call = callee
                callee = next(iter(callee.named_children), None)
                if callee is None:
                    continue
            name = text(callee, owner.source).rsplit(".", 1)[-1]
            args = arguments(argument_call)
            if name == "nest" and trailing:
                receiver = callee.named_children[0] if callee.type == "navigation_expression" else (args[0] if args else None)
                nested = literal(receiver)
                if nested is not None:
                    route_body(trailing, method, _join_path(prefix, nested), conditions)
                elif condition_call(receiver):
                    route_body(trailing, method, prefix, (*conditions, text(receiver, owner.source)))
                else:
                    problems.append((statement.start_point.row + 1, "Kotlin nest path or predicate is not known"))
                continue
            if name not in _VERBS:
                if name not in _IGNORED:
                    problems.append((statement.start_point.row + 1,
                                     f"Kotlin router DSL call {name} is not read statically"))
                continue
            if not args:
                problems.append((statement.start_point.row + 1, f"Kotlin {name} route has no path"))
                continue
            path = literal(args[0])
            if path is None:
                predicate = args[0]
                if not prefix or not condition_call(predicate):
                    problems.append((statement.start_point.row + 1, f"Kotlin {name} path is not a constant"))
                    continue
                path = ""
                route_conditions = [*conditions, text(predicate, owner.source)]
            else:
                route_conditions = list(conditions)
            handler_node = args[-1] if len(args) >= 2 else trailing
            handler = None
            if handler_node is not None and "::" in text(handler_node, owner.source):
                receiver, _, method_name = text(handler_node, owner.source).partition("::")
                declared = owner.fields.get(receiver) or next(
                    (kind for name_, kind, _ in method.params if name_ == receiver), None)
                target = _resolve_class(classes, owner, declared) if declared else None
                candidates = target.methods.get(method_name, ()) if target else ()
                if len(candidates) == 1:
                    handler = (target, candidates[0])
            elif trailing is not None:
                lambda_body = child(trailing, "lambda_literal")
                if lambda_body is not None:
                    handler = (owner, JavaMethod(f"lambda@{lambda_body.start_point.row + 1}", "void",
                                                 lambda_body, [], [], captured_types={
                                                     **owner.fields,
                                                     **{name: kind for name, kind, _ in method.params}},
                                                 this_scopes=kotlin_this_scopes(lambda_body, owner.source)))
            if handler is None:
                problems.append((statement.start_point.row + 1,
                                 f"Kotlin {name} handler is not resolved"))
                continue
            routes.append(FunctionalRoute(owner, name, _join_path(prefix, path),
                                          statement.start_point.row + 1, handler, route_conditions))

    for methods in owner.methods.values():
        for method in methods:
            body = child(method.node, "function_body")
            if body is None:
                continue
            for node in walk(body):
                if node.type != "call_expression":
                    continue
                callee = next(iter(node.named_children), None)
                if callee is None or text(callee, owner.source) not in imported:
                    continue
                lam = child(node, "annotated_lambda")
                if lam is not None:
                    route_body(lam, method)
    return routes, problems


def _inside_router(node: Node, owner: JavaClass) -> bool:
    """A route() call nested in another router expression is read by that expression."""
    parent = node.parent
    while parent is not None and parent.type not in ("method_declaration", "constructor_declaration"):
        if parent.type == "method_invocation":
            bottom, calls = _chain(parent, owner.source)
            if calls and calls[0][0] in ("route", "nest") and (
                    bottom is None or _text(bottom, owner.source).rsplit(".", 1)[-1] in ("RouterFunctions", _DOCUMENTED)):
                return True
        parent = parent.parent
    return False
