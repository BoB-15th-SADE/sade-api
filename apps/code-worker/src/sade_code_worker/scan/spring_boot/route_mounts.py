"""Router prefixes that project code adds where it mounts the RouterFunctions of a family of beans.

A project may let each bean of an interface T hand out its routes (`RouterFunction<..> r()`) and say where they go
(`p()`), and mount them all in one place:

    void add(T e) { groups.computeIfAbsent(e.p(), x -> new ArrayList<>()).add(e.r()); }
    RouterFunction<..> build() { groups.forEach((key, routers) -> builder.nest(path("/base/" + key), () -> ..routers..)); }

or directly, `nest(path(PREFIX + e.p()), e.r())`. The routes read in r() of each implementation are then served under
that prefix. The prefix of one implementation is evaluated from its p() when that is a compile-time value of project
code: string constants, and project value objects built from them whose string form (toString) project code defines.
A prefix that cannot be evaluated is reported and the routes keep the path read from r(); it is never guessed."""

import json
import re
from dataclasses import dataclass

from tree_sitter import Node

from .java_mapping import JavaClass, JavaMethod, JavaSymbols, _join_path, _resolve_class, _text, _walk

_ROUTER = re.compile(r"(?:[\w.]+\.)?RouterFunction\b")
# library argument checks: they only throw, they compute nothing a prefix depends on
_CHECKS = ("Assert", "Objects", "Preconditions", "Validate")
_LIMIT = 4000                    # evaluation steps for one prefix


class _Unknown(Exception):
    """The value is not known at compile time from project code."""


@dataclass
class _Object:
    clazz: JavaClass
    fields: dict | None          # None: a bean whose state is not known (only its methods are)


@dataclass
class Mount:
    owner: JavaClass             # the class that mounts
    line: int                    # the nest/path call
    family: JavaClass            # T
    router: str                  # r: the method of T that returns the RouterFunction
    key: str                     # p: the method of T the prefix is built from
    template: Node               # the prefix expression of the nest/path call
    bindings: dict               # name in the template -> "element" (T itself) or "key" (the value of p())
    via: list[dict]              # where the routers and keys are collected


def _parents(clazz: JavaClass) -> list[str]:
    names = [clazz.superclass] if clazz.superclass else []
    names += clazz.interfaces
    if clazz.kind == "interface_declaration" and clazz.extends:
        names += [item.strip().split("<", 1)[0] for item in re.sub(r"^extends\s+", "", clazz.extends).split(",")]
    return [item for item in names if item]


def _chain(classes: dict, clazz: JavaClass):
    """The class, its superclasses, then the interfaces: the order Java looks a method up in."""
    seen, queue = set(), [clazz]
    while queue and len(seen) < 24:
        current = queue.pop(0)
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        yield current
        queue.extend(_resolve_class(classes, current, name) for name in _parents(current))


def _abstract(clazz: JavaClass) -> bool:
    if clazz.kind == "interface_declaration":
        return True
    modifiers = next((child for child in clazz.node.children if child.type == "modifiers"), None) if clazz.node else None
    return modifiers is not None and any(child.type == "abstract" for child in modifiers.children)


def _lookup(classes: dict, clazz: JavaClass, name: str, arity: int) -> tuple[JavaClass, JavaMethod] | None:
    """The method a call dispatches to: the nearest class declaration with a body, else an interface default."""
    chain = list(_chain(classes, clazz))
    for current in [item for item in chain if item.kind != "interface_declaration"] + \
            [item for item in chain if item.kind == "interface_declaration"]:
        for method in current.methods.get(name, ()):
            if len(method.params) == arity and method.node.child_by_field_name("body") is not None:
                return current, method
    return None


def _declares(classes: dict, clazz: JavaClass, name: str) -> JavaMethod | None:
    for current in _chain(classes, clazz):
        for method in current.methods.get(name, ()):
            if not method.params:
                return method
    return None


class _Evaluator:
    """Compile-time values of project code: the strings and value objects a prefix is made of."""

    def __init__(self, classes: dict, constants: JavaSymbols):
        self.classes, self.constants = classes, constants
        self.steps = 0
        self.depth = 0

    # ----- values -----
    def text(self, value, owner: JavaClass | None = None) -> str:
        """Java's string conversion of a value (`"" + value`)."""
        if isinstance(value, str):
            return value
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, int):
            return str(value)
        if value is None:
            return "null"
        if isinstance(value, _Object):
            return self.text(self.invoke(value, "toString", []))
        raise _Unknown("a value without a string form")

    def invoke(self, target: _Object, name: str, args: list):
        found = _lookup(self.classes, target.clazz, name, len(args))
        if found is None:
            if target.fields is not None and not args and name in target.fields:
                return target.fields[name]          # a record component accessor
            raise _Unknown(f"{target.clazz.name}.{name}() has no body in project code")
        declaring, method = found
        return self.run(declaring, method, args, target)

    def run(self, owner: JavaClass, method: JavaMethod, args: list, this: _Object | None):
        if self.depth > 16:
            raise _Unknown("calls nested too deep")
        self.depth += 1
        try:
            env = {name: value for (name, _, _), value in zip(method.params, args)}
            outcome = self.block(owner, method.node.child_by_field_name("body"), env, this)
            if outcome is None:
                raise _Unknown(f"{owner.name}.{method.name}() returns no value")
            return outcome[0]
        finally:
            self.depth -= 1

    # ----- statements: (value,) when the block returns, else None -----
    def block(self, owner, node, env, this):
        for statement in node.named_children if node.type == "block" else [node]:
            if "comment" in statement.type:
                continue
            outcome = self.statement(owner, statement, env, this)
            if outcome is not None:
                return outcome
        return None

    def statement(self, owner, node, env, this):
        self.tick()
        kind = node.type
        if kind == "return_statement":
            return (self.expr(owner, node.named_children[0], env, this) if node.named_children else None,)
        if kind == "yield_statement":
            return (self.expr(owner, node.named_children[0], env, this),)
        if kind == "block":
            return self.block(owner, node, env, this)
        if kind == "local_variable_declaration":
            for declarator in node.named_children:
                if declarator.type == "variable_declarator":
                    value = declarator.child_by_field_name("value")
                    name = _text(declarator.child_by_field_name("name"), owner.source)
                    env[name] = self.expr(owner, value, env, this) if value is not None else None
            return None
        if kind == "if_statement":
            condition = self.expr(owner, node.child_by_field_name("condition"), env, this)
            if not isinstance(condition, bool):
                raise _Unknown("an if condition that is not a known boolean")
            branch = node.child_by_field_name("consequence" if condition else "alternative")
            return self.statement(owner, branch, env, this) if branch is not None else None
        if kind == "expression_statement" and node.named_children:
            expression = node.named_children[0]
            if expression.type == "assignment_expression" and _text(
                    expression.child_by_field_name("operator"), owner.source) == "=":
                self.assign(owner, expression.child_by_field_name("left"),
                            self.expr(owner, expression.child_by_field_name("right"), env, this), env, this)
                return None
            if expression.type == "method_invocation":
                receiver = expression.child_by_field_name("object")
                if receiver is not None and _text(receiver, owner.source).rsplit(".", 1)[-1] in _CHECKS and \
                        _resolve_class(self.classes, owner, _text(receiver, owner.source)) is None:
                    return None                     # Assert.hasText(x, ".."): a check, no value
            raise _Unknown(f"statement `{_text(node, owner.source)[:60]}`")
        if kind == "explicit_constructor_invocation":
            raise _Unknown("a constructor that calls another constructor")
        if kind == "throw_statement":
            raise _Unknown("the evaluated code throws")
        raise _Unknown(f"a {kind.replace('_', ' ')}")

    def assign(self, owner, left, value, env, this):
        name = _text(left, owner.source)
        if left.type == "identifier" and name in env:
            env[name] = value
        elif this is not None and this.fields is not None and (
                left.type == "identifier" or name.startswith("this.")):
            this.fields[name.removeprefix("this.")] = value
        else:
            raise _Unknown(f"assignment to `{name}`")

    # ----- expressions -----
    def tick(self):
        self.steps += 1
        if self.steps > _LIMIT:
            raise _Unknown("evaluation is too long")

    def expr(self, owner: JavaClass, node: Node, env: dict, this: _Object | None):
        self.tick()
        kind, source = node.type, owner.source
        if kind == "string_literal":
            try:
                return json.loads(_text(node, source))
            except ValueError:
                raise _Unknown("a string literal") from None
        if kind == "decimal_integer_literal":
            return int(_text(node, source).rstrip("lL"))
        if kind in ("true", "false"):
            return kind == "true"
        if kind == "null_literal":
            return None
        if kind in ("parenthesized_expression", "cast_expression"):
            return self.expr(owner, node.named_children[-1], env, this)
        if kind == "this" and this is not None:
            return this
        if kind == "identifier":
            name = _text(node, source)
            if name in env:
                return env[name]
            if this is not None and this.fields is not None and name in this.fields:
                return this.fields[name]
            return self.constant(owner, node)
        if kind == "field_access":
            value = self.constants.value(node, source, owner)
            if value is not None:
                return value
            target = self.expr(owner, node.child_by_field_name("object"), env, this)
            field_name = _text(node.child_by_field_name("field"), source)
            if isinstance(target, list) and field_name == "length":
                return len(target)
            if isinstance(target, _Object) and target.fields is not None and field_name in target.fields:
                return target.fields[field_name]
            raise _Unknown(f"`{_text(node, source)[:60]}`")
        if kind == "array_access":
            array = self.expr(owner, node.child_by_field_name("array"), env, this)
            index = self.expr(owner, node.child_by_field_name("index"), env, this)
            if isinstance(array, list) and isinstance(index, int) and 0 <= index < len(array):
                return array[index]
            raise _Unknown("an array element")
        if kind == "unary_expression":
            operand = self.expr(owner, node.child_by_field_name("operand"), env, this)
            if _text(node.child_by_field_name("operator"), source) == "!" and isinstance(operand, bool):
                return not operand
            raise _Unknown("a unary expression")
        if kind == "binary_expression":
            return self.binary(owner, node, env, this)
        if kind == "ternary_expression":
            condition = self.expr(owner, node.child_by_field_name("condition"), env, this)
            if not isinstance(condition, bool):
                raise _Unknown("a condition that is not a known boolean")
            return self.expr(owner, node.child_by_field_name("consequence" if condition else "alternative"), env, this)
        if kind == "switch_expression":
            return self.switch(owner, node, env, this)
        if kind == "object_creation_expression":
            return self.create(owner, node, env, this)
        if kind == "method_invocation":
            return self.call(owner, node, env, this)
        raise _Unknown(f"`{_text(node, source)[:60]}`")

    def constant(self, owner, node):
        value = self.constants.value(node, owner.source, owner)
        if value is None:
            raise _Unknown(f"`{_text(node, owner.source)[:60]}` is not a constant")
        return value

    def binary(self, owner, node, env, this):
        operator = _text(node.child_by_field_name("operator"), owner.source)
        left = self.expr(owner, node.child_by_field_name("left"), env, this)
        if operator in ("&&", "||") and isinstance(left, bool):
            if left == (operator == "||"):
                return left
            right = self.expr(owner, node.child_by_field_name("right"), env, this)
            if isinstance(right, bool):
                return right
            raise _Unknown("a boolean expression")
        right = self.expr(owner, node.child_by_field_name("right"), env, this)
        if operator == "+":
            if isinstance(left, str) or isinstance(right, str):
                return self.text(left) + self.text(right)
            if type(left) is int and type(right) is int:
                return left + right
        if operator in ("==", "!=") and (left is None or right is None or
                                         type(left) is type(right) and isinstance(left, (int, bool))):
            return (left == right) == (operator == "==")
        if operator in ("<", ">", "<=", ">=") and type(left) is int and type(right) is int:
            return {"<": left < right, ">": left > right, "<=": left <= right, ">=": left >= right}[operator]
        raise _Unknown(f"operator {operator}")

    def switch(self, owner, node, env, this):
        subject = self.expr(owner, node.child_by_field_name("condition"), env, this)
        body = node.child_by_field_name("body")
        chosen = None
        for item in body.named_children:
            label = next((child for child in item.named_children if child.type == "switch_label"), None)
            if label is None:
                continue
            values = label.named_children
            if not values and chosen is None:
                chosen = ("default", item)
            elif any(self.expr(owner, value, env, this) == subject for value in values):
                chosen = ("case", item)
                break
        if chosen is None:
            raise _Unknown("no switch case matches")
        item = chosen[1]
        statements = [child for child in item.named_children if child.type != "switch_label" and "comment" not in child.type]
        if item.type == "switch_rule" and statements and statements[0].type == "expression_statement":
            return self.expr(owner, statements[0].named_children[0], env, this)
        for statement in statements:
            outcome = self.statement(owner, statement, env, this)
            if outcome is not None:
                return outcome[0]
        raise _Unknown("a switch case without a value")

    def create(self, owner, node, env, this):
        written = _text(node.child_by_field_name("type"), owner.source).split("<", 1)[0]
        clazz = _resolve_class(self.classes, owner, written)
        if clazz is None or clazz.dependency is not None or _abstract(clazz):
            raise _Unknown(f"`new {written}(..)` is not a project value class")
        arguments = node.child_by_field_name("arguments")
        args = [self.expr(owner, item, env, this) for item in (arguments.named_children if arguments else ())
                if "comment" not in item.type]
        created = _Object(clazz, {})
        body = clazz.node.child_by_field_name("body") if clazz.node else None
        members = body.named_children if body is not None else []
        constructors = [item for item in members if item.type == "constructor_declaration"
                        and len([p for p in item.child_by_field_name("parameters").named_children
                                 if p.type in ("formal_parameter", "spread_parameter")]) == len(args)]
        compact = next((item for item in members if item.type == "compact_constructor_declaration"), None)
        if clazz.record_fields:
            if len(clazz.record_fields) != len(args) and not constructors:
                raise _Unknown(f"`new {written}(..)` arguments")
            env_record = {name: value for (name, _), value in zip(clazz.record_fields, args)}
            if constructors:
                return self.construct(clazz, constructors[0], args, created)
            if compact is not None:
                self.block(clazz, compact.child_by_field_name("body"), env_record, None)
            created.fields.update({name: env_record[name] for name, _ in clazz.record_fields})
            return created
        if not args and not any(item.type == "constructor_declaration" for item in members):
            return created                                  # the default constructor
        if len(constructors) != 1:
            raise _Unknown(f"`new {written}(..)` constructor")
        return self.construct(clazz, constructors[0], args, created)

    def construct(self, clazz, constructor, args, created):
        names = [_text(p.child_by_field_name("name"), clazz.source)
                 for p in constructor.child_by_field_name("parameters").named_children
                 if p.type in ("formal_parameter", "spread_parameter")]
        self.block(clazz, constructor.child_by_field_name("body"), dict(zip(names, args)), created)
        return created

    def call(self, owner, node, env, this):
        source = owner.source
        name = _text(node.child_by_field_name("name"), source)
        receiver = node.child_by_field_name("object")
        arguments = node.child_by_field_name("arguments")
        argument_nodes = [item for item in (arguments.named_children if arguments else ()) if "comment" not in item.type]

        def values():
            return [self.expr(owner, item, env, this) for item in argument_nodes]

        if receiver is None or receiver.type == "this":
            if this is not None:
                return self.invoke(this, name, values())
            found = _lookup(self.classes, owner, name, len(argument_nodes))
            if found is None:
                raise _Unknown(f"{name}(..) is not a method of project code")
            return self.run(found[0], found[1], values(), None)
        written = _text(receiver, source)
        if receiver.type in ("identifier", "field_access", "scoped_identifier") and written not in env and not (
                this is not None and this.fields is not None and written in this.fields):
            clazz = _resolve_class(self.classes, owner, written)
            if clazz is not None and clazz.dependency is None:            # a static method of project code
                found = _lookup(self.classes, clazz, name, len(argument_nodes))
                if found is None:
                    raise _Unknown(f"{written}.{name}(..) has no body in project code")
                return self.run(found[0], found[1], values(), None)
            if re.fullmatch(r"[A-Z]\w*", written.rsplit(".", 1)[-1]) and self.constants.value(receiver, source, owner) is None:
                return _library_static(written.rsplit(".", 1)[-1], name, values(), self.text)
        target = self.expr(owner, receiver, env, this)
        if isinstance(target, _Object):
            return self.invoke(target, name, values())
        if isinstance(target, str):
            return _string_method(target, name, values())
        raise _Unknown(f"`.{name}(..)` on a value that is not known")


def _blank(value) -> bool:
    return value is None or isinstance(value, str) and not value.strip()


def _library_static(holder: str, name: str, args: list, text):
    """JDK, Spring StringUtils and commons-lang helpers over strings: library semantics, not project code."""
    if holder == "String" and name == "valueOf" and len(args) == 1:
        return text(args[0])
    if holder == "Objects":
        if name == "toString" and len(args) == 1 and isinstance(args[0], str):
            return args[0]
        if name == "requireNonNull" and args and args[0] is not None:
            return args[0]
    if holder == "StringUtils" and all(item is None or isinstance(item, str) for item in args):
        one = args[0] if args else None
        rules = {"hasText": lambda: not _blank(one), "hasLength": lambda: bool(one),
                 "isEmpty": lambda: not one, "isNotEmpty": lambda: bool(one),
                 "isBlank": lambda: _blank(one), "isNotBlank": lambda: not _blank(one)}
        if name in rules and len(args) == 1:
            return rules[name]()
        if name in ("defaultIfBlank", "defaultIfEmpty") and len(args) == 2:
            empty = _blank(one) if name == "defaultIfBlank" else not one
            return args[1] if empty else one
    raise _Unknown(f"{holder}.{name}(..)")


def _string_method(value: str, name: str, args: list):
    if name == "split" and len(args) == 1 and isinstance(args[0], str) and args[0] and (
            not re.search(r"[\\.\[\]{}()*+?^$|]", args[0]) or re.fullmatch(r"\\[^A-Za-z0-9]", args[0])):
        parts = value.split(args[0].removeprefix("\\"))
        while len(parts) > 1 and parts[-1] == "":     # Java drops trailing empty strings
            parts.pop()
        return parts
    simple = {"trim": str.strip, "strip": str.strip, "toLowerCase": str.lower, "toUpperCase": str.upper,
              "toString": str, "intern": str, "isEmpty": lambda item: not item, "isBlank": lambda item: not item.strip(),
              "length": len}
    if name in simple and not args:
        return simple[name](value)
    if len(args) == 1 and isinstance(args[0], str):
        if name == "concat":
            return value + args[0]
        if name in ("equals", "startsWith", "endsWith", "contains"):
            return {"equals": value == args[0], "startsWith": value.startswith(args[0]),
                    "endsWith": value.endswith(args[0]), "contains": args[0] in value}[name]
    raise _Unknown(f"String.{name}(..)")


# ----- finding mounts -----

def _types(owner: JavaClass, method_node: Node) -> dict[str, str]:
    """Declared types of the parameters, typed lambda parameters, locals and loop variables of a method."""
    found: dict[str, set[str]] = {}
    for node in _walk(method_node):
        pairs = []
        if node.type in ("formal_parameter", "enhanced_for_statement"):
            pairs = [(node.child_by_field_name("name"), node.child_by_field_name("type"))]
        elif node.type == "local_variable_declaration":
            pairs = [(item.child_by_field_name("name"), node.child_by_field_name("type"))
                     for item in node.named_children if item.type == "variable_declarator"]
        for name, kind in pairs:
            if name is not None and kind is not None and _text(kind, owner.source) != "var":
                found.setdefault(_text(name, owner.source), set()).add(_text(kind, owner.source).split("<", 1)[0])
    return {name: next(iter(kinds)) for name, kinds in found.items() if len(kinds) == 1}


def _element_call(owner: JavaClass, node: Node | None, types: dict, classes: dict):
    """`e.m()` with e of a project type -> (e, T, m); else None."""
    if node is None or node.type != "method_invocation" or [item for item in node.named_children
                                                            if item.type == "argument_list" and item.named_children]:
        return None
    receiver = node.child_by_field_name("object")
    if receiver is None or receiver.type != "identifier":
        return None
    name = _text(receiver, owner.source)
    family = _resolve_class(classes, owner, types[name]) if name in types else None
    if family is None or family.dependency is not None:
        return None
    return name, family, _text(node.child_by_field_name("name"), owner.source)


def _router_method(classes: dict, family: JavaClass, name: str) -> bool:
    method = _declares(classes, family, name)
    return method is not None and bool(_ROUTER.match(method.returns or ""))


def _field(owner: JavaClass, node: Node | None) -> str | None:
    if node is None:
        return None
    written = _text(node, owner.source).removeprefix("this.")
    return written if node.type in ("identifier", "field_access") and written in owner.fields else None


def _mount_call(owner: JavaClass, node: Node) -> tuple[Node, Node] | None:
    """nest(path(X), routers..) / builder.nest(path(X), ..) / builder.path(X, ..) -> (X, routers)."""
    if node.type != "method_invocation":
        return None
    name = _text(node.child_by_field_name("name"), owner.source)
    arguments = node.child_by_field_name("arguments")
    args = [item for item in (arguments.named_children if arguments else ()) if "comment" not in item.type]
    if len(args) < 2:
        return None
    if name == "path":
        return args[0], args[1]
    if name != "nest" or args[0].type != "method_invocation":
        return None
    predicate = args[0]
    predicate_args = predicate.child_by_field_name("arguments")
    inner = [item for item in (predicate_args.named_children if predicate_args else ()) if "comment" not in item.type]
    if _text(predicate.child_by_field_name("name"), owner.source) != "path" or len(inner) != 1:
        return None
    return inner[0], args[1]


def _line(call: Node) -> int:
    """The line of a call's name: in a chain the call node starts where the chain starts."""
    return (call.child_by_field_name("name") or call).start_point.row + 1


def _mentions(owner: JavaClass, node: Node, name: str) -> bool:
    return any(item.type == "identifier" and _text(item, owner.source) == name for item in _walk(node))


def find_mounts(classes: dict) -> list[Mount]:
    mounts: list[Mount] = []
    for owner in classes.values():
        if owner.language != "java" or owner.dependency is not None or owner.node is None:
            continue
        if b"nest(" not in owner.source and b".path(" not in owner.source:
            continue
        try:
            mounts.extend(_class_mounts(owner, classes))
        except (RecursionError, AttributeError, TypeError, ValueError):
            continue                 # a shape the finder does not model: its routes keep the path read from r()
    return mounts


def _class_mounts(owner: JavaClass, classes: dict) -> list[Mount]:
    mounts: list[Mount] = []
    groups: dict[str, list[tuple[JavaClass, str, str, int]]] = {}       # field -> (T, r, p, line)
    grouped: list[tuple[str, str, str, Node, Node]] = []                  # (field, key name, routers name, X, call)
    for methods in owner.methods.values():
        for method in methods:
            body = method.node.child_by_field_name("body")
            if body is None:
                continue
            types = _types(owner, method.node)
            for node in _walk(body):
                if node.type != "method_invocation":
                    continue
                name = _text(node.child_by_field_name("name"), owner.source)
                receiver = node.child_by_field_name("object")
                arguments = node.child_by_field_name("arguments")
                args = [item for item in (arguments.named_children if arguments else ()) if "comment" not in item.type]
                # groups.put(e.p(), e.r()) / groups.computeIfAbsent(e.p(), ..).add(e.r())
                collected = None
                if name == "put" and len(args) == 2 and _field(owner, receiver):
                    collected = (_field(owner, receiver), args[0], args[1])
                elif name == "add" and len(args) == 1 and receiver is not None and \
                        receiver.type == "method_invocation" and \
                        _text(receiver.child_by_field_name("name"), owner.source) == "computeIfAbsent":
                    inner_arguments = receiver.child_by_field_name("arguments")
                    inner = [item for item in inner_arguments.named_children if "comment" not in item.type]
                    field_name = _field(owner, receiver.child_by_field_name("object"))
                    if field_name and inner:
                        collected = (field_name, inner[0], args[0])
                if collected is not None:
                    field_name, key_node, router_node = collected
                    key = _element_call(owner, key_node, types, classes)
                    router = _element_call(owner, router_node, types, classes)
                    if key and router and key[0] == router[0] and key[1] is router[1] and \
                            _router_method(classes, router[1], router[2]) and _declares(classes, key[1], key[2]):
                        groups.setdefault(field_name, []).append((key[1], router[2], key[2], node.start_point.row + 1))
                    continue
                # groups.forEach((key, routers) -> .. nest(path(".." + key), () -> ..routers..) ..)
                if name == "forEach" and len(args) == 1 and args[0].type == "lambda_expression" and \
                        _field(owner, receiver):
                    parameters = args[0].child_by_field_name("parameters")
                    names = [_text(item, owner.source) for item in (parameters.named_children if parameters else ())
                             if item.type == "identifier"]
                    if len(names) != 2:
                        continue
                    for inner in _walk(args[0].child_by_field_name("body")):
                        found = _mount_call(owner, inner)
                        if found and _mentions(owner, found[0], names[0]) and _mentions(owner, found[1], names[1]):
                            grouped.append((_field(owner, receiver), names[0], names[1], found[0], inner))
                    continue
                # nest(path(".." + e.p()), e.r())
                found = _mount_call(owner, node)
                if found is None:
                    continue
                keys = [call for item in _walk(found[0]) if (call := _element_call(owner, item, types, classes))]
                routers = [call for item in _walk(found[1]) if (call := _element_call(owner, item, types, classes))]
                for element, family, key in keys:
                    for router_element, router_family, router in routers:
                        if element == router_element and family is router_family and \
                                _router_method(classes, family, router) and _declares(classes, family, key):
                            mounts.append(Mount(owner, _line(node), family, router, key, found[0],
                                                {element: "element"}, []))
    for field_name, key_name, _, template, call in grouped:
        for family, router, key, line in groups.get(field_name, []):
            mounts.append(Mount(owner, _line(call), family, router, key, template,
                                {key_name: "key"}, [{"file": owner.file, "line": line}]))
    return mounts


def _implements(classes: dict, clazz: JavaClass, family: JavaClass) -> bool:
    return any(item is family for item in _chain(classes, clazz))


def apply_mounts(routes: list, classes: dict, constants: JavaSymbols,
                 mounts: list[Mount]) -> tuple[list, list[tuple[JavaClass, int, str]]]:
    """Routes with the prefixes their mounts add, and the mounts whose prefix is not evaluated."""
    if not mounts:
        return routes, []
    problems: list[tuple[JavaClass, int, str]] = []
    prefixes: dict[tuple[int, int], dict] = {}

    def prefix(mount: Mount, clazz: JavaClass) -> dict:
        cache_key = (id(mount), id(clazz))
        if cache_key in prefixes:
            return prefixes[cache_key]
        written = " ".join(_text(mount.template, mount.owner.source).split())
        evidence = {"prefix": None, "expression": written[:160], "file": mount.owner.file, "line": mount.line}
        if mount.via:
            evidence["collected"] = mount.via
        found = _lookup(classes, clazz, mount.key, 0)
        if found is not None:
            evidence["value"] = {"method": f"{clazz.name}.{mount.key}", "file": found[0].file,
                                 "line": found[1].node.start_point.row + 1}
        evaluator = _Evaluator(classes, constants)
        try:
            if _abstract(clazz):
                raise _Unknown(f"{clazz.name} is abstract: each subclass may answer {mount.key}() differently")
            element = _Object(clazz, None)
            env = {name: element if role == "element" else evaluator.invoke(element, mount.key, [])
                   for name, role in mount.bindings.items()}
            value = evaluator.text(evaluator.expr(mount.owner, mount.template, env, None))
            evidence["prefix"] = value
        except (_Unknown, RecursionError, AttributeError, TypeError, ValueError, IndexError) as error:
            # anything the evaluator does not model leaves the prefix unknown; the scan goes on
            why = error if isinstance(error, _Unknown) else f"not evaluated ({type(error).__name__})"
            evidence["unresolved"] = str(why)[:200]
            problems.append((clazz, clazz.line,
                             f"routes of {clazz.name}.{mount.router}() are mounted under `{written[:80]}` "
                             f"({mount.owner.file}:{mount.line}), but {clazz.name}.{mount.key}() is not a compile-time "
                             f"value ({str(why)[:120]}); their paths are kept without that prefix"))
        prefixes[cache_key] = evidence
        return evidence

    out = []
    for route in routes:
        applied = [mount for mount in mounts if route.via == mount.router and route.owner.language == "java"
                   and _implements(classes, route.owner, mount.family)]
        if not applied:
            out.append(route)
            continue
        seen = set()
        for mount in applied:
            evidence = prefix(mount, route.owner)
            path = route.path if evidence["prefix"] is None else _join_path(evidence["prefix"], route.path)
            if (path, evidence["prefix"]) in seen:
                continue
            seen.add((path, evidence["prefix"]))
            out.append(_copy(route, path, evidence))
    return out, problems


def _copy(route, path: str, evidence: dict):
    from dataclasses import replace
    return replace(route, path=path, mount=dict(evidence))
