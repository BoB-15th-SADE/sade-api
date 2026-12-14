"""Bounded FastAPI registration expansion. Keep each row and invocation together.

Only evaluate the data used by a registration. A reference retains its module and
syntax node so the ordinary field, access and flow readers see the real handler.
"""
from dataclasses import dataclass

from .source import Module, Values, arguments, local_scope, parameters, string_value, walk


MAX_ROWS = 1024
MAX_DEPTH = 12


@dataclass(frozen=True)
class Ref:
    module: Module
    node: object


def _items(node):
    return [n for n in node.named_children if n.type != "comment"]


def _bind(module, target, value, scope):
    if target.type == "identifier":
        scope[module.text(target)] = value
        return True
    parts = _items(target)
    return (isinstance(value, (tuple, list)) and len(parts) == len(value)
            and all(_bind(module, p, v, scope) for p, v in zip(parts, value)))


class Registrations:
    def __init__(self, values: Values, callers, issues, factories):
        self.values = values
        self.callers = callers
        self.issues = issues
        self.factories = factories
        self.warned = set()
        self.remaining = 100_000
        self.evaluations = 0
        self.locals = {}
        self.instances = {}
        self.mutations = {}
        self.order = {}

    def position(self, module, node, scope):
        """Compare executions, not helper definition lines. Retain order within a single invocation."""
        owner, path = scope.get("!order", (module, ()))
        return owner, path + (node.end_byte,)

    def unknown(self, module, node, reason):
        key = (module.path, node.start_byte, reason)
        if key not in self.warned:
            self.warned.add(key)
            self.issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                                "detail": f"{module.path}:{module.line(node)}: {reason}"})

    def _modified(self, module, name):
        if module not in self.mutations:
            names = set(module.reassigned)
            for n in walk(module.root):
                if n.type == "call":
                    fn = n.child_by_field_name("function")
                    if fn and fn.type == "attribute" and module.text(fn.child_by_field_name("attribute")) in (
                            "append", "extend", "insert", "update", "clear", "remove", "pop", "setdefault"):
                        names.add(module.text(fn.child_by_field_name("object")))
                if n.type in ("assignment", "augmented_assignment"):
                    left = n.child_by_field_name("left")
                    if left and left.type == "subscript":
                        names.add(module.text(left.child_by_field_name("value")))
            self.mutations[module] = names
        return name in self.mutations[module]

    def value(self, module, node, scope, depth=0):
        self.evaluations += 1
        if self.evaluations > 200_000:
            if self.evaluations == 200_001 and node is not None:
                self.unknown(module, node, "registration value expansion limit exceeded")
            return None
        if node is None or depth >= MAX_DEPTH:
            return None

        def read(item):
            return self.value(module, item, scope, depth + 1)

        kind = node.type
        if kind == "identifier" and module.text(node) in scope:
            bound = scope[module.text(node)]
            if isinstance(bound, Ref) and bound.node.type in ("list", "tuple", "dictionary", "set") and (
                    self._modified(bound.module, module.text(node))):
                return None
            return read(bound.node) if isinstance(bound, Ref) and bound.module is module and bound.node.type in (
                "list", "tuple", "dictionary", "string", "binary_operator", "subscript") else bound
        if kind == "identifier" and module.text(node) in module.reassigned:
            return None
        if kind in ("identifier", "attribute"):
            found = self.values.resolve(module, node)
            if found and found[0] == "assign":
                _, owner, rhs = found
                if rhs.type in ("list", "tuple", "dictionary", "set"):
                    name = owner.text(rhs.parent.child_by_field_name("left"))
                    if self._modified(owner, name):
                        return None
                if rhs.type != "call":
                    return self.value(owner, rhs, {}, depth + 1)
            if found and found[0] == "function":
                return Ref(found[1], found[2])
            return Ref(module, node)
        if kind in ("true", "false"):
            return kind == "true"
        if kind == "integer" and module.text(node).isdecimal() and len(module.text(node)) < 10:
            return int(module.text(node))
        if kind in ("list", "tuple", "set", "expression_list"):
            if len(node.named_children) > MAX_ROWS:
                return None
            return tuple(read(i) for i in _items(node))
        if kind == "dictionary":
            result = {}
            for pair in _items(node):
                key = read(pair.child_by_field_name("key"))
                if not isinstance(key, (str, int)) or len(result) >= MAX_ROWS:
                    return None
                result[key] = read(pair.child_by_field_name("value"))
            return result
        if kind == "subscript":
            seq = read(node.child_by_field_name("value"))
            key = read(node.child_by_field_name("subscript"))
            if isinstance(seq, dict) and isinstance(key, (str, int)):
                return seq.get(key)
            if isinstance(seq, tuple) and isinstance(key, int) and 0 <= key < len(seq):
                return seq[key]
        if kind == "binary_operator" and module.text(node.child_by_field_name("operator")) == "+":
            a, b = read(node.child_by_field_name("left")), read(node.child_by_field_name("right"))
            if isinstance(a, str) and isinstance(b, str) and len(a) + len(b) <= 4096:
                return a + b
        if kind == "string":
            if not any(n.type == "interpolation" for n in node.named_children):
                return string_value(module, node)
            parts = []
            for item in node.named_children:
                if item.type == "string_content":
                    parts.append(module.text(item).replace("{{", "{").replace("}}", "}"))
                elif item.type == "interpolation":
                    if len(item.named_children) != 1:
                        return None
                    val = read(item.named_children[0])
                    if not isinstance(val, (str, int)):
                        return None
                    parts.append(str(val))
                    if len(parts) > 256 or len(str(val)) > 4096:
                        return None
            return "".join(parts)
        if kind == "call":
            fn = node.child_by_field_name("function")
            args, kwargs = arguments(node)
            if fn and fn.type == "attribute" and not args and not kwargs:
                d = read(fn.child_by_field_name("object"))
                op = module.text(fn.child_by_field_name("attribute"))
                if isinstance(d, dict) and op in ("items", "keys", "values"):
                    return tuple(getattr(d, op)())
            if (fn and module.text(fn) == "range" and "range" not in scope
                    and not self.values.resolve(module, fn) and len(args) == 1 and not kwargs):
                stop = read(args[0])
                if isinstance(stop, int) and 0 <= stop <= MAX_ROWS:
                    return tuple(range(stop))
            return Ref(module, node)
        return string_value(module, node)

    def _frames(self, module, function, depth):
        key = (module, function.start_byte)
        if key not in self.locals:
            scope = {k: Ref(module, v) if v else None for k, v in local_scope(module, function).items()}
            body = function.child_by_field_name("body")
            for stmt in _items(body) if body else ():
                if stmt.type == "function_definition":
                    scope[module.text(stmt.child_by_field_name("name"))] = Ref(module, stmt)
            self.locals[key] = scope
        local = self.locals[key]
        calls = self.callers(module, function)
        params = parameters(module, function)
        if not calls and key in self.factories:
            yield {**local, **{k: self.value(module, default, {}) for k, _, default in params}}
        for caller, call in calls:
            args, kwargs = arguments(call)
            if any(x.type in ("list_splat", "dictionary_splat") for x in _items(call.child_by_field_name("arguments"))):
                self.unknown(caller, call, "registration helper arguments are unpacked at run time")
                continue
            for parent in self._contexts(caller, call, depth + 1):
                frame = dict(local)
                frame["!iteration"] = parent.get("!iteration", ())
                frame["!conditions"] = parent.get("!conditions", ())
                for name, ref in local.items():
                    if ref and ref.node.type == "call":
                        site = (module, ref.node.start_byte, caller, call.start_byte, frame["!iteration"])
                        frame[name] = self.instances.get(site, ref)
                for i, (name, _, default) in enumerate(params):
                    actual = args[i] if i < len(args) else kwargs.get(name)
                    frame[name] = self.value(caller, actual, parent) if actual else self.value(module, default, {})
                frame[None] = (caller, call)
                frame["!order"] = self.position(caller, call, parent)
                yield frame

    def _branch(self, module, control, node, row):
        """For elif/else, every preceding branch must have been false.

        Carry the decision site, not the expression (which may contain secrets).
        """
        conditions = row.get("!conditions", ())
        for branch in [control, *(n for n in control.named_children if n.type == "elif_clause")]:
            body = branch.child_by_field_name("consequence")
            if body is None:
                return None
            taken = body.start_byte <= node.start_byte < body.end_byte
            flag = self.value(module, branch.child_by_field_name("condition"), row)
            if isinstance(flag, bool):
                if flag != taken:
                    return None
            else:
                label = "if" if branch == control else "elif"
                conditions += ({**module.site(branch), "condition": f"{label} condition must be {taken}"},)
            if taken:
                break
        return {**row, "!conditions": conditions}

    def _contexts(self, module, node, depth):
        self.remaining -= 1
        if depth > MAX_DEPTH or self.remaining < 0:
            self.unknown(module, node, "registration expansion budget exceeded")
            return
        current, controls = node.parent, []
        while current and current.type != "function_definition":
            if current.type in ("for_statement", "if_statement", "while_statement"):
                controls.append(current)
            if current.type in ("conditional_expression", "match_statement"):
                self.unknown(module, node, "conditional registration requires runtime branch selection")
                return
            if current.type == "lambda":
                return
            current = current.parent
        frames = self._frames(module, current, depth) if current else [{}]
        for frame in frames:
            rows = [frame]
            for control in reversed(controls):
                if control.type == "for_statement" and any(n.type in (
                        "break_statement", "continue_statement") for n in walk(control)):
                    self.unknown(module, node, "registration loop has conditional control flow")
                    return
                next_rows = []
                for row in rows:
                    if control.type == "if_statement":
                        selected = self._branch(module, control, node, row)
                        if selected is not None:
                            next_rows.append(selected)
                        continue
                    seq = self.value(module, control.child_by_field_name("right"), row)
                    if isinstance(seq, dict):
                        seq = tuple(seq)
                    if not isinstance(seq, tuple) or len(seq) + len(next_rows) > MAX_ROWS:
                        self.unknown(module, node, "registration iterable is dynamic, changed or exceeds the limit")
                        continue
                    for index, item in enumerate(seq):
                        bound = dict(row)
                        bound["!iteration"] = row.get("!iteration", ()) + (index,)
                        if _bind(module, control.child_by_field_name("left"), item, bound):
                            next_rows.append(bound)
                        else:
                            self.unknown(module, node, "registration row cannot be unpacked")
                rows = next_rows
            yield from rows

    @staticmethod
    def conditions(scope, kind):
        return [{"kind": kind, **site} for site in (scope or {}).get("!conditions", ())]

    def contexts(self, module, node):
        for index, frame in enumerate(self._contexts(module, node, 0)):
            if index >= MAX_ROWS:
                self.unknown(module, node, "registration expansion limit exceeded")
                break
            yield frame
