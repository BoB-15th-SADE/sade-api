"""Candidate method implementations from dependency objects constructed by the program at startup."""
from .engine.node_eval import Const, Ctx, FuncV, InstV, ObjectChoice, ObjV
from .engine.node_index import FUNCTION_TYPES, text


def _returns(func):
    body = func.child_by_field_name("body")
    if body is None:
        return
    if body.type != "statement_block":
        while body.type == "parenthesized_expression" and body.named_children:
            body = body.named_children[0]
        yield body
        return
    stack = list(body.named_children)
    while stack:
        node = stack.pop()
        if node.type == "return_statement" and node.named_children:
            yield node.named_children[0]
        elif node.type not in FUNCTION_TYPES:
            stack.extend(node.named_children)


class InjectedMethods:
    def __init__(self, tracer):
        self.tracer = tracer
        self.factories = {}
        self.cache = {}
        by_file = {}
        for path, start in tracer.background:
            by_file.setdefault(path, set()).add(start)
        for path, starts in by_file.items():
            file = tracer.ix.files[path]
            stack = [file.root]
            while stack:
                node = stack.pop()
                stack.extend(node.named_children)
                if node.start_byte not in starts or node.type not in FUNCTION_TYPES:
                    continue
                ret = node.child_by_field_name("return_type")
                if ret is None or not ret.named_children:
                    continue
                typ = ret.named_children[-1]
                if typ.type == "generic_type" and text(typ.child_by_field_name("name"), file.src) == "Promise":
                    args = typ.child_by_field_name("type_arguments")
                    typ = args.named_children[0] if args is not None and args.named_children else None
                if typ is None:
                    continue
                decl, owner = tracer.types.declaration(typ, file)
                if decl is not None:
                    package = tracer.ix.package_of(file.rel)
                    self.factories.setdefault((package, owner.rel, decl.start_byte), []).append((file, node))

    def _choices(self, node, ctx, seen):
        if node is None or node.id in seen or len(seen) > 16:
            return
        seen = seen | {node.id}
        if node.type in ("identifier", "shorthand_property_identifier"):
            binding = self.tracer.ix.lookup(ctx.file, node, text(node, ctx.file.src))
            if binding is not None and binding.node is not None and binding.node.type == "variable_declarator":
                yield from self._choices(binding.node.child_by_field_name("value"), ctx, seen)
                return
        if node.type in ("parenthesized_expression", "await_expression", "as_expression"):
            yield from self._choices(node.named_children[0], ctx, seen)
        elif node.type == "ternary_expression":
            cond = self.tracer._truth(node.child_by_field_name("condition"), ctx)
            for field in ("consequence", "alternative"):
                if cond is None or cond == (field == "consequence"):
                    yield from self._choices(node.child_by_field_name(field), ctx, seen)
        elif node.type == "binary_expression" and node.child_by_field_name("operator").type == "??":
            left = node.child_by_field_name("left")
            value = self.tracer.ev.deref(self.tracer._value(left, ctx))
            if isinstance(value, (InstV, ObjV)):
                yield value
            elif not isinstance(value, Const) or value.value is None:
                yield from self._choices(node.child_by_field_name("right"), ctx, seen)
        else:
            value = self.tracer.ev.deref(self.tracer._value(node, ctx))
            if isinstance(value, (InstV, ObjV)):
                yield value

    def candidates(self, fn, ctx):
        if fn.type == "member_expression":
            receiver = self.tracer._value(fn.child_by_field_name("object"), ctx)
            if isinstance(receiver, ObjectChoice):
                prop = text(fn.child_by_field_name("property"), ctx.file.src)
                allocation = {"file": receiver.source[0], "line": receiver.source[1]}
                methods = [self.tracer.ev.deref(self.tracer.ev.member(obj, prop)) for obj in receiver.alternatives]
                return [(method, allocation) for method in methods if isinstance(method, FuncV) and method.node is not None]
        root, names = self.tracer.types.root_chain(fn, ctx.file.src)
        if root is None or root.type != "identifier" or len(names) != 2:
            return []
        typ, owner = self.tracer.types.annotation(ctx.file, root, text(root, ctx.file.src))
        if typ is None:
            return []
        decl, owner = self.tracer.types.declaration(typ, owner)
        if decl is None:
            return []
        package = self.tracer.ix.package_of(ctx.file.rel)
        factory = self.factories.get((package, owner.rel, decl.start_byte), [])
        if len(factory) != 1:
            return []
        file, node = factory[0]
        key = (file.rel, node.start_byte, *names)
        if key not in self.cache:
            found = []
            for result in _returns(node):
                if result.type != "object":
                    continue
                for prop in result.named_children:
                    key_node = prop.child_by_field_name("key") if prop.type == "pair" else prop
                    if key_node is None or text(key_node, file.src) != names[0]:
                        continue
                    value_node = prop.child_by_field_name("value") if prop.type == "pair" else prop
                    for receiver in self._choices(value_node, Ctx(file, {}), set()):
                        method = self.tracer.ev.deref(self.tracer.ev.member(receiver, names[1]))
                        if isinstance(method, FuncV) and method.node is not None:
                            found.append((method, {"file": file.rel, "line": value_node.start_point.row + 1}))
            self.cache[key] = found
        return self.cache[key]
