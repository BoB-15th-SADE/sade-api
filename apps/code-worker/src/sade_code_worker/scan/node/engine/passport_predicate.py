"""A bounded truthiness interpreter for guards inside a Passport callback."""

from .node_eval import Ctx, FuncV
from .node_index import DECL_TYPES, param_patterns, pattern_names, text


class UnprovenPredicate(Exception):
    pass


def unstable_names(file, cache, spend):
    # The evaluator may never visit a deferred write. Count declarations and writes
    # even in nested scopes, conservatively treating duplicate spellings as ambiguous.
    if file.rel not in cache:
        declared, unstable = set(), set()
        pending = [file.root]
        while pending:
            node = pending.pop()
            if not spend():
                raise UnprovenPredicate
            pending.extend(node.named_children)
            if node.type in DECL_TYPES or node.type == "variable_declarator":
                for name, *_ in pattern_names(node.child_by_field_name("name"), file.src):
                    if name in declared:
                        unstable.add(name)
                    declared.add(name)
            elif node.type in {"assignment_expression", "augmented_assignment_expression", "for_in_statement",
                               "update_expression"}:
                target = node.child_by_field_name("left") or node.child_by_field_name("argument")
                while target is not None and target.type == "parenthesized_expression":
                    target = next(iter(target.named_children), None)
                unstable.update(name for name, *_ in pattern_names(target, file.src))
        cache[file.rel] = unstable
    return cache[file.rel]


def source_function(ev, identifier, ctx, cache, spend):
    """Accept a direct source definition or a named ES import of one."""
    if identifier is None or identifier.type != "identifier":
        raise UnprovenPredicate
    name = text(identifier, ctx.file.src)
    if name in unstable_names(ctx.file, cache, spend):
        raise UnprovenPredicate
    binding = ev.ix.lookup(ctx.file, identifier, name)
    if binding is not None and binding.kind == "import":
        target = ev.ix.resolve_module(ctx.file.rel, binding.spec)
        file = ev.ix.files.get(target)
        entry = file.es_exports.get(binding.imported) if file else None
        if not entry or entry[0] != "local":
            raise UnprovenPredicate
        if entry[1] in unstable_names(file, cache, spend):
            raise UnprovenPredicate
        binding = ev.ix.top_decl(file, entry[1])
    if binding is None or binding.kind not in {"var", "decl"}:
        raise UnprovenPredicate
    declaration = binding.node
    definition = declaration
    if binding.kind == "var":
        if declaration.parent.children[0].type != "const" or binding.path:
            raise UnprovenPredicate
        definition = declaration.child_by_field_name("value")
    if definition is None or definition.type not in {
            "function_declaration", "function", "function_expression", "arrow_function"}:
        raise UnprovenPredicate
    helper = ev.deref(ev.ev(identifier, ctx))
    if (not isinstance(helper, FuncV) or helper.file is not binding.file or helper.node != definition
            or helper.is_bound or any(child.type == "*" for child in definition.children)):
        raise UnprovenPredicate
    return helper


def guard_value(ev, test, ctx, values, spend, source_cache, *, async_callback):
    # Carry both truthiness and whether the actual JS result is a primitive boolean.
    # Promise resolution can invoke a thenable when a helper returns a raw user/error object.
    def read(node, ctx, scope, active, can_await, depth=0, awaited=False):
        if node is None or depth > 24 or not spend():
            raise UnprovenPredicate
        src = ctx.file.src
        children = [c for c in node.named_children if c.type != "comment"]

        def operand(child, *, awaited=False):
            return read(child, ctx, scope, active, can_await, depth + 1, awaited)

        if node.type == "parenthesized_expression" and len(children) == 1:
            return operand(children[0], awaited=awaited)
        if node.type == "await_expression" and len(children) == 1 and can_await and not awaited:
            return operand(children[0], awaited=True)
        if node.type == "call_expression":
            if any(child.type == "optional_chain" for child in node.children):
                raise UnprovenPredicate
            helper = source_function(ev, node.child_by_field_name("function"), ctx, source_cache, spend)
            key = (helper.file.rel, helper.node.id)
            is_async = any(child.type == "async" for child in helper.node.children)
            params = param_patterns(helper.node)
            args = ev.args_of(node)
            if (is_async and not awaited or key in active or len(active) >= 6 or len(params) != len(args)
                    or any(p is None or p.type != "identifier" or default is not None or decorators
                           for _, p, _, default, decorators in params)):
                raise UnprovenPredicate
            names = [text(p, helper.file.src) for _, p, *_ in params]
            if len(set(names)) != len(names):
                raise UnprovenPredicate
            actuals = {name: operand(arg) for name, arg in zip(names, args)}
            expr = helper.node.child_by_field_name("body")
            if expr is not None and expr.type == "statement_block":
                statements = [c for c in expr.named_children if c.type != "comment"]
                if len(statements) != 1 or statements[0].type != "return_statement":
                    raise UnprovenPredicate
                expr = next((c for c in statements[0].named_children if c.type != "comment"), None)
            result = read(expr, Ctx(helper.file, helper.env), actuals, active | {key}, is_async, depth + 1)
            if awaited and not result[1]:
                raise UnprovenPredicate
            return result
        if awaited:
            raise UnprovenPredicate
        if node.type == "identifier":
            name = text(node, src)
            if name in scope:
                return scope[name]
            if not active:
                return None, False
        if node.type in {"true", "false"}:
            return node.type == "true", True
        if node.type == "unary_expression" and node.children[0].type == "!":
            value, _ = operand(children[-1])
            return (not value if value is not None else None), True
        if node.type == "binary_expression":
            op = text(node.child_by_field_name("operator"), src)
            left, left_boolean = operand(node.child_by_field_name("left"))
            right, right_boolean = operand(node.child_by_field_name("right"))
            if op == "||":
                value = True if True in (left, right) else False if left is False and right is False else None
                return value, left_boolean and right_boolean
            if op == "&&":
                value = False if False in (left, right) else True if left is True and right is True else None
                return value, left_boolean and right_boolean
        raise UnprovenPredicate

    return read(test, ctx, {k: (v, False) for k, v in values.items()}, set(), async_callback)[0]
