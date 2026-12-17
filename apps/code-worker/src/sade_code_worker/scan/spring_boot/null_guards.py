"""Prove simple null guards unreachable at a specific Java call site."""

import re

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, _receiver_type, _resolve_class, _text, _walk,
)


def _arguments(call: Node) -> list[Node]:
    args = call.child_by_field_name("arguments")
    return [a for a in args.named_children if not a.is_extra] if args else []


def _accessor(model: JavaClass, call: Node, source: bytes) -> tuple[str, bool] | None:
    """Read the body, not the getter/setter convention. Reject computed properties."""
    name = _text(call.child_by_field_name("name"), source)
    methods = model.methods.get(name, [])
    if len(methods) != 1 or len(methods[0].params) != len(_arguments(call)):
        return None
    method = methods[0]
    body = _text(method.node.child_by_field_name("body"), model.source)
    if not method.params:
        match = re.fullmatch(r"\{\s*return\s+(?:this\.)?(\w+)\s*;\s*}", body)
    elif len(method.params) == 1 and method.returns == "void":
        param = re.escape(method.params[0][0])
        match = re.fullmatch(r"\{\s*this\.(\w+)\s*=\s*" + param + r"\s*;\s*}", body)
    else:
        return None
    if not match or match[1] not in model.fields or "static" in model.field_modifiers.get(match[1], set()):
        return None
    return match[1], bool(method.params)


def _factory_nulls(factory: JavaClass, method: JavaMethod, model: JavaClass, args: list[Node]) -> set[str]:
    """Only a fresh object returned directly after a straight line of simple field writes."""
    params = {name for (name, _, _), arg in zip(method.params, args) if arg.type == "null_literal"}
    body = method.node.child_by_field_name("body")
    steps = [n for n in body.named_children if not n.is_extra] if body else []
    if not params or len(steps) < 3 or steps[0].type != "local_variable_declaration":
        return set()
    variables = [n for n in steps[0].named_children if n.type == "variable_declarator"]
    if len(variables) != 1 or steps[-1].type != "return_statement":
        return set()
    source = factory.source
    init = variables[0].child_by_field_name("value")
    name = _text(variables[0].child_by_field_name("name"), source)
    if (not init or init.type != "object_creation_expression"
            or _text(init.child_by_field_name("type"), source) != model.name
            or any(n.type == "class_body" for n in init.named_children)
            or not re.fullmatch(r"return\s+" + re.escape(name) + r"\s*;", _text(steps[-1], source))
            or any(n.type in {"assignment_expression", "update_expression"} for n in _walk(body))):
        return set()
    fields = set()
    for step in steps[1:-1]:
        if step.type != "expression_statement":
            return set()
        call = step.named_children[0]
        if call.type != "method_invocation" or _text(call.child_by_field_name("object"), source) != name:
            return set()
        access = _accessor(model, call, source)
        if not access or not access[1]:
            return set()
        value, = _arguments(call)
        if any(n.type == "identifier" and _text(n, source) == name for n in _walk(value)):
            return set()
        if _text(value, source) in params:
            fields.add(access[0])
        else:
            fields.discard(access[0])
    return fields


def _guarded_blocks(callee: JavaMethod, source: bytes, name: str, model: JavaClass, fields: set[str]):
    body = callee.node.child_by_field_name("body")
    for step in body.named_children if body else []:
        if step.type == "if_statement":
            condition = step.child_by_field_name("condition")
            while condition and condition.type == "parenthesized_expression":
                condition = next(iter(condition.named_children), None)
            if condition and condition.type == "binary_expression":
                left, right = (condition.child_by_field_name(k) for k in ("left", "right"))
                op = _text(condition.child_by_field_name("operator"), source)
                if left and left.type == "null_literal":
                    left, right = right, left
                if (op in {"==", "!="} and right and right.type == "null_literal"
                        and left and left.type == "method_invocation"
                        and _text(left.child_by_field_name("object"), source) == name):
                    access = _accessor(model, left, source)
                    if access and not access[1] and access[0] in fields:
                        branch = step.child_by_field_name("consequence" if op == "!=" else "alternative")
                        if branch:
                            yield branch
        # Passing the object elsewhere, reassigning it or invoking arbitrary code
        # on it invalidates the proof for every subsequent guard.
        for node in _walk(step):
            if node.type != "identifier" or _text(node, source) != name:
                continue
            call = node.parent
            if call.type != "method_invocation" or call.child_by_field_name("object") != node:
                return
            access = _accessor(model, call, source)
            if not access:
                return
            if access[1]:
                fields.discard(access[0])


def unreachable_branches(call: Node, owner: JavaClass, current: JavaMethod,
                         target: JavaClass, callee: JavaMethod, classes: dict) -> frozenset[Node]:
    excluded = set()
    for arg, (name, kind, _) in zip(_arguments(call), callee.params):
        if arg.type != "method_invocation" or not any(a.type == "null_literal" for a in _arguments(arg)):
            continue
        receiver = arg.child_by_field_name("object")
        if not receiver:
            continue
        factory = _resolve_class(classes, owner, _receiver_type(owner, current, receiver, owner.source) or "")
        model = _resolve_class(classes, target, kind)
        # A virtual factory on an extensible class could return an arbitrary subtype.
        if not factory or not model or factory.language != "java" or model.language != "java":
            continue
        if factory.kind != "record_declaration" and not (
            factory.node and any(n.type == "modifiers" and "final" in _text(n, factory.source).split()
                                 for n in factory.node.named_children)
        ):
            continue
        methods = factory.methods.get(_text(arg.child_by_field_name("name"), owner.source), [])
        if (len(methods) != 1 or len(methods[0].params) != len(_arguments(arg))
                or _resolve_class(classes, factory, methods[0].returns) is not model):
            continue
        fields = _factory_nulls(factory, methods[0], model, _arguments(arg))
        if fields:
            excluded.update(_guarded_blocks(callee, target.source, name, model, fields))
    return frozenset(excluded)
