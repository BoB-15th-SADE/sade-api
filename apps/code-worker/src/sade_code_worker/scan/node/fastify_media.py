"""Resolve Content-Type from a fixed lookup on a proven reply path."""

from .convert import _media
from .engine.node_index import string_value, text


def _unwrap(node):
    while node is not None and node.type in {
        "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression",
    }:
        node = next((child for child in node.named_children if child.type != "comment"), None)
    return node


def _const(index, file, node):
    if node is None or node.type not in {"identifier", "shorthand_property_identifier"}:
        return None
    binding = index.lookup(file, node, text(node, file.src))
    if binding is None or binding.kind != "var" or binding.path or binding.node.end_byte > node.start_byte:
        return None
    declaration = binding.node.parent
    if declaration.type == "lexical_declaration" and declaration.children[0].type == "const":
        return binding.node
    return None


def _follow_constants(index, file, expression):
    bindings = set()
    expression = _unwrap(expression)
    while (declarator := _const(index, file, expression)) is not None:
        bindings.add(declarator.id)
        expression = _unwrap(declarator.child_by_field_name("value"))
    return expression, bindings


def _read_only(index, file, declarator):
    """Every use of an unexported table must be a property read of a scalar."""
    declaration = declarator.parent
    if declaration.parent.type == "export_statement":
        return False
    reference = declarator.child_by_field_name("name")
    name = text(reference, file.src)
    stack = [declaration.parent]
    while stack:
        node = stack.pop()
        stack.extend(node.named_children)
        if node.type not in {"identifier", "shorthand_property_identifier"} or node == reference:
            continue
        if text(node, file.src) != name or (binding := index.lookup(file, node, name)) is None:
            continue
        if binding.node != declarator:
            continue
        lookup = node.parent
        if lookup.type not in {"member_expression", "subscript_expression"} or lookup.child_by_field_name("object") != node:
            return False  # Aliases, exports and whole-object arguments can modify the table elsewhere.
        parent = lookup.parent
        while parent is not None and not parent.type.endswith(("_statement", "_declaration")):
            if parent.type in {"assignment_expression", "augmented_assignment_expression"}:
                target = parent.child_by_field_name("left")
                if target is not None and target.start_byte <= lookup.start_byte < target.end_byte:
                    return False
            if parent.type in {"update_expression", "unary_expression"}:
                operator = parent.child_by_field_name("operator")
                if parent.type == "update_expression" or text(operator, file.src) == "delete":
                    return False
            parent = parent.parent
        if parent is not None and parent.type == "for_in_statement":
            target = parent.child_by_field_name("left")
            if target is not None and target.start_byte <= lookup.start_byte < target.end_byte:
                return False
    return True


def _literal_table(index, file, base):
    declarator = _const(index, file, base)
    if declarator is None:
        return {}
    value = _unwrap(declarator.child_by_field_name("value"))
    if value is None or value.type != "object":
        return {}
    table = {}
    for pair in value.named_children:
        if pair.type == "comment":
            continue
        if pair.type != "pair":
            return {}
        key = pair.child_by_field_name("key")
        if key is None:
            return {}
        name = text(key, file.src) if key.type == "property_identifier" else string_value(key, file.src)
        mime = _media(string_value(_unwrap(pair.child_by_field_name("value")), file.src))
        if name is None or name == "__proto__" or mime is None:
            return {}
        table[name] = mime
    return table if table and _read_only(index, file, declarator) else {}


def _condition_when_missing(index, file, predicate, bindings):
    """Evaluate only the part of a guard relevant to an absent lookup value."""
    expression = _unwrap(predicate)
    if expression is None:
        return None
    if (declarator := _const(index, file, expression)) is not None and declarator.id in bindings:
        return False
    operator = text(expression.child_by_field_name("operator"), file.src)
    if expression.type == "unary_expression" and operator == "!":
        value = _condition_when_missing(index, file, expression.child_by_field_name("argument"), bindings)
        return None if value is None else not value
    if expression.type == "binary_expression" and operator in {"&&", "||"}:
        values = [_condition_when_missing(index, file, expression.child_by_field_name(side), bindings)
                  for side in ("left", "right")]
        decisive = operator == "||"
        return decisive if decisive in values else values[0] if values[0] is values[1] else None
    if expression.type in {"true", "false"}:
        return expression.type == "true"
    return None


def _exits(node):
    return node is not None and (node.type in {"return_statement", "throw_statement"}
                                 or node.type == "statement_block" and any(_exits(child) for child in node.named_children))


def _lookup_guard(index, file, site, body, bindings):
    node = site
    while node != body and node.parent is not None:
        parent = node.parent
        if parent.type == "if_statement":
            condition = parent.child_by_field_name("condition")
            missing = _condition_when_missing(index, file, condition, bindings)
            if node == parent.child_by_field_name("consequence") and missing is False:
                return text(_unwrap(condition), file.src)
            if node == parent.child_by_field_name("alternative") and missing is True:
                return f"!({text(_unwrap(condition), file.src)})"
        if parent.type == "statement_block":
            for previous in parent.named_children:
                if previous == node:
                    break
                if previous.type != "if_statement" or not _exits(previous.child_by_field_name("consequence")):
                    continue
                condition = previous.child_by_field_name("condition")
                if _condition_when_missing(index, file, condition, bindings) is True:
                    return f"!({text(_unwrap(condition), file.src)})"
        node = parent
    return None


def response_media_types(index, file, value, site, body):
    expression, bindings = _follow_constants(index, file, value)
    if (literal := string_value(expression, file.src)) is not None:
        return (literal,), ()
    if expression is None or expression.type not in {"member_expression", "subscript_expression"}:
        return (None,), ()
    table = _literal_table(index, file, expression.child_by_field_name("object"))
    if not table:
        return (None,), ()
    if expression.type == "member_expression":
        return (table.get(text(expression.child_by_field_name("property"), file.src)),), ()
    key, _ = _follow_constants(index, file, expression.child_by_field_name("index"))
    if (literal := string_value(key, file.src)) is not None:
        return (table.get(literal),), ()
    if bindings and (guard := _lookup_guard(index, file, site, body, bindings)):
        return tuple(sorted(set(table.values()))), (guard[:160],)
    return (None,), ()
