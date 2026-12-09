"""Express response locations and lexical conditions, independent of response aggregation."""

import copy

from .node_index import FUNCTION_TYPES, text


def _conditions(node, frame, depth=0):
    if node is None or frame is None or depth > 4:
        return [], False
    conditions, uncertain, nested = [], False, False
    root = getattr(frame, "response_root", frame.func)
    child, parent = node, node.parent
    while parent is not None and parent != root:
        if parent.type in {"if_statement", "ternary_expression"}:
            test = parent.child_by_field_name("condition")
            while test is not None and test.type == "parenthesized_expression" and test.named_children:
                test = test.named_children[0]
            guard = text(test, frame.file.src)[:200]
            if guard and child == parent.child_by_field_name("consequence"):
                conditions.append(guard)
            elif guard and child == parent.child_by_field_name("alternative"):
                conditions.append(f"!({guard})")
        if parent.type == "binary_expression" and child == parent.child_by_field_name("right"):
            operator = text(parent.child_by_field_name("operator"), frame.file.src)
            guard = text(parent.child_by_field_name("left"), frame.file.src)[:200]
            if operator in {"&&", "||", "??"}:
                conditions.append(guard if operator == "&&" else f"!({guard})" if operator == "||" else f"({guard}) == null")
        if parent.type in {"switch_case", "switch_default"}:
            value = text(parent.child_by_field_name("value"), frame.file.src)
            conditions.append(("switch case " + value if value else "switch default") + ": fallthrough is not resolved")
            uncertain = True
        if parent.type in {"for_statement", "for_in_statement", "while_statement", "do_statement"}:
            guard = parent.child_by_field_name("condition") or parent.child_by_field_name("right")
            conditions.append("loop execution" + (": " + text(guard, frame.file.src)[:200] if guard is not None else " is conditional"))
            uncertain = True
        if parent.type == "catch_clause":
            conditions.append("exception handler execution")
            uncertain = True
        if parent.type in FUNCTION_TYPES:
            uncertain = True
            nested = True
        child, parent = parent, parent.parent
    conditions.reverse()
    if nested:
        conditions.append("nested function execution is not established")
    if getattr(frame, "media_override", None):
        conditions.append("content negotiation selects " + frame.media_override)
    if site := getattr(frame, "response_call_site", None):
        caller, caller_uncertain = _conditions(*site, depth + 1)
        conditions = caller + conditions
        uncertain |= caller_uncertain
    return list(dict.fromkeys(conditions)), uncertain


def annotate(response, node, frame):
    conditions, uncertain = _conditions(node, frame)
    if response.get("error"):
        conditions.append("an exception may produce this response")
        uncertain = True
    if response.get("placeholder") or response.get("origin") == "res.status":
        conditions.append("response completion is not established by this status setter")
        uncertain = True
    response["_response_conditions"] = conditions
    response["_response_basis"] = "conditional" if uncertain else "handler"


def record(operation, status, variant, response, *, basis=None, conditions=(), fallback=None):
    """Preserve each source before identical response variants are merged."""
    basis = basis or response.get("_response_basis", "conditional")
    guards = [item["condition"] for item in operation.get("conditional", []) if item.get("condition")]
    guards.extend(response.get("_response_conditions", []))
    guards.extend(conditions)
    if basis == "conditional" and not guards:
        guards.append(variant.get("origin") or "response depends on middleware execution")
    guards = list(dict.fromkeys(guards))
    for source in response.get("evidence") or ([fallback] if fallback else []):
        if not source or not source.get("file") or not isinstance(source.get("line"), int) or source["line"] < 1:
            continue
        payload = {key: copy.deepcopy(variant[key]) for key in ("media_type", "schema", "headers") if key in variant}
        item = {"basis": basis, "source": {"file": source["file"], "line": source["line"]},
                "responses": {status: [payload]}}
        if guards:
            item["conditions"] = guards
        records = operation.setdefault("response_evidence", [])
        if item not in records:
            records.append(item)
