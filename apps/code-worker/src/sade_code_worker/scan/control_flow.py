"""Small, side-effect-free facts about control flow shared by the privacy readers."""
import operator
import re


def literal_boolean(source: str) -> bool | None:
    while source.startswith("(") and source.endswith(")"):
        source = source[1:-1].strip()
    return {"false": False, "true": True}.get(source)


_COMPARE = {"<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge,
            "==": operator.eq, "!=": operator.ne}
# Common exact decimal subset (no leading zero, suffix, conversion or overflow).
_INTEGER = r"-?(?:0|[1-9][0-9]{0,8})"


def loop_entry(node, text, initializer):
    """Truth at the first test only. Multiple initializers or conditions may have side effects."""
    if node.type != "for_statement":
        return None
    initial = node.children_by_field_name(initializer)
    # JavaScript also labels the following semicolon as part of the condition.
    tests = [part for part in node.children_by_field_name("condition") if part.is_named]
    if len(initial) != 1 or len(tests) != 1:
        return None
    binding = re.fullmatch(rf"(?:(?:int|long|var|let|const)\s+)?(\$?\w+)(?:\s*:\s*number)?\s*=\s*({_INTEGER})\s*;?",
                           text(initial[0]))
    if binding:
        check = re.fullmatch(rf"{re.escape(binding[1])}\s*(<=|>=|<|>|==|!=)\s*({_INTEGER})\s*;?", text(tests[0]))
        if check:
            return _COMPARE[check[1]](int(binding[2]), int(check[2]))
    return None


def range_entry(source):
    bounds = re.fullmatch(rf"({_INTEGER})\s*(until|downTo|\.\.<|\.\.)\s*({_INTEGER})", source)
    if bounds:
        return {"until": operator.lt, "..<": operator.lt, "..": operator.le,
                "downTo": operator.ge}[bounds[2]](int(bounds[1]), int(bounds[3]))
    return None
