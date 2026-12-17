"""Return dependencies for pure, directly recursive functions.

Recognize a guard and two returns in the parsed body. A return either selects
one parameter, returns a constant, or tail-calls the same function with
forwarded/reordered parameters and a shifted integer counter. Everything else
(including writes and sink calls) stays with the ordinary statement reader.
"""
from functools import lru_cache
import re

from sade_code_worker.scan.control_flow import _COMPARE, _INTEGER


def _parts(node):
    return [c for c in node.named_children if "comment" not in c.type] if node is not None else []


def _returned(node):
    while node.type in ("compound_statement", "block", "else_clause"):
        parts = _parts(node)
        if len(parts) != 1:
            return None
        node = parts[0]
    parts = _parts(node)
    if node.type in ("return_statement", "return_expression") and len(parts) == 1:
        return parts[0]
    return None


def _choice(function):
    body = function.child_by_field_name("body")
    if body is None:
        body = next((c for c in _parts(function) if c.type == "function_body"), None)
    parts = _parts(body)
    if len(parts) == 1 and parts[0].type == "block":
        parts = _parts(parts[0])
    if not parts or len(parts) > 2 or parts[0].type not in ("if_statement", "if_expression"):
        return None
    condition = parts[0].child_by_field_name("condition")
    arms = [c for c in _parts(parts[0]) if c != condition] + parts[1:]
    if condition is None or len(arms) != 2:
        return None
    left, right = map(_returned, arms)
    if left is not None and right is not None:
        return condition, left, right
    return None


@lru_cache(maxsize=512)
def _solve(op, limit, on_true, terminal, transfer, step, initial):
    """Least fixed point of return parameter sets. None as a counter means
    both arms are feasible. A literal result (-1) is distinct from no return.
    Cache only numeric shapes, never a caller's traces or source text.
    """
    states = {}
    count = initial
    while count not in states:
        if len(states) >= 64:
            return None
        test = None if count is None else _COMPARE[op](count, limit)
        states[count] = {terminal} if test is None or test == on_true else set()
        if test == on_true:
            break
        count = count + step if count is not None else None
    for _ in range(len(transfer) + 2):
        changed = False
        for value, result in reversed(states.items()):
            if value is not None and _COMPARE[op](value, limit) == on_true:
                continue
            successor = None if value is None else value + step
            added = {transfer[i] if i >= 0 else -1 for i in states[successor]}
            if added - result:
                result.update(added)
                changed = True
        if not changed:
            return tuple(sorted(states[initial] - {-1})) if states[initial] else None
    return None


def _origin(source, names):
    if source in names:
        return names.index(source)
    if re.fullmatch(_INTEGER, source) or re.fullmatch(r"""["'][\w .-]*["']""", source):
        return -1
    return None


def return_indices(function, names, actuals, text):
    """Indices to merge, () for a known clean result, None for ordinary analysis."""
    if not names or len(names) != len(actuals) or len(names) > 32 or function.has_error:
        return None
    choice = _choice(function)
    if not choice:
        return None
    condition, left, right = choice
    guard = text(condition).strip()
    while guard.startswith("(") and guard.endswith(")"):
        guard = guard[1:-1].strip()
    match = re.fullmatch(rf"(\$?\w+)\s*(===|==|!=|<=|>=|<|>)\s*({_INTEGER})", guard)
    if not match or match[1] not in names:
        return None
    counter = names.index(match[1])
    name = text(function.child_by_field_name("name"))
    if not name or name in names:
        return None
    for on_true, base, call in ((True, left, right), (False, right, left)):
        terminal = _origin(text(base), names)
        if terminal is None or call.type not in ("call", "call_expression", "method_invocation",
                                                  "function_call_expression"):
            continue
        # The accepted expressions contain no commas or nested calls.
        invocation = re.fullmatch(re.escape(name) + r"\s*\(([^()]*)\)", text(call))
        if not invocation:
            continue
        args = [arg.strip() for arg in invocation[1].split(",")]
        if len(args) != len(names):
            continue
        change = re.fullmatch(re.escape(match[1]) + r"\s*([+-])\s*([1-9][0-9]{0,7})", args[counter])
        if change is None:
            continue
        args[counter] = match[1]
        transfer = tuple(_origin(arg, names) for arg in args)
        if None in transfer:
            continue
        initial = int(actuals[counter]) if re.fullmatch(_INTEGER, actuals[counter]) else None
        return _solve(match[2].replace("===", "=="), int(match[3]), on_true, terminal,
                      transfer, int(change[1] + change[2]), initial)
    return None
