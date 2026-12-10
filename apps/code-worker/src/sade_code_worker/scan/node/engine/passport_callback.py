"""Read a source wrapper's Passport callback without executing application code."""

import re

from .node_eval import ExtV, FuncV, ObjV
from .node_index import FUNCTION_TYPES, line_of, param_patterns, string_value, text
from .passport_predicate import UnprovenPredicate, guard_value
from .passport_strategies import reassigned_binding, strategy_policy


def response_kind(builder, expression, src, responses, pure):
    chain = builder.ha.chain_calls(expression, src)
    root = expression
    for _ in chain:
        root = root.child_by_field_name("function").child_by_field_name("object")
    if not chain or root is None or root.type != "identifier" or text(root, src) not in responses:
        return None
    status = 200
    for index, (method, arguments, _) in enumerate(chain):
        if not all(pure(arg) for arg in arguments):
            return None
        if method == "status" or method == "sendStatus" and index == len(chain) - 1:
            raw = text(arguments[0], src) if len(arguments) == 1 else ""
            if not re.fullmatch(r"[1-5][0-9]{2}", raw):
                return None
            status = int(raw)
        elif index != len(chain) - 1:
            return None
    method, arguments, _ = chain[-1]
    if method == "redirect":
        if len(arguments) == 2 and text(arguments[0], src) in {"301", "302", "303", "307", "308"}:
            arguments = arguments[1:]
        location = string_value(arguments[0], src) if len(arguments) == 1 else None
        if not location or not re.match(r"^/(?:login|sign-in|signin)(?:[/?#]|$)", location):
            return None
        kind = "credential_check"
    elif method in {"end", "send", "json", "jsonp", "sendStatus"}:
        if status < 400:
            return "response"
        kind = str(status) if status in {401, 403} else "credential_check"
    else:
        return None
    return kind


def closed_error_handler(builder, handler):
    """A simple four-argument handler must answer or forward its original error."""
    params = param_patterns(handler.node)
    if (handler.is_bound or len(params) != 4 or handler.node.type.startswith("generator_")
            or any(child.type in {"*", "async"} for child in handler.node.children)
            or any(pattern is None or pattern.type != "identifier" or default is not None
                   for _, pattern, _, default, _ in params)):
        return False
    src = handler.file.src
    names = [text(pattern, src) for _, pattern, *_ in params]
    if len(set(names)) != 4:
        return False
    error, _, response, dispatch = names
    expr = handler.node.child_by_field_name("body")
    if expr is not None and expr.type == "statement_block":
        statements = [child for child in expr.named_children if child.type != "comment"]
        if len(statements) != 1 or statements[0].type not in {"expression_statement", "return_statement"}:
            return False
        expr = next((c for c in statements[0].named_children if c.type != "comment"), None)
    if expr is None or expr.type != "call_expression":
        return False
    fn = expr.child_by_field_name("function")
    args = builder.ev.args_of(expr)
    if fn is not None and fn.type == "identifier" and text(fn, src) == dispatch:
        return len(args) == 1 and args[0].type == "identifier" and text(args[0], src) == error
    return response_kind(builder, expr, src, {response}, lambda arg: arg.type in {
        "number", "string", "true", "false", "null"}) is not None


def analyze(builder, function, auth_errors=None):
    if not isinstance(function, FuncV):
        return None
    unknown = {"mode": "unknown"}
    src = function.file.src
    frame = builder.ha.frame_for(function)
    verification = verifier_callback(builder, function, frame)
    if verification is not None:
        factory, callback = verification
    else:
        body = function.node.child_by_field_name("body")
        if body is not None and body.type == "statement_block":
            statements = [child for child in body.named_children if child.type != "comment"]
            if len(statements) != 1:
                return None
            body = statements[0]
        if body is not None and body.type in {"return_statement", "expression_statement"}:
            body = next((child for child in body.named_children if child.type != "comment"), None)
        if body is None or body.type != "call_expression":
            return None
        factory = body.child_by_field_name("function")
        if factory is None or factory.type != "call_expression":
            return None
        target = builder.ev.deref(builder.ev.ev(factory.child_by_field_name("function"), frame.ctx))
        if not isinstance(target, ExtV) or (target.module, target.path) != ("passport", ("authenticate",)):
            return None
    wrapper_params = param_patterns(function.node)
    if len(wrapper_params) != 3 or any(pattern is None or pattern.type != "identifier" or default is not None
                                      for _, pattern, _, default, _ in wrapper_params):
        return unknown

    def passive(node, depth=0):
        """Factory arguments must not invoke code before Passport starts."""
        if node is None or depth > 8:
            return False
        if node.type in {"true", "false", "null", "number"}:
            return True
        if node.type in {"string", "template_string"}:
            return string_value(node, src) is not None
        if node.type == "parenthesized_expression" and node.named_children:
            return passive(node.named_children[0], depth + 1)
        if node.type == "identifier":
            binding = builder.ix.lookup(function.file, node, text(node, src))
            if binding is not None and binding.kind == "var" and binding.node.parent.type == "lexical_declaration" and (
                    binding.node.parent.children[0].type == "const"):
                return passive(binding.node.child_by_field_name("value"), depth + 1)
            return False
        children = [child for child in node.named_children if child.type != "comment"]
        if node.type == "array":
            return all(passive(child, depth + 1) for child in children)
        if node.type == "object":
            return all(child.type == "pair" and child.child_by_field_name("key").type in {"property_identifier", "string", "number"}
                       and passive(child.child_by_field_name("value"), depth + 1) for child in children)
        return False

    if verification is None:
        forwarded = builder.ev.args_of(body)
        if len(forwarded) != 3 or any(text(arg, src) not in names for arg, names in zip(
                forwarded, (frame.req, frame.res, frame.nxt))):
            return unknown
        if function.node.type.startswith("generator_") or any(child.type == "*" for child in function.node.children):
            return unknown
        args = builder.ev.args_of(factory)
        if len(args) not in {2, 3}:
            return unknown
        if not passive(args[0]) or len(args) == 3 and not passive(args[1]):
            return unknown
        if len(args) == 3:
            options = builder.ev.deref(builder.ev.ev(args[1], frame.ctx))
            if not isinstance(options, ObjV) or not options.complete or options.spreads:
                return unknown
        strategy = builder.ev.deref(builder.ev.ev(args[0], frame.ctx))
        if strategy_policy(builder.ev, factory, frame.ctx, target, strategy, callback=True)["mode"] != "required":
            return unknown
        callback = builder.ev.deref(builder.ev.ev(args[-1], frame.ctx))
    if function.node.type.startswith("generator_") or any(child.type == "*" for child in function.node.children):
        return unknown
    if not isinstance(callback, FuncV) or callback.file.rel != function.file.rel or not (
            function.node.start_byte < callback.node.start_byte < callback.node.end_byte < function.node.end_byte):
        return unknown
    if callback.node.type.startswith("generator_") or any(child.type == "*" for child in callback.node.children):
        return unknown
    params = param_patterns(callback.node)
    if len(params) < 2 or any(pattern is None or pattern.type != "identifier" or default is not None
                              for _, pattern, _, default, _ in params):
        return unknown
    names = [text(pattern, src) for _, pattern, *_ in params]
    wrapper_names = frame.req | frame.res | frame.nxt
    if (len(wrapper_names) != 3 or len(set(names)) != len(names) or set(names) & wrapper_names
            or text(callback.node.child_by_field_name("name"), src) in wrapper_names):
        return unknown
    error, user = names[:2]
    callback_body = callback.node.child_by_field_name("body")
    checks = {(function.file.rel, line_of(factory), "credential_read")}
    remaining = 1200

    def spend():
        nonlocal remaining
        remaining -= 1
        return remaining >= 0

    def pure(node):
        if node is None or not spend():
            return False
        if node.type in FUNCTION_TYPES or node.type in {"call_expression", "new_expression", "assignment_expression",
                "augmented_assignment_expression", "update_expression", "await_expression", "yield_expression", "spread_element"}:
            return False
        return all(pure(child) for child in node.named_children if child.type != "comment")

    closed_errors = None

    def effect(expression, pending, *, returning_error=None):
        nonlocal closed_errors
        if expression is None or expression.type != "call_expression":
            return "unknown", None
        fn = expression.child_by_field_name("function")
        if fn is not None and fn.type == "identifier" and text(fn, src) in frame.nxt:
            args = builder.ev.args_of(expression)
            if pending is None and not args:
                return "next", None
            if (pending is None and returning_error and len(args) == 1 and args[0].type == "identifier"
                    and text(args[0], src) == returning_error):
                if closed_errors is None:
                    handlers = auth_errors.handlers if auth_errors is not None else None
                    closed_errors = handlers is not None and all(closed_error_handler(builder, h) for h in handlers)
                if closed_errors:
                    checks.add((function.file.rel, line_of(expression), "credential_check"))
                    return "reject", None
            return "unknown", None
        kind = response_kind(builder, expression, src, frame.res, pure)
        if kind is None:
            return "unknown", None
        if kind == "response":
            return "continue", "response"
        checks.add((function.file.rel, line_of(expression), kind))
        return "continue", "reject"

    # A normal success in a login wrapper must originate inside the completion callback.
    login_calls = set()
    async_callback = any(child.type == "async" for child in callback.node.children)
    stack = [callback_body]
    while stack:
        node = stack.pop()
        if node is None or not spend():
            return unknown
        if node.type in {"variable_declaration", "lexical_declaration", "function_declaration",
                         "generator_function_declaration", "class_declaration"}:
            # Hoisting can shadow a captured request or dispatch even below an unreachable return.
            return unknown
        if node.type == "call_expression":
            method = node.child_by_field_name("function")
            if method is not None and method.type == "member_expression" and (
                    text(method.child_by_field_name("object"), src) in frame.req
                    and text(method.child_by_field_name("property"), src) in {"login", "logIn"}):
                login_calls.add(node.id)
        stack.extend(node.named_children)
    declaration = function.node.parent if function.node.parent.type == "variable_declarator" else function.node
    uncertain_wrapper = (function.is_bound or callback.is_bound
                         or reassigned_binding(builder.ev, declaration.child_by_field_name("name"), frame.ctx)
                         or auth_errors is not None and (function.file.rel, function.node.id) in auth_errors.uncertain_wrappers)
    if (login_calls or verification is not None) and uncertain_wrapper:
        return unknown
    predicate_sources = {}

    def login_completion(expression, values, pending, login_error):
        if expression is None or expression.id not in login_calls:
            return None
        method = expression.child_by_field_name("function")
        args = builder.ev.args_of(expression)
        if (pending is not None or login_error is not None or not values[user]
                or any(child.type == "optional_chain" for child in [*expression.children, *method.children])
                or len(args) not in {2, 3} or args[0].type != "identifier" or text(args[0], src) != user
                or len(args) == 3 and (args[1].type != "object" or not passive(args[1]))):
            return {"unknown"}
        completion = args[-1]
        if (completion.type not in {"arrow_function", "function_expression", "function"}
                or completion.child_by_field_name("name") is not None
                or any(child.type in {"async", "*"} for child in completion.children)):
            return {"unknown"}
        params = param_patterns(completion)
        if len(params) != 1:
            return {"unknown"}
        _, pattern, _, default, _ = params[0]
        if pattern is None or pattern.type != "identifier" or default is not None:
            return {"unknown"}
        name = text(pattern, src)
        if name == user or name in wrapper_names:
            return {"unknown"}
        body = completion.child_by_field_name("body")
        failure = outcomes(body, {**values, name: True}, name)
        success = outcomes(body, {**values, name: False}, name)
        if failure == {"reject"} and success and success <= {"next", "response"}:
            return {"login_success", "login_reject"}
        return {"unknown"}

    def sequence(statements, values, pending, login_error):
        states = [("continue", pending)]
        for node in statements:
            following = []
            for kind, reply in states:
                following.extend(statement(node, values, reply, login_error) if kind == "continue" else [
                    ("unknown", None) if kind in {"next", "completion"} else (kind, reply)])
            states = following
            if len(states) > 32:
                return [("unknown", None)]
        return states

    def statement(node, values, pending, login_error):
        if node is None:
            return [("continue", pending)]
        if not spend():
            return [("unknown", None)]
        if node.type == "statement_block":
            return sequence([child for child in node.named_children if child.type != "comment"], values, pending, login_error)
        if node.type == "if_statement":
            test = node.child_by_field_name("condition")
            if uncertain_wrapper and not pure(test):
                return [("unknown", None)]
            try:
                decided = guard_value(builder.ev, test, frame.ctx, values, spend, predicate_sources,
                                      async_callback=async_callback and login_error is None)
            except UnprovenPredicate:
                return [("unknown", None)]
            branches = ("consequence", "alternative") if decided is None else (
                "consequence" if decided else "alternative",)
            return [state for branch in branches for state in statement(node.child_by_field_name(branch), values, pending, login_error)]
        if node.type == "empty_statement":
            return [("continue", pending)]
        expressions = [child for child in node.named_children if child.type != "comment"]
        expression = expressions[0] if expressions else None
        if node.type in {"return_statement", "expression_statement", "call_expression"}:
            login = login_completion(node if node.type == "call_expression" else expression, values, pending, login_error)
            if login is not None:
                state = "completion" if node.type == "expression_statement" else "return"
                return [(state, outcome) for outcome in login]
        if node.type == "return_statement":
            if expression is None:
                return [(pending or "unknown", None)]
            active_error = login_error or error
            kind, reply = effect(expression, pending, returning_error=active_error if values[active_error] else None)
            return [("return", reply or "unknown" if kind == "continue" else kind)]
        if node.type == "expression_statement":
            if expression is not None and expression.type == "assignment_expression":
                left, right = expression.child_by_field_name("left"), expression.child_by_field_name("right")
                if (left is not None and left.type == "member_expression" and text(left.child_by_field_name("object"), src) in frame.req
                        and text(left.child_by_field_name("property"), src) == "user" and text(right, src) == user):
                    return [("continue", pending)]
                return [("unknown", None)]
            return [effect(expression, pending)]
        if node.type == "call_expression":
            return [effect(node, pending)]
        return [("unknown", None)]

    def outcomes(body, values, login_error=None):
        return {pending or "unknown" if kind in {"continue", "return", "completion"} else kind
                for kind, pending in statement(body, values, None, login_error)}

    missing, failed, inconsistent, success = [
        outcomes(callback_body, {error: has_error, user: has_user})
        for has_error, has_user in [(False, False), (True, False), (True, True), (False, True)]]
    if login_calls:
        successful = success == {"login_success", "login_reject"}
    else:
        successful = bool(success) and success <= {"next", "response"}
    if successful and failed == inconsistent == {"reject"} and (verification is not None or missing == {"reject"}):
        mode = "required"
    elif missing == {"next"} and successful and not (
            "unknown" in failed or "unknown" in inconsistent):
        mode = "optional"
    else:
        return unknown
    return {"mode": mode, "requires_framework_objects": verification is not None,
            "conditions": ["request_ends_without_credential"] if mode == "required" else ["credential_branch_skipped"] if mode == "optional" else [],
            "checks": [{"file": file, "line": line, "kind": kind} for file, line, kind in sorted(checks)]}


def verifier_callback(builder, function, frame):
    """Recognize a linear jsonwebtoken.verify call; share the callback outcome proof with Passport."""
    from .express_helper_auth import stable_namespace, statements, unwrap
    nodes = statements(function.node.child_by_field_name("body"))
    if not nodes or function.is_bound or any(c.type in {"async", "*"} for c in function.node.children):
        return None
    aliases = {}
    for declaration in nodes[:-1]:
        if declaration.type != "lexical_declaration" or declaration.children[0].type != "const":
            return None
        for item in declaration.named_children:
            name, value = item.child_by_field_name("name"), item.child_by_field_name("value")
            if name is None or name.type != "identifier" or value is None or builder.ha.validation_binding_written(name, function.file):
                return None
            origin = tuple(builder.ha.req_root(value, frame) or ())
            if origin not in {("headers", "authorization")}:
                return None
            aliases[text(name, function.file.src)] = origin
    call = nodes[-1]
    if call.type in {"expression_statement", "return_statement"}:
        call = unwrap(next(iter(call.named_children), None))
    if call is None or call.type != "call_expression":
        return None
    target = builder.ha.request_header_callee(call.child_by_field_name("function"), frame)
    args = builder.ev.args_of(call)
    if (not isinstance(target, ExtV) or (target.module, target.path) != ("jsonwebtoken", ("verify",))
            or len(args) != 3 or args[-1].type not in {"arrow_function", "function_expression"}
            or string_value(args[1], function.file.src) is None or not stable_namespace(builder, "jsonwebtoken")):
        return None
    origin = aliases.get(text(args[0], function.file.src)) or tuple(builder.ha.req_root(args[0], frame) or ())
    if origin != ("headers", "authorization"):
        return None
    return call, builder.ev.deref(builder.ev.ev(args[-1], frame.ctx))
