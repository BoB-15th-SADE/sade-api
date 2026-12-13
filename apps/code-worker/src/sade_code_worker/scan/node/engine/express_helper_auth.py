"""Narrow source proof for an awaited JWT predicate guarding Express dispatch."""

from .node_eval import Const, ExtV, FuncV, ObjV
from .node_index import FUNCTION_TYPES, line_of, param_patterns, string_value, text
from .passport_callback import response_kind


def unwrap(node):
    while node is not None and node.type in {"parenthesized_expression", "as_expression", "non_null_expression"}:
        node = next(iter(node.named_children), None)
    return node


def statements(node):
    if node is None:
        return []
    return [c for c in node.named_children if c.type != "comment"] if node.type == "statement_block" else [node]


def returned(node):
    nodes = statements(node)
    return unwrap(next(iter(nodes[0].named_children), None)) if len(nodes) == 1 and nodes[0].type == "return_statement" else None


def pure(node):
    return node is not None and node.type not in FUNCTION_TYPES | {
        "call_expression", "new_expression", "assignment_expression", "augmented_assignment_expression",
        "update_expression", "await_expression", "yield_expression", "spread_element", "unary_expression",
    } and all(pure(c) for c in node.named_children if c.type != "comment")


def response_literal(node):
    # Reading an object/member can invoke a getter or JSON.toJSON before the response completes.
    return pure(node) and node.type not in {
        "identifier", "member_expression", "subscript_expression", "shorthand_property_identifier",
    } and all(response_literal(c) for c in node.named_children if c.type != "comment")


def stable_namespace(builder, module, *, direct_calls=False):
    """A visible namespace write or escape invalidates the known library method model."""
    cache = getattr(builder.ev, "express_verifier_stability", None)
    if cache is None:
        cache = builder.ev.express_verifier_stability = {}
    key = (module, direct_calls)
    if key in cache:
        return cache[key]
    cache[key] = False
    remaining = 10000
    for file in builder.ix.files.values():
        if module.encode() not in file.src:
            continue
        namespace = {name: binding for name, binding in file.imports.items()
                     if binding.spec == module and binding.imported in {"default", "*", "cjs"}}
        if module == "console":
            namespace.setdefault("console", None)
        stack = [file.root]
        nodes = []
        while stack:
            node = stack.pop()
            builder.ev.tick()
            remaining -= 1
            if remaining < 0:
                return False
            nodes.append(node)
            stack.extend(node.named_children)
            if node.type == "call_expression" and text(node.child_by_field_name("function"), file.src) == "require":
                args = builder.ev.args_of(node)
                if len(args) == 1 and string_value(args[0], file.src) == module:
                    parent = node.parent
                    if parent is not None and parent.type in {"member_expression", "subscript_expression"} and parent.child_by_field_name("object") == node:
                        holder = parent
                        while holder is not None and holder.type not in FUNCTION_TYPES:
                            target = holder.child_by_field_name("left") if holder.type in {
                                "assignment_expression", "augmented_assignment_expression"} else holder.child_by_field_name("argument") if holder.type in {
                                "unary_expression", "update_expression"} else None
                            if target is not None and target.start_byte <= node.start_byte and node.end_byte <= target.end_byte:
                                return False
                            holder = holder.parent
                    elif not (direct_calls and parent is not None and parent.type == "call_expression"
                              and parent.child_by_field_name("function") == node) and (
                            parent is None or parent.type != "variable_declarator" or parent.child_by_field_name("value") != node):
                        return False
            if node.type == "variable_declarator":
                value, name = node.child_by_field_name("value"), node.child_by_field_name("name")
                if value is not None and value.type == "call_expression" and text(value.child_by_field_name("function"), file.src) == "require":
                    args = builder.ev.args_of(value)
                    if len(args) == 1 and string_value(args[0], file.src) == module and name is not None and name.type == "identifier":
                        namespace[text(name, file.src)] = builder.ix.lookup(file, name, text(name, file.src))
        if direct_calls:
            for _ in range(8):
                previous = len(namespace)
                for node in nodes:
                    if node.type != "variable_declarator" or node.parent.type != "lexical_declaration" or node.parent.children[0].type != "const":
                        continue
                    value, name = node.child_by_field_name("value"), node.child_by_field_name("name")
                    if value is None or name is None or value.type != "identifier" or name.type != "identifier":
                        continue
                    root = namespace.get(text(value, file.src))
                    binding = builder.ix.lookup(file, value, text(value, file.src))
                    if root is not None and binding is not None and binding.node == root.node:
                        namespace[text(name, file.src)] = builder.ix.lookup(file, name, text(name, file.src))
                if len(namespace) == previous:
                    break
        for node in nodes:
            if module == "console" and node.type == "member_expression" and text(node.child_by_field_name("property"), file.src) == "console":
                root = node.child_by_field_name("object")
                if root is not None and text(root, file.src) in {"global", "globalThis"} and builder.ix.lookup(file, root, text(root, file.src)) is None:
                    return False
            if node.type not in {"identifier", "shorthand_property_identifier"} or text(node, file.src) not in namespace:
                continue
            name = text(node, file.src)
            found = builder.ix.lookup(file, node, name)
            if module == "console" and found is None:
                parent = node.parent
                if (parent is None or parent.type != "member_expression" or parent.child_by_field_name("object") != node
                        or parent.parent is None or parent.parent.type != "call_expression"
                        or parent.parent.child_by_field_name("function") != parent):
                    return False
                continue
            if found is None or namespace[name] is None or found.node != namespace[name].node:
                continue
            parent = node.parent
            if parent == found.node or parent is not None and parent.type in {"namespace_import", "import_clause"}:
                continue
            if builder.ha.validation_binding_written(node, file):
                return False
            if parent is not None and parent.type in {"member_expression", "subscript_expression"} and parent.child_by_field_name("object") == node:
                continue
            if direct_calls and parent is not None:
                if parent.type == "call_expression" and parent.child_by_field_name("function") == node:
                    continue
                alias = text(parent.child_by_field_name("name"), file.src) if parent.type == "variable_declarator" else None
                if alias in namespace and namespace[alias] is not None and namespace[alias].node == parent:
                    continue
            return False
    cache[key] = True
    return True


def contains_verifier(builder, target, args, caller, active=(), remaining=None):
    """Select the JWT extension without intercepting existing presence/session helper policies."""
    remaining = [2000] if remaining is None else remaining
    key = (target.file.rel, target.node.id)
    if key in active or len(active) >= 3:
        return False
    current = builder.ha.request_header_frame(target, args, caller)
    for node in builder.ha.request_header_nodes(target.node.child_by_field_name("body")):
        builder.ev.tick()
        remaining[0] -= 1
        if remaining[0] < 0:
            return False
        if node.type == "call_expression":
            callee = builder.ev.call_target(node.child_by_field_name("function"), current.ctx)
            if isinstance(callee, ExtV) and (callee.module, callee.path) in {
                    ("jsonwebtoken", ("verify",)), ("jose", ("jwtVerify",))}:
                return True
            if isinstance(callee, FuncV) and contains_verifier(
                    builder, callee, builder.ev.args_of(node), current, (*active, key), remaining):
                return True
    return False


def analyze(builder, function, auth_errors):
    if not isinstance(function, FuncV):
        return None
    ha, ev = builder.ha, builder.ev
    frame = ha.frame_for(function)
    src = frame.file.src
    body = statements(function.node.child_by_field_name("body"))
    predicate, declaration = None, None
    rest = body
    if body and body[0].type == "lexical_declaration" and body[0].children[0].type == "const":
        declarations = [c for c in body[0].named_children if c.type != "comment"]
        if len(declarations) == 1:
            declaration = declarations[0]
            predicate = unwrap(declaration.child_by_field_name("value"))
            rest = body[1:]
    if predicate is None and rest and rest[0].type == "if_statement":
        predicate = unwrap(rest[0].child_by_field_name("condition"))
        if predicate is not None and predicate.type == "unary_expression":
            predicate = unwrap(next(iter(predicate.named_children), None))
    awaited = predicate is not None and predicate.type == "await_expression"
    call = unwrap(next(iter(predicate.named_children), None)) if awaited else predicate
    if call is None or call.type != "call_expression" or not rest or rest[0].type != "if_statement":
        return None
    target = ha.request_header_callee(call.child_by_field_name("function"), frame)
    if not isinstance(target, FuncV):
        return None  # Existing direct request/library guards keep their existing policy.
    unknown = {"mode": "unknown"}
    if not awaited and any(c.type == "async" for c in target.node.children):
        return unknown  # A Promise is truthy even when its eventual result is false.
    if not contains_verifier(builder, target, ev.args_of(call), frame):
        return None
    params = param_patterns(function.node)
    declaration_name = declaration.child_by_field_name("name") if declaration is not None else None
    own_name = function.node.child_by_field_name("name")
    if own_name is None and function.node.parent.type == "variable_declarator":
        own_name = function.node.parent.child_by_field_name("name")
    if (not awaited or not any(c.type == "async" for c in function.node.children)
            or function.is_bound or any(c.type == "*" for c in function.node.children) or len(params) != 3
            or any(p is None or p.type != "identifier" or default is not None for _, p, _, default, _ in params)
            or len({text(p, src) for _, p, *_ in params}) != 3
            or any(ha.validation_binding_written(p, frame.file) for _, p, *_ in params[1:])
            or own_name is not None and ha.validation_binding_written(own_name, frame.file)
            or auth_errors is not None and (frame.file.rel, function.node.id) in auth_errors.uncertain_wrappers):
        return unknown
    # Express 5 forwards rejected async handlers to error middleware. That path is outside this proof.
    if builder.a.config.get("express_versions", {}).get(builder.ix.package_of(frame.file.rel)) != 4:
        return unknown
    if any(b"express-async-errors" in f.src for f in builder.ix.files.values()):
        return unknown
    conditional = rest[0]
    condition = unwrap(conditional.child_by_field_name("condition"))
    negated = condition is not None and condition.type == "unary_expression" and condition.children[0].type == "!"
    if negated:
        condition = unwrap(next(iter(condition.named_children), None))
    if declaration is not None:
        if (declaration_name is None or declaration_name.type != "identifier" or condition is None
                or condition.type != "identifier" or ha.validation_binding_written(declaration_name, frame.file)
                or binding_of_condition(builder, frame, condition) != declaration):
            return unknown
    elif condition != predicate:
        return unknown
    alternative = conditional.child_by_field_name("alternative")
    if alternative is not None and alternative.type == "else_clause":
        alternative = next(iter(alternative.named_children), None)
    if alternative is not None:
        if len(rest) != 1:
            return unknown
        yes, no = conditional.child_by_field_name("consequence"), alternative
    else:
        if len(rest) != 2:
            return unknown
        yes, no = conditional.child_by_field_name("consequence"), rest[1]
    success, failure = (no, yes) if negated else (yes, no)
    dispatch = returned(success)
    if dispatch is None or dispatch.type != "call_expression" or ev.args_of(dispatch):
        return unknown
    dispatch_fn = dispatch.child_by_field_name("function")
    if (dispatch_fn is None or dispatch_fn.type != "identifier" or text(dispatch_fn, src) not in frame.nxt
            or not ha.own_param(dispatch_fn, frame)):
        return unknown
    denied = returned(failure)
    kind = response_kind(builder, denied, src, frame.res, response_literal) if denied is not None else None
    if kind not in {"401", "403"}:
        return unknown

    checks = set()

    def binding(node, current):
        if node is None or node.type != "identifier":
            return None
        found = builder.ix.lookup(current.file, node, text(node, current.file.src))
        return found.node.id if found is not None else None

    def passive_argument(node, current):
        if response_literal(node):
            return True
        if node.type != "identifier" or ha.validation_binding_written(node, current.file):
            return False
        value = ev.deref(ev.ev(node, current.ctx))
        return isinstance(value, Const) and isinstance(value.value, (str, int, float, bool, type(None)))

    def safe_actual_argument(node, current):
        if ha.request_header_origin(node, current) in ([], ["headers"]):
            return True
        node = unwrap(node)
        if node is None or not passive_argument(node, current):
            return False
        value = ev.deref(ev.ev(node, current.ctx))
        return isinstance(value, Const) and isinstance(value.value, (str, int, float, bool, type(None)))

    def token(node, current, header):
        node = unwrap(node)
        if binding(node, current) == header:
            return True
        if node is None or node.type != "subscript_expression" or text(node.child_by_field_name("index"), current.file.src) != "1":
            return False
        split = node.child_by_field_name("object")
        fn = split.child_by_field_name("function") if split is not None and split.type == "call_expression" else None
        args = ev.args_of(split) if fn is not None else []
        return (fn is not None and fn.type == "member_expression"
                and binding(fn.child_by_field_name("object"), current) == header
                and text(fn.child_by_field_name("property"), current.file.src) == "split"
                and len(args) == 1 and string_value(args[0], current.file.src) == " ")

    def summary(expression, caller, active=()):
        ev.tick()
        expression = unwrap(expression)
        if expression is None or expression.type != "await_expression":
            return False
        expression = unwrap(next(iter(expression.named_children), None))
        if expression is None or expression.type != "call_expression" or len(active) >= 3:
            return False
        target = ha.request_header_callee(expression.child_by_field_name("function"), caller)
        args = ev.args_of(expression)
        if (not isinstance(target, FuncV) or target.is_bound or any(c.type == "*" for c in target.node.children)
                or (target.file.rel, target.node.id) in active
                or not any(ha.request_header_origin(a, caller) in ([], ["headers"]) for a in args)
                or not all(safe_actual_argument(a, caller) for a in args)):
            return False
        target_params = param_patterns(target.node)
        if (len(target_params) != len(args) or any(p is None or p.type != "identifier" or default is not None
                                                  for _, p, _, default, _ in target_params)):
            return False
        current = ha.request_header_frame(target, args, caller)
        nodes = statements(target.node.child_by_field_name("body"))
        delegation = returned(target.node.child_by_field_name("body"))
        if target.node.child_by_field_name("body").type != "statement_block":
            delegation = unwrap(target.node.child_by_field_name("body"))
        if delegation is not None and delegation.type == "await_expression":
            return summary(delegation, current, (*active, (target.file.rel, target.node.id)))
        if (len(nodes) < 3 or nodes[0].type != "lexical_declaration" or nodes[0].children[0].type != "const"
                or len(nodes[0].named_children) != 1):
            return False
        item = nodes[0].named_children[0]
        name, read = item.child_by_field_name("name"), unwrap(item.child_by_field_name("value"))
        if name is None or name.type != "identifier" or ha.validation_binding_written(name, current.file):
            return False
        actual = ha.request_header_origin(read, current)
        header_read = actual == ["headers", "authorization"]
        if read is not None and read.type == "call_expression":
            fn = read.child_by_field_name("function")
            read_args = ev.args_of(read)
            header_read = (fn is not None and fn.type == "member_expression" and len(read_args) == 1
                           and ha.request_header_origin(fn.child_by_field_name("object"), current) == []
                           and text(fn.child_by_field_name("property"), current.file.src) in {"get", "header"}
                           and (string_value(read_args[0], current.file.src) or "").lower() == "authorization")
        if not header_read:
            return False
        header = item.id
        tail = nodes[1:]
        while tail and tail[0].type == "expression_statement":
            logging = unwrap(next(iter(tail[0].named_children), None))
            if logging is None or logging.type != "call_expression":
                break
            logger = ha.request_header_callee(logging.child_by_field_name("function"), current)
            if (not isinstance(logger, ExtV) or logger.module != "global" or logger.path not in {
                    ("console", "log"), ("console", "info"), ("console", "warn"), ("console", "error"), ("console", "debug")}
                    or not all(binding(a, current) == header for a in ev.args_of(logging))
                    or not stable_namespace(builder, "console")):
                break
            tail = tail[1:]
        nodes = [nodes[0], *tail]
        if len(nodes) < 3 or nodes[1].type != "if_statement":
            return False
        branch = nodes[1]
        test = unwrap(branch.child_by_field_name("condition"))
        negative = test is not None and test.type == "unary_expression" and test.children[0].type == "!"
        if negative:
            test = unwrap(next(iter(test.named_children), None))
        if binding(test, current) != header or branch.child_by_field_name("alternative") is not None:
            return False
        false_node = branch.child_by_field_name("consequence") if negative else nodes[2]
        false_value = returned(false_node)
        if false_value is None or false_value.type != "false" or not negative and len(nodes) != 3:
            return False
        verified = nodes[2:] if negative else statements(branch.child_by_field_name("consequence"))
        if len(verified) not in {2, 3}:
            return False
        verify_statement = verified[0]
        payload = None
        if verify_statement.type == "lexical_declaration" and verify_statement.children[0].type == "const" and len(verify_statement.named_children) == 1:
            payload = verify_statement.named_children[0]
            verification = unwrap(payload.child_by_field_name("value"))
        elif verify_statement.type == "expression_statement":
            verification = unwrap(next(iter(verify_statement.named_children), None))
        else:
            return False
        consumed = verification is not None and verification.type == "await_expression"
        if consumed:
            verification = unwrap(next(iter(verification.named_children), None))
        if verification is None or verification.type != "call_expression":
            return False
        verifier = ha.request_header_callee(verification.child_by_field_name("function"), current)
        verify_args = ev.args_of(verification)
        if (not isinstance(verifier, ExtV) or (verifier.module, verifier.path) not in {
                ("jsonwebtoken", ("verify",)), ("jose", ("jwtVerify",))}
                or verifier.module == "jose" and not consumed or len(verify_args) not in {2, 3}
                or not token(verify_args[0], current, header) or not all(passive_argument(a, current) for a in verify_args[1:])):
            return False
        if len(verify_args) == 3:
            options = ev.deref(ev.ev(verify_args[2], current.ctx))
            if not isinstance(options, ObjV) or not options.complete or options.spreads:
                return False
        if not stable_namespace(builder, verifier.module):
            return False
        result = returned(verified[-1])
        if result is None or result.type != "true":
            return False
        if len(verified) == 3:
            assign = next(iter(verified[1].named_children), None) if verified[1].type == "expression_statement" else None
            if (assign is None or assign.type != "assignment_expression" or payload is None
                    or ha.request_header_origin(assign.child_by_field_name("left"), current) != ["user"]
                    or binding(assign.child_by_field_name("right"), current) != payload.id):
                return False
        checks.add((current.file.rel, line_of(read), "credential_read"))
        checks.add((current.file.rel, line_of(verification), "credential_check"))
        return True

    if not summary(predicate, frame):
        return unknown
    checks.add((frame.file.rel, line_of(denied), kind))
    return {"mode": "required", "conditions": ["authorization_header", "token_verification"],
            "checks": [{"file": f, "line": line, "kind": k} for f, line, k in sorted(checks)],
            "requires_framework_objects": True,
            "scheme": {"type": "apiKey", "in": "header", "name": "Authorization"}}


def binding_of_condition(builder, frame, node):
    found = builder.ix.lookup(frame.file, node, text(node, frame.file.src)) if node is not None else None
    return found.node if found is not None else None
