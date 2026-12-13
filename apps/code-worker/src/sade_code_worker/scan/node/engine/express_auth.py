"""Express authentication evidence from ordered middleware and source-backed guards."""

import re

from .next_auth import auth_evidence as source_evidence
from .node_eval import ArrV, BudgetExceeded, CallV, Const, ExtV, FuncV, MemberV, ObjV
from .node_index import FUNCTION_TYPES, param_patterns, string_value, text


# These packages parse, validate or decorate a request without requiring a login.
NEUTRAL = {"express", "body-parser", "cookie-parser", "express-session", "cors", "helmet", "compression",
           "express-validator", "express-validator/check", "celebrate", "multer", "morgan", "pino-http",
           "express-rate-limit", "express-slow-down"}


def cookie_extractor(value):
    """A pure extractor returning one literal cookie of its request argument."""
    if not isinstance(value, FuncV) or value.is_bound:
        return None
    if value.node.type.startswith("generator_") or any(child.type in {"*", "get", "set"} for child in value.node.children):
        return None
    params = param_patterns(value.node)
    request = params[0][1] if params and params[0][0] == 0 else None
    if len(params) != 1 or request is None or request.type != "identifier" or params[0][3] is not None:
        return None
    body = value.node.child_by_field_name("body")
    if body is not None and body.type == "statement_block":
        statements = [child for child in body.named_children if child.type != "comment"]
        if len(statements) != 1 or statements[0].type != "return_statement":
            return None
        expressions = [child for child in statements[0].named_children if child.type != "comment"]
        body = expressions[0] if len(expressions) == 1 else None
    while body is not None and body.type == "parenthesized_expression" and body.named_children:
        body = body.named_children[0]

    def member(node):
        if node is not None and node.type == "member_expression":
            return node.child_by_field_name("object"), text(node.child_by_field_name("property"), value.file.src)
        if node is not None and node.type == "subscript_expression":
            return node.child_by_field_name("object"), string_value(node.child_by_field_name("index"), value.file.src)
        return None, None

    cookies, name = member(body)
    root, location = member(cookies)
    if root is not None and root.type == "identifier" and text(root, value.file.src) == text(request, value.file.src) and (
            location in {"cookies", "signedCookies"} and isinstance(name, str)
            and re.fullmatch(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+", name)):
        return {"type": "apiKey", "in": "cookie", "name": name}
    return None


def library_policy(builder, descriptor, route=None):
    """Return a known policy, None for source functions, or unknown for opaque middleware."""
    if descriptor.get("auth_registration_unresolved"):
        return {"mode": "unknown", "conditions": ["express_registration_unresolved"]}
    value = descriptor.get("value")
    if isinstance(value, FuncV):
        return None
    result = {"mode": "unknown"}

    def stable_factory(call):
        from .express_helper_auth import stable_namespace
        root = call.node.child_by_field_name("function")
        while root is not None and root.type in {"member_expression", "subscript_expression"}:
            root = root.child_by_field_name("object")
        return (not builder.ha.validation_binding_written(root, call.file)
                and stable_namespace(builder, call.callee.module, direct_calls=True))

    if isinstance(value, CallV) and isinstance(value.callee, MemberV) and value.callee.prop == "unless":
        base = value.callee.base
        if (route is None or not isinstance(base, CallV) or not isinstance(base.callee, ExtV)
                or base.callee.module != "express-jwt" or base.callee.path not in {(), ("expressjwt",), ("default",)}):
            return result
        if not stable_factory(base):
            return result
        args = builder.ev.args_of(value.node)
        options = builder.ev.deref(builder.ev.ev(args[0], value.ctx)) if len(args) == 1 else None
        if not isinstance(options, ObjV) or not options.complete or options.spreads:
            return result
        keys = options.props.keys() | options.cache.keys()
        if keys != {"path"}:
            return result
        paths = builder.ev.deref(builder.ev.obj_get(options, "path"))
        paths = paths.items if isinstance(paths, ArrV) and paths.complete and not getattr(paths, "membership_mutated", False) else [paths]
        if not all(isinstance(path, Const) and isinstance(path.value, str) for path in paths):
            return result
        if "{" in route[1]:
            return result
        if any(path.value == route[1] for path in paths):
            return {"mode": "anonymous"}
        return library_policy(builder, {**descriptor, "value": base}, route)
    if not isinstance(value, CallV) or not isinstance(value.callee, ExtV):
        return result
    module, path = value.callee.module, value.callee.path
    if not stable_factory(value):
        return result
    args = builder.ev.args_of(value.node)

    def passive(value, depth=0):
        value = builder.ev.deref(value)
        if depth > 6:
            return False
        if isinstance(value, Const):
            return True
        if isinstance(value, ArrV) and value.complete and not getattr(value, "membership_mutated", False):
            return all(passive(item, depth + 1) for item in value.items)
        if isinstance(value, ObjV) and value.complete and not value.spreads:
            keys = value.props.keys() | value.cache.keys()
            return ("__proto__" not in keys and not getattr(value, "uncertain_auth_options", False)
                    and all(passive(builder.ev.obj_get(value, key), depth + 1) for key in keys))
        return False

    if module in NEUTRAL or module == "passport" and path == ("initialize",):
        return {"mode": "anonymous"} if all(passive(builder.ev.ev(arg, value.ctx)) for arg in args) else result

    def option(index, key, default):
        if len(args) <= index:
            return default
        options = builder.ev.deref(builder.ev.ev(args[index], value.ctx))
        if (not isinstance(options, ObjV) or not options.complete or options.spreads
                or getattr(options, "uncertain_auth_options", False)):
            return None
        if key not in options.props and key not in options.cache:
            return default
        found = builder.ev.deref(builder.ev.obj_get(options, key))
        return found.value if isinstance(found, Const) and type(found.value) is bool else None

    if module == "express-openid-connect" and path == ("requiresAuth",):
        return {"mode": "required"} if not args else result
    if module in {"express-jwt", "express-oauth2-jwt-bearer"} and path in {
            (), ("default",), ("expressjwt",), ("auth",)}:
        key = "credentialsRequired" if module == "express-jwt" else "authRequired"
        required = option(0, key, True)
        options = builder.ev.deref(builder.ev.ev(args[0], value.ctx)) if args else None
        scheme = {"type": "http", "scheme": "bearer"}
        if isinstance(options, ObjV) and "getToken" in options.props.keys() | options.cache.keys():
            if module != "express-jwt":
                return result
            scheme = cookie_extractor(builder.ev.deref(builder.ev.obj_get(options, "getToken")))
            if scheme is None:
                return result
        if required is not None:
            result = {"mode": "required" if required else "optional", "scheme": scheme}
            if not required:
                result["conditions"] = ["credential_branch_skipped"]
        return result
    if module == "passport" and path == ("authenticate",) and args:
        # A custom callback or a forwarded authentication error can transfer control.
        if len(args) > 2:
            return result
        if len(args) == 2:
            options = builder.ev.deref(builder.ev.ev(args[1], value.ctx))
            if not isinstance(options, ObjV) or not passive(options) or option(1, "failWithError", False) is not False:
                return result
        if descriptor.get("kind") == "federated_login":
            return {"mode": "anonymous", "conditions": ["federated_login"]}
        from .passport_strategies import strategy_policy
        policy = strategy_policy(builder.ev, value.node, value.ctx, value.callee, builder.ev.ev(args[0], value.ctx))
        return policy
    return result


def framework_origin_policy(builder, policy, previous_sources):
    if policy.get("requires_framework_objects") or policy.get("requires_original_business_data"):
        members = {"body", "query", "params", "headers", "cookies", "signedCookies", "get", "header", "[computed]"} if policy.get("requires_original_business_data") else None
        members = policy.get("protected_request_members", members)
        conditions = set().union(*(source_changes_framework_objects(builder, f, request_members=members) for f in previous_sources))
        if conditions:
            return {**policy, "mode": "unknown", "conditions": sorted(
                (set(policy.get("conditions", [])) - {"request_ends_without_credential"}) | conditions)}
    return policy


def source_changes_framework_objects(builder, function, *, request_members=None):
    params = param_patterns(function.node)
    changes = set()
    for index, condition in enumerate(("express_header_origin_unresolved", "express_response_origin_unresolved")):
        if (function.is_bound or len(params) <= index or params[index][1] is None
                or params[index][1].type != "identifier" or params[index][3] is not None):
            changes.add(condition)
            continue
        frame = builder.ha.frame_for(function)
        frame.request_effects_strict = True
        if index == 0 and request_members is not None:
            frame.request_protected_members = request_members
        if index == 1:
            # Reuse the same owned-object/alias/helper effect proof for the response methods we rely on.
            frame.req = set(frame.res)
            frame.request_protected_members = {"status", "json", "jsonp", "send", "sendStatus", "end", "redirect", "[computed]"}
        try:
            if builder.ha.request_headers_changed(frame):
                changes.add(condition)
        except BudgetExceeded:
            changes.add(condition)
    return changes


def analyze(builder, handler, middleware, auth_errors=None, *, route=None, open_path=False):
    declarations, checks, conditions = [], [], set()
    modes = []
    protected = False
    previous_sources = []
    for descriptor in middleware:
        function = descriptor.get("func")
        policy = library_policy(builder, descriptor, route)
        if policy is None:
            policy = source_policy(builder, function, auth_errors, middleware=True, open_path=open_path)
        policy = framework_origin_policy(builder, policy, previous_sources)
        mode = policy["mode"]
        modes.append(mode)
        descriptor["authentication_policy"] = policy
        descriptor["authentication_mode"] = mode
        descriptor["optional"] = mode == "optional"
        if (scheme := policy.get("scheme", {})).get("in") == "cookie":
            descriptor["scheme"], descriptor["cookie_name"] = "cookieAuth", scheme["name"]
        if mode != "anonymous" and descriptor.get("evidence"):
            location = descriptor["evidence"]
            declarations.append({"name": descriptor["name"], "values": descriptor.get("values") or [],
                                 "source": {"file": location["file"], "line": location["line"]}})
        conditions.update(policy.get("conditions", []))
        checks.extend(policy.get("checks", []))
        if mode in {"required", "optional"} and "checks" not in policy:
            location = descriptor["evidence"]
            checks.append({"file": location["file"], "line": location["line"],
                           "kind": "401" if mode == "required" else "credential_read"})
        if mode == "required" and "unknown" not in modes:
            protected = True
        if isinstance(function, FuncV):
            previous_sources.append(function)
    if not protected:
        if isinstance(handler, FuncV):
            policy = source_policy(builder, handler, auth_errors, open_path=open_path)
            policy = framework_origin_policy(builder, policy, previous_sources)
            modes.append(policy["mode"])
            checks.extend(policy.get("checks", []))
            conditions.update(policy.get("conditions", []))
            if policy["mode"] != "anonymous":
                declarations.append({"name": handler.name or "handler", "values": [],
                                     "source": {"file": handler.file.rel, "line": handler.node.start_point.row + 1}})
        elif not any(d.get("value") is handler and d.get("authentication_mode") == "anonymous" for d in middleware):
            modes.append("unknown")
    mode = "required" if protected else "unknown" if "unknown" in modes else "required" if "required" in modes else (
        "optional" if "optional" in modes else "anonymous")
    if not open_path:
        conditions.add("express_registration_unresolved")
        if mode in {"anonymous", "optional"}:
            mode = "unknown"
    if mode == "unknown":
        conditions.add("express_access_unresolved")
    unique = {(c["file"], c["line"], c["kind"]): c for c in checks}
    return {"mode": mode, "conditions": sorted(conditions), "declarations": declarations,
            "checks": [unique[key] for key in sorted(unique)]}


def openapi_security(builder, handler, middleware, evidence, auth_errors=None, *, open_path=False):
    """Express's ordered policies as alternatives of simultaneously required schemes."""
    mode = evidence["mode"]
    if mode == "unknown":
        return None
    if mode == "anonymous":
        return {"mode": mode}
    unresolved = {"mode": mode}
    groups = [[]]
    for descriptor in middleware:
        policy = descriptor["authentication_policy"]
        if policy["mode"] == "anonymous":
            continue
        schemes = [policy["scheme"]] if "scheme" in policy else policy.get("schemes")
        if policy["mode"] == "unknown" or not schemes:
            return unresolved
        alternatives = groups.copy() if policy["mode"] == "optional" else []
        for group in groups:
            for scheme in schemes:
                combined = group if scheme in group else [*group, scheme]
                if combined not in alternatives:
                    alternatives.append(combined)
                    if len(alternatives) > 32:
                        return unresolved
        groups = alternatives
    # An extra source guard or unread handler can impose another, unmodelled requirement.
    if not isinstance(handler, FuncV):
        return unresolved
    policy = source_policy(builder, handler, auth_errors, open_path=open_path)
    policy = framework_origin_policy(builder, policy, [d["func"] for d in middleware if isinstance(d.get("func"), FuncV)])
    if policy["mode"] != "anonymous" or groups == [[]]:
        return unresolved
    return {"mode": mode, "requirements": groups}


def source_policy(builder, function, auth_errors=None, *, middleware=False, open_path=False):
    from .passport_callback import analyze as callback_policy
    policy = callback_policy(builder, function, auth_errors)
    if policy is not None:
        return policy
    from .express_helper_auth import analyze as helper_policy
    try:
        policy = helper_policy(builder, function, auth_errors)
    except BudgetExceeded:
        return {"mode": "unknown", "conditions": ["express_source_budget_exceeded"]}
    if policy is not None:
        if policy["mode"] == "unknown":
            # Preserve observed reads while keeping this stronger control-flow proof unresolved.
            try:
                observed, _ = source_evidence(builder.a, builder.ha, [(function, set())], open_path=open_path,
                                              express=True, express_middleware=middleware, express_errors=auth_errors)
            except BudgetExceeded:
                return {**policy, "conditions": ["express_source_budget_exceeded"]}
            policy = {**policy, "checks": observed.get("checks", []), "conditions": sorted(
                (set(observed.get("conditions", [])) - {"request_ends_without_credential"}) | set(policy.get("conditions", [])))}
        return policy
    policy, _ = source_evidence(builder.a, builder.ha, [(function, set())], open_path=open_path,
                                express=True, express_middleware=middleware, express_errors=auth_errors)
    if positive_session_guard(builder, function):
        return {**policy, "mode": "required", "requires_framework_objects": True,
                "protected_request_members": {"isAuthenticated", "user", "session", "auth", "[computed]"},
                "conditions": ["session_or_token", "request_ends_without_credential"],
                "checks": [*policy.get("checks", []), {"file": function.file.rel,
                           "line": function.node.start_point.row + 1, "kind": "credential_check"}]}
    if policy["mode"] == "optional":
        if credential_free_continuation(builder, function, middleware=middleware):
            policy["conditions"] = sorted(set(policy.get("conditions", [])) | {"credential_branch_skipped"})
        else:
            policy = {**policy, "mode": "unknown", "conditions": sorted(
                set(policy.get("conditions", [])) | {"express_credential_free_path_unresolved"})}
    return policy


def credential_free_continuation(builder, function, *, middleware):
    """Prove a simple source function reaches next()/a success response without a credential."""
    if not isinstance(function, FuncV) or function.is_bound:
        return False
    params = param_patterns(function.node)
    writes = builder.ha.validation_writes(function.file, members=False)
    if any(p is None or p.type != "identifier" or default is not None
           or any(key in writes for key in builder.ha.validation_bindings(p, function.file, follow_aliases=False)) for _, p, _, default, _ in params):
        return False
    frame = builder.ha.frame_for(function)
    src = function.file.src

    def passive(node):
        if node is None or node.type in FUNCTION_TYPES | {
                "throw_statement", "new_expression", "assignment_expression", "augmented_assignment_expression",
                "update_expression", "await_expression", "yield_expression", "spread_element"}:
            return False
        builder.ev.tick()
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            args = builder.ev.args_of(node)
            return (fn is not None and fn.type == "member_expression"
                    and text(fn.child_by_field_name("object"), src) in frame.req
                    and text(fn.child_by_field_name("property"), src) in {"get", "header"}
                    and len(args) == 1 and string_value(args[0], src) is not None)
        return all(passive(child) for child in node.named_children if child.type != "comment")

    def preparation(node):
        if node.type == "statement_block":
            return all(preparation(child) for child in node.named_children if child.type != "comment")
        if node.type == "if_statement":
            return (passive(node.child_by_field_name("condition"))
                    and preparation(node.child_by_field_name("consequence"))
                    and (node.child_by_field_name("alternative") is None
                         or preparation(node.child_by_field_name("alternative"))))
        if node.type == "expression_statement" and node.named_children:
            expr = node.named_children[0]
            if expr.type == "assignment_expression":
                target = expr.child_by_field_name("left")
                return (target is not None and target.type == "member_expression"
                        and text(target.child_by_field_name("object"), src) in frame.req
                        and text(target.child_by_field_name("property"), src) == "user"
                        and passive(expr.child_by_field_name("right")))
        return node.type in {"lexical_declaration", "variable_declaration", "expression_statement", "empty_statement"} and passive(node)

    body = function.node.child_by_field_name("body")
    statements = [c for c in body.named_children if c.type != "comment"] if body is not None and body.type == "statement_block" else [body]
    if not statements or statements[-1] is None or not all(preparation(n) for n in statements[:-1]):
        return False
    expr = statements[-1]
    if expr.type in {"return_statement", "expression_statement"}:
        expr = next((c for c in expr.named_children if c.type != "comment"), None)
    if expr is None or expr.type != "call_expression":
        return False
    fn = expr.child_by_field_name("function")
    if middleware:
        return fn is not None and fn.type == "identifier" and text(fn, src) in frame.nxt and not builder.ev.args_of(expr)
    from .passport_callback import response_kind
    return response_kind(builder, expr, src, frame.res, passive) == "response"


def positive_session_guard(builder, function):
    """`if (req.isAuthenticated()) return next(); res.redirect('/login')` ends the missing-session path."""
    from .express_helper_auth import statements, returned, unwrap
    from .passport_callback import response_kind
    if not isinstance(function, FuncV) or function.is_bound:
        return False
    frame = builder.ha.frame_for(function)
    nodes = statements(function.node.child_by_field_name("body"))
    if len(nodes) != 2 or nodes[0].type != "if_statement" or nodes[0].child_by_field_name("alternative") is not None:
        return False
    test = unwrap(nodes[0].child_by_field_name("condition"))
    call = returned(nodes[0].child_by_field_name("consequence"))
    if test is None or test.type != "call_expression" or call is None or call.type != "call_expression":
        return False
    fn = test.child_by_field_name("function")
    dispatch = call.child_by_field_name("function")
    src = function.file.src
    if (fn is None or fn.type != "member_expression" or text(fn.child_by_field_name("object"), src) not in frame.req
            or text(fn.child_by_field_name("property"), src) != "isAuthenticated" or builder.ev.args_of(test)
            or dispatch is None or dispatch.type != "identifier" or text(dispatch, src) not in frame.nxt
            or builder.ev.args_of(call)):
        return False
    if any(p is None or p.type != "identifier" or default is not None or builder.ha.validation_binding_written(p, function.file)
           for _, p, _, default, _ in param_patterns(function.node)):
        return False
    denial = nodes[1]
    if denial.type not in {"expression_statement", "return_statement"}:
        return False
    expression = next(iter(denial.named_children), None)
    return expression is not None and response_kind(builder, expression, src, frame.res,
            lambda n: n.type in {"string", "number"}) == "credential_check"
