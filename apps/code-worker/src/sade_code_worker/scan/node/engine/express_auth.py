"""Express authentication evidence from ordered middleware and source-backed guards."""

import re

from .next_auth import auth_evidence as source_evidence
from .node_eval import ArrV, BudgetExceeded, CallV, Const, ExtV, FuncV, ObjV
from .node_index import param_patterns, string_value, text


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


def library_policy(builder, descriptor):
    """Return a known policy, None for source functions, or unknown for opaque middleware."""
    value = descriptor.get("value")
    if isinstance(value, FuncV):
        return None
    result = {"mode": "unknown"}
    if not isinstance(value, CallV) or not isinstance(value.callee, ExtV):
        return result
    module, path = value.callee.module, value.callee.path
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
        if not isinstance(options, ObjV) or not options.complete or options.spreads:
            return None
        if key not in options.props and key not in options.cache:
            return default
        found = builder.ev.deref(builder.ev.obj_get(options, key))
        return found.value if isinstance(found, Const) and type(found.value) is bool else None

    if module in {"express-jwt", "express-oauth2-jwt-bearer"} and path in {
            (), ("default",), ("expressjwt",), ("auth",)}:
        key = "credentialsRequired" if module == "express-jwt" else "authRequired"
        required = option(0, key, True)
        options = builder.ev.deref(builder.ev.ev(args[0], value.ctx)) if args else None
        scheme = {"type": "http", "scheme": "bearer"}
        if isinstance(options, ObjV) and "getToken" in options.props:
            if module != "express-jwt":
                return result
            scheme = cookie_extractor(builder.ev.deref(builder.ev.obj_get(options, "getToken")))
            if scheme is None:
                return result
        if required is not None:
            result = {"mode": "required" if required else "optional", "scheme": scheme}
        return result
    if module == "passport" and path == ("authenticate",) and args:
        # A custom callback or a forwarded authentication error can transfer control.
        if len(args) > 2:
            return result
        if len(args) == 2:
            options = builder.ev.deref(builder.ev.ev(args[1], value.ctx))
            if not isinstance(options, ObjV) or not passive(options) or option(1, "failWithError", False) is not False:
                return result
        from .passport_strategies import strategy_policy
        return strategy_policy(builder.ev, value.node, value.ctx, value.callee, builder.ev.ev(args[0], value.ctx))
    return result


def framework_origin_policy(builder, policy, previous_sources):
    if policy.get("requires_framework_objects") or policy.get("requires_original_business_data"):
        members = {"body", "query", "params", "headers", "cookies", "signedCookies", "get", "header", "[computed]"} if policy.get("requires_original_business_data") else None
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


def analyze(builder, handler, middleware, auth_errors=None):
    declarations, checks, conditions = [], [], set()
    modes = []
    protected = False
    previous_sources = []
    for descriptor in middleware:
        function = descriptor.get("func")
        policy = library_policy(builder, descriptor)
        if policy is None:
            policy = source_policy(builder, function, auth_errors, middleware=True)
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
            policy = source_policy(builder, handler, auth_errors)
            policy = framework_origin_policy(builder, policy, previous_sources)
            modes.append(policy["mode"])
            checks.extend(policy.get("checks", []))
            conditions.update(policy.get("conditions", []))
            if policy["mode"] != "anonymous":
                declarations.append({"name": handler.name or "handler", "values": [],
                                     "source": {"file": handler.file.rel, "line": handler.node.start_point.row + 1}})
        else:
            modes.append("unknown")
    mode = "required" if protected else "unknown" if "unknown" in modes else "required" if "required" in modes else (
        "optional" if "optional" in modes else "anonymous")
    if mode == "optional":
        conditions.add("credential_branch_skipped")
    if mode == "unknown":
        conditions.add("express_access_unresolved")
    unique = {(c["file"], c["line"], c["kind"]): c for c in checks}
    return {"mode": mode, "conditions": sorted(conditions), "declarations": declarations,
            "checks": [unique[key] for key in sorted(unique)]}


def openapi_security(builder, handler, middleware, evidence, auth_errors=None):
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
    policy = source_policy(builder, handler, auth_errors)
    policy = framework_origin_policy(builder, policy, [d["func"] for d in middleware if isinstance(d.get("func"), FuncV)])
    if policy["mode"] != "anonymous" or groups == [[]]:
        return unresolved
    return {"mode": mode, "requirements": groups}


def source_policy(builder, function, auth_errors=None, *, middleware=False):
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
                observed, _ = source_evidence(builder.a, builder.ha, [(function, set())], open_path=True,
                                              express=True, express_middleware=middleware)
            except BudgetExceeded:
                return {**policy, "conditions": ["express_source_budget_exceeded"]}
            policy = {**policy, "checks": observed.get("checks", []), "conditions": sorted(
                (set(observed.get("conditions", [])) - {"request_ends_without_credential"}) | set(policy.get("conditions", [])))}
        return policy
    policy, _ = source_evidence(builder.a, builder.ha, [(function, set())], open_path=True,
                                express=True, express_middleware=middleware)
    return policy
