"""Express authentication evidence from ordered middleware and source-backed guards."""

import re

from .next_auth import auth_evidence as source_evidence
from .node_eval import ArrV, CallV, Const, ExtV, FuncV, ObjV
from .node_index import param_patterns, string_value, text


# These packages parse, validate or decorate a request without requiring a login.
NEUTRAL = {"express", "body-parser", "cookie-parser", "express-session", "cors", "helmet", "compression",
           "express-validator", "express-validator/check", "celebrate", "multer", "morgan", "pino-http",
           "express-rate-limit", "express-slow-down"}


def cookie_extractor(value):
    """A pure extractor returning one literal cookie of its request argument."""
    if not isinstance(value, FuncV):
        return None
    if value.node.type.startswith("generator_") or any(child.type == "*" for child in value.node.children):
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
        if isinstance(value, ArrV) and value.complete:
            return all(passive(item, depth + 1) for item in value.items)
        if isinstance(value, ObjV) and value.complete and not value.spreads:
            return all(passive(builder.ev.obj_get(value, key), depth + 1) for key in value.props)
        return False

    if module in NEUTRAL or module == "passport" and path == ("initialize",):
        return {"mode": "anonymous"} if all(passive(builder.ev.ev(arg, value.ctx)) for arg in args) else result

    def option(index, key, default):
        if len(args) <= index:
            return default
        options = builder.ev.deref(builder.ev.ev(args[index], value.ctx))
        if not isinstance(options, ObjV) or not options.complete or options.spreads:
            return None
        if key not in options.props:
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
        strategy = builder.ev.deref(builder.ev.ev(args[0], value.ctx))
        strategies = strategy.items if isinstance(strategy, ArrV) and strategy.complete else [strategy]
        if not all(isinstance(item, Const) and isinstance(item.value, str) for item in strategies):
            return result
        names = {item.value for item in strategies}
        # A custom callback owns the response and may accept a missing user.
        if len(args) > 2 or len(args) == 2 and not isinstance(builder.ev.deref(builder.ev.ev(args[1], value.ctx)), ObjV):
            return result
        if not names or names - {"jwt", "bearer", "basic", "local", "anonymous"}:
            return result
        if names == {"anonymous"}:
            return {"mode": "anonymous"}
        result = {"mode": "optional" if "anonymous" in names else "required"}
        # passport-jwt permits custom/cookie extractors; its strategy name proves no transport.
        if names - {"anonymous"} == {"bearer"}:
            result["scheme"] = {"type": "http", "scheme": "bearer"}
        elif names - {"anonymous"} == {"basic"}:
            result["scheme"] = {"type": "http", "scheme": "basic"}
    return result


def analyze(builder, handler, middleware):
    declarations, checks, conditions = [], [], set()
    modes = []
    protected = False
    for descriptor in middleware:
        function = descriptor.get("func")
        policy = library_policy(builder, descriptor)
        if policy is None:
            policy = source_policy(builder, function, middleware=True)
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
    if not protected:
        if isinstance(handler, FuncV):
            policy = source_policy(builder, handler)
            modes.append(policy["mode"])
            checks.extend(policy["checks"])
            conditions.update(policy["conditions"])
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


def openapi_security(builder, handler, middleware, evidence):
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
        if policy["mode"] == "unknown" or not (scheme := policy.get("scheme")):
            return unresolved
        augmented = [group if scheme in group else [*group, scheme] for group in groups]
        alternatives = [*groups, *augmented] if policy["mode"] == "optional" else augmented
        groups = []
        for group in alternatives:
            if group not in groups:
                groups.append(group)
        if len(groups) > 32:
            return unresolved
    # An extra source guard or unread handler can impose another, unmodelled requirement.
    if not isinstance(handler, FuncV):
        return unresolved
    policy = source_policy(builder, handler)
    if policy["mode"] != "anonymous" or groups == [[]]:
        return unresolved
    return {"mode": mode, "requirements": groups}


def source_policy(builder, function, *, middleware=False):
    from .passport_callback import analyze as callback_policy
    policy = callback_policy(builder, function)
    if policy is not None:
        return policy
    policy, _ = source_evidence(builder.a, builder.ha, [(function, set())], open_path=True,
                                express=True, express_middleware=middleware)
    return policy
