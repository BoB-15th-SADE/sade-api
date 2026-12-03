"""Source-backed credential reads and rejecting guards in Next.js request handlers."""
import re

from .node_eval import CallV, ExtV, FuncV, MemberV
from .node_index import line_of, string_value, text, param_patterns

# Match resolved package exports, including local import aliases.
SESSION = {
    "next-auth": {"getServerSession"}, "next-auth/next": {"getServerSession"},
    "next-auth/jwt": {"getToken"}, "@clerk/nextjs/server": {"auth", "currentUser"},
    "@clerk/nextjs": {"auth", "currentUser"}, "iron-session": {"getIronSession"},
    "jose": {"jwtVerify"}, "jsonwebtoken": {"verify"},
}
# next/navigation helpers that end the request by throwing.
THROWN = {"redirect": "credential_check", "permanentRedirect": "credential_check", "notFound": "credential_check",
          "unauthorized": "401", "forbidden": "403"}
FALSY = {"false", "null", "undefined"}
CREDENTIAL_COOKIE = re.compile(r"(?:^|[._-])(?:session|token)(?:$|[._-])", re.I)
NESTED = ("arrow_function", "function_declaration", "function_expression", "class_declaration")


def rejection(node, frame):
    src = frame.file.src
    if node is None:
        return None
    if node.type == "statement_block":
        statements = [x for x in node.named_children if x.type != "comment"]
        if not statements or any(s.type != "expression_statement" for s in statements[:-1]):
            return None
        node = statements[-1]
    if node.type != "return_statement":
        return None
    expr = node.named_children[0] if node.named_children else None
    if expr is None or expr.type not in ("call_expression", "new_expression"):
        return None
    fn = expr.child_by_field_name("function") or expr.child_by_field_name("constructor")
    name = text(fn, src)
    args = expr.child_by_field_name("arguments")
    args = args.named_children if args else []
    if name in {"Response", "NextResponse", "NextResponse.json", "Response.json"} and len(args) > 1:
        for pair in args[1].named_children:
            if text(pair.child_by_field_name("key"), src).strip("'\"") == "status":
                status = text(pair.child_by_field_name("value"), src)
                if re.fullmatch(r"[45]\d\d", status):
                    return status
    if any(name.startswith(r + ".") for r in frame.res):
        if status := re.search(r"\.status\s*\(\s*([45]\d\d)\s*\)", name):
            return status[1]
    if name in {"NextResponse.redirect", "Response.redirect"} and args:
        destination = string_value(args[0], src)
        if destination and re.match(r"^/(?:login|sign-in|signin)(?:[/?]|$)", destination):
            return "credential_check"
    return None


def auth_evidence(adapter, ha, functions, wrapped_by=None):
    """`wrapped_by`: callee of the exported call whose function argument is the handler (`export const GET = auth(...)`)."""
    checks, sources = set(), set()
    authorization = {}
    ends = {}  # (file, line) -> guard that ends the request without a credential (redirect, notFound, auth.protect)
    required = uncertain_use = False
    seen = {}

    def export_path(value, depth=0):
        if depth > 8:
            return "", ()
        if isinstance(value, ExtV):
            return value.module, value.path
        if isinstance(value, (CallV, MemberV)):
            module, path = export_path(value.callee if isinstance(value, CallV) else value.base, depth + 1)
            return module, (*path, "()" if isinstance(value, CallV) else value.prop)
        return "", ()

    def library_read(callee):
        module, path = export_path(callee)
        if path and path[-1] in SESSION.get(module, ()):
            return "token_verification" if module in {"jose", "jsonwebtoken"} else "session_or_token"
        if module == "next-auth" and path[-2:] == ("()", "auth"):
            return "session_or_token"
        if module in {"@supabase/supabase-js", "@supabase/ssr"} and path[-2:] in {
                ("auth", "getUser"), ("auth", "getSession")}:
            return "session_or_token"
        if module in {"firebase-admin", "firebase-admin/auth"} and path[-1:] == ("verifyIdToken",):
            return "token_verification"
        return None

    # next-auth v5 `auth(handler)` puts the session on the handler's request as `req.auth`.
    module, path = export_path(wrapped_by)
    session_handler = functions[0][0] if module == "next-auth" and path[-2:] == ("()", "auth") else None

    def inspect(fv, frame, skip, depth, mandatory):
        """Walk one function. `mandatory` is True when a returned denial ends the request and "throw" when only
        a thrown one does. Returns {"origin", "roles"} when the function returns a falsy value whenever the
        credential is missing, so a truthy result implies the credential."""
        nonlocal required
        key = (fv.file.rel, fv.node.id, mandatory, tuple(sorted(frame.req)))
        if key in seen:
            return seen[key]
        if depth > 3 or len(seen) >= 32:
            return None
        seen[key] = None
        src = fv.file.src
        body = fv.node.child_by_field_name("body")
        aliases, alias_roles, call_roles = {}, {}, {}
        throw_only = mandatory == "throw"
        guard = {}

        def thrown(node):
            if node is not None and node.type == "statement_block":
                statements = [x for x in node.named_children if x.type != "comment"]
                node = statements[-1] if statements else None
            if node is None or node.type != "expression_statement" or not node.named_children:
                return None
            call = node.named_children[0]
            if call.type == "await_expression" and call.named_children:
                call = call.named_children[0]
            if call.type != "call_expression":
                return None
            module, path = export_path(adapter.ev.ev(call.child_by_field_name("function"), frame.ctx))
            return THROWN.get(path[-1]) if module == "next/navigation" and len(path) == 1 else None

        def denial(node):
            return thrown(node) if throw_only else rejection(node, frame) or thrown(node)

        def falsy_return(node):
            if node is not None and node.type == "statement_block":
                statements = [x for x in node.named_children if x.type != "comment"]
                node = statements[0] if len(statements) == 1 else None
            if node is None or node.type != "return_statement":
                return False
            return not node.named_children or text(node.named_children[0], src) in FALSY

        def returned_roles(node, found):
            if node is None or node.type in NESTED:
                return found
            if node.type == "binary_expression" and text(node.child_by_field_name("operator"), src) in {"===", "=="}:
                left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
                for member, other in ((left, right), (right, left)):
                    if member is None or member.type != "member_expression" or other is None:
                        continue
                    prop = text(member.child_by_field_name("property"), src)
                    value = string_value(other, src)
                    if prop == "role" and isinstance(value, str):
                        found.add(value)
                    elif prop in {"isAdmin", "is_admin"} and text(other, src) == "true":
                        found.add("admin")
            for child in node.named_children:
                returned_roles(child, found)
            return found

        def own_nodes(node, kind):
            stack = [node]
            while stack:
                cur = stack.pop()
                if cur.type in NESTED:
                    continue
                if cur.type == kind:
                    yield cur
                stack.extend(cur.named_children)

        def catch_allows(node):
            """A catch clause that can return a truthy value would let a failed credential read through."""
            return any(not falsy_return(ret) for clause in own_nodes(node, "catch_clause")
                       for ret in own_nodes(clause, "return_statement"))

        def unwrap(node):
            while node is not None and node.type in (
                    "parenthesized_expression", "await_expression", "as_expression",
                    "non_null_expression") and node.named_children:
                node = node.named_children[0]
            return node

        def roles_of(test):
            test = unwrap(test)
            if test is not None and test.type == "unary_expression" and test.children[0].type == "!":
                test = unwrap(test.named_children[-1])
            if test is None:
                return set()
            if test.type == "identifier":
                binding = adapter.ix.lookup(fv.file, test, text(test, src))
                return alias_roles.get(binding.node.id, set()) if binding else set()
            return call_roles.get(test.id, set())

        def helper_frame(target, call):
            sub = ha.frame_for(target)
            args = adapter.ev.args_of(call)
            sub.req = {text(p, target.file.src) for i, p, *_ in param_patterns(target.node)
                       if p is not None and p.type == "identifier" and i < len(args)
                       and text(args[i], src) in frame.req}
            return sub

        def credential(node):
            if node is None:
                return None
            if node.type in ("parenthesized_expression", "await_expression", "as_expression", "non_null_expression"):
                return credential(node.named_children[0])
            if node.type == "identifier":
                binding = adapter.ix.lookup(fv.file, node, text(node, src))
                return aliases.get(binding.node.id) if binding else None
            if node.type == "member_expression":
                obj = node.child_by_field_name("object")
                prop = text(node.child_by_field_name("property"), src)
                if prop == "authorization" and any(text(obj, src) == r + ".headers" for r in frame.req):
                    return "authorization_header"
                if any(text(obj, src) == r + ".cookies" for r in frame.req) and CREDENTIAL_COOKIE.search(prop):
                    return "request_cookie"
                if prop == "auth" and session_handler is not None and fv.node == session_handler.node and text(obj, src) in frame.req:
                    return "session_or_token"
                return credential(obj) if prop in {"user", "userId", "session", "id", "value"} else None
            if node.type != "call_expression":
                return None
            fn = node.child_by_field_name("function")
            callee = adapter.ev.ev(fn, frame.ctx)
            if origin := library_read(callee):
                return origin
            if isinstance(callee, FuncV):
                resolved = adapter.ev.ev(node, frame.ctx)
                if isinstance(resolved, CallV) and (origin := library_read(resolved.callee)):
                    return origin
            target = adapter.ev.deref(callee)
            if isinstance(target, FuncV):
                summary = inspect(target, helper_frame(target, node), set(), depth + 1, False)
                if summary:
                    call_roles[node.id] = summary["roles"]
                    return summary["origin"]
            args = adapter.ev.args_of(node)
            if args and fn.type == "member_expression":
                receiver = text(fn.child_by_field_name("object"), src)
                prop = text(fn.child_by_field_name("property"), src)
                name = string_value(args[0], src)
                if prop == "get" and isinstance(name, str):
                    if name.lower() == "authorization" and any(receiver == r + ".headers" for r in frame.req):
                        return "authorization_header"
                    if any(receiver == r + ".cookies" for r in frame.req) and CREDENTIAL_COOKIE.search(name):
                        return "request_cookie"
            return None

        def walk(n, linear):
            nonlocal required, uncertain_use
            if n is None or n.id in skip or n.type in NESTED:
                return
            if n.type == "statement_block":
                for child in n.named_children:
                    walk(child, linear)
                    # A prior success return on any branch can bypass a later guard.
                    if child.type in ("return_statement", "throw_statement"):
                        break
                    if child.type == "if_statement" and (
                            child.child_by_field_name("alternative") is not None or
                            not denial(child.child_by_field_name("consequence"))):
                        linear = False
                    if child.type in ("try_statement", "switch_statement", "for_statement", "while_statement"):
                        linear = False
                return
            if n.type == "variable_declarator":
                value = n.child_by_field_name("value")
                origin = credential(value)
                if origin and n.parent.type == "lexical_declaration" and n.parent.children[0].type == "const":
                    aliases[n.id] = origin
                    call = unwrap(value)
                    if call is not None and call.id in call_roles:
                        alias_roles[n.id] = call_roles[call.id]
            if n.type == "if_statement":
                test = n.child_by_field_name("condition")
                origin = missing_credential(test)
                consequence = n.child_by_field_name("consequence")
                denied = denial(consequence)
                if origin and denied in {"401", "403", "credential_check"}:
                    checks.add((fv.file.rel, line_of(n), denied))
                    required |= linear and bool(mandatory)
                    if denied == "credential_check" and linear and mandatory:
                        ends[(fv.file.rel, line_of(n))] = fv.name or "handler"
                    roles = roles_of(test) if linear and mandatory else set()
                    if roles:
                        authorization[(fv.file.rel, line_of(n), "role_check")] = {
                            "name": "role_check", "kind": "authorization", "scope": "route", "basis": "source",
                            "evidence": fv.file.evidence(n, "next-authorization"), "values": sorted(roles)}
                if origin and linear and "origin" not in guard and falsy_return(consequence):
                    guard["origin"] = origin
                if denied == "403" and test is not None:
                    condition = test.named_children[0] if test.type == "parenthesized_expression" and test.named_children else test
                    if condition.type == "binary_expression" and text(condition.child_by_field_name("operator"), src) in {"!=", "!=="}:
                        left, right = condition.child_by_field_name("left"), condition.child_by_field_name("right")
                        for member, other in ((left, right), (right, left)):
                            if member is None or member.type != "member_expression" or other is None:
                                continue
                            if not credential(member.child_by_field_name("object")):
                                continue
                            prop = text(member.child_by_field_name("property"), src)
                            if prop == "role" and string_value(other, src):
                                label = "role_check"
                            elif prop in {"id", "userId"} and other.type == "member_expression" and text(
                                    other.child_by_field_name("property"), src) in {"ownerId", "userId"}:
                                label = "ownership_check"
                            else:
                                continue
                            authorization[(fv.file.rel, line_of(n), label)] = {
                                "name": label, "kind": "authorization", "scope": "route", "basis": "source",
                                "evidence": fv.file.evidence(n, "next-authorization"), "values": []}
                linear = False
            if n.type in ("call_expression", "member_expression"):
                # Direct dereference can fail when the provider returns no session. It
                # does not demonstrate that the handler accepts a missing credential.
                if n.type == "member_expression" and not n.child_by_field_name("optional_chain") and credential(
                        n.child_by_field_name("object")):
                    uncertain_use = True
                origin = credential(n)
                callee = adapter.ev.ev(n.child_by_field_name("function"), frame.ctx) if n.type == "call_expression" else None
                module, path = export_path(callee)
                if module == "@clerk/nextjs/server" and path[-2:] == ("auth", "protect"):
                    checks.add((fv.file.rel, line_of(n), "credential_check"))
                    sources.add("session_or_token")
                    ancestor = n.parent
                    while ancestor is not None and ancestor != body and ancestor.type != "try_statement":
                        ancestor = ancestor.parent
                    if linear and mandatory and ancestor == body and n.parent.type in ("await_expression", "return_statement"):
                        required = True
                        ends[(fv.file.rel, line_of(n))] = "auth.protect"
                if origin:
                    sources.add(origin)
                    checks.add((fv.file.rel, line_of(n), "credential_read"))
                elif n.type == "call_expression":
                    target = adapter.ev.deref(callee)
                    if isinstance(target, FuncV):
                        # A helper's returned denial is effective only when the caller returns it. A thrown one
                        # (redirect(), notFound()) is also effective when the caller awaits it as a statement.
                        statement = n.parent.type == "expression_statement" or (
                            n.parent.type == "await_expression" and n.parent.parent is not None
                            and n.parent.parent.type == "expression_statement")
                        effective = True if n.parent.type == "return_statement" else "throw" if statement else False
                        inspect(target, helper_frame(target, n), set(), depth + 1, (effective if mandatory is True else "throw" if effective and mandatory else False) if linear else False)
            for child in n.named_children:
                walk(child, linear and n.type not in ("catch_clause", "ternary_expression", "switch_statement",
                                                       "for_statement", "while_statement", "binary_expression"))

        def missing_credential(test):
            if test is None or not test.named_children:
                return None
            if test.type == "parenthesized_expression":
                return missing_credential(test.named_children[0])
            if test.type == "unary_expression" and test.children[0].type == "!":
                return credential(test.named_children[-1])
            if test.type == "binary_expression":
                left, right = test.child_by_field_name("left"), test.child_by_field_name("right")
                operator = text(test.child_by_field_name("operator"), src)
                if operator == "||":
                    return missing_credential(left) or missing_credential(right)
                if operator == "==" and text(right, src) in {"null", "undefined"}:
                    return credential(left)
            return None

        if body is not None:
            walk(body, True)
        result = None
        if "origin" in guard and not catch_allows(body):
            roles = set()
            for ret in own_nodes(body, "return_statement"):
                if ret.named_children:
                    returned_roles(ret.named_children[0], roles)
            result = {"origin": guard["origin"], "roles": roles}
        seen[key] = result
        return result

    for fv, skip in functions:
        if isinstance(fv, FuncV):
            inspect(fv, ha.frame_for(fv), skip, 0, True)
    ambiguous = uncertain_use or authorization or "token_verification" in sources or any(
        kind != "credential_read" for _, _, kind in checks)
    return {"mode": "required" if required else "optional" if sources and not ambiguous else "unknown",
            "conditions": sorted(sources | ({"request_ends_without_credential"} if ends else set())),
            "declarations": [{"name": name, "values": [], "source": {"file": f, "line": line}}
                             for (f, line), name in sorted(ends.items())],
            "checks": [{"file": f, "line": line, "kind": kind} for f, line, kind in sorted(checks)]}, list(authorization.values())
