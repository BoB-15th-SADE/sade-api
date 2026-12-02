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


def auth_evidence(adapter, ha, functions):
    checks, sources = set(), set()
    authorization = {}
    required = uncertain_use = False
    seen = set()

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

    def inspect(fv, frame, skip, depth, mandatory):
        nonlocal required
        key = (fv.file.rel, fv.node.id, mandatory, tuple(sorted(frame.req)))
        if depth > 3 or key in seen or len(seen) >= 32:
            return
        seen.add(key)
        src = fv.file.src
        body = fv.node.child_by_field_name("body")
        aliases = {}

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
                return credential(obj) if prop in {"user", "userId", "session", "id", "value"} else None
            if node.type != "call_expression":
                return None
            fn = node.child_by_field_name("function")
            callee = adapter.ev.ev(fn, frame.ctx)
            if origin := library_read(callee):
                return origin
            if isinstance(callee, FuncV):
                resolved = adapter.ev.ev(node, frame.ctx)
                if isinstance(resolved, CallV):
                    return library_read(resolved.callee)
            args = adapter.ev.args_of(node)
            if args and fn.type == "member_expression":
                receiver = text(fn.child_by_field_name("object"), src)
                prop = text(fn.child_by_field_name("property"), src)
                name = string_value(args[0], src)
                if prop == "get" and isinstance(name, str):
                    if name.lower() == "authorization" and any(receiver == r + ".headers" for r in frame.req):
                        return "authorization_header"
                    if any(receiver == r + ".cookies" for r in frame.req) and re.search(
                            r"(?:^|[._-])(?:session|token)(?:$|[._-])", name, re.I):
                        return "request_cookie"
            return None

        def walk(n, linear):
            nonlocal required, uncertain_use
            if n is None or n.id in skip or n.type in (
                    "arrow_function", "function_declaration", "function_expression", "class_declaration"):
                return
            if n.type == "statement_block":
                for child in n.named_children:
                    walk(child, linear)
                    # A prior success return on any branch can bypass a later guard.
                    if child.type in ("return_statement", "throw_statement"):
                        break
                    if child.type == "if_statement" and (
                            child.child_by_field_name("alternative") is not None or
                            not rejection(child.child_by_field_name("consequence"), frame)):
                        linear = False
                    if child.type in ("try_statement", "switch_statement", "for_statement", "while_statement"):
                        linear = False
                return
            if n.type == "variable_declarator":
                origin = credential(n.child_by_field_name("value"))
                if origin and n.parent.type == "lexical_declaration" and n.parent.children[0].type == "const":
                    aliases[n.id] = origin
            if n.type == "if_statement":
                test = n.child_by_field_name("condition")
                origin = missing_credential(test)
                denied = rejection(n.child_by_field_name("consequence"), frame)
                if origin and denied in {"401", "403", "credential_check"}:
                    checks.add((fv.file.rel, line_of(n), denied))
                    required |= linear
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
                    required |= linear and ancestor == body and n.parent.type in ("await_expression", "return_statement")
                if origin:
                    sources.add(origin)
                    checks.add((fv.file.rel, line_of(n), "credential_read"))
                elif n.type == "call_expression":
                    target = adapter.ev.deref(callee)
                    if isinstance(target, FuncV):
                        sub = ha.frame_for(target)
                        args = adapter.ev.args_of(n)
                        sub.req = {text(p, target.file.src) for i, p, *_ in param_patterns(target.node)
                                   if p is not None and p.type == "identifier" and i < len(args)
                                   and text(args[i], src) in frame.req}
                        # A helper's returned denial is effective only when the caller returns it.
                        inspect(target, sub, set(), depth + 1, linear and n.parent.type == "return_statement")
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
            walk(body, mandatory)

    for fv, skip in functions:
        if isinstance(fv, FuncV):
            inspect(fv, ha.frame_for(fv), skip, 0, True)
    ambiguous = uncertain_use or authorization or "token_verification" in sources or any(
        kind != "credential_read" for _, _, kind in checks)
    return {"mode": "required" if required else "optional" if sources and not ambiguous else "unknown",
            "conditions": sorted(sources), "declarations": [],
            "checks": [{"file": f, "line": line, "kind": kind} for f, line, kind in sorted(checks)]}, list(authorization.values())
