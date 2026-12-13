"""Source-backed credential reads and rejecting guards in Next.js request handlers."""
import re
from copy import copy
from types import SimpleNamespace

from .node_eval import ArrV, CallV, Const, ExtV, FuncV, MemberV, ObjV, package_name, this_key
from .node_index import line_of, string_value, text, param_patterns, pattern_names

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
CREDENTIAL_API = re.compile(rb"next/headers|next-auth|@auth/|cookie|header|session|token|authoriz|jwt|clerk|supabase|firebase",
                            re.I)
# Standard headers that do not carry a credential: reading them does not block "anonymous".
PLAIN_HEADERS = {"accept", "accept-language", "content-length", "content-type", "host", "origin", "referer", "user-agent",
                 "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip"}
BUILTIN_MODULES = {"buffer", "child_process", "crypto", "dns", "events", "fs", "http", "https", "net", "os", "path",
                   "querystring", "stream", "timers", "url", "util", "zlib"}
# Error classes jsonwebtoken's verify() throws for a missing, malformed, expired or not-yet-valid token.
VERIFIER_ERRORS = {"JsonWebTokenError", "TokenExpiredError", "NotBeforeError"}
NESTED = ("arrow_function", "function_declaration", "function_expression", "class_declaration")
# Fixed native operations may accompany business error forwarding; arbitrary globals are unread code.
BUSINESS_GLOBALS = {(name,) for name in (
    "Error", "TypeError", "RangeError", "ReferenceError", "SyntaxError", "URIError", "EvalError",
    "String", "Number", "Boolean", "Date", "parseInt", "parseFloat", "isNaN", "isFinite",
)} | {("JSON", name) for name in ("parse", "stringify")} | {
    ("Object", name) for name in ("keys", "values", "entries", "assign", "fromEntries")
} | {("console", name) for name in ("log", "info", "warn", "error", "debug")} | {
    ("Error", "captureStackTrace"), ("Date", "now"), ("Array", "isArray"),
}
BUSINESS_RESPONSE_METHODS = {"status", "json", "jsonp", "send", "sendStatus", "end", "redirect"}


def nextauth_v4_version(value):
    """Recognize a v4 pin or a simple v4 range, including pnpm's peer suffix on resolved versions."""
    if isinstance(value, str) and re.fullmatch(r"[~^]?4(?:\.\d+){0,2}(?:\([^)]*\))*", value):
        return 4
    return None


def pages_nextauth_methods(value, index, versions):
    """Methods of the default NextAuth v4 factory when its project handler body is opaque."""
    if not isinstance(value, CallV) or value.new or len(value.args) != 1:
        return ()
    if not isinstance(value.callee, ExtV) or value.callee.module not in {"next-auth", "next-auth/next"}:
        return ()
    identifier = value.node.child_by_field_name("function")
    if identifier is None or identifier.type != "identifier":
        return ()
    binding = index.lookup(value.file, identifier, text(identifier, value.file.src))
    if binding is None or binding.kind != "import" or binding.imported != "default":
        return ()
    return ("GET", "POST") if versions.get(value.file.package) == 4 else ()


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


def auth_evidence(adapter, ha, functions, wrapped_by=None, open_path=False, route=None, *, express=False,
                  express_middleware=False, express_errors=None):
    """`wrapped_by`: callee of the exported call whose function argument is the handler (`export const GET = auth(...)`).
    `open_path`: no wrapper or middleware on the route's path is left unread, so "anonymous" may be concluded.
    `route`: (method, path) of the operation, for conditions that compare the request's method and path to a static list."""
    checks, sources = set(), set()
    authorization = {}
    ends = {}  # (file, line) -> guard that ends the request without a credential (redirect, notFound, auth.protect)
    required = uncertain_use = False
    # `opaque`: something reached may decide access but is not read (an unresolved helper, a header or cookie read, a cut
    # budget, a 401/403). It only blocks "anonymous". `deep` also walks nested functions for that conclusion.
    opaque = deep = False
    express_opaque = False
    express_reasons = set()
    business_error_forwarded = business_call_opaque = False
    native_stability = {}
    seen = {}
    throwing = {}  # inspect key -> the function throws when the credential is missing or invalid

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

    def native_stable(namespace):
        if namespace in native_stability:
            return native_stability[namespace]
        native_stability[namespace] = False

        def owner(node, file, depth=0):
            if node is None or depth >= 8:
                return False
            if node.type == "identifier":
                name = text(node, file.src)
                binding = adapter.ix.lookup(file, node, name)
                if binding is None:
                    return name == namespace
                if binding.kind == "var" and not binding.path:
                    return owner(binding.node.child_by_field_name("value"), file, depth + 1)
            if node.type == "member_expression":
                root = node.child_by_field_name("object")
                return (root is not None and root.type == "identifier" and text(root, file.src) in {"global", "globalThis"}
                        and adapter.ix.lookup(file, root, text(root, file.src)) is None
                        and text(node.child_by_field_name("property"), file.src) == namespace)
            return False

        remaining = 10000
        for file in adapter.ix.files.values():
            if namespace.encode() not in file.src and b"global" not in file.src:
                continue
            stack = [file.root]
            while stack:
                node = stack.pop()
                adapter.ev.tick()
                remaining -= 1
                if remaining < 0:
                    return False
                target = None
                if node.type in {"assignment_expression", "augmented_assignment_expression"}:
                    target = node.child_by_field_name("left")
                elif node.type == "update_expression" or node.type == "unary_expression" and text(node.child_by_field_name("operator"), file.src) == "delete":
                    target = node.child_by_field_name("argument")
                if target is not None:
                    for leaf in ha.request_header_targets(target):
                        base = leaf.child_by_field_name("object") if leaf.type in {"member_expression", "subscript_expression"} else leaf
                        if owner(base, file) or owner(leaf, file):
                            return False
                if node.type in {"call_expression", "new_expression"} and any(owner(arg, file) for arg in adapter.ev.args_of(node)):
                    return False
                if owner(node, file):
                    parent = node.parent
                    member = parent is not None and parent.type in {"member_expression", "subscript_expression"} and parent.child_by_field_name("object") == node
                    callee = parent is not None and parent.type in {"call_expression", "new_expression"} and (
                        parent.child_by_field_name("function") == node or parent.child_by_field_name("constructor") == node)
                    local_alias = parent is not None and parent.type == "variable_declarator" and (
                        parent.child_by_field_name("name").type == "identifier" and parent.parent.parent.type != "export_statement")
                    if not (member or callee or local_alias):
                        return False
                stack.extend(node.named_children)
        native_stability[namespace] = True
        return True

    # next-auth v5 `auth(handler)` puts the session on the handler's request as `req.auth`.
    module, path = export_path(wrapped_by)
    session_handler = functions[0][0] if module == "next-auth" and path[-2:] == ("()", "auth") else None

    def inspect(fv, frame, skip, depth, mandatory):
        """Walk one function. `mandatory` is True when a returned denial ends the request and "throw" when only
        a thrown one does. Returns {"origin", "roles"} when the function returns a falsy value whenever the
        credential is missing, so a truthy result implies the credential."""
        nonlocal required, opaque
        key = (fv.file.rel, fv.node.id, mandatory, tuple(sorted(frame.req)), signature(frame))
        if key in seen:
            return seen[key]
        if depth > (6 if deep else 3) or len(seen) >= (128 if deep else 32):
            opaque = True
            return None
        seen[key] = None
        src = fv.file.src
        body = fv.node.child_by_field_name("body")
        aliases, alias_roles, call_roles = {}, {}, {}
        throws = False
        throw_only = mandatory == "throw"
        guard = {}
        error_rebindings = None
        response_stability = None

        def non_callable_data(node, depth=0):
            if node is None or depth >= 8:
                return False
            adapter.ev.tick()
            root = node
            while root.type in {"member_expression", "subscript_expression"}:
                root = root.child_by_field_name("object")
            if root.type in {"identifier", "shorthand_property_identifier"} and ha.validation_binding_written(root, fv.file):
                return False
            if (root.type == "identifier" and ha.own_param(root, frame)
                    and text(root, fv.file.src) in getattr(frame, "business_data", set())):
                return True
            if root.type in {"identifier", "shorthand_property_identifier"}:
                binding = adapter.ix.lookup(fv.file, root, text(root, fv.file.src))
                if (binding is not None and binding.kind == "var" and binding.node.end_byte < node.start_byte
                        and all(isinstance(part, (str, int)) and part != "..." for part in binding.path)):
                    declarations = pattern_names(binding.node.child_by_field_name("name"), fv.file.src)
                    if all(default is None for _, _, default, *_ in declarations):
                        return non_callable_data(binding.node.child_by_field_name("value"), depth + 1)
            origin = ha.req_root(node, frame)
            if origin and origin[0] in {"body", "query", "params", "headers", "cookies", "signedCookies"}:
                return True
            if node.type in {"string", "number", "true", "false", "null", "undefined"}:
                return True
            if node.type in {"parenthesized_expression", "as_expression", "non_null_expression"} and node.named_children:
                return non_callable_data(node.named_children[0], depth + 1)
            if node.type == "array":
                return all(non_callable_data(child, depth + 1) for child in node.named_children if child.type != "comment")
            if node.type == "object":
                return all((child.type == "pair" and child.child_by_field_name("key").type in {"property_identifier", "string", "number"}
                            and non_callable_data(child.child_by_field_name("value"), depth + 1))
                           or child.type == "shorthand_property_identifier" and non_callable_data(child, depth + 1)
                           for child in node.named_children if child.type != "comment")
            return isinstance(adapter.ev.deref(adapter.ev.ev(node, frame.ctx)), Const)

        def caught_error_forward(fn, args):
            nonlocal error_rebindings
            if (len(args) != 1 or args[0].type != "identifier" or not ha.own_param(fn, frame)
                    or ha.validation_binding_written(fn, fv.file)):
                return False
            name = text(args[0], src)
            binding = adapter.ix.lookup(fv.file, args[0], name)
            if (binding is None or binding.kind != "catch" or binding.node.type != "catch_clause"
                    or text(binding.node.child_by_field_name("parameter"), src) != name):
                return False
            if error_rebindings is None:
                error_rebindings = ha.validation_writes(fv.file, members=False)
            return (binding.node.id, name) not in error_rebindings

        def closed_serialization(value, depth=0):
            adapter.ev.tick()
            if depth >= 8:
                return False
            if isinstance(value, ObjV):
                if not value.complete or value.spreads:
                    return False
                for name in value.props.keys() | value.cache.keys():
                    declaration = value.props.get(name)
                    if (hasattr(declaration, "type") and declaration.type == "method_definition"
                            and any(child.type == "get" for child in declaration.children)):
                        return False
                    member = adapter.ev.obj_get(value, name)
                    if name == "toJSON" and not isinstance(member, Const):
                        return False
                    if not closed_serialization(member, depth + 1):
                        return False
                return True
            if isinstance(value, ArrV):
                return value.complete and all(closed_serialization(item, depth + 1) for item in value.items)
            return not isinstance(value, ExtV)

        def modeled_business_call(node, fn, value):
            nonlocal response_stability
            stable = ha.request_header_callee(fn, frame)
            if stable is None:
                return False
            if isinstance(value, FuncV):
                return (isinstance(stable, FuncV) and not stable.is_bound
                        and all(default is None and pattern is not None
                                and all(d is None and "..." not in path for _, path, d, *_ in pattern_names(pattern, stable.file.src))
                                for _, pattern, _, default, *_ in param_patterns(stable.node))
                        and all(non_callable_data(arg) or text(arg, src) in frame.req | frame.res | frame.nxt
                                for arg in adapter.ev.args_of(node)))
            if fn is not None and fn.type == "identifier" and text(fn, src) in frame.nxt:
                return ha.own_param(fn, frame) and not ha.validation_binding_written(fn, fv.file)
            if node.type == "call_expression" and ha.is_res_chain(node, frame):
                if any(method not in BUSINESS_RESPONSE_METHODS for method, _, _ in ha.chain_calls(node, src)):
                    return False
                if response_stability is None:
                    virtual = copy(frame)
                    virtual.__dict__.pop("headers_changed", None)
                    virtual.req = set(frame.res)
                    virtual.request_effects_strict = True
                    virtual.request_protected_members = BUSINESS_RESPONSE_METHODS | {"[computed]"}
                    response_stability = not ha.request_headers_changed(virtual)
                for arg in adapter.ev.args_of(node):
                    root = arg
                    while root.type in {"member_expression", "subscript_expression"}:
                        root = root.child_by_field_name("object")
                    if root.type == "identifier" and ha.validation_binding_written(root, fv.file):
                        return False
                    if not closed_serialization(adapter.ev.deref(adapter.ev.ev(arg, frame.ctx))):
                        return False
                return response_stability
            module, path = export_path(value)
            args = adapter.ev.args_of(node)
            if module == "global":
                if path in {("JSON", "parse"), ("JSON", "stringify")} and len(args) != 1:
                    return False
                if not all(non_callable_data(arg) for arg in args):
                    return False
                return path in BUSINESS_GLOBALS and native_stable(path[0])
            if module.startswith("node:") or package_name(module) in BUILTIN_MODULES:
                return False  # Node package callbacks and mutations are outside this business-call proof.
            if module in {"bcrypt", "bcryptjs", "argon2", "@node-rs/bcrypt", "@node-rs/argon2"}:
                from .express_helper_auth import stable_namespace
                return (path[-1:] in {("hash",), ("hashSync",), ("compare",), ("compareSync",), ("verify",), ("genSalt",), ("genSaltSync",)}
                        and len(args) <= (1 if path[-1] in {"genSalt", "genSaltSync"} else 2)
                        and all(non_callable_data(arg) for arg in args)
                        and stable_namespace(SimpleNamespace(ev=adapter.ev, ix=adapter.ix, ha=ha), module))
            if module == "jsonwebtoken":
                from .express_helper_auth import stable_namespace
                return (path[-1:] in {("sign",), ("decode",)}
                        and len(args) <= (3 if path[-1] == "sign" else 2)
                        and all(non_callable_data(arg) for arg in args)
                        and stable_namespace(SimpleNamespace(ev=adapter.ev, ix=adapter.ix, ha=ha), module))
            if node.type == "new_expression" and ha.model_of_value(value) is not None:
                return all(non_callable_data(arg) for arg in args)
            if isinstance(value, MemberV):
                from .node_handler import MANY, ONE, COUNTS, QUERY_PASS
                receiver = value.base.callee if isinstance(value.base, CallV) and value.base.new else value.base
                return (value.prop in MANY | ONE | COUNTS | QUERY_PASS and ha.model_of_value(receiver) is not None
                        and all(non_callable_data(arg) for arg in args))
            return False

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
            if express and not throw_only:
                response = express_rejection(node, frame)
                if response:
                    return response
                statements = [c for c in node.named_children if c.type != "comment"] if node is not None and node.type == "statement_block" else [node]
                ret = statements[0] if len(statements) == 1 else None
                call = ret.named_children[0] if ret is not None and ret.type == "return_statement" and ret.named_children else None
                if call is None or call.type != "call_expression":
                    return None
                fn, args = call.child_by_field_name("function"), adapter.ev.args_of(call)
                if fn is None or fn.type != "identifier" or text(fn, src) not in frame.nxt or len(args) != 1:
                    return None
                error = args[0]
                constructor = error.child_by_field_name("constructor") if error.type == "new_expression" else None
                if constructor is None or export_path(adapter.ev.ev(constructor, frame.ctx)) != ("global", ("Error",)):
                    return None
                if not native_stable("Error") or any(arg.type not in {"string", "number"} for arg in adapter.ev.args_of(error)):
                    return None
                from .passport_callback import closed_error_handler
                handlers = express_errors.handlers if express_errors is not None else None
                return "credential_check" if handlers is not None and all(
                    closed_error_handler(SimpleNamespace(ev=adapter.ev, ha=ha), handler) for handler in handlers) else None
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
            nonlocal opaque
            sub = ha.frame_for(target)
            args = adapter.ev.args_of(call)
            sub.req = {text(p, target.file.src) for i, p, *_ in param_patterns(target.node)
                       if p is not None and p.type == "identifier" and i < len(args)
                       and text(args[i], src) in frame.req}
            if express:
                for kind in ("res", "nxt"):
                    setattr(sub, kind, {text(p, target.file.src) for i, p, *_ in param_patterns(target.node)
                                      if p is not None and p.type == "identifier" and i < len(args)
                                      and text(args[i], src) in getattr(frame, kind)})
                if target.file is frame.file:
                    # A helper's argument frame does not describe its captured request aliases.
                    # Retain possible credential ownership without proving a rejecting guard.
                    captured = copy(frame)
                    captured.request_effects_strict = True
                    for node in ha.request_header_nodes(target.node.child_by_field_name("body")):
                        if node.type not in {"identifier", "member_expression", "subscript_expression"}:
                            continue
                        parent = node.parent
                        if parent is not None and parent.type in {"member_expression", "subscript_expression"} and parent.child_by_field_name("object") == node:
                            continue
                        origin = ha.request_header_origin(node, captured, check_writes=False)
                        if origin in (["get"], ["header"]) and parent is not None and parent.type == "call_expression" and parent.child_by_field_name("function") == node:
                            header_args = adapter.ev.args_of(parent)
                            header = string_value(header_args[0], src) if header_args else None
                            if isinstance(header, str) and header.lower() in PLAIN_HEADERS:
                                continue
                        if origin and (origin[0] in {"cookies", "signedCookies", "session", "user", "auth", "get", "header", "isAuthenticated"}
                                       or origin[0] == "headers" and (len(origin) == 1 or origin[1].lower() not in PLAIN_HEADERS)):
                            opaque = True
            # Preserve only source-proven non-callable arguments, without treating an opaque value,
            # a framework object or a captured callback as ordinary business data.
            sub.business_data = {name for i, pattern, *_ in param_patterns(target.node)
                                 if pattern is not None and i < len(args) and non_callable_data(args[i])
                                 for name, *_ in pattern_names(pattern, target.file.src)}
            # Constant arguments, so a helper's `if (flag) throw error` is decided for this call.
            sub.args = {text(p, target.file.src): value for i, p, *_ in param_patterns(target.node)
                        if p is not None and p.type == "identifier" and i < len(args)
                        for value in [constant(args[i])] if value is not None}
            return sub

        def constant(node):
            node = unwrap(node)
            if node is not None and node.type == "identifier" and text(node, src) in getattr(frame, "args", {}):
                return frame.args[text(node, src)]
            value = adapter.ev.deref(adapter.ev.ev(node, frame.ctx)) if node is not None else None
            return value if isinstance(value, Const) and isinstance(value.value, (bool, int, float, str)) else None

        def rethrows(try_node):
            """The catch clause throws the caught error again, unconditionally or under a constant-true test."""
            clause = try_node.child_by_field_name("handler")
            param = clause.child_by_field_name("parameter") if clause is not None else None
            block = clause.child_by_field_name("body") if clause is not None else None
            if param is None or param.type != "identifier" or block is None or any(
                    True for _ in own_nodes(block, "return_statement")):
                return False
            caught = text(param, src)
            for statement in block.named_children:
                if statement.type == "if_statement" and statement.child_by_field_name("alternative") is None:
                    value = constant(statement.child_by_field_name("condition"))
                    if value is None or not value.value:
                        continue
                    statement = statement.child_by_field_name("consequence")
                    if statement.type == "statement_block":
                        inner = [x for x in statement.named_children if x.type != "comment"]
                        statement = inner[0] if len(inner) == 1 else None
                if statement is not None and statement.type == "throw_statement" and statement.named_children and text(
                        statement.named_children[0], src) == caught:
                    return True
            return False

        def enclosing_try(n):
            """The try statement of fv whose block holds n; None when no try of fv holds n, False when n is in a catch or
            finally clause."""
            child, cur = n, n.parent
            while cur is not None and cur != body:
                if cur.type == "try_statement":
                    return cur if child == cur.child_by_field_name("body") else False
                if cur.type in NESTED:
                    return False
                child, cur = cur, cur.parent
            return None

        def escapes(n):
            """A throw at statement n leaves fv: no try around it, or every try around it rethrows."""
            cur = n
            while (holder := enclosing_try(cur)) is not None:
                if holder is False or not rethrows(holder):
                    return False
                cur = holder
            return True

        def catch_rejects(try_node):
            """(file, line) of the 401/403 response the catch clause returns for a verifier's error: directly, or from a
            function it returns the call of with the caught error (unconditionally, or under `<error>.name === <class>`)."""
            clause = try_node.child_by_field_name("handler")
            param = clause.child_by_field_name("parameter") if clause is not None else None
            block = clause.child_by_field_name("body") if clause is not None else None
            if param is None or param.type != "identifier" or block is None:
                return None
            statements = [x for x in block.named_children if x.type != "comment"]
            if not statements or statements[-1].type != "return_statement" or any(
                    x.type != "expression_statement" for x in statements[:-1]):
                return None
            ret = statements[-1]
            if rejection(ret, frame) in {"401", "403"}:
                return fv.file.rel, line_of(ret)
            call = unwrap(ret.named_children[0]) if ret.named_children else None
            if call is None or call.type != "call_expression":
                return None
            target = adapter.ev.deref(adapter.ev.ev(call.child_by_field_name("function"), frame.ctx))
            passed = [text(a, src) for a in adapter.ev.args_of(call)]
            if not isinstance(target, FuncV) or text(param, src) not in passed:
                return None
            names = {i: text(p, target.file.src) for i, p, *_ in param_patterns(target.node)
                     if p is not None and p.type == "identifier"}
            error, tsrc, tframe = names.get(passed.index(text(param, src))), target.file.src, ha.frame_for(target)
            tbody = target.node.child_by_field_name("body")
            for node in (tbody.named_children if error and tbody is not None and tbody.type == "statement_block" else ()):
                guarded = node
                if node.type == "if_statement" and node.child_by_field_name("alternative") is None:
                    test = unwrap(node.child_by_field_name("condition"))
                    left = test.child_by_field_name("left") if test is not None and test.type == "binary_expression" else None
                    right = test.child_by_field_name("right") if left is not None else None
                    if left is None or text(test.child_by_field_name("operator"), tsrc) not in {"===", "=="} or text(
                            left, tsrc) != error + ".name" or string_value(right, tsrc) not in VERIFIER_ERRORS:
                        continue
                    guarded = node.child_by_field_name("consequence")
                if rejection(guarded, tframe) in {"401", "403"}:
                    return target.file.rel, line_of(node)
            return None

        def route_test(test):
            """Value of `F(req)` / `!F(req)` for this route when F returns `<static list>.includes(<method/path template>)`;
            None when it is not that shape or the route's dynamic segments could match a list entry."""
            node, negate = unwrap(test), False
            if node is not None and node.type == "unary_expression" and node.children[0].type == "!":
                node, negate = unwrap(node.named_children[-1]), True
            if route is None or node is None or node.type != "call_expression":
                return None
            target = adapter.ev.deref(adapter.ev.ev(node.child_by_field_name("function"), frame.ctx))
            if not isinstance(target, FuncV):
                return None
            tsrc, args = target.file.src, adapter.ev.args_of(node)
            params = [text(p, tsrc) for i, p, *_ in param_patterns(target.node) if p is not None and p.type == "identifier"
                      and i < len(args) and text(args[i], src) in frame.req]
            tbody = target.node.child_by_field_name("body")
            statements = [x for x in tbody.named_children if x.type != "comment"] if (
                tbody is not None and tbody.type == "statement_block") else []
            if len(params) != 1 or not statements or statements[-1].type != "return_statement":
                return None
            lists = {}
            for statement in statements[:-1]:
                if statement.type != "lexical_declaration" or statement.children[0].type != "const":
                    return None
                for item in statement.named_children:
                    value = item.child_by_field_name("value")
                    if value is None or value.type != "array" or any(
                            string_value(x, tsrc) is None for x in value.named_children):
                        return None
                    lists[text(item.child_by_field_name("name"), tsrc)] = [string_value(x, tsrc) for x in value.named_children]
            call = unwrap(statements[-1].named_children[0]) if statements[-1].named_children else None
            fn = call.child_by_field_name("function") if call is not None and call.type == "call_expression" else None
            probe = adapter.ev.args_of(call) if fn is not None else []
            if fn is None or fn.type != "member_expression" or text(fn.child_by_field_name("property"), tsrc) != "includes"                     or text(fn.child_by_field_name("object"), tsrc) not in lists or len(probe) != 1                     or probe[0].type != "template_string":
                return None
            method, path = route
            pattern = ""
            for part in probe[0].named_children:
                inner = text(part.named_children[0], tsrc) if part.type == "template_substitution" and part.named_children else None
                if part.type == "string_fragment":
                    pattern += re.escape(text(part, tsrc))
                elif inner == params[0] + ".method":
                    pattern += re.escape(method)
                elif inner == params[0] + ".nextUrl.pathname":
                    # `.+`: a catch-all segment spans several path parts; a match leaves the test undecided below.
                    pattern += "".join(".+" if re.fullmatch(r"\{[^{}]+\}", seg) else re.escape(seg)
                                       for seg in re.split(r"(\{[^{}]+\})", path) if seg)
                else:
                    return None
            hits = [entry for entry in lists[text(fn.child_by_field_name("object"), tsrc)] if re.fullmatch(pattern, entry)]
            if hits and "{" in path:
                return None
            return bool(hits) != negate

        def credential(node):
            if node is None:
                return None
            if node.type in ("parenthesized_expression", "await_expression", "as_expression", "non_null_expression"):
                return credential(node.named_children[0])
            if node.type == "identifier":
                binding = adapter.ix.lookup(fv.file, node, text(node, src))
                return aliases.get(binding.node.id) if binding else None
            if express and node.type == "subscript_expression":
                obj, key = node.child_by_field_name("object"), node.child_by_field_name("index")
                if string_value(key, src) == "authorization" and any(text(obj, src) == r + ".headers" for r in frame.req):
                    return "authorization_header"
            if node.type == "member_expression":
                obj = node.child_by_field_name("object")
                prop = text(node.child_by_field_name("property"), src)
                if express and prop in {"user", "auth"} and text(obj, src) in frame.req:
                    return "session_or_token"
                if express and prop in {"user", "userId"} and any(text(obj, src) == r + ".session" for r in frame.req):
                    return "session_or_token"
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
            callee = ha.request_header_callee(fn, frame) if express else adapter.ev.ev(fn, frame.ctx)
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
            if express and fn.type == "member_expression" and text(fn.child_by_field_name("object"), src) in frame.req:
                prop = text(fn.child_by_field_name("property"), src)
                if prop == "isAuthenticated":
                    return "session_or_token"
                name = string_value(args[0], src) if args else None
                if prop in {"get", "header"} and isinstance(name, str) and name.lower() not in PLAIN_HEADERS:
                    return "authorization_header" if name.lower() == "authorization" else "request_header"
            if args and fn.type == "member_expression":
                receiver = text(fn.child_by_field_name("object"), src)
                prop = text(fn.child_by_field_name("property"), src)
                name = string_value(args[0], src)
                if express and prop in {"get", "header"} and receiver in frame.req and isinstance(name, str) and name.lower() == "authorization":
                    return "authorization_header"
                if prop == "get" and isinstance(name, str):
                    if name.lower() == "authorization" and any(receiver == r + ".headers" for r in frame.req):
                        return "authorization_header"
                    if any(receiver == r + ".cookies" for r in frame.req) and CREDENTIAL_COOKIE.search(name):
                        return "request_cookie"
            return None

        def unresolved(call, callee):
            """Whether a call whose target is not a function read from source may read a credential: it gets the request,
            it is next/headers or a module outside the package's dependencies (an import that did not resolve), a library
            call wraps a function (`cache(fn)`), or its receiver is an unevaluated value imported from a project file that
            mentions a credential API, or a parameter captured from an enclosing function."""
            if any(text(arg, src) in frame.req for arg in adapter.ev.args_of(call)):
                return True
            module, _ = export_path(callee)
            if module:
                wrapped = isinstance(callee, CallV) and any(
                    isinstance(adapter.ev.deref(adapter.ev.ev(arg, callee.ctx)), FuncV) for arg in callee.args)
                return wrapped or module == "next/headers" or not (module == "global" or module.startswith("node:") or package_name(
                    module) in BUILTIN_MODULES or package_name(module) in adapter.ev.package_deps(fv.file.rel))
            root = call.child_by_field_name("function")
            while root is not None and root.type in ("member_expression", "subscript_expression",
                                                     "parenthesized_expression", "await_expression", "non_null_expression",
                                                     "as_expression"):
                root = root.child_by_field_name("object") or root.child_by_field_name("function") or (
                    root.named_children[0] if root.named_children else None)
            if root is None or root.type in ("this", "super"):
                return True
            if root.type != "identifier":
                return False      # a method of a literal or of a call's result; the calls inside it are walked themselves
            name = text(root, src)
            if name in frame.req or name in frame.res:
                return False
            binding = adapter.ix.lookup(fv.file, root, name)
            if binding is None:
                return True
            if binding.kind == "import":
                target = adapter.ix.resolve_module(fv.file.rel, binding.spec)
                return target not in adapter.ix.files or bool(CREDENTIAL_API.search(adapter.ix.files[target].src))
            # A parameter of fv or of a function inside it is local; one of an enclosing function is a captured value.
            return binding.kind == "param" and not fv.node.start_byte <= binding.node.start_byte < fv.node.end_byte

        def plain_header(member):
            """Lower-case name of the one header `req.headers.host` / `req.headers.get('host')` / `req.headers['host']` reads."""
            parent = member.parent
            if text(member.child_by_field_name("property"), src) != "headers" or parent is None:
                return None
            if parent.type == "subscript_expression":
                name = string_value(parent.child_by_field_name("index"), src)
            elif parent.type == "member_expression":
                name = text(parent.child_by_field_name("property"), src)
                call = parent.parent
                if name == "get" and call is not None and call.type == "call_expression":
                    args = adapter.ev.args_of(call)
                    name = string_value(args[0], src) if args else None
            else:
                return None
            return name.lower() if isinstance(name, str) else None

        def statement_of(call):
            """The statement a call is the whole of (`f()`, `await f()`, `const x = await f()`), or None."""
            node = call.parent
            if node is not None and node.type == "await_expression":
                node = node.parent
            if node is not None and node.type == "variable_declarator":
                node = node.parent
            return node if node is not None and node.type in (
                "expression_statement", "lexical_declaration", "variable_declaration") else None

        def thrown_by(statement):
            """`statement` throws when the credential is missing or invalid. The error leaves fv, or a try of fv answers
            it with a 401/403 response, which ends the request."""
            nonlocal throws, required
            holder = enclosing_try(statement)
            if escapes(statement):
                throws = True
            elif holder and mandatory is True and (where := catch_rejects(holder)):
                checks.add((*where, "401"))
                required = True

        def guarded_response(node):
            parent = node.parent
            while parent is not None and parent != body:
                if parent.type == "if_statement" and missing_credential(parent.child_by_field_name("condition")):
                    branch = parent.child_by_field_name("consequence")
                    if branch is not None and branch.start_byte <= node.start_byte < branch.end_byte and denial(branch):
                        return True
                parent = parent.parent
            return False

        def walk(n, linear):
            nonlocal required, uncertain_use, opaque, express_opaque, business_error_forwarded, business_call_opaque
            if n is None or n.id in skip or n.type in NESTED and not deep:
                return
            if n.type in NESTED:
                linear = False
            if express and n.type in {"call_expression", "new_expression"}:
                fn = n.child_by_field_name("function") or n.child_by_field_name("constructor")
                value = ha.request_header_callee(fn, frame)
                if not modeled_business_call(n, fn, value):
                    business_call_opaque = True
            if n.type == "number" and text(n, src) in {"401", "403"} or n.type == "new_expression" and any(
                    text(arg, src) in frame.req for arg in adapter.ev.args_of(n)):
                opaque = True
            if n.type == "return_statement" and rejection(n, frame) == "credential_check" or (
                    n.type == "expression_statement" and thrown(n)):
                opaque = True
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
                    if express and any(text(call.child_by_field_name("function"), src) in frame.nxt
                                       for call in own_nodes(child, "call_expression")):
                        linear = False
                return
            if n.type == "variable_declarator":
                value = n.child_by_field_name("value")
                pattern = n.child_by_field_name("name")
                if express and pattern is not None and pattern.type == "identifier" and text(value, src) in frame.nxt:
                    frame.nxt.add(text(pattern, src))
                origin = credential(value)
                if origin and n.parent.type == "lexical_declaration" and n.parent.children[0].type == "const":
                    aliases[n.id] = origin
                    call = unwrap(value)
                    if call is not None and call.id in call_roles:
                        alias_roles[n.id] = call_roles[call.id]
                pattern = n.child_by_field_name("name")
                if value is not None and pattern is not None and pattern.type == "object_pattern" and text(
                        value, src) in frame.req and any(path[:1] in (("headers",), ("cookies",))
                                                         for _, path, *_ in pattern_names(pattern, src)):
                    opaque = True
            if n.type == "if_statement" and (decided := route_test(n.child_by_field_name("condition"))) is not None:
                # The route decides this test: walk only the branch that runs for it.
                walk(n.child_by_field_name("consequence") if decided else n.child_by_field_name("alternative"), linear)
                return
            if n.type == "if_statement":
                test = n.child_by_field_name("condition")
                origin = missing_credential(test)
                consequence = n.child_by_field_name("consequence")
                denied = denial(consequence)
                if express and origin and not denied and (rejection(consequence, frame) in {"401", "403"}
                                                         or express_rejection(consequence, frame, complete=False)):
                    express_opaque = True
                    express_reasons.add("express_rejection_incomplete")
                if denied and "process.env" in text(test, src):
                    opaque = True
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
                if n.type == "member_expression" and text(n.child_by_field_name("object"), src) in frame.req and text(
                        n.child_by_field_name("property"), src) in {"headers", "cookies"} and plain_header(n) not in PLAIN_HEADERS:
                    opaque = True
                origin = credential(n)
                callee = (ha.request_header_callee(n.child_by_field_name("function"), frame) if express
                          else adapter.ev.ev(n.child_by_field_name("function"), frame.ctx)) if n.type == "call_expression" else None
                module, path = export_path(callee)
                if express and n.type == "member_expression" and text(n.child_by_field_name("object"), src) in frame.req:
                    if text(n.child_by_field_name("property"), src) in {"session", "signedCookies"}:
                        opaque = True
                if express and n.type == "call_expression":
                    fn = n.child_by_field_name("function")
                    if express_middleware and not required and fn is not None and fn.type == "member_expression":
                        name = text(fn, src)
                        if any(name.startswith(r + ".") for r in frame.res) and text(
                                fn.child_by_field_name("property"), src) in {"send", "json", "jsonp", "end", "redirect", "render", "sendStatus"}:
                            if not guarded_response(n):
                                express_opaque = True
                                express_reasons.add("express_middleware_response_unresolved")
                    if fn is not None and fn.type == "member_expression" and text(fn.child_by_field_name("object"), src) in frame.req:
                        if text(fn.child_by_field_name("property"), src) in {"get", "header"}:
                            args = adapter.ev.args_of(n)
                            if not args or string_value(args[0], src) is None:
                                express_opaque = True
                                express_reasons.add("express_header_name_unresolved")
                if module == "@clerk/nextjs/server" and path[-2:] == ("auth", "protect"):
                    checks.add((fv.file.rel, line_of(n), "credential_check"))
                    sources.add("session_or_token")
                    ancestor = n.parent
                    while ancestor is not None and ancestor != body and ancestor.type != "try_statement":
                        ancestor = ancestor.parent
                    if linear and mandatory and ancestor == body and n.parent.type in ("await_expression", "return_statement"):
                        required = True
                        ends[(fv.file.rel, line_of(n))] = "auth.protect"
                whole = n.type == "call_expression" and statement_of(n)
                if origin:
                    sources.add(origin)
                    checks.add((fv.file.rel, line_of(n), "credential_read"))
                    # A token verifier throws for a missing or invalid token, unless it hands the error to a callback.
                    if origin == "token_verification" and whole and linear and (
                            args := adapter.ev.args_of(n)) and credential(args[0]) and not any(
                            a.type in ("arrow_function", "function_expression") or
                            isinstance(adapter.ev.deref(adapter.ev.ev(a, frame.ctx)), FuncV) for a in args[1:]):
                        thrown_by(whole)
                elif n.type == "call_expression":
                    target = adapter.ev.deref(callee)
                    if express and text(n.child_by_field_name("function"), src) in frame.nxt:
                        arguments = adapter.ev.args_of(n)
                        if arguments:
                            if guarded_response(n):
                                return
                            fn = n.child_by_field_name("function")
                            if caught_error_forward(fn, arguments):
                                business_error_forwarded = True
                            else:
                                express_opaque = True
                                express_reasons.add("express_error_forward_unresolved")
                            for argument in arguments:
                                walk(argument, False)
                        return
                    if isinstance(target, FuncV):
                        # A helper's returned denial is effective only when the caller returns it. A thrown one
                        # (redirect(), notFound()) is also effective when the caller awaits it as a statement.
                        statement = n.parent.type == "expression_statement" or (
                            n.parent.type == "await_expression" and n.parent.parent is not None
                            and n.parent.parent.type == "expression_statement")
                        effective = True if n.parent.type == "return_statement" else "throw" if statement else False
                        if express and effective is not True and any(text(arg, src) in frame.nxt for arg in adapter.ev.args_of(n)):
                            express_opaque = True
                            express_reasons.add("express_helper_continuation_unresolved")
                        sub = helper_frame(target, n)
                        inspect(target, sub, set(), depth + 1, (effective if mandatory is True else "throw" if effective and mandatory else False) if linear else False)
                        if whole and linear and any(
                                value for (rel, node_id, *_, sig), value in throwing.items()
                                if (rel, node_id, sig) == (target.file.rel, target.node.id, signature(sub))):
                            thrown_by(whole)
                    elif unresolved(n, callee):
                        opaque = True
                        if express:
                            express_opaque = True
                            express_reasons.add("express_credential_call_unresolved")
            for child in n.named_children:
                walk(child, linear and n.type not in ("catch_clause", "ternary_expression", "switch_statement",
                                                       "for_statement", "while_statement", "binary_expression"))

        def const_value(node):
            for _ in range(8):
                node = unwrap(node)
                if node is None or node.type != "identifier":
                    return node
                binding = adapter.ix.lookup(fv.file, node, text(node, src))
                if (binding is None or binding.kind != "var" or binding.node.end_byte > node.start_byte
                        or binding.node.parent.children[0].type != "const"):
                    return node
                pattern = binding.node.child_by_field_name("name")
                if pattern is None or pattern.type != "identifier":
                    return node
                node = binding.node.child_by_field_name("value")
            return None

        def string_result(node):
            node = const_value(node)
            if node is None:
                return False
            if node.type in {"string", "template_string"}:
                return True
            return (node.type == "binary_expression" and text(node.child_by_field_name("operator"), src) == "+"
                    and (string_result(node.child_by_field_name("left")) or string_result(node.child_by_field_name("right"))))

        def raw_authorization_header(node):
            node = const_value(node)
            if node is None or node.type != "call_expression":
                return False
            fn = node.child_by_field_name("function")
            headers = fn.child_by_field_name("object") if fn is not None and fn.type == "member_expression" else None
            if headers is None or text(fn.child_by_field_name("property"), src) != "get":
                return False
            receiver = headers.child_by_field_name("object")
            if receiver is None or text(receiver, src) not in frame.req or plain_header(headers) != "authorization":
                return False
            binding = adapter.ix.lookup(fv.file, receiver, text(receiver, src))
            return binding is not None and binding.node == fv.node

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
                # Headers.get returns null for a missing header, so it cannot equal a string.
                if operator == "!==" and ((string_result(right) and raw_authorization_header(left))
                                          or (string_result(left) and raw_authorization_header(right))):
                    return "authorization_header"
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
        throwing[key] = throws
        return result

    def signature(frame):
        return (tuple(sorted((name, value.value) for name, value in getattr(frame, "args", {}).items())),
                tuple(sorted(getattr(frame, "business_data", set()))), this_key(frame.ctx.this),
                tuple(sorted(frame.res)), tuple(sorted(frame.nxt)))

    def entry_frame(fv):
        """`(...args) => { const [req, ctx] = args }`: the first element of a rest parameter is the request."""
        frame = ha.frame_for(fv)
        params = param_patterns(fv.node)
        rest = params[0][1] if params and params[0][0] == 0 else None
        body = fv.node.child_by_field_name("body")
        if rest is None or rest.type != "rest_pattern" or body is None or body.type != "statement_block":
            return frame
        name = text(rest.named_children[0], fv.file.src) if rest.named_children else None
        for statement in body.named_children:
            for item in statement.named_children if statement.type == "lexical_declaration" else ():
                pattern, value = item.child_by_field_name("name"), item.child_by_field_name("value")
                if pattern is not None and pattern.type == "array_pattern" and pattern.named_children and (
                        pattern.named_children[0].type == "identifier" and value is not None and text(value, fv.file.src) == name):
                    frame.req.add(text(pattern.named_children[0], fv.file.src))
        return frame

    def run():
        for fv, skip in functions:
            if isinstance(fv, FuncV):
                inspect(fv, entry_frame(fv), skip, 0, True)
        return sources or checks or authorization or uncertain_use or opaque or express_opaque or (business_error_forwarded and business_call_opaque)

    found = run()
    ambiguous = uncertain_use or authorization or "token_verification" in sources or any(
        kind != "credential_read" for _, _, kind in checks)
    evidence = {"mode": "required" if required else "optional" if sources and not ambiguous else "unknown",
                "conditions": sorted(sources | ({"request_ends_without_credential"} if ends else set())),
                "declarations": [{"name": name, "values": [], "source": {"file": f, "line": line}}
                                 for (f, line), name in sorted(ends.items())],
                "checks": [{"file": f, "line": line, "kind": kind} for f, line, kind in sorted(checks)]}
    if express and (express_opaque or business_error_forwarded and (
            required or sources or checks or authorization or uncertain_use or opaque or business_call_opaque)):
        evidence["mode"] = "unknown"
    authorization_rows = list(authorization.values())
    # A wrong "anonymous" is worse than "unknown": it needs the handler read, nothing found in it, in nested callbacks,
    # in the helpers they call or on the rest of the path, and no helper left unread.
    if not found and open_path and isinstance(functions[0][0], FuncV):
        deep = True
        seen.clear()
        if not run():
            evidence["mode"] = "anonymous"
    if express and business_error_forwarded and evidence["mode"] == "anonymous":
        evidence["requires_original_business_data"] = True
    if express and evidence["mode"] == "unknown":
        # Diagnostics describe the existing conservative decision; they do not decide access.
        if business_error_forwarded:
            express_reasons.add("express_business_error_forwarded")
            if business_call_opaque:
                express_reasons.add("express_business_call_unresolved")
        evidence["conditions"] = sorted(set(evidence["conditions"]) | express_reasons)
    return evidence, authorization_rows


def express_rejection(node, frame, *, complete=True):
    """Only a returned, completed response blocks Express's next handler."""
    if node is None:
        return None
    src = frame.file.src
    statements = [x for x in node.named_children if x.type != "comment"] if node.type == "statement_block" else [node]
    if not statements or statements[-1].type != "return_statement":
        return None
    # Calling next inside the rejecting branch has already handed control on.
    stack = list(statements)
    dispatch = set(frame.nxt)
    nodes = []
    while stack:
        cur = stack.pop()
        if cur.type in NESTED:
            continue
        nodes.append(cur)
        stack.extend(cur.named_children)
    for _ in range(8):
        before = set(dispatch)
        for cur in nodes:
            if cur.type == "variable_declarator" and text(cur.child_by_field_name("value"), src) in dispatch:
                dispatch.add(text(cur.child_by_field_name("name"), src))
        if before == dispatch:
            break
    if any(cur.type == "call_expression" and text(cur.child_by_field_name("function"), src) in dispatch for cur in nodes):
        return None
    returned = statements[-1]
    expression = returned.named_children[0] if returned.named_children else (
        statements[-2].named_children[0] if len(statements) > 1 and statements[-2].type == "expression_statement" else None)
    if expression is None or expression.type != "call_expression":
        return None
    function = expression.child_by_field_name("function")
    if function is None or function.type != "member_expression":
        return None
    method = text(function.child_by_field_name("property"), src)
    if method not in {"end", "send", "json", "jsonp", "sendStatus", "redirect"} and (complete or method != "status"):
        return None
    name = text(function, src)
    if not any(name.startswith(r + ".") for r in frame.res):
        return None
    if method == "redirect":
        if text(function.child_by_field_name("object"), src) not in frame.res:
            return None
        arguments = expression.child_by_field_name("arguments")
        args = [arg for arg in arguments.named_children if arg.type != "comment"] if arguments is not None else []
        if len(args) == 2 and text(args[0], src) in {"301", "302", "303", "307", "308"}:
            args = args[1:]
        destination = string_value(args[0], src) if len(args) == 1 else None
        if destination and re.match(r"^/(?:login|sign-in|signin)(?:[/?#]|$)", destination):
            return "credential_check"
        return None
    if method in {"sendStatus", "status"}:
        args = expression.child_by_field_name("arguments")
        value = text(args.named_children[0], src) if args is not None and args.named_children else ""
        return value if value in {"401", "403"} else None
    match = re.search(r"\.status\s*\(\s*(401|403)\s*\)", name)
    return match[1] if match else None
