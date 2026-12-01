"""Who may call a Next.js route handler, as code.auth_evidence (the Node format Fastify routes use).

Read from the code on the request's path — the handler, the wrapper around it (`export const GET = withAuth(fn)`),
the project functions they call (a few calls deep) and the middleware.ts whose matcher covers the route:
  credential reads  the Authorization header (req.headers / next/headers headers()), a session or token cookie, and the
                    session / token functions of the auth libraries Next.js apps use (next-auth getServerSession,
                    getToken, auth(); Clerk auth(), currentUser(), getAuth(); jose jwtVerify; jsonwebtoken verify;
                    iron-session, Supabase, Firebase Admin, Lucia, Better Auth, Kinde, Auth0)
  rejections        a 401 / 403 the route answers (its own, a helper's, the middleware's); Clerk auth.protect() and the
                    next-auth middleware, which end a request that has no session; a middleware redirect without one
mode
  required  a credential is read and the request ends without it
  optional  a credential is read and nothing was found that ends the request without it
  unknown   no credential read was found. The route may still be guarded where the scan does not look (a reverse proxy,
            a middleware that is not readable or decides by path at runtime), so it is not called anonymous.
Library names are matched by the module an import comes from, not by what a project calls its functions. Which cookie
is a credential is a name heuristic (token, session, auth, jwt, sid, access), as no other source says it.
"""

import re

from sade_code_worker.scan.node.engine.node_eval import CallV, Ctx, ExtV, FuncV, MemberV
from sade_code_worker.scan.node.engine.node_index import line_of, param_patterns, text

AUTH_LIBRARIES = {
    "next-auth": {"getServerSession", "auth", "getSession"},
    "next-auth/next": {"getServerSession"},
    "next-auth/jwt": {"getToken", "decode"},
    "@clerk/nextjs": {"auth", "currentUser", "getAuth"},
    "@clerk/nextjs/server": {"auth", "currentUser", "getAuth"},
    "jose": {"jwtVerify", "jwtDecrypt"},
    "jsonwebtoken": {"verify"},
    "iron-session": {"getIronSession", "unsealData"},
    "firebase-admin": {"verifyIdToken", "verifySessionCookie"},
    "firebase-admin/auth": {"verifyIdToken", "verifySessionCookie"},
    "@supabase/ssr": {"getUser", "getSession", "getClaims"},
    "@supabase/supabase-js": {"getUser", "getSession", "getClaims"},
    "@supabase/auth-helpers-nextjs": {"getUser", "getSession"},
    "better-auth": {"getSession"},
    "lucia": {"validateSession", "validateSessionToken"},
    "@kinde-oss/kinde-auth-nextjs/server": {"getKindeServerSession", "isAuthenticated", "getUser"},
    "@auth0/nextjs-auth0": {"getSession", "withApiAuthRequired"},
}
# library calls that end a request without a session themselves
GUARDS = {("@clerk/nextjs/server", "protect"), ("@clerk/nextjs", "protect"),
          ("@auth0/nextjs-auth0", "withApiAuthRequired")}
AUTHORIZATION = re.compile(r"""headers(?:\(\))?\)?\s*(?:\.\s*get\(\s*['"`]authorization['"`]|\.\s*authorization\b|"""
                           r"""\[\s*['"`]authorization['"`]\s*\])""", re.I)
COOKIE = re.compile(r"""\bcookies(?:\(\))?\)?\s*(?:\??\.\s*get\(\s*(?P<arg>[^()\n]{1,80})\)|\??\.\s*(?P<prop>[A-Za-z_$][\w$]*)\b(?!\s*\())""")
# a variable holding the cookie store: `const store = await cookies()` / `const jar = req.cookies`
COOKIE_STORE = re.compile(r"""\b([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?(?:cookies\(\)|[A-Za-z_$][\w$]*\.cookies\b)""")
CREDENTIAL_COOKIE = re.compile(r"token|session|auth|jwt|sid\b|access", re.I)
REJECTION = re.compile(r"\b(401|403)\b")
PATH_CONDITION = re.compile(r"pathname|startsWith|nextUrl|isPublic|isProtected|matches?\(|Route\(", re.I)
# Authorization (heuristics on names, reported as evidence, not judged): a branch that ends the request when a role,
# admin flag or permission does not match; Clerk has({ role }) / protect({ permission }). Owner checks: a branch
# comparing a document's owner field with the signed-in user, or a query filtered by it (IDOR review hints).
ROLE = re.compile(r"\b(?:role|roles|isAdmin|is_admin|isSuperAdmin|permission|permissions|scope|scopes)\b")
# a resource's owner field; an identity key (clerkId, email) only finds the caller's own record and is not an owner check
OWNER_FIELD = r"(?:userId|user_id|ownerId|owner|createdBy|authorId|author|uid|memberId)"
SIGNED_IN = r"(?:session|user|userId|uid|auth|currentUser|me|member|clerkId)"
# in a comparison that ends the request, any id-like member of a loaded document (store.sellerId) compared with the
# signed-in user counts too
COMPARED_FIELD = r"(?:" + OWNER_FIELD[3:-1] + r"|\w+Id|\w+_id)"
OWNER_COMPARE = re.compile(r"\." + COMPARED_FIELD + r"\b[^&|]*?(?:[!=]==?|\.equals\()[^&|]*?\b" + SIGNED_IN + r"\b|\b"
                           + SIGNED_IN + r"\b[^&|]*?(?:[!=]==?|\.equals\()[^&|]*?\." + COMPARED_FIELD + r"\b")
OWNER_FILTER = re.compile(r"""^\s*['"]?""" + OWNER_FIELD + r"""['"]?\s*:\s*[\w.?]*?\b""" + SIGNED_IN + r"\b")
FUNCTIONS = {"function_declaration", "function_expression", "arrow_function", "method_definition", "function"}
MAX_DEPTH = 3


def _calls(node):
    stack = [node]
    while stack:
        current = stack.pop()
        if current.type in ("call_expression", "new_expression"):
            yield current
        stack.extend(current.named_children)


def _rejection(code: str) -> str | None:
    """'401' / '403' when a return or throw answers that status (a literal status, an Unauthorized / Forbidden error)."""
    found = REJECTION.search(code)
    if found and re.search(r"status|Response|Error|Exception|\(\s*40[13]|,\s*40[13]", code):
        return found.group(1)
    named = re.search(r"\bnew\s+\w*?(Forbidden|Unauthori[sz]ed)\w*\s*\(", code)
    return ("403" if named.group(1) == "Forbidden" else "401") if named else None


def _query_filter(obj, src) -> bool:
    """`obj` is the filter of a lookup, update or delete call (Model.findOne({ ... }), updateMany({ ... }))."""
    args = obj.parent if obj is not None and obj.type == "object" else None
    call = args.parent if args is not None and args.type == "arguments" else None
    fn = call.child_by_field_name("function") if call is not None and call.type == "call_expression" else None
    method = text(fn.child_by_field_name("property"), src) if fn is not None and fn.type == "member_expression" else ""
    return bool(re.match(r"(?:find|update|delete|count|exists|replace|remove)", method))


def _site(f, node) -> tuple[str, int]:
    return f.rel, line_of(node)


class NextAuthEvidence:
    def __init__(self, adapter):
        self.a = adapter
        self.ev = adapter.ev
        self._facts: dict = {}

    # ---------- one function and what it calls ----------
    def _library(self, value):
        """(module, name path) of an auth-library value, or None."""
        value = self.ev.deref(value)
        while isinstance(value, MemberV):
            base = self.ev.deref(value.base)
            if isinstance(base, CallV):
                callee = self.ev.deref(base.callee)
                if isinstance(callee, ExtV):
                    return callee.module, (*callee.path, "()", value.prop)
            value = base
        if isinstance(value, ExtV):
            return value.module, tuple(value.path)
        return None

    def _imported_from_auth_module(self, f, name: str) -> bool:
        """`auth` imported from the project's own auth.ts, which builds it with an auth library (Auth.js v5
        `export const { auth } = NextAuth(config)`): the evaluator cannot always follow that destructuring."""
        binding = f.imports.get(name)
        if binding is None or not binding.spec:
            return False
        target = self.a.ix.resolve_module(f.rel, binding.spec)
        other = self.a.ix.files.get(target) if target else None
        if other is None or not re.search(rb"\b" + re.escape(name.encode()) + rb"\b", other.src):
            return False
        return any((b.spec or "") in AUTH_LIBRARIES or (b.spec or "").startswith(("@auth/", "next-auth"))
                   for b in other.imports.values())

    def facts(self, fv, depth=0) -> dict:
        """{'reads': [(file, line)], 'rejects': [(file, line, '401'|'403')], 'guards': [(file, line, name)]} of a
        function and the project functions it calls."""
        # a wrapper closure shared by many routes runs with each route's handler in its environment: not one result
        key = (fv.file.rel, fv.node.id, depth, id(fv.env))
        if key in self._facts:
            return self._facts[key]
        out = {"reads": [], "rejects": [], "guards": [], "roles": [], "owner": []}
        self._facts[key] = out
        f, body = fv.file, fv.node.child_by_field_name("body") or fv.node
        src = f.src
        whole = text(body, src)
        ctx = Ctx(f, fv.env or {}, fv.this)
        for match in AUTHORIZATION.finditer(whole):
            out["reads"].append((f.rel, body.start_point[0] + 1 + whole.count("\n", 0, match.start())))
        stores = sorted(set(COOKIE_STORE.findall(whole)))
        store_reads = re.compile(r"\b(?:" + "|".join(map(re.escape, stores)) + r")\s*\??\.\s*get\(\s*(?P<arg>[^()\n]{1,80})\)") \
            if stores else None
        for match in [*COOKIE.finditer(whole), *(store_reads.finditer(whole) if store_reads else ())]:
            # the cookie's name: a literal, or the constant or setting it comes from (env.SESSION_COOKIE_NAME)
            name = match.group("arg") or (match.groupdict().get("prop") or "")
            if CREDENTIAL_COOKIE.search(name):
                out["reads"].append((f.rel, body.start_point[0] + 1 + whole.count("\n", 0, match.start())))
        params = [text(p, src) for _, p, *_ in param_patterns(fv.node) if p is not None and p.type == "identifier"]
        stack = [body]
        while stack:
            node = stack.pop()
            stack.extend(node.named_children)
            if node.type in ("return_statement", "throw_statement"):
                found = _rejection(text(node, src))
                if found and (depth > 0 or node.type == "throw_statement"):
                    out["rejects"].append((f.rel, line_of(node), found))
            elif node.type == "if_statement":
                condition = text(node.child_by_field_name("condition"), src)
                consequence = text(node.child_by_field_name("consequence"), src)
                # a role or owner check ends the request: a 401 / 403, or any throw (mapped to an error by the caller)
                ends = _rejection(consequence) or bool(re.search(r"\bthrow\b", consequence))
                # `identity === 'admin' && user.role !== 'admin'` in a helper: whether it applies is the caller's option
                gated = any(re.search(r"\b" + re.escape(p) + r"\s*[!=]==?\s*['\"`]", condition) for p in params)
                if ends and ROLE.search(condition) and not gated:
                    out["roles"].append((f.rel, line_of(node), tuple(sorted(set(re.findall(r"""['"`]([\w:.-]{1,40})['"`]""", condition))))))
                if ends and OWNER_COMPARE.search(condition):
                    out["owner"].append((f.rel, line_of(node)))
            elif (node.type == "pair" and OWNER_FILTER.search(text(node, src))
                  or node.type == "shorthand_property_identifier" and re.fullmatch(OWNER_FIELD, text(node, src))) \
                    and _query_filter(node.parent, src):
                # Model.find({ _id: id, userId: session.user.id }) / Store.findOne({ _id: storeId, userId })
                out["owner"].append((f.rel, line_of(node)))
        for call in _calls(body):
            callee = call.child_by_field_name("function") or call.child_by_field_name("constructor")
            if callee is None:
                continue
            try:
                value = self.ev.deref(self.ev.ev(callee, ctx))
            except Exception:
                value = None
            library = self._library(value) if value is not None else None
            if library is not None:
                module, path = library
                names = AUTH_LIBRARIES.get(module) or (AUTH_LIBRARIES["@supabase/ssr"] if module.startswith("@supabase/") else set())
                if names.intersection(path) or (module.startswith(("next-auth", "@auth/")) and "auth" in path):
                    out["reads"].append(_site(f, call))
                if any((module, name) in GUARDS for name in path):
                    out["guards"].append((*_site(f, call), module))
                if module.startswith("@clerk/") and {"has", "protect"} & set(path):
                    args = text(call.child_by_field_name("arguments") or call, src)
                    values = re.findall(r"""\b(?:role|permission)\s*:\s*['"`]([\w:.-]{1,60})['"`]""", args)
                    if values:                         # has({ role: 'org:admin' }) / auth.protect({ permission: '…' })
                        out["roles"].append((*_site(f, call), tuple(sorted(set(values)))))
                continue
            inner = {"reads": [], "rejects": [], "guards": [], "roles": [], "owner": []}
            if isinstance(value, FuncV) and value.node is not None and depth < MAX_DEPTH \
                    and value.node.type in FUNCTIONS:
                inner = self.facts(value, depth + 1)
                given = tuple(sorted(set(re.findall(r"""['"`]([\w:.-]{1,40})['"`]""", text(call.child_by_field_name("arguments") or call, src)))))
                for kind in out:
                    for item in inner[kind]:
                        if kind == "roles" and not item[2] and given:
                            item = (item[0], item[1], given)       # requireRole(req, ['admin']): the roles are the call's
                        if item not in out[kind]:
                            out[kind].append(item)
            name = text(callee, src)
            if not inner["reads"] and re.fullmatch(r"[A-Za-z_$][\w$]*", name) and self._imported_from_auth_module(f, name):
                out["reads"].append(_site(f, call))
        return out

    # ---------- one route ----------
    def evidence(self, op: dict) -> dict:
        reads, rejects, guards, declarations, conditions = [], [], [], [], set()
        roles, owners = [], []
        for fv in (self.a.handler_funcs.get(op["id"]), self.a.wrapper_funcs.get(op["id"])):
            if isinstance(fv, FuncV) and fv.node is not None:
                found = self.facts(fv)
                reads += found["reads"]
                rejects += found["rejects"]
                guards += found["guards"]
                roles += found["roles"]
                owners += found["owner"]
        self._wrappers(op, reads, guards)
        for status, items in (op.get("responses") or {}).items():
            if status in ("401", "403"):
                for item in items:
                    evidence = (item.get("evidence") or [{}])[0]
                    if evidence.get("file") and not str(item.get("origin", "")).startswith("middleware "):
                        rejects.append((evidence["file"], evidence.get("line") or 1, status))
        middleware = self.a.next_middleware_funcs.get(op["id"])
        if middleware is not None:
            self._middleware(op, middleware, reads, rejects, guards, declarations, conditions)
        for file, line, name in guards:
            declarations.append({"name": name, "values": [], "source": {"file": file, "line": line}})
        for file, line, values in roles:              # authorization: who among signed-in users may call it
            declarations.append({"name": "role_check", "values": list(values), "source": {"file": file, "line": line}})
            conditions.add("authorization_check")
        for file, line in owners:                     # the document's owner compared with the signed-in user
            declarations.append({"name": "owner_check", "values": [], "source": {"file": file, "line": line}})
            conditions.add("owner_check")
        checks = {(file, line, "credential_read") for file, line in reads}
        checks |= {(file, line, kind) for file, line, kind in rejects}
        checks |= {(file, line, "credential_check") for file, line, _ in guards}
        if guards:
            mode = "required"
            conditions.add("request_ends_without_credential")
        elif reads and rejects:
            mode = "required"
        elif reads:
            mode = "optional"
        else:
            mode = "unknown"
            conditions.add("no_credential_read_found")
        unique = []
        for item in declarations:
            if item not in unique:
                unique.append(item)
        return {"mode": mode, "conditions": sorted(conditions), "declarations": unique,
                "checks": [{"kind": kind, "file": file, "line": line} for file, line, kind in sorted(checks)]}

    def _wrappers(self, op, reads, guards):
        """`export const GET = auth(async (req) => …)`: an auth library's wrapper (Auth.js v5 auth, Auth0
        withApiAuthRequired) reads the session before the handler runs and hands it over (req.auth)."""
        f = self.a.ix.files.get(op["source"]["file"])
        if f is None:
            return
        for wrapper in op.get("handler_wrappers") or ():
            name = wrapper.removesuffix(" (wrapper closure)").strip()
            if not re.fullmatch(r"[A-Za-z_$][\w$]*", name):
                continue
            binding = f.imports.get(name)
            spec = binding.spec if binding is not None else ""
            library = spec in AUTH_LIBRARIES or spec.startswith(("next-auth", "@auth/", "@clerk/"))
            if not (library or self._imported_from_auth_module(f, name)):
                continue
            site = (f.rel, op["source"]["line"])
            reads.append(site)
            if (spec, binding.imported if binding is not None else name) in GUARDS or (spec, name) in GUARDS:
                guards.append((*site, spec))

    def _middleware(self, op, middleware, reads, rejects, guards, declarations, conditions):
        f, fn = middleware
        if fn is None:
            conditions.add("middleware_matcher_not_evaluated")
            return
        fn = self.ev.deref(fn)
        handler = fn
        library = None
        if isinstance(fn, CallV):                # clerkMiddleware(cb) / withAuth(cb, options) / auth(cb)
            callee = self.ev.deref(fn.callee)
            library = self._library(callee)
            handler = next((value for value in (self.ev.deref(self.ev.ev(arg, fn.ctx)) for arg in self.ev.args_of(fn.node))
                            if isinstance(value, FuncV)), None)
        elif isinstance(fn, (ExtV, MemberV)):
            library = self._library(fn)
            handler = None
        source = {"file": f.rel, "line": line_of(fn.node) if getattr(fn, "node", None) is not None else 1}
        if library is not None and library[0] == "next-auth/middleware":
            # next-auth's middleware sends a request without a session token to the sign-in page
            options = text(fn.node, fn.file.src) if isinstance(fn, CallV) else ""
            authorized = re.search(r"authorized\s*[:(]", options)
            if not authorized or re.search(r"authorized[^}]*\btoken\b", options, re.S):
                guards.append((source["file"], source["line"], "next-auth/middleware"))
            else:
                declarations.append({"name": "next-auth/middleware", "values": [], "source": source})
                conditions.add("middleware_authorized_callback_not_evaluated")
            return
        if not isinstance(handler, FuncV) or handler.node is None:
            if library is not None:
                declarations.append({"name": library[0], "values": [], "source": source})
            # clerkMiddleware() without a handler only makes the session readable; it ends no request
            if not (library is not None and library[0].startswith("@clerk/nextjs") and "clerkMiddleware" in library[1]):
                conditions.add("middleware_not_evaluated")
            return
        found = self.facts(handler)
        body = text(handler.node, handler.file.src)
        branching = any(PATH_CONDITION.search(text(node.child_by_field_name("condition") or node, handler.file.src))
                        for node in _walk(handler.node) if node.type in ("if_statement", "ternary_expression"))
        statuses = [(file, line, status) for status, items in (op.get("responses") or {}).items() if status in ("401", "403")
                    for item in items if str(item.get("origin", "")).startswith("middleware ")
                    for file, line in [((item.get("evidence") or [{}])[0].get("file"), (item.get("evidence") or [{}])[0].get("line") or 1)]
                    if file]
        redirect = re.search(r"\b(?:NextResponse|Response)\s*\.\s*redirect\s*\(|\bredirect\s*\(", body)
        if branching:
            declarations.append({"name": "middleware", "values": [f.rel], "source": source})
            conditions.add("middleware_path_condition_not_evaluated")
            return
        reads += found["reads"]
        guards += [(file, line, name) for file, line, name in found["guards"]]
        for file, line, values in found["roles"]:
            declarations.append({"name": "role_check", "values": list(values), "source": {"file": file, "line": line}})
            conditions.add("authorization_check")
        if found["reads"] and (statuses or found["rejects"]):
            rejects += statuses + found["rejects"]
        elif found["reads"] and redirect:
            line = handler.node.start_point[0] + 1 + body.count("\n", 0, redirect.start())
            guards.append((handler.file.rel, line, "middleware redirect"))


def _walk(node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(current.named_children)


def apply(adapter, operations) -> None:
    """Set op['auth_evidence'] on the Next.js operations of a scan."""
    reader = NextAuthEvidence(adapter)
    for op in operations:
        if op.get("framework") == "nextjs":
            adapter.ev.begin_unit()          # each route reads with its own step allowance
            try:
                op["auth_evidence"] = reader.evidence(op)
            except Exception as exc:            # never fail the scan on one route: say it was not read
                op["auth_evidence"] = {"mode": "unknown", "conditions": ["analysis_failed_" + type(exc).__name__],
                                       "declarations": [], "checks": []}
