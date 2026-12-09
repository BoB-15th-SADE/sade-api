"""FastAPI access: whether a route needs a credential (S7 spec fastapi.md chapter 4, decision table A1-A11).

Read for each route:
  - its dependencies: the handler parameters' Depends() / Security() (also inside an Annotated alias), the decorator's
    dependencies=, and the dependencies= of its routers, include_router calls and the app (a mounted sub-application
    keeps its own). Each is followed through project functions to a fastapi.security scheme object and to the checks
    on the way: a token verification call, a 401 / 403 (or other 4xx) raise, a header / cookie the dependency reads,
    and a branch that lets a missing credential through (`if creds is None: return None`);
  - its other decorators (a project decorator's body; starlette's @requires);
  - the handler's own 401 / 403 raises;
  - the middleware: @app.middleware("http") functions and add_middleware project classes (dispatch / __call__),
    with their literal path conditions (`request.url.path.startswith("/public")`).
Judgement:
  required    a scheme with auto_error=True (only presence is enforced unless a verification is seen), a dependency
              that reads a credential and rejects (A3, A5), a middleware rejecting on the route's path (A6 / A7), a
              rejecting decorator, or a credential check in the handler
  optional    auto_error=False, the credential checked when present and let through when absent (A4');
              or a handler rejecting only on some other branch
  unknown     auto_error=False with nothing checked (A4), anything not read (A9: outside dependencies and decorators,
              unknown middleware, a credential read with no rejection, AuthenticationMiddleware alone: A11)
  anonymous   everything read and nothing about a credential (A8), narrowed: nothing that runs for the route raises an
              exception that may be a rejection, names 401 / 403, touches the session / headers / cookies or a
              Header() / Cookie() parameter, and no dependencies list is changed in the project (touches); else unknown
"""

import builtins
import re
from dataclasses import dataclass, field
from http import HTTPStatus

from sade_code_worker.scan.ir.sanitize import safe_text
from sade_code_worker.scan.python.generator import Factory
from sade_code_worker.scan.python.source import arguments, parameters, walk

SCHEMES = {"OAuth2PasswordBearer", "OAuth2AuthorizationCodeBearer", "OAuth2", "OpenIdConnect", "HTTPBearer",
           "HTTPBasic", "HTTPDigest", "APIKeyHeader", "APIKeyQuery", "APIKeyCookie"}
DEPENDS = {"fastapi.Depends", "fastapi.Security", "fastapi.params.Depends", "fastapi.params.Security"}
# a token is "verified" when a PyJWT / python-jose decode or a digest comparison is called, or a dependency compares a
# header / cookie it reads and rejects; a credential handed to another library leaves verification unknown (opaque)
VERIFY = {"jwt.decode", "jose.jwt.decode", "jwt.api_jwt.decode", "secrets.compare_digest", "hmac.compare_digest"}
# http.HTTPStatus names too (HTTPStatus.UNAUTHORIZED is 401); the 4xx names are read from the standard library
CLIENT_ERRORS = "|".join(sorted(status.name for status in HTTPStatus if 400 <= status.value < 500))
REJECT = re.compile(r"\b40[13]\b|HTTP_40[13]_|\bHTTPStatus\.(?:UNAUTHORIZED|FORBIDDEN)\b")
REJECT_ANY = re.compile(r"HTTPException\s*\(\s*(?:status_code\s*=\s*)?(?:\d|status\.HTTP_4|(?:http\.)?HTTPStatus\.(?:"
                        + CLIENT_ERRORS + r")\b)|\b4\d\d\b")
READS = re.compile(r"\b(?:Header|Cookie|Query)\s*\(|\.(?:headers|cookies)\b")
CREDENTIAL = re.compile(r"\.(?:headers|cookies|user)\b|authori[sz]ation|token|credential|api_?key|session",
                        re.IGNORECASE)
RESPONSE_HEADER_WRITE = re.compile(r"\b\w+\.headers\s*\[[^\]\n]*\]\s*=(?!=)")
# one header read by a literal key (request.headers.get("accept-language")); no credential when the key is a standard
# header that carries none (PLAIN_HEADERS, _credential_text)
KEY_READ = re.compile(r"""\.headers\s*(?:\.get\(\s*|\[\s*)(["'])([^"'\n]*)\1""")
# standard request headers (RFC 9110, de facto proxy headers) that carry no credential
PLAIN_HEADERS = {"accept", "accept-language", "accept-encoding", "accept-charset", "user-agent", "content-type",
                 "content-length", "content-encoding", "host", "origin", "referer", "x-forwarded-for",
                 "x-forwarded-proto", "x-forwarded-host", "x-real-ip", "x-request-id", "cache-control", "if-none-match",
                 "if-modified-since", "range", "connection", "upgrade", "dnt"}
PRESENT_TEST = re.compile(r"^\(?\s*(\w+)(?:\s+is\s+not\s+None)?\s*\)?$")
NONE_TEST = re.compile(r"^\(?\s*(?:not\s+(\w+)|(\w+)\s+is\s+None)\s*\)?$")
QUIET = {"CORSMiddleware", "GZipMiddleware", "TrustedHostMiddleware", "HTTPSRedirectMiddleware", "SessionMiddleware"}
AUTHENTICATION = "AuthenticationMiddleware"
DEPTH = 4


@dataclass
class Found:
    schemes: list = field(default_factory=list)       # (class name, variable, auto_error, source, declared_at, scope)
    unread: list = field(default_factory=list)        # what was not read (outside the project, too deep)
    verified: list = field(default_factory=list)      # sites of a token verification
    rejects: list = field(default_factory=list)       # sites of a rejection in a dependency, with its kind
    reads: list = field(default_factory=list)         # sites where a dependency reads a header / cookie / query value
    skipped: list = field(default_factory=list)       # sites of a branch letting a missing credential through
    declared: list = field(default_factory=list)      # (name, site, scope, declared_at, reaches a scheme?)
    required: list = field(default_factory=list)      # (name, site, kind, scope) decided outside dependencies
    partial: list = field(default_factory=list)       # sites of a handler rejection on a branch not about a credential
    opaque: list = field(default_factory=list)        # sites where a credential goes to a library call not read
    handler_reads: list = field(default_factory=list) # sites where the handler itself reads a credential
    touched: list = field(default_factory=list)       # "file:line: what" a credential check can be made of (touches)


@dataclass
class Middleware:
    site: dict
    name: str
    exempt: list = field(default_factory=list)        # path predicates passed through without a check
    when: list = field(default_factory=list)          # path predicates rejected without a credential
    everywhere: dict | None = None                    # site of a rejection on every other path
    unknown: str | None = None                        # why the middleware's effect is not known
    authentication: bool = False                      # starlette AuthenticationMiddleware (fills request.user only)
    verifies: bool = False                            # it calls a token verification / digest comparison
    touched: str | None = None                        # what in it a credential check can be made of (touches)


def _site(module, node) -> dict:
    return {"file": module.path, "line": module.line(node)}


def _kind(text: str) -> str:
    return "403" if re.search(r"\b403\b|HTTP_403|HTTPStatus\.FORBIDDEN\b", text) else "401" if REJECT.search(text) else "other"


# A8 narrowed (review of #165, third round): a route is anonymous only when nothing that runs for it (its dependencies,
# decorators, handler and the project functions they call, middleware, route class) raises any exception, answers a
# status that is not a literal success (a 401 / 403, a constant or a computed one), redirects, touches the request's
# session / headers / cookies / scope or a credential-named value, reads a Header() / Cookie() / credential-named
# parameter, verifies a token, hands the request to a library or calls a function picked at run time; and nothing in
# the project changes a dependencies list or wraps the app (__init__._dependency_changes). Anything else is unknown,
# with an issue.
REQUEST_NAMES = re.compile(r"request|req|websocket|ws|conn|connection|scope")
# anywhere in the annotation: "Request", Request | None, Optional[Request] (fourth review of #165)
REQUEST_TYPES = re.compile(r"\b(?:Request|HTTPConnection|WebSocket|Scope)\b")
REQUEST_STATE = re.compile(r"session|headers|cookies|scope|auth|user")
HEADER_PARAMETER = re.compile(r"\b(?:Header|Cookie|Security)\s*\(")
# a value named like a credential: a parameter, a query / form key; a whole word of the name (author is not auth),
# camelCase split first (secret_named)
SECRET_WORD = re.compile(r"(?<![a-z0-9])(?:tokens?|auth|authori[sz]ation|authenticat\w*|api[_-]?keys?|apikey|"
                         r"secrets?|passw(?:or)?d\w*|passphrase|pwd|signature|sig|sessions?|sessionid|credentials?|"
                         r"jwt|bearer|login|x[_-]key)(?![a-z0-9])")
# how many project functions deep the A8 reading goes; a call past it is not read, so the route is unknown
TOUCH_DEPTH = 8
STATUS_NAME = re.compile(r"HTTP_40[13]_\w*|UNAUTHORI[SZ]ED|FORBIDDEN", re.IGNORECASE)
SUCCESS = re.compile(r"[123]\d\d|(?:\w+\.)*HTTP_[123]\d\d_\w*")
SCOPE_KEY = re.compile(r"""["'](?:session|headers|cookies|user|auth|principal|state|identity|claims|token)["']""")
# a library function the request is commonly handed to that decides nothing about access
# a comment to the end of its line (no quote after the #, so not one inside a string)
COMMENT = re.compile(r"#[^\n'\"]*$", re.MULTILINE)
# a block that answers or hands the request on (and skips what follows it)
PASSES_ON = re.compile(r"\breturn\b|\bcall_next\b|\bself\.app\s*\(|\braise\b")
# a path read from the ASGI scope (scope["type"] says http or websocket, no path)
SCOPE_PATH = re.compile(r"""scope(?:\[|\.get\()\s*["'](?:path|raw_path|root_path)["']""")
HARMLESS = {"TemplateResponse", "url_for", "url_path_for", "isinstance", "getattr", "hasattr", "id", "repr", "str"}


def secret_named(text: str) -> bool:
    """A name or a key that says it holds a credential (SECRET_WORD); accessToken reads as access_token."""
    return bool(SECRET_WORD.search(re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", text).lower()))


def _credential_text(text: str) -> str:
    """Code with what reads no credential taken out: a comment, a header it sets on its response, and a standard header
    it reads that carries no credential (accept-language)."""
    text = RESPONSE_HEADER_WRITE.sub("", COMMENT.sub("", text))
    return KEY_READ.sub(lambda found: "" if found.group(2).lower() in PLAIN_HEADERS else found.group(0), text)


def _plain_key(module, node) -> bool:
    """`request.headers.get("accept-language")` / `request.headers["user-agent"]`: one standard header that carries no
    credential (PLAIN_HEADERS), which no access check is made of. Any other key (x-user, x-admin-key) may be one."""
    if module.text(node.child_by_field_name("attribute")) != "headers":
        return False
    parent = node.parent
    if parent is not None and parent.type == "attribute" and \
            module.text(parent.child_by_field_name("attribute")) in ("get", "getlist") and \
            parent.parent is not None and parent.parent.type == "call":
        given = arguments(parent.parent)[0]
        key = given[0] if given else None
    elif parent is not None and parent.type == "subscript" and parent.child_by_field_name("value") == node:
        key = parent.child_by_field_name("subscript")
    else:
        return False
    return key is not None and key.type == "string" and module.text(key).strip("\"'").lower() in PLAIN_HEADERS


def touches(values, module, function, depth: int = 0, seen: set | None = None) -> str | None:
    """The first thing in a function, or in a project function, class or method it calls, that a credential check can
    be made of ("file:line: what"); None when there is none (A8 narrowed, above)."""
    seen = set() if seen is None else seen
    if function is None or (module.path, function.start_byte) in seen or module.path.startswith("<"):
        return None                       # a library class read from its signature (library.py) only stores values
    seen.add((module.path, function.start_byte))
    functions = [function, *(item for item in walk(function) if item.type == "function_definition")]
    requests = {name for item in functions for name, annotation, _ in parameters(module, item)
                if REQUEST_NAMES.fullmatch(name) or annotation is not None and
                REQUEST_TYPES.search(module.text(annotation))}
    for item in functions:
        for name, annotation, default in parameters(module, item):
            if HEADER_PARAMETER.search(module.text(default) + module.text(annotation)) or secret_named(name):
                return f"{module.path}:{module.line(default or annotation or item)}: parameter {name} may be a " \
                       "credential"
    for node in walk(function.child_by_field_name("body") or function):
        what = _touch(values, module, node, requests)
        if what:
            return f"{module.path}:{module.line(node)}: {what}"
        deeper = _called(values, module, node.child_by_field_name("function")) if node.type == "call" else None
        if deeper and (deeper[0].path, deeper[1].start_byte) not in seen:
            # a visit that found nothing read everything under it (a call past the depth is found), so seen is safe
            if depth >= TOUCH_DEPTH:
                return f"{module.path}:{module.line(node)}: calls {module.text(node)[:40]}, more than {TOUCH_DEPTH} " \
                       "project functions deep, which is not read"
            found = touches(values, *deeper, depth + 1, seen)
            if found:
                return found
    return None


def _touch(values, module, node, requests) -> str | None:
    """What one node does that a credential check can be made of (touches)."""
    text = module.text(node)
    if node.type == "raise_statement":
        return "raises an exception (it may answer 401 / 403, or an exception handler may)"
    if node.type == "integer" and text in ("401", "403") or node.type == "identifier" and STATUS_NAME.fullmatch(text) or \
            node.type == "attribute" and re.fullmatch(r"(?:http\.)?HTTPStatus\.(?:UNAUTHORIZED|FORBIDDEN)", text):
        return f"names {text}"
    if node.type == "keyword_argument" and module.text(node.child_by_field_name("name")) == "status_code" or \
            node.type == "pair" and re.fullmatch(r"""["']status["']""", module.text(node.child_by_field_name("key"))):
        value = node.child_by_field_name("value")
        if value is not None and not SUCCESS.fullmatch(module.text(value)):
            return f"answers the status {module.text(value)[:40]}"
    if node.type == "assignment" and module.text(node.child_by_field_name("left")).endswith(".status_code"):
        value = node.child_by_field_name("right")
        if value is not None and not SUCCESS.fullmatch(module.text(value)):
            return f"answers the status {module.text(value)[:40]}"
    if node.type == "attribute":
        receiver = module.text(node.child_by_field_name("object"))
        if REQUEST_STATE.fullmatch(module.text(node.child_by_field_name("attribute"))) and (
                receiver in requests or REQUEST_NAMES.fullmatch(receiver.rsplit(".", 1)[-1])) and \
                not _plain_key(module, node):
            return f"reads {text}"
    if node.type in ("subscript", "call") and re.match(r"[\w.]*\bscope\b", text) and SCOPE_KEY.search(text[:80]):
        return f"reads {text[:60]}"
    if node.type in ("subscript", "call") and re.match(r"[\w.]+\.(?:query_params|path_params|form)\b", text) and \
            secret_named(text[:120]):
        return f"reads {text[:60]}"
    if node.type != "call":
        return None
    callee = node.child_by_field_name("function")
    if callee is None:
        return None
    if callee.type not in ("identifier", "attribute") or module.text(callee) == "getattr":
        return f"calls a function picked at run time ({module.text(callee)[:40]})"
    name = module.text(callee).rsplit(".", 1)[-1]
    external = values.external(module, callee)
    if external in VERIFY:
        return f"verifies a credential ({external})"
    if name == "RedirectResponse" or external and external.rsplit(".", 1)[-1] == "RedirectResponse":
        return "redirects"
    positional, keywords = arguments(node)
    # JSONResponse(body, DENY): a response's status passed by position (fourth review of #165)
    # (TemplateResponse(request, "page.html") takes a template name there)
    if name.endswith("Response") and name not in HARMLESS and len(positional) > 1 and \
            positional[1].type != "string" and not SUCCESS.fullmatch(module.text(positional[1])):
        return f"answers the status {module.text(positional[1])[:40]}"
    handed = any(module.text(arg) in requests for arg in [*positional, *keywords.values()])
    if handed and name not in HARMLESS and callee.type in ("identifier", "attribute") and \
            module.text(callee).split(".", 1)[0] not in requests and \
            (external is not None or _called(values, module, callee) is None and _library(values, module, callee)):
        return f"hands the request to {module.text(callee)[:40]}, which is not read"
    return None


def _library(values, module, callee) -> bool:
    """A callee the scan does not read: a library's function or method (not a local or a parameter, which the
    caller of this function hands in: call_next, the wrapped handler)."""
    if callee.type == "attribute":
        return _instance_method(values, module, callee) == "library" or values.resolve(
            module, callee.child_by_field_name("object")) is not None
    return values.resolve(module, callee) is not None


def _called(values, module, callee):
    """(module, function) of a project function, class (its __init__) or method (also self.method) a call runs; None
    otherwise."""
    if callee is None or callee.type not in ("identifier", "attribute") or values.external(module, callee) is not None:
        return None
    if callee.type == "attribute" and module.text(callee.child_by_field_name("object")) in ("self", "cls"):
        cls = callee.parent
        while cls is not None and cls.type != "class_definition":
            cls = cls.parent
        method = _method(module, cls, module.text(callee.child_by_field_name("attribute"))) if cls is not None \
            else None
        return (module, method) if method is not None else None
    target = values.resolve(module, callee)
    if target and target[0] == "function":
        return target[1], target[2]
    if target and target[0] == "assign" and target[2].type == "lambda":
        return target[1], target[2]                    # guard = lambda: deny(); guard()
    if target and target[0] == "class":
        method = _method(target[1], target[2], "__init__")
        return (target[1], method) if method is not None else None
    method = _instance_method(values, module, callee) if callee.type == "attribute" else None
    return method if isinstance(method, tuple) else None


def _enclosing_function(node):
    node = node.parent
    while node is not None and node.type not in ("function_definition", "lambda"):
        node = node.parent
    return node


def _local_list(module, name):
    """(the values a name is given in its function, and whether it is also a parameter callers may give) for a local
    list: every `name = [...]` and the argument of every `name.append(x)`; None when the function gives it nothing."""
    scope = _enclosing_function(name)
    if scope is None or scope.type != "function_definition":
        return None
    text, items = module.text(name), []
    for item in walk(scope.child_by_field_name("body") or scope):
        if _enclosing_function(item) != scope:
            continue
        if item.type == "assignment" and module.text(item.child_by_field_name("left")) == text and \
                item.child_by_field_name("right") is not None:
            items.append(item.child_by_field_name("right"))
        callee = item.child_by_field_name("function") if item.type == "call" else None
        if callee is not None and module.text(callee) == f"{text}.append":
            items += arguments(item)[0][:1]
    passed = text in {parameter for parameter, _, _ in parameters(module, scope)}
    return (items, passed) if items else None


def dependency_sites(values, module, node, unread: list | None = None, depth: int = 0):
    """(module, Depends(x) / Security(x) call) inside an expression (a default, an Annotated[...] or a dependencies=
    list), following a name bound to one or to a list of them (USER = Depends(verify); common = [Depends(a)]).
    unread: given for a dependencies= list, every item of which is a dependency; an item not read is said there."""
    if node is None:
        return
    if node.type in ("identifier", "attribute"):
        found = values.resolve(module, node) if depth < DEPTH else None
        if found and found[0] == "assign":
            yield from dependency_sites(values, found[1], found[2], unread, depth + 1)
        elif not found and node.type == "identifier" and unread is not None and depth < DEPTH and \
                (local := _local_list(module, node)) is not None:
            # deps = [Depends(check)] (or deps.append(Depends(check))) in the function that registers the router
            items, passed = local
            for item in items:
                yield from dependency_sites(values, module, item, unread, depth + 1)
            if passed:
                unread.append(f"{module.path}:{module.line(node)}: dependencies {module.text(node)} is a parameter; "
                              "the list its callers pass is not read")
        elif unread is not None:
            unread.append(f"{module.path}:{module.line(node)}: dependencies {safe_text(module.text(node))[:80]} "
                          "is not read")
        return
    if unread is not None and node.type in ("list", "tuple", "set", "parenthesized_expression", "binary_operator"):
        for item in node.named_children:
            if item.type != "comment":
                yield from dependency_sites(values, module, item, unread, depth)
        return
    if node.type == "call" and values.external(module, node.child_by_field_name("function")) in DEPENDS:
        yield module, node
        return
    callee = node.child_by_field_name("function") if node.type == "call" else None
    found = values.resolve(module, callee) if callee is not None and callee.type in ("identifier", "attribute") and \
        depth < DEPTH else None
    if found and found[0] == "function":
        # `def require(perm): return Depends(RequirePermission(perm))`, used as dependencies=[require(Perm.X)]
        body = found[2].child_by_field_name("body") or found[2]
        returns = [item for item in walk(body) if item.type == "return_statement" and
                   _enclosing_function(item) == found[2]]
        if len(returns) == 1 and returns[0].named_children and returns[0].named_children[0].type == "call" and \
                values.external(found[1], returns[0].named_children[0].child_by_field_name("function")) in DEPENDS:
            yield found[1], returns[0].named_children[0]
            return
    if unread is not None:
        unread.append(f"{module.path}:{module.line(node)}: dependencies {safe_text(module.text(node))[:80]} is not "
                      "read")
        return
    for item in walk(node):
        if item.type == "call" and values.external(module, item.child_by_field_name("function")) in DEPENDS:
            yield module, item


def _annotated(values, module, annotation):
    """An Annotated alias the parameter names (CurrentUser = Annotated[User, Depends(...)]): the alias's value."""
    if annotation is not None and annotation.type == "type" and annotation.named_children:
        annotation = annotation.named_children[0]
    if annotation is not None and annotation.type == "identifier":
        found = values.resolve(module, annotation)
        if found and found[0] == "assign":
            return found[1], found[2]
    return module, annotation


def handler_dependencies(values, module, function):
    """(module, Depends call, scope) of a handler's parameters, and of its class's attributes (a class-based view,
    @cbv: `user: User = Depends(get_user)` in the class body runs for every route of the class)."""
    pairs = [(annotation, default) for _, annotation, default in parameters(module, function)]
    holder = function.parent.parent if function.parent is not None and \
        function.parent.type == "decorated_definition" else function.parent
    if holder is not None and holder.type == "block" and holder.parent is not None and \
            holder.parent.type == "class_definition":
        for item in holder.named_children:
            assignment = item.named_children[0] if item.type == "expression_statement" and item.named_children \
                else None
            if assignment is not None and assignment.type == "assignment":
                pairs.append((assignment.child_by_field_name("type"), assignment.child_by_field_name("right")))
    for annotation, default in pairs:
        for owner, call in dependency_sites(values, module, default):
            yield owner, call, "handler_method"
        owner, value = _annotated(values, module, annotation)
        for holder, call in dependency_sites(values, owner, value):
            yield holder, call, "handler_method"


def follow(values, module, call, scope, found: Found, depth=0, declared_at=None) -> None:
    """Follow one Depends(x) call to the schemes and checks it reaches."""
    positional, keywords = arguments(call)
    target = positional[0] if positional else keywords.get("dependency")
    declared_at = declared_at or _site(module, call)
    if target is None:
        target = _annotated_class(module, call)       # form: FooForm = Depends(): the annotated class (F-REQ-12)
    if target is None:
        found.unread.append(f"{module.path}:{module.line(call)}: Depends() without a dependency")
        return
    before = len(found.schemes), len(found.rejects)
    _reach(values, module, target, scope, found, depth, declared_at)
    if (len(found.schemes), len(found.rejects)) != before:
        found.declared.append((safe_text(module.text(target))[:100], _site(module, target), scope, declared_at,
                               len(found.schemes) > before[0]))


def _annotated_class(module, call):
    """The class a bare Depends() makes: the parameter's annotation (x: C = Depends()) or the first argument of the
    Annotated[C, Depends()] it is written in; None otherwise."""
    node = call.parent
    while node is not None and node.type in ("type", "type_parameter", "argument_list", "subscript", "generic_type"):
        if node.type in ("subscript", "generic_type") and node.named_children and \
                module.text(node.named_children[0]).rsplit(".", 1)[-1] == "Annotated":
            inner = [child for child in node.named_children[1:] if child.type in ("type_parameter", "type")]
            first = (inner[0].named_children if inner and inner[0].type == "type_parameter" else
                     node.named_children[1:])[:1]
            node = first[0] if first else None
            break
        node = node.parent
    else:
        node = node.child_by_field_name("type") if node is not None and node.type == "typed_default_parameter" \
            else None
    while node is not None and node.type == "type" and node.named_children:
        node = node.named_children[0]
    return node if node is not None and node.type in ("identifier", "attribute") else None


def _scheme(values, module, node):
    """(class name, auto_error) when node is a fastapi.security scheme constructor call, also of a project subclass of
    a scheme class (F-AUTH-04: it extracts the credential as its base does)."""
    if node is None or node.type != "call":
        return None
    callee = node.child_by_field_name("function")
    hit = _scheme_class(values, module, callee) if callee is not None and \
        callee.type in ("identifier", "attribute") else None
    if hit is None:
        return None
    flag = arguments(node)[1].get("auto_error")
    return hit[0], (flag is None or module.text(flag) != "False") and not hit[1]


def _scheme_class(values, module, node, depth: int = 0) -> tuple[str, bool] | None:
    """(the fastapi.security scheme class a class reference is or derives from through project classes, whether a
    project `__call__` on the way catches an exception without raising: the missing credential then goes on)."""
    name = values.external(module, node) or ""
    if name.startswith("fastapi.security") and name.rsplit(".", 1)[-1] in SCHEMES:
        return name.rsplit(".", 1)[-1], False
    found = values.resolve(module, node) if depth < DEPTH else None
    if not found or found[0] != "class":
        return None
    body = found[2].child_by_field_name("body") or found[2]
    call = next((item for item in body.named_children if item.type == "function_definition" and
                 found[1].text(item.child_by_field_name("name")) == "__call__"), None)
    quiet = call is not None and any(item.type == "except_clause" and
                                     not any(inner.type == "raise_statement" for inner in walk(item))
                                     for item in walk(call))
    bases = found[2].child_by_field_name("superclasses")
    for base in bases.named_children if bases is not None else ():
        hit = _scheme_class(values, found[1], base, depth + 1) if base.type in ("identifier", "attribute") else None
        if hit:
            return hit[0], hit[1] or quiet
    return None


def _reach(values, module, target, scope, found: Found, depth, declared_at) -> None:
    inline = _scheme(values, module, target)
    if inline:
        found.schemes.append((*inline, "", _site(module, target), declared_at, scope))
        return
    called = target.type == "call"                 # Depends(Checker("admin")): an object FastAPI calls
    written = target
    if called:
        target = target.child_by_field_name("function")
    resolved = values.resolve(module, target) if target.type in ("identifier", "attribute") else None
    if not resolved and written.type == "attribute":     # Depends(Provider().get_svc): a bound method (E-12)
        made = callable_target(values, module, written)
        resolved = made[:3] if made is not None else None
    if resolved and resolved[0] == "assign":
        scheme = _scheme(values, resolved[1], resolved[2])
        if scheme:
            found.schemes.append((*scheme, resolved[1].text(target)[:100], _site(resolved[1], resolved[2]),
                                  declared_at, scope))
            return
        value = resolved[2]                        # check = Checker(): the object is called per request
        made = values.resolve(resolved[1], value.child_by_field_name("function")) if value.type == "call" and \
            value.child_by_field_name("function").type in ("identifier", "attribute") else None
        if made and made[0] == "class":
            resolved, called = made, True
    if called and resolved and resolved[0] == "function":     # Depends(require("admin")): the function it returns
        made = callable_target(values, module, written)               # E-12: a factory's result
        resolved, called = (made[:3], made[3]) if made is not None else (None, called)
    followable = bool(resolved) and resolved[0] in ("function", "class") and not (called and resolved[0] == "function")
    text = safe_text(module.text(target))[:100]
    if not followable or depth >= DEPTH:
        found.unread.append(f"{module.path}:{module.line(target)}: dependency {text} is "
                            + (f"not followed past {DEPTH} functions" if followable else "not read"))
        return
    owner, function = resolved[1], resolved[2]
    if resolved[0] == "class":
        # FastAPI calls the dependency: a class makes an object (its __init__ runs), an object runs its __call__
        entry = "__call__" if called else "__init__"
        method = _method(owner, function, entry)
        if method is None:
            bases = function.child_by_field_name("superclasses")
            inherited = any((values.resolve(owner, base) or ("",))[0] == "class" for base in
                            (bases.named_children if bases is not None else ()) if base.type in ("identifier",
                                                                                               "attribute"))
            if called or inherited:                # the code that runs is not in this class: not read, said
                found.unread.append(f"{module.path}:{module.line(target)}: dependency {text} has no {entry} the "
                                    "scan read")
            else:                                  # a plain class / model / dataclass: its fields only
                for item in walk(function.child_by_field_name("body") or function):
                    if item.type == "assignment" and READS.search(owner.text(item.child_by_field_name("right"))):
                        found.reads.append(_site(owner, item))
            return
        function = method
    for _, call, _ in handler_dependencies(values, owner, function):
        _reach_call(values, owner, call, "callee_method", found, depth + 1, declared_at)
    names = set()
    for name, annotation, default in parameters(owner, function):
        names.add(name)
        if READS.search(owner.text(default)) or READS.search(owner.text(annotation)):
            # a Header() / Cookie() parameter named like a credential (x_token, authorization), or not
            found.reads.append({**_site(owner, default if default is not None else annotation),
                                "named": bool(CREDENTIAL_NAME.search(name))})
    _checks(values, owner, function, names, found, depth)
    touched = touches(values, owner, function)
    if touched:
        found.touched.append(touched)


def callable_target(values, module, target):
    """fastapi.md F-REQ-12 E-12: what a Depends() argument that is an expression stands for, evaluated once when the
    module runs: a factory call of the project with static arguments (the callable it returns), or a method of an
    object of a project class (Provider().get_svc, provider.get_svc). (kind, module, node, called) or None."""
    if target is None:
        return None
    if target.type == "call":
        callee = target.child_by_field_name("function")
        found = values.resolve(module, callee) if callee is not None and callee.type in ("identifier", "attribute") \
            else None
        if not found and callee is not None and callee.type == "attribute":
            # SortParam(["id"], Dag).dynamic_depends(): a method of an object made in place, a factory of its own
            method = callable_target(values, module, callee)
            found = method[:3] if method is not None else None
        if not (found and found[0] == "function"):
            return None
        inner = _returned_function(found[1], found[2])   # the same function whatever the arguments
        if inner is not None:
            return "function", found[1], inner, False
        made = Factory(values).result(module, target, found[1], found[2])
        return (made.kind, made.module, made.node, made.called) if made is not None else None
    if target.type != "attribute":
        return None
    holder, owner = target.child_by_field_name("object"), module
    if holder.type in ("identifier", "attribute"):
        found = values.resolve(module, holder)
        if found and found[0] == "class":                # Depends(LimitFilter.depends): a class or static method
            method = _method(found[1], found[2], module.text(target.child_by_field_name("attribute")))
            decorators = {found[1].text(item).lstrip("@").strip() for item in method.parent.named_children
                          if item.type == "decorator"} if method is not None and \
                method.parent.type == "decorated_definition" else set()
            return ("function", found[1], method, False) if decorators & {"classmethod", "staticmethod"} else None
        if holder.type != "identifier":
            return None
        if not (found and found[0] == "assign"):      # provider = Provider(); Depends(provider.get_svc)
            return None
        owner, holder = found[1], found[2]
    if holder.type != "call" or holder.child_by_field_name("function").type not in ("identifier", "attribute"):
        return None
    cls = values.resolve(owner, holder.child_by_field_name("function"))
    method = _method(cls[1], cls[2], module.text(target.child_by_field_name("attribute"))) \
        if cls and cls[0] == "class" else None
    return ("function", cls[1], method, False) if method is not None else None


def _returned_function(module, factory):
    """The function a dependency factory defines in its body and returns on every return; None otherwise."""
    body = factory.child_by_field_name("body") or factory
    nested = {module.text(item.child_by_field_name("name")): item for item in body.named_children
              if item.type == "function_definition"}
    returns, stack = [], list(body.named_children)
    while stack:
        node = stack.pop()
        if node.type in ("function_definition", "lambda", "class_definition"):
            continue
        if node.type == "return_statement":
            returns.append(module.text(node.named_children[0]) if node.named_children else "")
        stack.extend(node.named_children)
    return nested[returns[0]] if returns and len(set(returns)) == 1 and returns[0] in nested else None


def _method(module, cls, name: str):
    """A method the class body defines (decorated or not)."""
    for item in (cls.child_by_field_name("body") or cls).named_children:
        item = item.child_by_field_name("definition") if item.type == "decorated_definition" else item
        if item is not None and item.type == "function_definition" and \
                module.text(item.child_by_field_name("name")) == name:
            return item
    return None


def _checks(values, module, function, names, found: Found, depth, helper=False) -> None:
    """Verification calls, rejections, header reads and None-branches in a dependency (or a helper it calls)."""
    for item in walk(function.child_by_field_name("body") or function):
        if item.type == "call":
            callee = item.child_by_field_name("function")
            external = values.external(module, callee)
            if external in VERIFY:
                found.verified.append(_site(module, item))
            elif external is not None:
                positional, keywords = arguments(item)
                if any(module.text(arg).split(".", 1)[0] in names for arg in [*positional, *keywords.values()]):
                    found.opaque.append({**_site(module, item), "call": external})
            elif depth < DEPTH and callee is not None and callee.type in ("identifier", "attribute"):
                target = values.resolve(module, callee)        # a helper, and the helpers it calls
                if target and target[0] == "function" and target[2] != function:
                    swallowed = _swallowed(module, item, function)
                    present = _under_presence(module, item, function, names)
                    into = Found() if swallowed or present else found
                    _checks(values, target[1], target[2], {name for name, *_ in parameters(target[1], target[2])},
                            into, depth + 1, helper=True)
                    if swallowed:          # `try: return get_user(token) except Exception: return None`
                        found.verified += into.verified
                        found.skipped.append(_site(module, item))
                    elif present:          # `if usr: check(usr)`: the helper runs only with the credential given,
                        for name in vars(into):   # so its rejection of a missing one never fires here
                            getattr(found, name).extend(
                                {**site, "absent": False} if name == "rejects" else site for site in getattr(into, name))
        elif item.type == "raise_statement" and _swallowed(module, item, function):
            continue                       # raised into an except clause that lets the request go on
        elif item.type == "raise_statement" and (REJECT_ANY.search(module.text(item)) or
                                                 _exception_status(values, module, item)):
            kind = _kind(module.text(item)) if REJECT_ANY.search(module.text(item)) else \
                _exception_status(values, module, item)
            # A3: a rejection after comparing or looking up the credential verifies it; one only on its absence
            # (`if not creds: raise`) enforces presence (A5)
            # (A3 names 401 / 403: another status, `if item_id > 100: raise HTTPException(404)`, verifies nothing)
            absent = kind != "other" and _absence(module, item, names)
            found.rejects.append({**_site(module, item), "kind": kind, "verifies": kind != "other" and not absent,
                                  "absent": absent})
        elif not helper and item.type == "attribute" and re.fullmatch(r"\w+\.(headers|cookies)", module.text(item)):
            found.reads.append(_site(module, item))
        elif not helper and item.type in ("if_statement", "conditional_expression"):
            _none_branch(module, item, names, found)


PRESENT_FIRST = re.compile(r"^\(?\s*(\w+)(?:\s+is\s+not\s+None)?\s*(?:\)\s*)?(?:\band\b|$)")


def _under_presence(module, node, function, names) -> bool:
    """Whether node runs only when a credential parameter is given: in the block of `if usr:` / `if token and
    allowed():` / `elif usr is not None:`, inside function."""
    current = node
    while current is not None and current != function:
        parent = current.parent
        if parent is not None and parent.type in ("if_statement", "elif_clause") and                 current == parent.child_by_field_name("consequence"):
            match = PRESENT_FIRST.match(module.text(parent.child_by_field_name("condition")))
            if match and match.group(1) in names:
                return True
        current = parent
    return False


BROAD_EXCEPTIONS = re.compile(r"(?:\w+\.)?(?:Exception|BaseException|HTTPException)")


def _swallowed(module, node, function) -> bool:
    """Whether node runs in a try body whose except clause catches every rejection (bare, Exception, HTTPException)
    and raises nothing: whatever the node rejects with, the request goes on."""
    current = node
    while current is not None and current != function:
        parent = current.parent
        if parent is not None and parent.type == "try_statement" and current == parent.child_by_field_name("body"):
            for clause in parent.named_children:
                if clause.type != "except_clause":
                    continue
                caught = [child for child in clause.named_children if child.type != "block"]
                broad = not caught or BROAD_EXCEPTIONS.fullmatch(module.text(caught[0]).split(" as ")[0].strip())
                if broad and not any(item.type == "raise_statement" for item in walk(clause)):
                    return True
        current = parent
    return False


STATUS_FIELDS = {"code", "status_code", "status", "http_status"}


def _exception_status(values, module, raise_node, depth: int = 0) -> str | None:
    """F-AUTH-07: "401" / "403" when the raised class is a project exception whose class (or a project base class)
    sets a status field to 401 / 403 (`class Unauthorized(AppError): code = 401`)."""
    value = raise_node.named_children[0] if raise_node.named_children else None
    value = value.child_by_field_name("function") if value is not None and value.type == "call" else value
    found = values.resolve(module, value) if value is not None and value.type in ("identifier", "attribute") else None
    while found and found[0] == "class" and depth < DEPTH:
        owner, cls = found[1], found[2]
        for statement in (cls.child_by_field_name("body") or cls).named_children:
            assignment = statement.named_children[0] if statement.type == "expression_statement" and \
                statement.named_children else None
            if assignment is not None and assignment.type == "assignment" and \
                    owner.text(assignment.child_by_field_name("left")) in STATUS_FIELDS:
                text = owner.text(assignment.child_by_field_name("right"))
                return _kind(text) if re.fullmatch(r"40[13]|(?:status\.)?HTTP_40[13]_\w+", text) else None
        # super().__init__(status_code=401) / self.status_code = 401 in the class's __init__ (review of #165)
        init = _method(owner, cls, "__init__")
        for item in walk(init) if init is not None else ():
            value = None
            if item.type == "call" and owner.text(item.child_by_field_name("function")).endswith(".__init__"):
                positional, keywords = arguments(item)
                value = next((keywords[key] for key in STATUS_FIELDS if key in keywords),
                             positional[0] if positional else None)
            elif item.type == "assignment" and owner.text(item.child_by_field_name("left")) in \
                    {f"self.{key}" for key in STATUS_FIELDS}:
                value = item.child_by_field_name("right")
            if value is not None and re.fullmatch(r"40[13]|(?:status\.)?HTTP_40[13]_\w+", owner.text(value)):
                return _kind(owner.text(value))
        bases = cls.child_by_field_name("superclasses")
        base = next((item for item in (bases.named_children if bases is not None else ())
                     if item.type in ("identifier", "attribute")), None)
        found, depth = (values.resolve(owner, base) if base is not None else None), depth + 1
    return None


def _absence(module, raise_node, names) -> bool:
    """The raise is in the body of `if not <param>:` / `if <param> is None:` on a dependency parameter, or in the
    else of `if <param>:` / `if <param> is not None:`."""
    node, child = raise_node.parent, raise_node
    while node is not None and node.type not in ("if_statement", "function_definition"):
        node, child = node.parent, node
    if node is None or node.type != "if_statement":
        return False
    condition = module.text(node.child_by_field_name("condition"))
    block = node.child_by_field_name("consequence")
    if block is not None and child.start_byte == block.start_byte and child.end_byte == block.end_byte:
        match = NONE_TEST.match(condition)
        return bool(match) and (match.group(1) or match.group(2)) in names
    match = PRESENT_TEST.match(condition)
    return child.type == "else_clause" and bool(match) and match.group(1) in names


def _none_branch(module, node, names, found: Found) -> None:
    """`if creds is None: return None` / `... if creds else None`: the request goes on without the credential."""
    if node.type == "conditional_expression":
        parts = node.named_children
        # `check(creds) if creds else None` / `else ""`: the check only with the credential, a literal in its place
        # otherwise, the request goes on (A4'); `True if creds else False` checks nothing
        if len(parts) == 3 and module.text(parts[1]) in names and parts[0].type in ("call", "await") and \
                parts[2].type in ("none", "string", "integer", "false", "list", "dictionary", "tuple"):
            found.skipped.append(_site(module, node))
        return
    condition = module.text(node.child_by_field_name("condition"))
    match = NONE_TEST.match(condition)
    name = match and (match.group(1) or match.group(2))
    block = node.child_by_field_name("consequence")
    if name in names and block is not None and any(item.type == "return_statement" for item in walk(block)) \
            and not any(item.type == "raise_statement" for item in walk(block)):
        found.skipped.append(_site(module, node))
        return
    # `if creds: return check(creds)` then `return None` / `return ""`: the if-statement form of
    # `check(creds) if creds else None`, the request goes on without the credential
    match = PRESENT_TEST.match(condition)
    after = node.next_named_sibling
    # `if token: return ...` / `if usr: return ...` / `return None`: another way in may come between, the
    # request still goes on without either
    while after is not None and after.type == "if_statement" and after.child_by_field_name("alternative") is None:
        after = after.next_named_sibling
    if match and match.group(1) in names and block is not None and node.child_by_field_name("alternative") is None \
            and block.named_children and block.named_children[-1].type == "return_statement" \
            and after is not None and after.type == "return_statement" and \
            (not after.named_children or after.named_children[0].type in
             ("none", "string", "integer", "false", "list", "dictionary", "tuple")):
        found.skipped.append(_site(module, node))


def _reach_call(values, module, call, scope, found, depth, declared_at) -> None:
    positional, keywords = arguments(call)
    target = positional[0] if positional else keywords.get("dependency")
    if target is not None:
        _reach(values, module, target, scope, found, depth, declared_at)


def decorator(values, module, node, found: Found) -> None:
    """Another decorator of the handler: starlette @requires, or a project decorator that rejects (A9 otherwise)."""
    expression = node.named_children[0] if node.named_children else None
    callee = expression.child_by_field_name("function") if expression is not None and expression.type == "call" \
        else expression
    if callee is None or callee.type not in ("identifier", "attribute"):
        found.unread.append(f"{module.path}:{module.line(node)}: decorator {safe_text(module.text(node))[:80]} is "
                            "not read")
        return
    name = values.external(module, callee)
    if name in ("starlette.authentication.requires", "fastapi.security.requires"):
        found.required.append(("requires", _site(module, node), "credential_check", "handler_method"))
        return
    target = values.resolve(module, callee)
    if not (target and target[0] == "function"):
        found.unread.append(f"{module.path}:{module.line(node)}: decorator {safe_text(module.text(callee))[:80]} is "
                            "not read")
        return
    owner, function = target[1], target[2]
    text = owner.text(function)
    rejects = [item for item in walk(function) if item.type in ("raise_statement", "return_statement")
               and REJECT.search(owner.text(item))]
    names = {name for item in walk(function) if item.type == "function_definition"
             for name, *_ in parameters(owner, item)} - {"self", "cls"}
    handed = None if rejects else _handed(values, owner, function, names, set())
    if rejects:
        found.required.append((safe_text(module.text(callee))[:80],
                               _site(owner, rejects[0]), _kind(owner.text(rejects[0])), "handler_method"))
    elif handed and handed[0] == "reject":
        found.required.append((safe_text(module.text(callee))[:80], _site(owner, function), handed[1],
                               "handler_method"))
    elif handed:
        found.unread.append(f"{owner.path}:{owner.line(function)}: decorator {safe_text(module.text(callee))[:80]} "
                            + handed[1])
    elif CREDENTIAL.search(text):
        found.unread.append(f"{owner.path}:{owner.line(function)}: decorator {safe_text(module.text(callee))[:80]} "
                            "reads a "
                            "credential and its rejection was not read")
    touched = touches(values, owner, function)
    if touched:
        found.touched.append(touched)


# who the caller is, as a middleware leaves it on the request: request.user / .auth, request.state.user
IDENTITY = re.compile(r"\w+\.(?:user|auth|state\.\w*(?:user|principal|identity|claims|auth|token|jwt|"
                      r"account|subject|scope|permission|role)\w*)", re.IGNORECASE)
SCOPE_IDENTITY = re.compile(r"""\w+\.scope\[\s*["'](?:user|auth)["']\s*\]""")
# a credential by its name (header / cookie key, parameter or local name); a bare .headers / .cookies read is not one
CREDENTIAL_NAME = re.compile(r"\.user\b|authori[sz]ation|token|credential|api[_-]?key|session", re.IGNORECASE)
# a login takes the password in its own form or body (OAuth2PasswordRequestForm, password: str, body.password)
LOGIN_FORM = re.compile(r"\bOAuth2PasswordRequestForm\w*\b")


def _password_form(values, module, annotation) -> bool:
    """Whether a parameter's type is a project class taking a password: a login form of its own
    (`data: CredentialsRequestForm = Depends()`, its __init__ taking `password: str = Form(...)`), or a model with a
    password field."""
    node = annotation.named_children[0] if annotation.type == "type" and annotation.named_children else annotation
    if node.type in ("subscript", "generic_type") and module.text(node).split("[", 1)[0].endswith("Annotated"):
        inner = [item for item in walk(node) if item.type in ("identifier", "attribute") and item.parent != node
                 and not module.text(item).endswith("Annotated")]
        node = inner[0] if inner else node                   # Annotated[LoginForm, Depends()]
    found = values.resolve(module, node) if node.type in ("identifier", "attribute") else None
    if not (found and found[0] == "class"):
        return False
    owner, cls = found[1], found[2]
    for item in (cls.child_by_field_name("body") or cls).named_children:
        if item.type == "function_definition" and owner.text(item.child_by_field_name("name")) == "__init__" and \
                any(name in ("password", "passwd") for name, *_ in parameters(owner, item)):
            return True
        if item.type == "expression_statement" and item.named_children and \
                item.named_children[0].type == "assignment" and \
                owner.text(item.named_children[0].child_by_field_name("left")) in ("password", "passwd"):
            return True
    return False


def _credential_parameter(values, module, name, annotation, default) -> bool:
    """A handler parameter that is a credential: named like one, a Header / Cookie of a credential name, Security(),
    or Depends() on a fastapi.security scheme."""
    text = module.text(default) + module.text(annotation)
    if CREDENTIAL_NAME.search(name) or re.search(r"\bSecurity\s*\(", text) or \
            re.search(r"\b(?:Header|Cookie)\s*\(", text) and CREDENTIAL_NAME.search(text):
        return True
    for owner, node in [*dependency_sites(values, module, default),
                        *dependency_sites(values, *_annotated(values, module, annotation))]:
        positional, keywords = arguments(node)
        target = positional[0] if positional else keywords.get("dependency")
        if target is None:
            continue
        if _scheme(values, owner, target):
            return True
        resolved = values.resolve(owner, target) if target.type in ("identifier", "attribute") else None
        if resolved and resolved[0] == "assign" and _scheme(values, resolved[1], resolved[2]):
            return True
    return False


def _verifies(values, module, try_statement, names) -> bool:
    """The try body calls a verification (jwt.decode ...) on a credential."""
    for node in walk(try_statement.child_by_field_name("body") or try_statement):
        if node.type != "call" or values.external(module, node.child_by_field_name("function")) not in VERIFY:
            continue
        arguments_node = node.child_by_field_name("arguments")
        if arguments_node is not None and (CREDENTIAL_NAME.search(module.text(arguments_node)) or any(
                item.type == "identifier" and module.text(item) in names for item in walk(arguments_node))):
            return True
    return False


def handler_checks(values, module, function, found: Found) -> None:
    """401 / 403 raised by the handler itself (F-AUTH-13): under a condition on a credential (a credential parameter
    of the handler, a local read from request.headers / cookies under a credential name, or a credential named in the
    condition) required; in an except clause guarding a verification call on a credential required; under another
    condition, some branch (partial); in another except clause or with no condition, not a credential check the scan
    can tell (unread: the access is unknown)."""
    body = function.child_by_field_name("body") or function
    names = set()
    requests = {name for name, annotation, _ in parameters(module, function)
                if name in ("request", "req") or annotation is not None and
                re.search(r"\b(?:Request|HTTPConnection|WebSocket)$", module.text(annotation))}
    for name, annotation, default in parameters(module, function):
        if _credential_parameter(values, module, name, annotation, default):
            names.add(name)
            found.handler_reads.append(_site(module, default if default is not None else annotation
                                             if annotation is not None else function))
    for node in walk(body):
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        read = module.text(right) if node.type == "assignment" and left is not None and \
            left.type == "identifier" else ""
        if re.search(r"\.(?:headers|cookies)\b", read) and CREDENTIAL_NAME.search(read):
            names.add(module.text(left))
        # request.headers.get("authorization") / request.cookies["session"] read anywhere in the handler (a response
        # header the handler sets is no read)
        # request.user / request.auth (Starlette AuthenticationMiddleware) and request.state.user (a middleware's
        # result): who the caller is, read by the handler (review of #165)
        if node.type == "attribute" and IDENTITY.fullmatch(module.text(node)) and \
                module.text(node).split(".", 1)[0] in requests:
            found.handler_reads.append(_site(module, node))
        # request.scope["user"] / ["auth"]: what AuthenticationMiddleware sets, read without the property
        if node.type == "subscript" and SCOPE_IDENTITY.fullmatch(module.text(node)) and \
                module.text(node).split(".", 1)[0] in requests:
            found.handler_reads.append(_site(module, node))
        if node.type in ("call", "subscript") and re.match(r"\w+\.(?:headers|cookies)\b", module.text(node)) and \
                CREDENTIAL_NAME.search(module.text(node)) and not (
                    node.parent is not None and node.parent.type == "assignment" and
                    node.parent.child_by_field_name("left") is not None and
                    node.parent.child_by_field_name("left").start_byte == node.start_byte):
            found.handler_reads.append(_site(module, node))
    listed = parameters(module, function)
    login = any(name in ("password", "passwd") or any(node is not None and LOGIN_FORM.search(module.text(node))
                                                      for node in (annotation, default))
                for name, annotation, default in listed) or any(
        re.search(rf"\b{re.escape(name)}\.password\b", module.text(body)) for name, *_ in listed) or any(
        _password_form(values, module, annotation) for _, annotation, _ in listed if annotation is not None)
    answers = set()                                  # "file:line" of a login's answer to a wrong password
    for item in walk(body):
        if not _handler_rejection(module, item):
            continue
        branch = item.parent
        while branch is not None and branch != function and \
                branch.type not in ("if_statement", "elif_clause", "except_clause", "except_group_clause"):
            branch = branch.parent
        inside = branch is not None and branch != function
        if inside and branch.type in ("except_clause", "except_group_clause") and branch.parent is not None and \
                _verifies(values, module, branch.parent, names):
            found.required.append(("handler", _site(module, item), _kind(module.text(item)), "handler_method"))
            continue
        condition = branch.child_by_field_name("condition") if inside and \
            branch.type in ("if_statement", "elif_clause") else None
        if condition is None:
            where = "in an except clause" if inside else "with no condition"
            verb = "raises" if item.type == "raise_statement" else "answers"
            found.unread.append(f"{module.path}:{module.line(item)}: the handler {verb} {_kind(module.text(item))} "
                                f"{where}; whether that is a credential check is not known")
            continue
        on_credential = CREDENTIAL_NAME.search(module.text(condition)) or any(
            node.type == "identifier" and module.text(node) in names for node in walk(condition))
        if login and not any(node.type == "identifier" and module.text(node) in names for node in walk(condition)) \
                and not re.search(r"\.(?:headers|cookies)\b", module.text(condition)):
            answers.add(f"{module.path}:{module.line(item)}")
            continue        # a login answering a wrong password sent in its body: no credential the route requires
        # F-AUTH-13: a 401 (the request is not authenticated) checked on the handler's unconditional path
        if on_credential or _kind(module.text(item)) == "401" and _unconditional(function, branch):
            found.required.append(("handler", _site(module, item), _kind(module.text(item)), "handler_method"))
        else:
            found.partial.append(_site(module, item))
    # a project function the handler hands the request (or a credential) to, rejecting or reading a credential:
    # `user = get_current_user(request)` raising 401 is a check whose condition is not read, not a public route
    handed = _handed(values, module, body, requests | names, set(), project_only=True)
    if handed:
        found.unread.append(f"{module.path}:{module.line(function)}: the handler " + (
            f"hands the request to a project function that answers {handed[1]}" if handed[0] == "reject" else
            handed[1]) + "; when it rejects is not read")
    _handler_uses(values, module, function, found, names)
    touched = touches(values, module, function)
    if touched and ":".join(touched.split(":")[:2]) not in answers:
        found.touched.append(touched)


def _handler_rejection(module, item) -> bool:
    """A 401 / 403 the handler gives: raised, returned (return JSONResponse(status_code=401)) or set on the response
    (response.status_code = 401)."""
    if item.type in ("raise_statement", "return_statement"):
        return bool(REJECT.search(module.text(item)))
    if item.type == "assignment":
        left, right = item.child_by_field_name("left"), item.child_by_field_name("right")
        return left is not None and right is not None and module.text(left).endswith(".status_code") and \
                bool(REJECT.search(module.text(right)))
    return False


def _handler_uses(values, module, function, found: Found, names: set) -> None:
    """A2: the value a scheme parameter of the handler gives (token = Depends(oauth2)), or another credential the
    handler reads (names), handed to a call in the handler: a verification call verifies it; another library's
    function leaves verification unknown (opaque)."""
    schemed = set(names)
    for name, _, default in parameters(module, function):
        for owner, call in dependency_sites(values, module, default):
            positional, keywords = arguments(call)
            target = positional[0] if positional else keywords.get("dependency")
            resolved = values.resolve(owner, target) if target is not None and \
                target.type in ("identifier", "attribute") else None
            if _scheme(values, owner, target) or resolved and resolved[0] == "assign" and \
                    _scheme(values, resolved[1], resolved[2]):
                schemed.add(name)
    for item in walk(function.child_by_field_name("body") or function) if schemed else ():
        if item.type != "call":
            continue
        external = values.external(module, item.child_by_field_name("function"))
        positional, keywords = arguments(item)
        if external is None or not any(module.text(arg).split(".", 1)[0] in schemed
                                       for arg in [*positional, *keywords.values()]):
            continue
        if external in VERIFY:
            found.verified.append(_site(module, item))
        else:
            found.opaque.append({**_site(module, item), "call": external})


def _unconditional(function, branch) -> bool:
    """The if statement runs on every request of the handler: no branch, loop or except clause around it, and no
    return before it (if public: return {} skips the check on some requests)."""
    if branch.type != "if_statement":
        return False
    nested = ("function_definition", "lambda", "class_definition")
    node = branch.parent
    while node is not None and node != function:
        if node.type in ("if_statement", "elif_clause", "else_clause", "for_statement", "while_statement",
                         "except_clause", "except_group_clause", "finally_clause", "match_statement", "case_clause",
                         *nested):
            return False
        node = node.parent
    if node is None:
        return False
    stack = list((function.child_by_field_name("body") or function).named_children)
    while stack:
        item = stack.pop()
        if item.start_byte >= branch.start_byte or item.type in nested:
            continue
        if item.type == "return_statement":        # an answer before the check (a raise before it rejects anyway)
            return False
        stack.extend(item.named_children)
    return True


MIDDLEWARE_ENTRY = {"class": ("dispatch", "__call__"), "backend": ("authenticate",)}


def _class_named(values, module, node):
    """values.resolve, and a class written in the function the name is used in (`def configure(app): class
    Guard(BaseHTTPMiddleware): ...; app.add_middleware(Guard)`)."""
    found = values.resolve(module, node)
    scope = _enclosing_function(node) if not found and node.type == "identifier" else None
    while scope is not None and scope.type == "function_definition":
        local = next((item for item in walk(scope.child_by_field_name("body") or scope)
                      if item.type == "class_definition" and _enclosing_function(item) == scope and
                      module.text(item.child_by_field_name("name")) == module.text(node)), None)
        if local is not None:
            return "class", module, local
        scope = _enclosing_function(scope)
    return found


def project_function(values, kind, module, node):
    """(module, function) a project middleware runs per request: the decorated function, its class's dispatch /
    __call__, or a project AuthenticationBackend's authenticate (kind "backend", AuthenticationMiddleware(backend=));
    None for a library middleware or one not found."""
    if kind == "function":
        return module, node
    if node is not None and node.type == "call" and kind == "backend":
        node = node.child_by_field_name("function")
    if node is None or values.external(module, node) is not None or node.type not in ("identifier", "attribute"):
        return None
    target = _class_named(values, module, node)
    if not (target and target[0] == "class"):
        return None
    function = next((item for name in MIDDLEWARE_ENTRY[kind] for item in walk(target[2])
                     if item.type == "function_definition" and target[1].text(item.child_by_field_name("name")) == name),
                    None)
    return (target[1], function) if function is not None else None


def middleware(values, kind, module, node, site) -> Middleware:
    """What one middleware does to requests: per literal path, pass through or reject without a credential."""
    if kind == "backend":                              # judged with its AuthenticationMiddleware entry
        return Middleware(site, "authentication backend")
    if kind == "class":
        name = values.external(module, node) if node is not None else None
        if name is not None:
            short = name.rsplit(".", 1)[-1]
            if short in QUIET:
                return Middleware(site, short)
            return Middleware(site, short, authentication=True) if short == AUTHENTICATION else \
                Middleware(site, short, unknown=f"middleware {short} at {site['file']}:{site['line']} is not read")
        target = _class_named(values, module, node) if node is not None and \
            node.type in ("identifier", "attribute") else None
        if not (target and target[0] == "class"):
            return Middleware(site, safe_text(module.text(node))[:80] if node is not None else "?",
                              unknown=f"middleware at {site['file']}:{site['line']} is not read")
        module, node = target[1], next((item for item in walk(target[2]) if item.type == "function_definition" and
                                        target[1].text(item.child_by_field_name("name")) in ("dispatch", "__call__")),
                                       None)
        if node is None:
            return Middleware(site, "?", unknown=f"middleware at {site['file']}:{site['line']} has no dispatch")
    found = Middleware(site, module.text(node.child_by_field_name("name"))[:80])
    names = [name for name, *_ in parameters(module, node) if name not in ("self", "cls")]
    requests, nexts = set(names[:1]), {*names[1:2], "self.app"}
    # names holding the request path (url_path = get_route_path(scope)), and constants a path is tested against
    subjects = {"request.url.path"} | {match[1] for match in PATH_ASSIGN.finditer(module.text(node))}

    def constant(name: str) -> str | None:
        target = values.resolve_name(module, name) if re.fullmatch(r"[A-Za-z_]\w*", name) else None
        return target[1].text(target[2]) if target and target[0] == "assign" else None
    # a header the middleware sets on its response (`resp.headers["x-app"] = "1"`) is no credential it reads
    read = _credential_text(module.text(node))
    for statement in (node.child_by_field_name("body") or node).named_children:
        text = module.text(statement)
        handed = _handed(values, module, statement, requests, nexts)
        if handed and handed[0] == "unknown":
            found.unknown = found.unknown or f"middleware {found.name} at {site['file']}:{site['line']} {handed[1]}"
        if handed and handed[0] == "reject":
            text += f" {handed[1]}"          # the kind it rejects with, read as if written here
            found.verifies = found.verifies or handed[2]
        if statement.type == "if_statement":
            condition = module.text(statement.child_by_field_name("condition"))
            predicate = path_predicate(condition, subjects, constant)
            block = module.text(statement.child_by_field_name("consequence"))
            if predicate is not None and "call_next" in block and not REJECT.search(block):
                found.exempt.append(predicate)
                continue
            if predicate is not None and REJECT.search(text):
                found.when.append(predicate)
                continue
            nested = [module.text(item.child_by_field_name("condition")) for item in walk(statement)
                      if item.type in ("if_statement", "elif_clause")]
            if REJECT.search(text) and any(PATH_WORD.search(item) for item in nested) or \
                    ("url.path" in condition or SCOPE_PATH.search(condition)) and \
                    (REJECT.search(text) or PASSES_ON.search(block)):
                # a rejection only on some paths, which are not read, or a way around the rest on them: not a check
                # of every route (a block that only rewrites the path, scope["path"] = "/static" + ..., is neither)
                found.unknown = found.unknown or f"middleware {found.name} at {site['file']}:{site['line']} " \
                    "decides by a path condition that is not a literal"
                continue
        # a rejection by a middleware reading no credential (an IP block list) is no authentication
        if REJECT.search(text) and found.everywhere is None and \
                (CREDENTIAL.search(read) or handed and handed[0] == "reject"):
            found.everywhere = {**_site(module, statement), "kind": _kind(text)}
    found.verifies = found.verifies or any(
        item.type == "call" and values.external(module, item.child_by_field_name("function")) in VERIFY
        for item in walk(node))
    if found.everywhere is None and not found.when and CREDENTIAL.search(read):
        found.unknown = found.unknown or f"middleware {found.name} at {site['file']}:{site['line']} reads a " \
            "credential and no rejection was read"
    found.touched = touches(values, module, node)
    return found


BUILTINS = frozenset(dir(builtins))


def _instance_method(values, module, callee):
    """The project method `name.method` calls when name is an instance of a project class, assigned
    (`auth = Auth()`) or a parameter annotated with the class (`svc: ItemService = Depends(get_service)`):
    (module, function); "library" for an external callee, a builtin or an instance of an external class; None
    otherwise."""
    if values.external(module, callee) is not None or callee.type == "identifier" and \
            module.text(callee) in BUILTINS and values.resolve(module, callee) is None:   # isinstance(request, X)
        return "library"
    receiver = callee.child_by_field_name("object") if callee.type == "attribute" else None
    if receiver is None or receiver.type != "identifier":
        return None
    owner, cls_node = module, None
    scope = callee.parent
    while scope is not None and scope.type != "function_definition":
        scope = scope.parent
    annotations = {name: annotation for name, annotation, _ in parameters(module, scope)} if scope is not None else {}
    if annotations.get(module.text(receiver)) is not None:
        cls_node = annotations[module.text(receiver)]
        cls_node = cls_node.named_children[0] if cls_node.type == "type" and cls_node.named_children else cls_node
    else:
        found = values.resolve(module, receiver)
        if not (found and found[0] == "assign" and found[2].type == "call"):
            return None
        owner, cls_node = found[1], found[2].child_by_field_name("function")
    if cls_node is None or cls_node.type not in ("identifier", "attribute"):
        return None
    if values.external(owner, cls_node) is not None:
        return "library"
    cls = values.resolve(owner, cls_node)
    if not (cls and cls[0] == "class"):
        return None
    method = _method(cls[1], cls[2], module.text(callee.child_by_field_name("attribute")))
    return (cls[1], method) if method is not None else None


def _local_response(values, module, name) -> bool:
    """Whether a name is given, in its function, only a library response (`response = JSONResponse(...)`): calling it
    sends that response, whose status is read where it is built."""
    scope = name.parent
    while scope is not None and scope.type != "function_definition":
        scope = scope.parent
    given = [item.child_by_field_name("right") for item in walk(scope) if item.type == "assignment" and
             module.text(item.child_by_field_name("left")) == module.text(name)] if scope is not None else []

    def response(item) -> bool:
        callee = item.child_by_field_name("function") if item is not None and item.type == "call" else None
        if callee is None:
            return False
        if (values.external(module, callee) or "").endswith("Response"):
            return True
        made = _called(values, module, callee)          # self._response_by_accepted_type(...) -> HTMLResponse
        returns = made[1].child_by_field_name("return_type") if made is not None else None
        return returns is not None and all(re.search(r"Response$", part.strip())
                                           for part in made[0].text(returns).split("|"))
    return bool(given) and all(response(item) for item in given)


def _handed(values, module, node, requests: set, nexts: set, depth: int = 0, project_only: bool = False):
    """What the calls in node that are handed the request do (a middleware delegating its check, `await
    check(request)`): ("reject", "401" / "403", verifies) when a project function on the way rejects; ("unknown", why)
    when the request goes to a function the scan does not read (a library's, a method not resolved, too deep) or one
    reads a credential and no rejection was read; None when nothing is handed on or what is read rejects nothing and
    reads no credential."""
    unknown = None
    for item in walk(node):
        if item.type != "call":
            continue
        callee = item.child_by_field_name("function")
        positional, keywords = arguments(item)
        if callee is None or module.text(callee) in nexts or \
                not any(module.text(arg) in requests for arg in [*positional, *keywords.values()]):
            continue
        text = safe_text(module.text(callee))[:80]
        external = values.external(module, callee)
        target = values.resolve(module, callee) if external is None and callee.type in ("identifier", "attribute") \
            else None
        if not (target and target[0] == "function") and callee.type == "attribute" and \
                module.text(callee.child_by_field_name("object")) in ("self", "cls"):
            method = _called(values, module, callee)            # await self._reject(scope, receive, send)
            target = ("function", *method) if method is not None else target
        if callee.type == "identifier" and _local_response(values, module, callee):
            continue          # `response = JSONResponse(..., status_code=413); await response(scope, receive, send)`
        if project_only and not (target and target[0] == "function") and depth < DEPTH:
            # a handler hands the request to libraries all the time (templates, limits): an object built by a
            # library class is skipped; a project class's method (auth.verify(request)) is followed; what is not
            # resolved at all is not read (unknown)
            method = _instance_method(values, module, callee)
            # request.session.setdefault(...): a method of the request itself (Starlette's), no check
            if method == "library" or module.text(callee).split(".", 1)[0] in requests:
                continue
            if method is not None:
                target = ("function", *method)
        if not (target and target[0] == "function") or depth >= DEPTH:
            unknown = unknown or (f"hands the request to {text} at {module.path}:{module.line(item)}, which is not "
                                  "read")
            continue
        owner, function = target[1], target[2]
        body = function.child_by_field_name("body") or function
        rejects = [inner for inner in walk(body) if _handler_rejection(owner, inner) or
                   inner.type == "raise_statement" and _exception_status(values, owner, inner)]
        verifies = any(inner.type == "call" and values.external(owner, inner.child_by_field_name("function")) in VERIFY
                       for inner in walk(body))
        if rejects:
            kind = _kind(owner.text(rejects[0])) if REJECT.search(owner.text(rejects[0])) else \
                _exception_status(values, owner, rejects[0])
            return "reject", kind, verifies
        inner_names = {name for name, *_ in parameters(owner, function)} - {"self", "cls"}
        deeper = _handed(values, owner, body, inner_names, set(), depth + 1, project_only)
        if deeper and deeper[0] == "reject":
            return deeper
        if deeper or CREDENTIAL.search(_credential_text(owner.text(body))):
            unknown = unknown or (deeper[1] if deeper else f"hands the request to {text}, which reads a credential "
                                                             "and rejects nothing the scan read")
    return ("unknown", unknown) if unknown else None


def route_class(values, module, node, site) -> Middleware | None:
    """APIRouter(route_class=C): a project APIRoute subclass whose get_route_handler wraps every route of the router
    (the FastAPI docs' custom route class); it rejects (required), is not read (unknown) or does neither (None)."""
    name = values.external(module, node) if node is not None else None
    if name is not None and name.rsplit(".", 1)[-1] == "APIRoute":
        return None
    text = safe_text(module.text(node))[:80] if node is not None else "?"
    target = values.resolve(module, node) if node is not None and node.type in ("identifier", "attribute") else None
    if not (target and target[0] == "class"):
        return Middleware(site, text, unknown=f"route class {text} at {site['file']}:{site['line']} is not read")
    owner, cls = target[1], target[2]
    method = _method(owner, cls, "get_route_handler")
    if method is None:
        return Middleware(site, text, unknown=f"route class {text} at {site['file']}:{site['line']} defines no "
                                              "get_route_handler the scan read")
    rejects = [item for item in walk(method) if _handler_rejection(owner, item) or
               item.type == "raise_statement" and _exception_status(values, owner, item)]
    requests = {name for item in walk(method) if item.type == "function_definition"
                for name, *_ in parameters(owner, item)} - {"self", "cls"}
    # the wrapped handler itself (original = super().get_route_handler()) is the route, not a check
    nexts = {owner.text(item.child_by_field_name("left")) for item in walk(method) if item.type == "assignment"
             and "get_route_handler" in owner.text(item.child_by_field_name("right"))}
    handed = None if rejects else _handed(values, owner, method, requests, nexts)
    verifies = any(item.type == "call" and values.external(owner, item.child_by_field_name("function")) in VERIFY
                   for item in walk(method))
    if rejects or handed and handed[0] == "reject":
        kind = (_kind(owner.text(rejects[0])) if REJECT.search(owner.text(rejects[0])) else
                _exception_status(values, owner, rejects[0])) if rejects else handed[1]
        return Middleware(site, text, everywhere={**_site(owner, rejects[0] if rejects else method), "kind": kind},
                          verifies=verifies or bool(handed and handed[2]))
    if handed or CREDENTIAL.search(_credential_text(owner.text(method))):
        return Middleware(site, text, unknown=f"route class {text} at {site['file']}:{site['line']} "
                                              + (handed[1] if handed else "reads a credential and rejects nothing the "
                                                                          "scan read"))
    touched = touches(values, owner, method)
    return Middleware(site, text, touched=touched) if touched else None


PATH_ASSIGN = re.compile(r"""\b([A-Za-z_]\w*)\s*=\s*(?:[\w.]*get_route_path\(|\w+\.url\.path\b|"""
                         r"""\w+\[\s*["'](?:path|raw_path)["']\s*\]|\w+\.get\(\s*["']path["'])""")
PATH_WORD = re.compile(r"(?i)\w*path\w*")


def _conjuncts(condition: str) -> list[str]:
    """The parts of `a and b and (c or d)` joined by a top-level `and`."""
    condition = condition.strip()
    while condition.startswith("(") and condition.endswith(")") and _balanced(condition[1:-1]):
        condition = condition[1:-1].strip()
    parts, depth, start = [], 0, 0
    for index, char in enumerate(condition):
        depth += char in "([{" and 1 or char in ")]}" and -1 or 0
        if depth == 0 and condition.startswith(" and ", index):
            parts.append(condition[start:index])
            start = index + 5
    return [part.strip() for part in parts + [condition[start:]]]


def _balanced(text: str) -> bool:
    depth = 0
    for char in text:
        depth += char in "([{" and 1 or char in ")]}" and -1 or 0
        if depth < 0:
            return False
    return depth == 0


def path_predicate(condition: str, subjects=("request.url.path",), constant=None):
    """A test of the request path against literals: startswith("x") / ("x", "y"), == "x", in ("x", ...); else None.
    subjects: the names holding the path; constant(name): the text a name is assigned (GUARDED = ("/v1", "/v2")).
    In `path test and other check`, the request is rejected on those paths only, so the path test is the predicate."""
    parts = _conjuncts(condition)
    if len(parts) > 1:
        found = [path_predicate(part, subjects, constant) for part in parts]
        found = [item for item in found if item is not None]
        return found[0] if len(found) == 1 else None
    condition = parts[0]
    negated = condition.startswith("not ")
    condition = condition[4:].strip() if negated else condition
    subject = "|".join(re.escape(item) for item in sorted(subjects, key=len, reverse=True))

    def literals_of(text: str) -> list[str]:
        found = re.findall(r"""["']([^"']*)["']""", text)
        if not found and constant is not None and constant(text.strip()) is not None:
            found = re.findall(r"""["']([^"']*)["']""", constant(text.strip()))
        return found
    match = re.fullmatch(rf"(?:{subject})\.startswith\(\s*(.+?)\s*\)", condition)
    if match:
        literals = literals_of(match.group(1))
        test = (lambda path: any(path.startswith(item) for item in literals)) if literals else None
    else:
        match = re.fullmatch(rf"""(?:{subject})\s*(==|!=|in|not in)\s*(.+)""", condition)
        literals = literals_of(match.group(2)) if match else []
        if not literals:
            return None
        inside = match.group(1) in ("==", "in")
        test = (lambda path: (path in literals) == inside)
    if test is None:
        return None
    return (lambda path: not test(path)) if negated else test


def judgement(found: Found, middleware_: list, path: str | None, where: str, index: int):
    """(access, access_declarations items, auth_evidence or None, issues) of one route."""
    issues = []
    unknown = list(found.unread)
    required = list(found.required)
    touched = list(found.touched)
    guarded = False                                    # a rejecting middleware on this route verifies (F-AUTH-13)
    for item in middleware_:
        if item.unknown:
            unknown.append(item.unknown)
        if item.authentication and not found.required:
            unknown.append(f"{item.name} at {item.site['file']}:{item.site['line']} fills request.user and rejects "
                           "nothing itself")
        if path is None and (item.exempt or item.when):
            unknown.append(f"middleware {item.name} decides by path and the route's path is not known")
            continue
        if path is not None and any(test(path) for test in item.exempt):
            continue                                   # passed through on a literal path: what it checks is not run
        if path is not None and item.when and not item.everywhere and not any(test(path) for test in item.when):
            continue                               # checks other paths only: the same as exempt
        if item.touched:
            touched.append(item.touched)
        hit = item.everywhere or next(({**item.site, "kind": "401"} for test in item.when
                                       if path is not None and test(path)), None)
        if hit:
            required.append((item.name, {"file": hit["file"], "line": hit["line"]}, hit["kind"], "route_class"))
            guarded = guarded or item.verifies
    auto = any(auto_error for _, auto_error, *_ in found.schemes)
    # A3: a rejection with a credential read; one with another status than 401 / 403 counts only when what is read is a
    # credential (x_token: 400 in the FastAPI docs), not another header (a 400 on a malformed API-version header)
    checked = bool(found.rejects) and bool(found.schemes or found.reads) and (
        any(site["kind"] != "other" for site in found.rejects) or bool(found.schemes) or
        any(site.get("named", True) for site in found.reads))
    verified = bool(found.verified) or bool(found.reads) and bool(found.rejects) or guarded or \
        bool(found.schemes) and any(site.get("verifies") for site in found.rejects)
    # a dependency rejecting a request without the credential (`if not token: raise 401`) makes the route
    # required, whatever branch another dependency has for a missing credential
    enforced = any(site.get("absent") for site in found.rejects)
    if auto or (checked and (not found.skipped or enforced)) or required:
        mode = "required"
        # A2: the credential goes where the scan cannot read; a rejection decided outside the dependencies (a
        # middleware, a decorator, the handler) whose check is not a verification the scan saw: not known either
        conditions = ["token_verification"] if verified else \
            ["credential_presence_only"] if (auto or checked and found.schemes) and not found.opaque else \
            ["unverified_unknown"]
        if not verified and found.opaque:
            site = found.opaque[0]
            issues.append({"code": "ACCESS_DECLARATION_UNRESOLVED", "at": f"/apis/{index}/code/access",
                           "detail": f"Whether {where} verifies the credential is not known: it is passed to "
                                     f"{site['call']} at {site['file']}:{site['line']}, which is not read"})
    elif found.schemes and (found.verified or found.rejects) and found.skipped and not enforced:
        mode, conditions = "optional", ["credential_branch_skipped"] + (["token_verification"] if verified else [])
    elif found.partial and not unknown and not found.handler_reads:
        mode, conditions = "optional", []
    elif found.schemes or found.reads or found.rejects or unknown or found.handler_reads or found.opaque:
        # anonymous only when everything was read and nothing touches a credential
        mode, conditions = "unknown", []
        if (found.handler_reads or found.opaque) and not unknown and not found.schemes and not found.reads:
            site = (found.handler_reads or found.opaque)[0]
            unknown.append(f"the handler reads a credential at {site['file']}:{site['line']} and no rejection was "
                           "read")
        elif found.schemes and not unknown:
            unknown.append("the security scheme lets a request without a credential in (auto_error=False) and no "
                           "rejection was read")
        elif (found.reads or found.rejects) and not unknown:
            unknown.append("a dependency reads a credential or rejects, but not both")
    elif touched:
        mode, conditions = "unknown", []
        unknown.append(f"{touched[0]}; whether that decides access is not read")
    else:
        mode, conditions = "anonymous", []
    access = [{"name": name, "arguments": [], "source": site} for name, site, *_ in found.declared] + \
        [{"name": name, "arguments": [], "source": site} for name, site, _, _ in required]
    declarations = [{"name": cls, "arguments": [] if auto_error else ["auto_error=False"], "source": source,
                     "scope": scope, "declared_at": declared_at}
                    for cls, auto_error, _, source, declared_at, scope in found.schemes] + \
        [{"name": name, "arguments": [], "source": site, "scope": scope, "declared_at": declared_at}
         for name, site, scope, declared_at, scheme in found.declared if not scheme] + \
        [{"name": name, "arguments": [], "source": site, "scope": scope, "declared_at": site}
         for name, site, _, scope in required]
    checks = sorted({(site["file"], site["line"], "credential_read") for *_, site, _ in found.schemes}
                    | {(site["file"], site["line"], "credential_read") for site in found.reads}
                    | {(site["file"], site["line"], "credential_check") for site in found.verified}
                    | {(site["file"], site["line"], site["kind"]) for site in found.rejects if site["kind"] != "other"}
                    | {(site["file"], site["line"], "credential_check") for site in found.rejects
                       if site["kind"] == "other"}
                    | {(site["file"], site["line"], kind if kind in ("401", "403") else "credential_check")
                       for _, site, kind, _ in required})
    if unknown and mode in ("unknown", "optional"):
        issues.append({"code": "ACCESS_DECLARATION_UNRESOLVED", "at": f"/apis/{index}/code/access",
                       "detail": f"Access of {where} is not known: " + "; ".join(unknown[:3])})
    if mode == "unknown" and not access:
        return None, [], None, issues
    evidence = {"mode": mode, "conditions": conditions,
                "declarations": [{"name": cls, "values": [variable] if variable else [], "source": source}
                                 for cls, _, variable, source, _, _ in found.schemes]
                + [{"name": name, "values": [], "source": site} for name, site, _, _ in required],
                "checks": [{"kind": kind, "file": file, "line": line} for file, line, kind in checks]}
    return access, declarations, evidence, issues
