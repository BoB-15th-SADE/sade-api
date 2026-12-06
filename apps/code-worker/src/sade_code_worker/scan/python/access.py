"""FastAPI access dependencies: which security scheme a route's dependencies reach (decision, stage 3 auth).

A route's dependencies are its handler parameters' Depends() / Security() (also inside an Annotated alias), the
decorator's dependencies=, and the dependencies= of its routers, include_router calls and the app. Each one is followed
through project functions' own parameters to a fastapi.security scheme object:
  - a scheme with auto_error=True (the default) rejects a request without the credential: "required", and only the
    credential's presence is enforced unless a token verification call is seen on the way ("token_verification");
  - auto_error=False lets the request in without it: "required" only when a 401 / 403 is raised on the way, else unknown.
A route reaching no scheme lists no access declaration ([]) only when every dependency was read and the app adds no
middleware; otherwise its access stays unresolved (null) with the reason.
"""

from dataclasses import dataclass, field

from sade_code_worker.scan.python.source import arguments, parameters, walk

SCHEMES = {"OAuth2PasswordBearer", "OAuth2AuthorizationCodeBearer", "OAuth2", "OpenIdConnect", "HTTPBearer",
           "HTTPBasic", "HTTPDigest", "APIKeyHeader", "APIKeyQuery", "APIKeyCookie"}
DEPENDS = {"fastapi.Depends", "fastapi.Security", "fastapi.params.Depends", "fastapi.params.Security"}
# shortcut: a token is "verified" when a PyJWT / python-jose decode is called; other libraries read as presence only
VERIFY = {"jwt.decode", "jose.jwt.decode", "jwt.api_jwt.decode"}
REJECT = {"401", "403", "HTTP_401_UNAUTHORIZED", "HTTP_403_FORBIDDEN"}
DEPTH = 4


@dataclass
class Found:
    schemes: list = field(default_factory=list)       # (class name, variable, auto_error, source, declared_at, scope)
    unread: list = field(default_factory=list)        # dependencies not followed (outside the project, too deep)
    verified: list = field(default_factory=list)      # sites of a token verification call
    rejects: list = field(default_factory=list)       # sites of a 401 / 403 raise, with that kind
    declared: list = field(default_factory=list)      # (name, site) of each dependency that reaches a scheme


def _site(module, node) -> dict:
    return {"file": module.path, "line": module.line(node)}


def dependency_calls(values, module, node):
    """Depends(x) / Security(x) calls inside an expression (a default, an Annotated[...] or a dependencies= list)."""
    for item in walk(node) if node is not None else ():
        if item.type == "call" and values.external(module, item.child_by_field_name("function")) in DEPENDS:
            yield item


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
    """(module, Depends call, scope) of a handler's parameters."""
    for _, annotation, default in parameters(module, function):
        for call in dependency_calls(values, module, default):
            yield module, call, "handler_method"
        owner, value = _annotated(values, module, annotation)
        for call in dependency_calls(values, owner, value):
            yield owner, call, "handler_method"


def follow(values, module, call, scope, found: Found, depth=0, declared_at=None) -> None:
    """Follow one Depends(x) call to the schemes it reaches."""
    positional, keywords = arguments(call)
    target = positional[0] if positional else keywords.get("dependency")
    declared_at = declared_at or _site(module, call)
    if target is None:
        found.unread.append(f"{module.path}:{module.line(call)}: Depends() without a dependency")
        return
    before = len(found.schemes)
    _reach(values, module, target, scope, found, depth, declared_at)
    if len(found.schemes) > before:
        found.declared.append((module.text(target)[:100], declared_at))


def _scheme(values, module, node):
    """(class name, auto_error) when node is a fastapi.security scheme constructor call."""
    if node is None or node.type != "call":
        return None
    name = values.external(module, node.child_by_field_name("function")) or ""
    if not name.startswith("fastapi.security") or name.rsplit(".", 1)[-1] not in SCHEMES:
        return None
    flag = arguments(node)[1].get("auto_error")
    return name.rsplit(".", 1)[-1], flag is None or module.text(flag) != "False"


def _reach(values, module, target, scope, found: Found, depth, declared_at) -> None:
    inline = _scheme(values, module, target)
    if inline:
        found.schemes.append((*inline, "", _site(module, target), declared_at, scope))
        return
    if target.type == "call":                      # Depends(factory(...)): the factory's result is not read
        target = target.child_by_field_name("function")
    resolved = values.resolve(module, target) if target.type in ("identifier", "attribute") else None
    if resolved and resolved[0] == "assign":
        scheme = _scheme(values, resolved[1], resolved[2])
        if scheme:
            found.schemes.append((*scheme, resolved[1].text(target)[:100], _site(resolved[1], resolved[2]),
                                  declared_at, scope))
            return
    followable = bool(resolved) and resolved[0] in ("function", "class")
    if not followable or depth >= DEPTH:
        found.unread.append(f"{module.path}:{module.line(target)}: dependency {module.text(target)[:100]} is "
                            + (f"not followed past {DEPTH} functions" if followable else "not read"))
        return
    owner, function = resolved[1], resolved[2]
    if resolved[0] == "class":                     # a class dependency: its __init__ parameters
        function = next((item for item in walk(function) if item.type == "function_definition"
                         and owner.text(item.child_by_field_name("name")) == "__init__"), None)
        if function is None:
            return
    for _, call, _ in handler_dependencies(values, owner, function):
        _reach_call(values, owner, call, "callee_method", found, depth + 1, declared_at)
    for item in walk(function.child_by_field_name("body") or function):
        if item.type == "call" and values.external(owner, item.child_by_field_name("function")) in VERIFY:
            found.verified.append(_site(owner, item))
        elif item.type == "raise_statement" and any(word in owner.text(item) for word in REJECT):
            found.rejects.append({**_site(owner, item), "kind": "403" if "403" in owner.text(item) else "401"})


def _reach_call(values, module, call, scope, found, depth, declared_at) -> None:
    positional, keywords = arguments(call)
    target = positional[0] if positional else keywords.get("dependency")
    if target is not None:
        _reach(values, module, target, scope, found, depth, declared_at)


def judgement(found: Found, middleware: list[str], where: str, index: int):
    """(access, access_declarations items, auth_evidence or None, issues) of one route."""
    issues = []
    if not found.schemes:
        reasons = found.unread + [f"middleware {item} is not read" for item in middleware]
        if reasons:
            issues.append({"code": "ACCESS_DECLARATION_UNRESOLVED", "at": f"/apis/{index}/code/access",
                           "detail": f"Access of {where} is not known: " + "; ".join(reasons[:3])})
            return None, [], None, issues
        return [], [], None, issues
    access = [{"name": name, "arguments": [], "source": site} for name, site in found.declared]
    declarations = [{"name": cls, "arguments": [] if auto_error else ["auto_error=False"], "source": source,
                     "scope": scope, "declared_at": declared_at}
                    for cls, auto_error, _, source, declared_at, scope in found.schemes]
    enforced = any(auto_error for _, auto_error, *_ in found.schemes) or bool(found.rejects)
    checks = sorted({(site["file"], site["line"], "credential_read") for *_, site, _ in found.schemes}
                    | {(site["file"], site["line"], "credential_check") for site in found.verified}
                    | {(site["file"], site["line"], site["kind"]) for site in found.rejects})
    evidence = {"mode": "required" if enforced else "unknown",
                "conditions": (["token_verification"] if found.verified else ["credential_presence_only"])
                if enforced else [],
                "declarations": [{"name": cls, "values": [variable] if variable else [], "source": source}
                                 for cls, _, variable, source, _, _ in found.schemes],
                "checks": [{"kind": kind, "file": file, "line": line} for file, line, kind in checks]}
    if not enforced:
        issues.append({"code": "ACCESS_DECLARATION_UNRESOLVED", "at": f"/apis/{index}/code/access",
                       "detail": f"{where}: the security scheme lets a request without a credential in "
                                 "(auto_error=False) and no rejection was read"})
    return access, declarations, evidence, issues
