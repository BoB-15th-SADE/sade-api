"""Spring Security URL rules: which rule of the filter chain decides a request, read in declaration order the way
Spring evaluates them (first match wins).

Read from SecurityFilterChain / SecurityWebFilterChain @Bean methods, WebSecurityConfigurerAdapter.configure(HttpSecurity),
and web.ignoring() in configure(WebSecurity) or a WebSecurityCustomizer bean. A rule whose patterns are not literals
(or literal constants) makes every later decision unknown, and a request no rule matches is unknown: nothing is guessed.
"""

import re
from dataclasses import dataclass, field

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.java_mapping import JavaClass, JavaMethod, JavaSymbols, _text, _walk

MATCHERS = {"requestMatchers", "antMatchers", "mvcMatchers", "pathMatchers", "anyRequest", "anyExchange"}
SCOPES = {"securityMatcher", "securityMatchers", "antMatcher", "mvcMatcher"}
ACTIONS = {
    "permitAll": "anonymous", "anonymous": "anonymous",
    "authenticated": "required", "fullyAuthenticated": "required", "rememberMe": "required",
    "hasRole": "required", "hasAnyRole": "required", "hasAuthority": "required", "hasAnyAuthority": "required",
    "access": "required", "denyAll": "required",
}
# matchers for static resources or the H2 console never select an API
NON_API_HELPERS = {"toStaticResources", "toH2Console", "atCommonLocations"}
HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
METHOD_SECURITY = {"PreAuthorize", "Secured", "RolesAllowed", "DenyAll"}
CHAIN_TYPES = {"SecurityFilterChain", "SecurityWebFilterChain"}


@dataclass(frozen=True)
class PathRule:
    patterns: tuple[str, ...] | None     # None: any request (anyRequest / anyExchange)
    methods: frozenset[str] | None       # None: every HTTP method
    mode: str                            # anonymous | required | skip (static resources) | unknown
    call: str
    file: str
    line: int

    def matches(self, path: str, method: str) -> bool:
        if self.methods is not None and method.upper() not in self.methods:
            return False
        return self.patterns is None or any(path_matches(pattern, path) for pattern in self.patterns)


@dataclass
class SecurityChain:
    owner: JavaClass
    order: int | None
    line: int
    scope: tuple[str, ...] | None = None  # securityMatcher patterns; None: every request
    scope_known: bool = True
    rules: list[PathRule] = field(default_factory=list)

    def selects(self, path: str) -> bool | None:
        if not self.scope_known:
            return None
        return self.scope is None or any(path_matches(pattern, path) for pattern in self.scope)


def _segment_regex(segment: str) -> re.Pattern:
    out = []
    for token in re.split(r"(\{[^}]*\}|\*|\?)", segment):
        if token == "*":
            out.append("[^/]*")
        elif token == "?":
            out.append("[^/]")
        elif token.startswith("{") and token.endswith("}"):
            out.append("[^/]+")
        else:
            out.append(re.escape(token))
    return re.compile("".join(out) + r"\Z")


def path_matches(pattern: str, path: str) -> bool:
    """Ant / PathPattern match of a URL pattern against an API path template. A path variable ({id}) stands for any
    value of one segment: it matches a wildcard or variable segment of the pattern, not a literal one."""
    pattern_parts = [part for part in pattern.split("/") if part]
    path_parts = [part for part in path.split("/") if part]

    def match(i: int, j: int) -> bool:
        if i == len(pattern_parts):
            return j == len(path_parts)
        part = pattern_parts[i]
        if part == "**" or re.fullmatch(r"\{\*[^}]*\}", part):
            return any(match(i + 1, k) for k in range(j, len(path_parts) + 1))
        if j == len(path_parts):
            return False
        value = path_parts[j]
        if re.fullmatch(r"\{[^}]+\}", value):
            ok = part != "" and re.fullmatch(r"(?:\{[^}]+\}|\*+)", part) is not None
        else:
            ok = _segment_regex(part).match(value) is not None
        return ok and match(i + 1, j + 1)

    return match(0, 0)


def _name(node: Node, source: bytes) -> str:
    return _text(node.child_by_field_name("name"), source)


def _arguments(node: Node) -> list[Node]:
    args = node.child_by_field_name("arguments")
    return list(args.named_children) if args else []


class SecurityRules:
    def __init__(self, classes: dict[tuple[str, str], JavaClass], constants: JavaSymbols):
        self.constants = constants
        self.chains: list[SecurityChain] = []
        self.ignoring: list[tuple[JavaClass, PathRule]] = []
        for clazz in classes.values():
            if clazz.dependency is not None or clazz.node is None:
                continue
            class_order = _order(clazz.annotations)
            adapter = "WebSecurityConfigurerAdapter" in (clazz.extends or "")
            for methods in clazz.methods.values():
                for method in methods:
                    params = {param_type.split("<", 1)[0].rsplit(".", 1)[-1] for _, param_type, _ in method.params}
                    bean = any(name == "Bean" for name, _, _ in method.annotations)
                    returns = method.returns.rsplit(".", 1)[-1]
                    if (bean and returns in CHAIN_TYPES) or (adapter and method.name == "configure" and "HttpSecurity" in params):
                        self.chains.append(self._chain(clazz, method, _order(method.annotations) or class_order))
                    elif (bean and returns == "WebSecurityCustomizer") or (method.name == "configure" and "WebSecurity" in params):
                        self.ignoring.extend((clazz, rule) for rule in self._rules(clazz, method.node, ignoring=True))

    def _chain(self, clazz: JavaClass, method: JavaMethod, order: int | None) -> SecurityChain:
        chain = SecurityChain(clazz, order, method.node.start_point.row + 1)
        for node in _walk(method.node):
            if node.type == "method_invocation" and _name(node, clazz.source) in SCOPES:
                patterns, _, known = self._patterns(clazz, node)
                chain.scope = (chain.scope or ()) + (patterns or ())
                chain.scope_known = chain.scope_known and known and patterns is not None
        chain.rules = self._rules(clazz, method.node, ignoring=False)
        return chain

    def _rules(self, clazz: JavaClass, body: Node, *, ignoring: bool) -> list[PathRule]:
        source = clazz.source
        found: list[tuple[int, PathRule]] = []
        for node in _walk(body):
            if node.type != "method_invocation":
                continue
            name = _name(node, source)
            target = node.child_by_field_name("object")
            if ignoring:
                if (name not in MATCHERS or target is None or target.type != "method_invocation"
                        or _name(target, source) != "ignoring"):
                    continue
                matcher, mode = node, "anonymous"
            else:
                if target is None or target.type != "method_invocation" or _name(target, source) not in MATCHERS:
                    continue
                # anything but a known decision after a matcher (hasIpAddress, not(), a custom call) is not read
                matcher, mode = target, ACTIONS.get(name, "unknown")
            patterns, methods, known = self._patterns(clazz, matcher)
            if not known:
                mode = "unknown"
            elif patterns == ():
                mode = "skip"
            call = re.sub(r"\s+", "", _text(matcher, source).rsplit(".", 1)[-1]) if ignoring else \
                re.sub(r"\s+", "", _name(matcher, source) + "(...)." + name + "()")
            # a chained call's node starts where the whole chain starts: order by where its name is written
            at = matcher.child_by_field_name("name")
            found.append((at.start_byte, PathRule(patterns, methods, mode, call, clazz.file, at.start_point.row + 1)))
        return [rule for _, rule in sorted(found, key=lambda item: item[0])]

    def _patterns(self, clazz: JavaClass, matcher: Node) -> tuple[tuple[str, ...] | None, frozenset[str] | None, bool]:
        """(patterns, HTTP methods, all arguments known). anyRequest() gives (None, None, True); a static-resource
        helper gives no pattern ((), …): it never selects an API."""
        source = clazz.source
        if _name(matcher, source) in {"anyRequest", "anyExchange"}:
            return None, None, True
        patterns: list[str] = []
        methods: set[str] = set()
        known = True
        for arg in _arguments(matcher):
            text = _text(arg, source)
            if arg.type == "field_access" and text.rsplit(".", 1)[-1] in HTTP_METHODS and "HttpMethod" in text:
                methods.add(text.rsplit(".", 1)[-1])
            elif arg.type == "method_invocation" and any(
                    _name(n, source) in NON_API_HELPERS for n in _walk(arg) if n.type == "method_invocation"):
                continue
            elif (arg.type == "method_invocation" and _name(arg, source) in {"pathMatchers", "antMatcher"}) or (
                    arg.type == "object_creation_expression"
                    and _text(arg.child_by_field_name("type"), source).endswith(
                        ("AntPathRequestMatcher", "PathPatternParserServerWebExchangeMatcher"))):
                inner = _arguments(arg)
                values = self._strings(clazz, inner[0]) if inner else None
                if values is None:
                    known = False
                else:
                    patterns.extend(values)
            elif (values := self._strings(clazz, arg)) is not None:
                patterns.extend(values)
            else:
                known = False
        return tuple(patterns), frozenset(methods) if methods else None, known

    def _strings(self, clazz: JavaClass, node: Node) -> list[str] | None:
        if node.type in {"array_creation_expression", "array_initializer"}:
            init = node if node.type == "array_initializer" else node.child_by_field_name("value")
            values = [self._strings(clazz, item) for item in (init.named_children if init else [])]
            return None if any(v is None for v in values) else [s for v in values for s in v]
        value = self.constants.value(node, clazz.source, clazz)
        if value is not None:
            return [value]
        if node.type == "identifier":
            return self._array_constant(clazz, _text(node, clazz.source))
        return None

    def _array_constant(self, clazz: JavaClass, name: str) -> list[str] | None:
        body = clazz.node.child_by_field_name("body") if clazz.node else None
        for item in body.named_children if body else []:
            if item.type != "field_declaration" or "[]" not in _text(item.child_by_field_name("type"), clazz.source):
                continue
            for variable in item.named_children:
                if variable.type == "variable_declarator" and _text(variable.child_by_field_name("name"), clazz.source) == name:
                    value = variable.child_by_field_name("value")
                    return self._strings(clazz, value) if value is not None else None
        return None

    @staticmethod
    def _chain_for(path: str, chains: list[SecurityChain]) -> SecurityChain | None:
        """The chain Spring's FilterChainProxy picks: the first, by @Order, whose securityMatcher matches. Two chains
        that would both take the request at the same order cannot be told apart, so none is chosen."""
        candidates = sorted(chains, key=lambda c: (c.order is None, c.order or 0))
        for index, chain in enumerate(candidates):
            selects = chain.selects(path)
            if selects is None:
                return None
            if not selects:
                continue
            rival = any(other.order == chain.order and other.selects(path) is not False
                        for other in candidates[index + 1:])
            return None if rival else chain
        return None

    def evidence(self, application, module: str, path: str | None, method: str, access: list[dict]) -> dict | None:
        """auth_evidence for one API, or None when the URL rules do not decide it (then annotations stay the record)."""
        if not path:
            return None

        def mine(clazz: JavaClass) -> bool:
            return application.scans(clazz) is True if application is not None else clazz.module == module

        declarations: list[dict] = []
        mode = None
        for clazz, rule in self.ignoring:
            if not mine(clazz):
                continue
            if rule.mode == "unknown":
                mode = "unknown"
                break
            if rule.mode != "skip" and rule.matches(path, method):
                mode = "anonymous"
                declarations.append(_declaration("web.ignoring()." + rule.call, rule))
                break
        if mode is None and (chain := self._chain_for(path, [c for c in self.chains if mine(c.owner)])):
            for rule in chain.rules:
                if rule.mode == "unknown":
                    break
                if method == "*" and rule.methods is not None and rule.mode != "skip" and                         rule.matches(path, next(iter(rule.methods))):
                    break      # an any-method handler is split by a method-specific rule: one mode cannot be claimed
                if rule.mode != "skip" and rule.matches(path, method):
                    mode = rule.mode
                    declarations.append(_declaration(rule.call, rule))
                    break
        method_security = [item for item in access if item["name"] in METHOD_SECURITY and not any(
            re.search(r"permitAll|isAnonymous", argument) for argument in item.get("arguments") or [])]
        if method_security:
            declarations.extend({"name": "@" + item["name"], "values": list(item.get("arguments") or []),
                                 "source": dict(item["source"])} for item in method_security)
            mode = "required"
        if mode not in {"required", "anonymous"}:
            return None
        return {"mode": mode, "conditions": [], "declarations": declarations, "checks": []}


def _declaration(name: str, rule: PathRule) -> dict:
    values = [*(sorted(rule.methods) if rule.methods else []), *(rule.patterns or ["any request"])]
    return {"name": name, "values": values, "source": {"file": rule.file, "line": rule.line}}


def _order(annotations: list[tuple[str, str, int]]) -> int | None:
    for name, raw, _ in annotations:
        if name == "Order":
            found = re.search(r"-?\d+", raw)
            if found:
                return int(found.group())
            if "HIGHEST_PRECEDENCE" in raw:
                return -2**31
            if "LOWEST_PRECEDENCE" in raw:
                return 2**31 - 1
    return None
