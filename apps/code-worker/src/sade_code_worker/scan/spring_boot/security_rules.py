"""Spring Security URL rules: which rule of the filter chain decides a request, read in declaration order the way
Spring evaluates them (first match wins).

Read from SecurityFilterChain / SecurityWebFilterChain @Bean methods, WebSecurityConfigurerAdapter.configure(HttpSecurity),
and web.ignoring() in configure(WebSecurity) or a WebSecurityCustomizer bean. Nothing is guessed: a rule that is not
read (non-literal patterns, an unknown matcher or decision, rules added by a helper), a rule that only partly
overlaps the API, a conditional configuration, or a request no rule matches leaves the API undecided.
"""

import re
from dataclasses import dataclass, field
from functools import lru_cache

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.java_mapping import JavaClass, JavaMethod, JavaSymbols, _text, _walk

MATCHERS = {"requestMatchers", "antMatchers", "mvcMatchers", "pathMatchers", "anyRequest", "anyExchange"}
SCOPES = {"securityMatcher", "securityMatchers", "requestMatcher", "regexMatcher", "antMatcher", "mvcMatcher"}
AUTHORIZE = {"authorizeHttpRequests", "authorizeRequests", "authorizeExchange"}
ACTIONS = {
    "permitAll": "anonymous", "anonymous": "anonymous",
    "authenticated": "required", "fullyAuthenticated": "required", "rememberMe": "required",
    "hasRole": "required", "hasAnyRole": "required", "hasAuthority": "required", "hasAnyAuthority": "required",
    "denyAll": "required",
}
# matchers that never select an ordinary API request: static resources, the H2 console, forward / error dispatches
NON_API_HELPERS = {"toStaticResources", "toH2Console", "atCommonLocations", "dispatcherTypeMatchers"}
HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
METHOD_SECURITY = {"PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed", "DenyAll"}
CHAIN_TYPES = {"SecurityFilterChain", "SecurityWebFilterChain"}
ADAPTER_ORDER = 100       # WebSecurityConfigurerAdapter carries @Order(100)
CHANNEL_ACTIONS = {"requiresSecure", "requiresInsecure"}       # requiresChannel rules: not authentication
NOT_RULE_MATCHERS = {"logoutRequestMatcher", "requireCsrfProtectionMatcher"}
# a rule under one of these runs only on some executions: it is not a fixed part of the chain
CONTROL_FLOW = {"if_statement", "ternary_expression", "switch_expression", "switch_block", "for_statement",
                "enhanced_for_statement", "while_statement", "do_statement", "catch_clause"}
RULE_CALLS = MATCHERS | SCOPES | AUTHORIZE | {"ignoring"}
METHOD_SECURITY_KIND = {"PreAuthorize": "prepost", "PostAuthorize": "prepost", "Secured": "secured",
                        "RolesAllowed": "jsr250", "DenyAll": "jsr250"}
MATCH, PARTIAL, NONE = 2, 1, 0


@dataclass(frozen=True)
class PathRule:
    patterns: tuple[str, ...] | None     # None: any path
    methods: frozenset[str] | None       # None: every HTTP method
    mode: str                            # anonymous | required | skip (never an API request) | unknown
    call: str
    file: str
    line: int

    def relation(self, path: str, method: str) -> int:
        """MATCH: every request of the API is taken by this rule; PARTIAL: only some are; NONE: none is."""
        level = MATCH if self.patterns is None else max((path_relation(p, path) for p in self.patterns), default=NONE)
        if level == NONE or self.methods is None:
            return level
        if method == "*":
            return PARTIAL
        return level if method.upper() in self.methods else NONE


@dataclass
class SecurityChain:
    owner: JavaClass
    order: int | None
    line: int
    scope: tuple[str, ...] | None = None  # securityMatcher patterns; None: every request
    known: bool = True                     # False: scope, condition or rules not read, the chain decides nothing
    order_known: bool = True               # False: its place among the chains is not known, so no chain is picked
    rules: list[PathRule] = field(default_factory=list)

    def selects(self, path: str) -> int | None:
        if not self.known:
            return None
        if self.scope is None:
            return MATCH
        return max((path_relation(pattern, path) for pattern in self.scope), default=NONE)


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


@lru_cache(maxsize=65536)
def path_relation(pattern: str, path: str) -> int:
    """Ant / PathPattern match of a URL pattern against an API path template. A path variable ({id}) stands for any
    value of one segment: a wildcard or variable segment of the pattern takes all of them (MATCH), a literal or
    partial-wildcard segment only some (PARTIAL)."""
    pattern_parts = [part for part in pattern.split("/") if part]
    path_parts = [part for part in path.split("/") if part]

    @lru_cache(maxsize=None)
    def match(i: int, j: int) -> int:
        if i == len(pattern_parts):
            return MATCH if j == len(path_parts) else NONE
        part = pattern_parts[i]
        if part == "**" or re.fullmatch(r"\{\*[^}]*\}", part):
            return max(match(i + 1, k) for k in range(j, len(path_parts) + 1))
        if j == len(path_parts):
            return NONE
        value = path_parts[j]
        if re.fullmatch(r"\{[^}]+\}", value):
            level = MATCH if re.fullmatch(r"(?:\{[^}*]+\}|\*)", part) else PARTIAL
        else:
            level = MATCH if _segment_regex(part).match(value) else NONE
        return min(level, match(i + 1, j + 1)) if level else NONE

    return match(0, 0)


def path_matches(pattern: str, path: str) -> bool:
    return path_relation(pattern, path) == MATCH


def _name(node: Node, source: bytes) -> str:
    return _text(node.child_by_field_name("name"), source)


def _arguments(node: Node) -> list[Node]:
    args = node.child_by_field_name("arguments")
    return list(args.named_children) if args else []


def _conditional(annotations: list[tuple[str, str, int]]) -> bool:
    return any(name == "Profile" or name.startswith("Conditional") for name, _, _ in annotations)


def _under_control_flow(body: Node, source: bytes) -> bool:
    """A rule-building call inside a branch, a loop or a catch, or several returns: what the chain holds depends on
    run-time values."""
    for node in _walk(body):
        if node.type in CONTROL_FLOW and any(
                n.type == "method_invocation" and _name(n, source) in RULE_CALLS for n in _walk(node)):
            return True
    returns, stack = 0, [body]
    while stack:
        node = stack.pop()
        if node.type == "lambda_expression":
            continue
        returns += node.type == "return_statement"
        stack.extend(node.named_children)
    return returns > 1


def _method_security_kinds(annotations: list[tuple[str, str, int]]) -> set[str]:
    """Which method-security annotations an @Enable...MethodSecurity turns on."""
    kinds: set[str] = set()
    for name, raw, _ in annotations:
        def flag(attribute: str) -> bool | None:
            found = re.search(attribute + r"\s*=\s*(true|false)", raw)
            return None if found is None else found.group(1) == "true"
        if name in {"EnableMethodSecurity", "EnableReactiveMethodSecurity"}:
            kinds |= {"prepost"} if flag("prePostEnabled") is not False else set()
        elif name == "EnableGlobalMethodSecurity":
            kinds |= {"prepost"} if flag("prePostEnabled") else set()
        else:
            continue
        kinds |= {"secured"} if flag("securedEnabled") else set()
        kinds |= {"jsr250"} if flag("jsr250Enabled") else set()
    return kinds


class SecurityRules:
    def __init__(self, classes: dict[tuple[str, str], JavaClass], constants: JavaSymbols):
        self.constants = constants
        self.chains: list[SecurityChain] = []
        self.ignoring: list[tuple[JavaClass, PathRule]] = []
        self.method_security: list[tuple[JavaClass, set[str]]] = []
        for clazz in classes.values():
            if clazz.dependency is not None or clazz.node is None:
                continue
            if kinds := _method_security_kinds(clazz.annotations):
                self.method_security.append((clazz, kinds))
            adapter = "WebSecurityConfigurerAdapter" in (clazz.extends or "")
            class_conditional = _conditional(clazz.annotations)
            for methods in clazz.methods.values():
                for method in methods:
                    params = {param_type.split("<", 1)[0].rsplit(".", 1)[-1] for _, param_type, _ in method.params}
                    bean = any(name == "Bean" for name, _, _ in method.annotations)
                    returns = method.returns.rsplit(".", 1)[-1]
                    conditional = class_conditional or _conditional(method.annotations)
                    if bean and returns in CHAIN_TYPES:
                        self.chains.append(self._chain(clazz, method, method.annotations, None, conditional))
                    elif adapter and method.name == "configure" and "HttpSecurity" in params:
                        self.chains.append(self._chain(clazz, method, clazz.annotations, ADAPTER_ORDER, conditional))
                    elif method.name == "configure" and "HttpSecurity" in params:
                        # ResourceServerConfigurerAdapter and other configurers build chains this reader does not order
                        self.chains.append(SecurityChain(clazz, None, method.node.start_point.row + 1,
                                                         known=False, order_known=False))
                    elif (bean and returns == "WebSecurityCustomizer") or (method.name == "configure" and "WebSecurity" in params):
                        rules = self._rules(clazz, method.node, ignoring=True)
                        if conditional or _under_control_flow(method.node, clazz.source):
                            rules = [PathRule(None, None, "unknown", "conditional web.ignoring()", clazz.file,
                                              method.node.start_point.row + 1)]
                        self.ignoring.extend((clazz, rule) for rule in rules)

    def _chain(self, clazz: JavaClass, method: JavaMethod, order_annotations: list[tuple[str, str, int]],
               default_order: int | None, conditional: bool) -> SecurityChain:
        source = clazz.source
        order = _order(order_annotations)
        # an @Order written as an expression is not computed: the chain's place among the others is not known
        order_known = order is not None or not any(name == "Order" for name, _, _ in order_annotations)
        chain = SecurityChain(clazz, order if order is not None else default_order, method.node.start_point.row + 1,
                              known=not conditional and not _under_control_flow(method.node, source),
                              order_known=order_known)
        builders = {name for name, param_type, _ in method.params
                    if param_type.rsplit(".", 1)[-1] in {"HttpSecurity", "ServerHttpSecurity"}}
        for node in _walk(method.node):
            if node.type != "method_invocation":
                continue
            name, target = _name(node, source), node.child_by_field_name("object")
            if any(arg.type == "identifier" and _text(arg, source) in builders for arg in _arguments(node)) or (
                    name in {"apply", "with"} and target is not None):
                chain.known = False        # the builder is handed to code that may add rules
            # a scope is set on the HttpSecurity chain; antMatcher("/x") without a receiver is a matcher helper
            elif name in SCOPES and target is not None and not re.fullmatch(r"[A-Z]\w*", _text(target, source)):
                patterns, known = self._scope_patterns(clazz, node)
                if not known or not patterns:
                    chain.known = False
                chain.scope = (chain.scope or ()) + (patterns or ())
            elif name in AUTHORIZE and not self._authorize_readable(node, source):
                chain.known = False
        chain.rules = self._rules(clazz, method.node, ignoring=False)
        return chain

    def _scope_patterns(self, clazz: JavaClass, node: Node) -> tuple[tuple[str, ...] | None, bool]:
        """securityMatcher arguments, or the matchers a securityMatchers(m -> m.requestMatchers(...)) lambda names."""
        args = _arguments(node)
        if len(args) == 1 and args[0].type == "lambda_expression":
            body = args[0].child_by_field_name("body")
            found, known = [], True
            for inner in (_walk(body) if body else []):
                if inner.type != "method_invocation":
                    continue
                if _name(inner, clazz.source) in MATCHERS - {"anyRequest", "anyExchange"}:
                    patterns, methods, ok = self._patterns(clazz, inner)
                    found.extend(patterns or ())
                    known = known and ok and methods is None and bool(patterns)
                else:
                    known = False
            return tuple(found), known and bool(found)
        patterns, _, known = self._patterns(clazz, node)
        return patterns, known

    @staticmethod
    def _authorize_readable(node: Node, source: bytes) -> bool:
        """Rules written inline are read; a customizer reference, or a lambda that hands its registry to a helper,
        adds rules this reader does not see."""
        args = _arguments(node)
        if not args:
            return True
        customizer = args[0]
        if customizer.type != "lambda_expression":
            return False
        params = customizer.child_by_field_name("parameters")
        names = {_text(n, source) for n in (_walk(params) if params else []) if n.type == "identifier"}
        body = customizer.child_by_field_name("body")
        return not any(n.type == "method_invocation" and any(
            arg.type == "identifier" and _text(arg, source) in names for arg in _arguments(n))
            for n in (_walk(body) if body else []))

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
                if target is None or target.type != "method_invocation":
                    continue
                target_name = _name(target, source)
                if target_name in MATCHERS:
                    matcher = target
                    mode = "skip" if name in CHANNEL_ACTIONS else self._decision(clazz, name, node)
                elif target_name in NON_API_HELPERS:
                    matcher, mode = target, "skip"
                elif (re.search(r"[mM]atchers?$", target_name) and target_name not in SCOPES | NOT_RULE_MATCHERS
                      and not target_name.startswith("ignoring")):
                    matcher, mode = target, "unknown"    # regexMatchers, WebFlux matchers(...): not read
                else:
                    continue
            patterns, methods, known = self._patterns(clazz, matcher) if mode != "skip" else ((), None, True)
            if not known:
                mode = "unknown"
            elif patterns == () and mode != "unknown":
                mode = "skip"
            call = (re.sub(r"\s+", "", _text(matcher, source).rsplit(".", 1)[-1]) if ignoring
                    else _name(matcher, source) + "(...)." + name + "()")
            # a chained call's node starts where the whole chain starts: order by where its name is written
            at = matcher.child_by_field_name("name")
            found.append((at.start_byte, PathRule(patterns, methods, mode, call, clazz.file, at.start_point.row + 1)))
        return [rule for _, rule in sorted(found, key=lambda item: item[0])]

    def _decision(self, clazz: JavaClass, name: str, node: Node) -> str:
        if name in ACTIONS:
            return ACTIONS[name]
        if name != "access":
            return "unknown"      # hasIpAddress, not(), a custom call: not read
        args = _arguments(node)
        expression = self.constants.value(args[0], clazz.source, clazz) if len(args) == 1 else None
        if expression is None:
            return "unknown"      # an AuthorizationManager or a computed expression
        if expression.strip() in {"permitAll", "permitAll()"}:
            return "anonymous"
        if (not re.search(r"\b(?:or|not)\b|!|\|\||permitAll|isAnonymous|anonymous|hasIpAddress", expression, re.I)
                and re.search(r"isAuthenticated|isFullyAuthenticated|isRememberMe|hasRole|hasAnyRole|hasAuthority"
                              r"|hasAnyAuthority", expression)):
            return "required"
        return "unknown"

    def _patterns(self, clazz: JavaClass, matcher: Node) -> tuple[tuple[str, ...] | None, frozenset[str] | None, bool]:
        """(patterns, HTTP methods, all arguments known). anyRequest(), or only an HTTP method, gives no path limit
        (None); a static-resource helper alone gives no pattern ((), …): it never selects an API."""
        if _name(matcher, clazz.source) in {"anyRequest", "anyExchange"}:
            return None, None, True
        patterns, methods, known, helpers = self._parse(clazz, _arguments(matcher))
        if not patterns and methods and not helpers:
            return None, frozenset(methods), known
        return tuple(patterns), frozenset(methods) if methods else None, known

    def _parse(self, clazz: JavaClass, args: list[Node]) -> tuple[list[str], set[str], bool, bool]:
        source = clazz.source
        patterns: list[str] = []
        methods: set[str] = set()
        known, helpers = True, False
        for arg in args:
            text = _text(arg, source)
            if arg.type == "field_access" and text.rsplit(".", 1)[-1] in HTTP_METHODS and "HttpMethod" in text:
                methods.add(text.rsplit(".", 1)[-1])
            elif arg.type == "method_invocation" and any(
                    _name(n, source) in NON_API_HELPERS for n in _walk(arg) if n.type == "method_invocation"):
                helpers = True
            elif (arg.type == "method_invocation" and _name(arg, source) in {"pathMatchers", "antMatcher"}) or (
                    arg.type == "object_creation_expression"
                    and _text(arg.child_by_field_name("type"), source).endswith(
                        ("AntPathRequestMatcher", "PathPatternParserServerWebExchangeMatcher"))):
                inner = _arguments(arg)
                inner_patterns, inner_methods, inner_known, _ = self._parse(clazz, inner[:1] if inner and
                                                                            arg.type == "object_creation_expression"
                                                                            else inner)
                if arg.type == "object_creation_expression" and len(inner) > 1:
                    verb = self.constants.value(inner[1], source, clazz)
                    if verb is None or verb.upper() not in HTTP_METHODS:
                        inner_known = False
                    else:
                        inner_methods.add(verb.upper())
                if not inner_patterns:
                    inner_known = False
                patterns.extend(inner_patterns)
                methods |= inner_methods
                known = known and inner_known
            elif (values := self._strings(clazz, arg)) is not None:
                patterns.extend(values)
            else:
                known = False
        return patterns, methods, known, helpers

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
        """The chain Spring's FilterChainProxy picks: the first, by @Order, whose securityMatcher matches. A chain that
        is not read, or that takes only part of the API's requests, before the pick leaves it undecided; so do two
        chains at the same order that could both take the request."""
        if any(not chain.order_known for chain in chains):
            return None
        candidates = sorted(chains, key=lambda c: (c.order is None, c.order or 0))
        for index, chain in enumerate(candidates):
            selects = chain.selects(path)
            if selects is None or selects == PARTIAL:
                return None
            if selects == NONE:
                continue
            rival = any(other.order == chain.order and other.selects(path) != NONE
                        for other in candidates[index + 1:])
            return None if rival else chain
        return None

    def evidence(self, application, module: str, path: str | None, method: str, access: list[dict],
                 *, servlet_path: bool = False) -> dict | None:
        """auth_evidence for one API, or None when the URL rules do not decide it (then annotations stay the record).
        With spring.mvc.servlet.path set, matchers see a path the API path does not carry: URL rules are not read."""
        if not path:
            return None

        def mine(clazz: JavaClass) -> bool:
            return application.scans(clazz) is True if application is not None else clazz.module == module

        declarations: list[dict] = []
        mode = None
        if not servlet_path:
            for clazz, rule in self.ignoring:
                if not mine(clazz) or rule.mode == "skip":
                    continue
                relation = rule.relation(path, method) if rule.mode != "unknown" else PARTIAL
                if relation == PARTIAL:
                    mode = "unknown"
                    break
                if relation == MATCH:
                    mode = "anonymous"
                    declarations.append(_declaration("web.ignoring()." + rule.call, rule))
                    break
            if mode is None and (chain := self._chain_for(path, [c for c in self.chains if mine(c.owner)])):
                for rule in chain.rules:
                    if rule.mode == "skip":
                        continue
                    relation = rule.relation(path, method) if rule.mode != "unknown" else PARTIAL
                    if relation == PARTIAL:
                        break
                    if relation == MATCH:
                        mode = rule.mode
                        declarations.append(_declaration(rule.call, rule))
                        break
        method_security = [item for item in access if item["name"] in METHOD_SECURITY and not any(
            re.search(r"permitAll|isAnonymous", argument) for argument in item.get("arguments") or [])]
        enabled = {kind for clazz, kinds in self.method_security if mine(clazz) for kind in kinds}
        active = [item for item in method_security if METHOD_SECURITY_KIND[item["name"]] in enabled]
        if active:
            declarations.extend({"name": "@" + item["name"], "values": list(item.get("arguments") or []),
                                 "source": dict(item["source"])} for item in active)
            mode = "required"
        elif method_security and mode != "required":
            return None      # the annotation acts only when method security is turned on, which is not found
        if mode not in {"required", "anonymous"}:
            return None
        return {"mode": mode, "conditions": [], "declarations": declarations, "checks": []}


def _declaration(name: str, rule: PathRule) -> dict:
    values = [*(sorted(rule.methods) if rule.methods else []), *(rule.patterns or ["any path"])]
    return {"name": name, "values": values, "source": {"file": rule.file, "line": rule.line}}


def _order(annotations: list[tuple[str, str, int]]) -> int | None:
    """A literal @Order value; an expression (Ordered.HIGHEST_PRECEDENCE + 1, a constant) is not computed: None."""
    for name, raw, _ in annotations:
        if name != "Order":
            continue
        argument = raw.partition("(")[2].rpartition(")")[0].strip()
        argument = re.sub(r"^value\s*=\s*", "", argument)
        if re.fullmatch(r"-?\d+", argument):
            return int(argument)
        if re.fullmatch(r"(?:Ordered\.)?HIGHEST_PRECEDENCE", argument):
            return -2**31
        if re.fullmatch(r"(?:Ordered\.)?LOWEST_PRECEDENCE", argument):
            return 2**31 - 1
    return None
