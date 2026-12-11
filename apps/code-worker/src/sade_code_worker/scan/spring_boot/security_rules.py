"""Spring Security URL rules: which rule of the filter chain decides a request, read in declaration order the way
Spring evaluates them (first match wins).

Read from SecurityFilterChain / SecurityWebFilterChain @Bean methods, WebSecurityConfigurerAdapter.configure(HttpSecurity),
and web.ignoring() in configure(WebSecurity) or a WebSecurityCustomizer bean. Nothing is guessed: a rule that is not
read and may take the API's requests, a rule that only partly overlaps the API, a configuration whose rules depend on
run-time values, or a request no rule matches leaves the API undecided.
"""

import re
from dataclasses import dataclass, field, replace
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
ROLE_ACTIONS = {"hasRole", "hasAnyRole", "hasAuthority", "hasAnyAuthority"}
# matchers that never select an ordinary API request: static resources, the H2 console, forward / error dispatches,
# CORS preflight requests
NON_API_HELPERS = {"toStaticResources", "toH2Console", "atCommonLocations", "dispatcherTypeMatchers", "isPreFlightRequest"}
# Actuator endpoint matchers: their paths sit under the management base path, read here as the default /actuator
ACTUATOR_HELPERS = {"toAnyEndpoint", "to", "toLinks"}
HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
METHOD_SECURITY_KIND = {"PreAuthorize": "prepost", "PostAuthorize": "prepost", "Secured": "secured",
                        "RolesAllowed": "jsr250", "DenyAll": "jsr250", "PermitAll": "jsr250"}
METHOD_SECURITY_SCOPES = ("handler_method", "route_method", "handler_class", "route_class")
CHAIN_TYPES = {"SecurityFilterChain", "SecurityWebFilterChain", "DefaultSecurityFilterChain"}
ADAPTER_ORDER = 100       # WebSecurityConfigurerAdapter carries @Order(100)
# spring-security-oauth2 @EnableResourceServer: the chain's order is 3 up to Spring Boot 1.4, ahead of every
# WebSecurityConfigurerAdapter left at 100. From Boot 1.5 security.oauth2.resource.filter-order puts it, by default, just
# ahead of Boot's own basic-auth chain, so after those adapters.
RESOURCE_SERVER_ORDER_BOOT_1_4 = 3
RESOURCE_SERVER_ORDER = 2**31 - 1 - 8
RESOURCE_SERVER_CONFIGURER = re.compile(r"\bResourceServerConfigurer(?:Adapter)?\b")
CHANNEL_ACTIONS = {"requiresSecure", "requiresInsecure"}       # requiresChannel rules: not authentication
NOT_RULE_MATCHERS = {"logoutRequestMatcher", "requireCsrfProtectionMatcher"}
# a rule under one of these runs only on some executions: it is not a fixed part of the chain
CONTROL_FLOW = {"if_statement", "ternary_expression", "switch_expression", "switch_block", "for_statement",
                "enhanced_for_statement", "while_statement", "do_statement", "catch_clause"}
RULE_CALLS = MATCHERS | SCOPES | AUTHORIZE | {"ignoring"}
# login / logout configurers whose permitAll() opens their own URLs ahead of every authorization rule:
# configurer -> {URL-setting call: default URL when that call is absent}
LOGIN_URLS = {
    "formLogin": {"loginPage": "/login", "loginProcessingUrl": None, "failureUrl": None},
    "logout": {"logoutUrl": "/logout", "logoutSuccessUrl": None},
    "oauth2Login": {"loginPage": "/login"},
}
OAUTH2_LOGIN_PATHS = ("/oauth2/authorization/**", "/login/oauth2/code/*")
OAUTH2_ENDPOINT_CALLS = {"authorizationEndpoint", "redirectionEndpoint", "baseUri", "loginProcessingUrl"}
LOGIN_CONFIGURERS = {"formLogin", "logout", "oauth2Login", "saml2Login", "httpBasic", "rememberMe", "sessionManagement",
                     "oneTimeTokenLogin", "webAuthn"}
AUTHENTICATION_CONFIGURERS = (LOGIN_CONFIGURERS - {"logout", "sessionManagement"}) | {"oauth2ResourceServer"}
CUSTOM_AUTHENTICATION = {"addFilter", "addFilterAt", "addFilterBefore", "addFilterAfter"}
AUTH_FUNCTIONS = r"isAuthenticated|isFullyAuthenticated|isRememberMe|hasRole|hasAnyRole|hasAuthority|hasAnyAuthority"
MATCH, PARTIAL, NONE = 2, 1, 0


@dataclass(frozen=True)
class PathRule:
    patterns: tuple[str, ...] | None     # None: any path
    methods: frozenset[str] | None       # None: every HTTP method
    mode: str                            # anonymous | required | skip (never an API request) | unknown
    call: str
    file: str
    line: int
    patterns_known: bool = True          # False: which requests the rule takes is not read
    query_condition: bool = False       # only the requests with this query match
    exact_ant_paths: frozenset[str] = frozenset()
    role: str | None = None

    def relation(self, path: str, method: str, *, boot_2: bool = False) -> int:
        """MATCH: every request of the API is taken by this rule; PARTIAL: only some are, or that is not known;
        NONE: none is."""
        if not self.patterns_known:
            return PARTIAL
        if self.patterns is None:
            level = MATCH
        elif self.query_condition:
            level = min(PARTIAL, max((path_relation(p.split("?", 1)[0], path) for p in self.patterns), default=NONE))
        else:
            level = _patterns_relation(self.patterns, path, self.exact_ant_paths if boot_2 else frozenset())
        if level == NONE or self.methods is None:
            return level
        if method == "*":
            return PARTIAL
        if method.upper() in self.methods:
            return level
        # a GET handler also answers HEAD: a HEAD-only rule takes some of its requests
        return PARTIAL if method.upper() == "GET" and "HEAD" in self.methods else NONE


@dataclass
class SecurityChain:
    owner: JavaClass
    order: int | None
    line: int
    scope: tuple[str, ...] | None = None  # securityMatcher patterns; None: every request
    known: bool = True                     # False: scope, condition or rules not read, the chain decides nothing
    order_known: bool = True               # False: its place among the chains is not known, so no chain is picked
    rules: list[PathRule] = field(default_factory=list)
    exact_ant_paths: frozenset[str] = frozenset()
    scheme: dict | None = None
    custom_authentication: bool = False
    oauth2_login: dict | None = None
    default_login_page: bool = False
    logout: dict | None = None
    resource_server: bool = False          # @EnableResourceServer: its order depends on the Spring Boot version

    def selects(self, path: str, *, boot_2: bool = False) -> int | None:
        if not self.known:
            return None
        if self.scope is None:
            return MATCH
        return _patterns_relation(self.scope, path, self.exact_ant_paths if boot_2 else frozenset())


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
    value of one segment: a wildcard or plain variable segment of the pattern takes all of them (MATCH), a literal,
    partial-wildcard or regex-variable segment only some (PARTIAL). A catch-all API segment (** or {*rest}) is taken
    whole only by a catch-all pattern segment. A pattern with a trailing slash takes some requests of a path without
    one (Spring MVC before 6 also maps /x/ to the /x handler)."""
    if pattern.endswith("/") and len(pattern) > 1 and not path.endswith("/"):
        return PARTIAL if path_relation(pattern.rstrip("/"), path) != NONE else NONE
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
        if value == "**" or re.fullmatch(r"\{\*[^}]*\}", value):
            return PARTIAL
        if re.fullmatch(r"\{[^}]+\}", value):
            level = MATCH if re.fullmatch(r"(?:\{[^}:*]+\}|\*)", part) else PARTIAL
        elif (regex := re.fullmatch(r"\{[^}:]+:(.+)\}", part)) and re.search(r"&&|\\[pP]\{", regex.group(1)):
            level = PARTIAL        # Java-only regex syntax (class intersection, Unicode classes)
        elif regex:
            try:
                level = MATCH if re.fullmatch(regex.group(1), value) else NONE
            except re.error:
                level = PARTIAL
        elif re.search(r"\{[^}]*:", part):
            level = PARTIAL        # a regex variable inside a longer segment
        else:
            level = MATCH if _segment_regex(part).match(value) else NONE
        return min(level, match(i + 1, j + 1)) if level else NONE

    return match(0, 0)


def path_matches(pattern: str, path: str) -> bool:
    return path_relation(pattern, path) == MATCH


def _patterns_relation(patterns: tuple[str, ...], path: str, exact_ant_paths: frozenset[str]) -> int:
    def match(variant: str) -> int:
        return max((path_relation(pattern, variant) for pattern in patterns
                    if pattern not in exact_ant_paths or pattern.endswith("/") == variant.endswith("/")),
                   default=NONE)

    base = match(path)
    # Spring MVC 5 can route the slash variant to this handler, but exact Ant matchers distinguish it.
    if exact_ant_paths and not path.endswith("/") and base != match(path + "/"):
        return PARTIAL
    return base


def spel_requires_authentication(expression: str) -> bool | None:
    """True: the expression requires an authenticated caller; False: it lets anonymous callers in; None: not read.
    With no disjunction, negation, comparison or boolean literal, the terms are joined by `and`: one term that
    requires authentication (hasRole(@roles.ADMIN), isAuthenticated()) makes the whole expression require it."""
    if expression.strip() in {"permitAll", "permitAll()", "true", "isAnonymous()"}:
        return False
    if re.search(r"\b(?:or|not|true|false|eq|ne)\b|!|\|\||==|\?|permitAll|isAnonymous|anonymous|hasIpAddress",
                 expression, re.I):
        return None
    for found in re.finditer(r"(?<![\w.@#$])(?:" + AUTH_FUNCTIONS + r")\s*\(", expression):
        before = expression[:found.start()]
        if before.count("(") == before.count(")"):
            return True        # a top-level term, not an argument of a bean method (@ss.hasRole(...), @g.x(hasRole(...)))
    return None


def _name(node: Node, source: bytes) -> str:
    return _text(node.child_by_field_name("name"), source)


def _arguments(node: Node) -> list[Node]:
    args = node.child_by_field_name("arguments")
    return list(args.named_children) if args else []


def _receivers(node: Node, source: bytes) -> list[str]:
    """Names of the calls a chained call is made on, nearest first, ending with the root identifier's text."""
    names = []
    target = node.child_by_field_name("object")
    while target is not None:
        if target.type == "method_invocation":
            names.append(_name(target, source))
            target = target.child_by_field_name("object")
        else:
            names.append(_text(target, source))
            break
    return names


def _receiver_calls(node: Node) -> list[Node]:
    """The calls a chained call is made on, nearest first."""
    calls = []
    target = node.child_by_field_name("object")
    while target is not None and target.type == "method_invocation":
        calls.append(target)
        target = target.child_by_field_name("object")
    return calls


def _following_calls(node: Node) -> list[Node]:
    """The calls chained after a call (node.x().y()), nearest first."""
    calls = []
    while (node.parent is not None and node.parent.type == "method_invocation"
           and node.parent.child_by_field_name("object") == node):
        node = node.parent
        calls.append(node)
    return calls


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


def _with_defaults(args: list[Node], source: bytes) -> bool:
    return not args or len(args) == 1 and re.fullmatch(
        r"(?:(?:org\.springframework\.security\.config\.)?Customizer\.)?withDefaults\(\)",
        re.sub(r"\s+", "", _text(args[0], source))) is not None


def _resource_server_mode(configurer: Node, source: bytes) -> str | None:
    args = _arguments(configurer)
    if not args:
        follow = _following_calls(configurer)
        if not follow or any(_name(call, source) in {"disable", "authenticationManagerResolver", "bearerTokenResolver",
                                                    "bearerTokenConverter"} for call in follow):
            return None
        call = follow[0]
    elif len(args) == 1 and args[0].type == "lambda_expression":
        params = args[0].child_by_field_name("parameters")
        body = args[0].child_by_field_name("body")
        if params is None or body is None:
            return None
        names = [_text(node, source) for node in _walk(params) if node.type == "identifier"]
        if body.type == "block" and len(body.named_children) == 1 and body.named_children[0].type == "expression_statement":
            body = body.named_children[0].named_children[0]
        if len(names) != 1 or body.type != "method_invocation" or _receivers(body, source) != names:
            return None
        call = body
    else:
        return None
    mode = _name(call, source)
    return mode if mode in {"jwt", "opaqueToken"} and _with_defaults(_arguments(call), source) else None


def _direct_configurer(node: Node, method: JavaMethod) -> bool:
    parent = node.parent
    while parent is not None and parent != method.node:
        if parent.type in CONTROL_FLOW or parent.type in {"lambda_expression", "class_body", "method_declaration"}:
            return False
        parent = parent.parent
    return True


def _logout_declaration(node: Node, source: bytes, file: str) -> dict | None:
    """Read a fixed logout URL and simple setters whose execution does not replace the request matcher."""
    path, settings = "/logout", []
    args = _arguments(node)
    if not args:
        following = _following_calls(node)
        if following and _name(following[0], source) != "and":
            return None
    elif not _with_defaults(args, source):
        if len(args) != 1 or args[0].type != "lambda_expression":
            return None
        body = args[0].child_by_field_name("body")
        params = args[0].child_by_field_name("parameters")
        if body is None or body.type != "method_invocation" or params is None:
            return None
        if _receivers(body, source)[-1:] != [_text(params, source).strip("() ")]:
            return None
        for call in [*reversed(_receiver_calls(body)), body]:
            name, values = _name(call, source), _arguments(call)
            if name == "permitAll" and not values:
                continue
            if len(values) != 1:
                return None
            value = _text(values[0], source)
            if name == "logoutUrl" and re.fullmatch(r'"/[A-Za-z0-9._~/-]*"', value):
                path = value[1:-1]
            elif name in {"clearAuthentication", "invalidateHttpSession"} and value in {"true", "false"}:
                settings.append(f"{name}({value})")
            elif name in {"logoutSuccessHandler", "logoutSuccessUrl"}:
                settings.append(f"{name}(...)")
            else:
                return None
    return {"name": "logout(...)", "values": [path, *settings],
            "source": {"file": file, "line": node.child_by_field_name("name").start_point.row + 1}}


def _chain_authentication(chain: SecurityChain, method: JavaMethod, source: bytes, builders: set[str]) -> None:
    configurers, logout = [], []
    default_login_page = True
    for node in _walk(method.node):
        if node.type != "method_invocation" or not (receivers := _receivers(node, source)) or receivers[-1] not in builders:
            continue
        name = _name(node, source)
        if name in CUSTOM_AUTHENTICATION:
            chain.custom_authentication = True
            return
        if name in AUTHENTICATION_CONFIGURERS:
            configurers.append(node)
        elif name == "logout":
            logout.append(node)
        elif name == "exceptionHandling":
            default_login_page = False
    if len(configurers) != 1 or not _direct_configurer(configurers[0], method):
        return
    configurer = configurers[0]
    name = _name(configurer, source)
    if name == "httpBasic" and _with_defaults(_arguments(configurer), source) and not any(
            _name(call, source) == "disable" for call in _following_calls(configurer)):
        chain.scheme = {"type": "http", "scheme": "basic"}
    elif name == "oauth2ResourceServer" and (mode := _resource_server_mode(configurer, source)):
        chain.scheme = {"type": "http", "scheme": "bearer", **({"bearerFormat": "JWT"} if mode == "jwt" else {})}
    elif name == "oauth2Login" and (args := _arguments(configurer)) and _with_defaults(args, source):
        chain.oauth2_login = {"name": "oauth2Login(...)", "values": [],
                              "source": {"file": chain.owner.file,
                                         "line": configurer.child_by_field_name("name").start_point.row + 1}}
        chain.default_login_page = default_login_page
        if len(logout) == 1 and _direct_configurer(logout[0], method):
            chain.logout = _logout_declaration(logout[0], source, chain.owner.file)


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


def _annotation_requires_authentication(item: dict) -> bool | None:
    arguments = item.get("arguments") or []
    if item["name"] == "DenyAll":
        return True
    if item["name"] == "PermitAll":
        return False
    if item["name"] in {"Secured", "RolesAllowed"}:
        if not arguments:
            return None
        return False if any("ANONYMOUS" in argument.upper() for argument in arguments) else True
    return spel_requires_authentication(arguments[0]) if len(arguments) == 1 else None


class SecurityRules:
    def __init__(self, classes: dict[tuple[str, str], JavaClass], constants: JavaSymbols, config=None,
                 unread_auth=None):
        """unread_auth(module) -> True when the module may check logins in a way not read here (a Spring Security
        dependency with no chain read, a servlet filter or handler interceptor of its own)."""
        self.constants = constants
        self.unread_auth = unread_auth or (lambda module: True)
        self.chains: list[SecurityChain] = []
        self.ignoring: list[tuple[JavaClass, PathRule]] = []
        self.method_security: list[tuple[JavaClass, set[str]]] = []
        self.config = config
        self.boot_version = None      # (application) -> Spring Boot version tuple or None, set by the analyzer
        resource_server_modules = {clazz.module: clazz for clazz in classes.values()
                                   if clazz.dependency is None and clazz.node is not None
                                   and any(name == "EnableResourceServer" for name, _, _ in clazz.annotations)}
        resource_configurers: dict[str, list[JavaClass]] = {}
        for clazz in classes.values():
            if clazz.dependency is not None or clazz.node is None:
                continue
            if kinds := _method_security_kinds(clazz.annotations):
                self.method_security.append((clazz, kinds))
            supertypes = " ".join([clazz.extends or "", *clazz.interfaces])
            adapter = "WebSecurityConfigurerAdapter" in supertypes
            if RESOURCE_SERVER_CONFIGURER.search(supertypes) and clazz.module in resource_server_modules:
                resource_configurers.setdefault(clazz.module, []).append(clazz)
                continue
            other_configurer = "ResourceServerConfigurer" in supertypes or re.search(r"\bWebSecurityConfigurer\b", supertypes)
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
                    elif other_configurer and method.name == "configure" and "HttpSecurity" in params:
                        # an OAuth2 resource server adapter builds a chain this reader does not order
                        self.chains.append(SecurityChain(clazz, None, method.node.start_point.row + 1,
                                                         known=False, order_known=False))
                    elif (bean and returns == "WebSecurityCustomizer") or (method.name == "configure" and "WebSecurity" in params):
                        rules = self._rules(clazz, method.node, ignoring=True)
                        if conditional or _under_control_flow(method.node, clazz.source):
                            rules = [PathRule(None, None, "unknown", "conditional web.ignoring()", clazz.file,
                                              method.node.start_point.row + 1, patterns_known=False)]
                        self.ignoring.extend((clazz, rule) for rule in rules)
        for module, enabling in resource_server_modules.items():
            self.chains.append(self._resource_server_chain(enabling, resource_configurers.get(module, [])))
        from sade_code_worker.scan.spring_boot.sa_token_rules import SaTokenRules
        self.sa_token = SaTokenRules(classes, self._strings, config).gates

    def _resource_server_chain(self, enabling: JavaClass, configurers: list[JavaClass]) -> SecurityChain:
        """The chain @EnableResourceServer adds (spring-security-oauth2). Its rules come from the one
        ResourceServerConfigurer's configure(HttpSecurity); ResourceServerConfigurerAdapter left as is, or no configurer
        at all, gives anyRequest().authenticated(). Several configurers write into the same chain: not read."""
        filter_order = self.config is not None and any(
            fact.module == enabling.module and fact.key.replace("_", "-").lower().endswith("oauth2.resource.filter-order")
            for fact in self.config.facts)
        if len(configurers) > 1:
            return SecurityChain(configurers[0], None, configurers[0].line, known=False, order_known=False)
        owner = configurers[0] if configurers else enabling
        conditional = _conditional(owner.annotations) or _conditional(enabling.annotations)
        methods = [method for method in owner.methods.get("configure", []) if configurers
                   and "HttpSecurity" in {param_type.rsplit(".", 1)[-1] for _, param_type, _ in method.params}]
        if len(methods) == 1:
            chain = self._chain(owner, methods[0], [], None, conditional)
        elif methods or (configurers and "ResourceServerConfigurerAdapter" not in (owner.extends or "")):
            return SecurityChain(owner, None, owner.line, known=False, order_known=False)
        else:
            line = next((line for name, _, line in owner.annotations if name == "EnableResourceServer"), owner.line)
            chain = SecurityChain(owner, None, line, known=not conditional, rules=[
                PathRule(None, None, "required", "@EnableResourceServer anyRequest().authenticated()", owner.file, line)])
        chain.order_known = chain.order_known and not filter_order
        chain.resource_server = True
        if chain.scheme is None and not chain.custom_authentication:
            chain.scheme = {"type": "http", "scheme": "bearer"}    # OAuth2AuthenticationProcessingFilter reads the token
        return chain

    @staticmethod
    def _placed(chain: SecurityChain, boot: tuple[int, ...] | None) -> SecurityChain:
        """A resource server chain at the default order of the application's Spring Boot version; with no version read,
        its place among other chains is not known."""
        if not chain.resource_server:
            return chain
        if boot is None:
            return replace(chain, order_known=False)
        return replace(chain, order=RESOURCE_SERVER_ORDER_BOOT_1_4 if boot[:2] < (1, 5) else RESOURCE_SERVER_ORDER)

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
        _chain_authentication(chain, method, source, builders)
        scopes: list[tuple[int, str, tuple[str, ...], frozenset[str], bool]] = []
        scope_matchers: set[tuple[int, int]] = set()
        stored_matchers: set[tuple[int, int]] = set()
        for node in _walk(method.node):
            if node.type != "method_invocation":
                continue
            name, target = _name(node, source), node.child_by_field_name("object")
            receivers = _receivers(node, source)
            if name in MATCHERS and target is not None:
                parent = node.parent
                while parent is not None and parent.type in {"parenthesized_expression", "cast_expression"}:
                    parent = parent.parent
                if parent is not None and parent.type in {"variable_declarator", "assignment_expression"}:
                    stored_matchers.add((node.start_byte, node.end_byte))
            if any(arg.type == "identifier" and _text(arg, source) in builders for arg in _arguments(node)) or (
                    name in {"apply", "with"} and receivers and receivers[-1] in builders):
                chain.known = False        # the builder is handed to code that may add rules
            # a scope is set on the HttpSecurity chain; antMatcher("/x") without a receiver is a matcher helper
            elif name in SCOPES and target is not None and not re.fullmatch(r"[A-Z]\w*", _text(target, source)):
                patterns, known = self._scope_patterns(clazz, node)
                scopes.append((node.child_by_field_name("name").start_byte, name, patterns or (),
                               _exact_ant_paths(node, source, patterns), known and bool(patterns)))
            elif (name == "requestMatchers" and receivers and receivers[-1] in builders
                  and not set(receivers) & AUTHORIZE):
                # 5.x http.requestMatchers().antMatchers(...) / requestMatchers(m -> ...): the chain's scope
                args = _arguments(node)
                scope_matchers.add((node.start_byte, node.end_byte))
                if args:
                    patterns, known = self._scope_patterns(clazz, node)
                    exact_ant_paths = _exact_ant_paths(node, source, patterns)
                else:
                    patterns, known = (), True
                    exact_ant_paths = frozenset()
                    for following in _following_calls(node):
                        if not re.search(r"[mM]atchers?$", _name(following, source)):
                            break
                        more, ok = self._scope_patterns(clazz, following)
                        patterns, known = (*patterns, *(more or ())), known and ok
                        exact_ant_paths |= _exact_ant_paths(following, source, more)
                        scope_matchers.add((following.start_byte, following.end_byte))
                    known = known and bool(patterns)
                scopes.append((node.child_by_field_name("name").start_byte, "securityMatchers", patterns or (),
                               exact_ant_paths, known and bool(patterns)))
            elif name in AUTHORIZE and not self._authorize_readable(node, source):
                chain.known = False
        if scopes:
            # securityMatchers(...) calls add up; a later securityMatcher(...) replaces the earlier one
            adding = [item for item in scopes if item[1] == "securityMatchers"]
            chosen = adding if adding else [max(scopes, key=lambda item: item[0])]
            chain.scope = tuple(pattern for _, _, patterns, _, _ in chosen for pattern in patterns)
            chain.exact_ant_paths = frozenset(path for _, _, _, paths, _ in chosen for path in paths)
            chain.known = chain.known and all(known for *_, known in chosen) and (
                not adding or len(adding) == len(scopes))
        # A stored registry rule may be applied later. The chain still owns its known scope.
        if not stored_matchers - scope_matchers:
            chain.rules = self._login_rules(clazz, method.node, builders) + self._rules(
                clazz, method.node, ignoring=False, exclude=scope_matchers)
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
                    patterns, methods, ok, approximate = self._patterns(clazz, inner)
                    ok = ok and not approximate
                    found.extend(patterns or ())
                    known = known and ok and methods is None and bool(patterns)
                else:
                    known = False
            return tuple(found), known and bool(found)
        patterns, methods, known, approximate = self._patterns(clazz, node)
        return patterns, known and not approximate and methods is None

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

    def _form_login_page(self, clazz: JavaClass, body: Node, builders: set[str]) -> str | None:
        source = clazz.source
        calls = [node for node in _walk(body) if node.type == "method_invocation"
                 and _name(node, source) == "formLogin"
                 and (receivers := _receivers(node, source)) and receivers[-1] in builders]
        if not calls:
            return "/login"
        if len(calls) != 1:
            return None
        call = calls[0]
        args = _arguments(call)
        settings = []
        if not args:
            for follow in _following_calls(call):
                if _name(follow, source) == "and":
                    break
                settings.append(follow)
        elif args[0].type == "lambda_expression":
            params = args[0].child_by_field_name("parameters")
            names = {_text(node, source) for node in (_walk(params) if params else []) if node.type == "identifier"}
            lambda_body = args[0].child_by_field_name("body")
            for node in _walk(lambda_body) if lambda_body else []:
                if node.type != "method_invocation":
                    continue
                if any(arg.type == "identifier" and _text(arg, source) in names for arg in _arguments(node)):
                    return None  # a helper may change the login page
                receivers = _receivers(node, source)
                if receivers and receivers[-1] in names:
                    settings.append(node)
        elif re.sub(r"\s+", "", _text(args[0], source)) != "Customizer.withDefaults()":
            return None
        pages = [node for node in settings if _name(node, source) == "loginPage"]
        if not pages:
            return "/login"
        if len(pages) != 1 or not (args := _arguments(pages[0])):
            return None
        return self.constants.value(args[0], source, clazz)

    def _login_rules(self, clazz: JavaClass, body: Node, builders: set[str]) -> list[PathRule]:
        """formLogin / logout / oauth2Login(...).permitAll() open that configurer's own URLs ahead of every
        authorization rule. The configurer is the one permitAll() is called on: the receiver chain up to and(), or
        the configurer lambda permitAll() sits in."""
        source = clazz.source
        rules, query_rules = [], []
        for node in _walk(body):
            if node.type != "method_invocation" or _name(node, source) != "permitAll":
                continue
            segment = []
            for call in _receiver_calls(node):
                if _name(call, source) == "and":
                    break
                segment.append(call)
            for call in _following_calls(node):
                if _name(call, source) == "and":
                    break
                segment.append(call)
            names = [_name(call, source) for call in segment]
            if any(name in MATCHERS or name in NON_API_HELPERS or re.search(r"[mM]atchers?$", name) for name in names):
                continue           # an authorization rule, read by _rules
            configurer = next((name for name in names if name in LOGIN_CONFIGURERS), None)
            scope_calls = segment
            if configurer is None:
                lam = node.parent
                while lam is not None and lam.type != "lambda_expression":
                    lam = lam.parent
                owner = lam.parent.parent if lam is not None and lam.parent is not None else None
                if owner is None or owner.type != "method_invocation" or _name(owner, source) not in LOGIN_CONFIGURERS:
                    continue
                params = lam.child_by_field_name("parameters")
                param_names = {_text(n, source) for n in (_walk(params) if params else []) if n.type == "identifier"}
                root = _receivers(node, source)[-1] if _receivers(node, source) else ""
                if root not in param_names:
                    continue
                configurer = _name(owner, source)
                lambda_body = lam.child_by_field_name("body")
                scope_calls = [n for n in (_walk(lambda_body) if lambda_body else []) if n.type == "method_invocation"]
            line = node.start_point.row + 1
            call_name = configurer + "(...).permitAll()"
            if configurer not in LOGIN_URLS:
                rules.append(PathRule(None, None, "unknown", call_name, clazz.file, line, patterns_known=False))
                continue
            settings = LOGIN_URLS[configurer]
            urls, known, seen = [], True, set()
            scope_names = {_name(call, source) for call in scope_calls}
            for call in scope_calls:
                name = _name(call, source)
                if configurer == "oauth2Login" and name in OAUTH2_ENDPOINT_CALLS:
                    known = False          # moved OAuth2 endpoints are not read
                if name not in settings:
                    continue
                if name == "logoutSuccessUrl" and "logoutSuccessHandler" in scope_names:
                    continue
                seen.add(name)
                args = _arguments(call)
                value = self.constants.value(args[0], source, clazz) if args else None
                if value is None:
                    known = False
                else:
                    urls.append(value)
            urls.extend(default for name, default in settings.items() if default and name not in seen)
            if configurer == "logout" and not scope_names & {"logoutSuccessUrl", "logoutSuccessHandler"}:
                if page := self._form_login_page(clazz, body, builders):
                    urls.append(page + "?logout")
                else:
                    known = False
            if configurer == "oauth2Login":
                urls.extend(OAUTH2_LOGIN_PATHS)
            paths = tuple(url for url in dict.fromkeys(urls) if "?" not in url)
            query_urls = tuple(url for url in dict.fromkeys(urls) if "?" in url)
            rules.append(PathRule(paths, None, "anonymous", call_name, clazz.file, line, patterns_known=known))
            if query_urls:
                query_rules.append(PathRule(query_urls, None, "anonymous", call_name, clazz.file, line,
                                            query_condition=True))
        # The configurer rules all grant access, so an unconditional grant also covers a query-only grant.
        return rules + query_rules

    def _rules(self, clazz: JavaClass, body: Node, *, ignoring: bool,
               exclude: set[tuple[int, int]] = frozenset()) -> list[PathRule]:
        source = clazz.source
        found: list[tuple[int, PathRule]] = []
        for node in _walk(body):
            if node.type != "method_invocation" or (node.start_byte, node.end_byte) in exclude:
                continue
            name = _name(node, source)
            target = node.child_by_field_name("object")
            if ignoring:
                if "ignoring" not in _receivers(node, source):
                    continue
                if name in MATCHERS:
                    matcher, mode = node, "anonymous"
                elif re.search(r"[mM]atchers?$", name):
                    matcher, mode = node, "unknown"   # ignoring().regexMatchers(...): not read
                else:
                    continue
            else:
                if target is None or target.type != "method_invocation":
                    continue
                target_name = _name(target, source)
                if (target.start_byte, target.end_byte) in exclude:
                    continue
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
            if mode == "skip":
                patterns, methods, known = (), None, True
            elif mode == "unknown" and _name(matcher, source) not in MATCHERS:
                patterns, methods, known = None, None, False
            else:
                patterns, methods, known, approximate = self._patterns(clazz, matcher)
                if approximate:
                    mode = "unknown"     # the paths are approximate: a request under them is not decided
            if patterns == () and known and mode != "unknown":
                mode = "skip"
            elif patterns == () and mode == "unknown":
                known = False          # an unread rule with no read paths may take any request
            call = (re.sub(r"\s+", "", _text(matcher, source).rsplit(".", 1)[-1]) if ignoring
                    else _name(matcher, source) + "(...)." + name + "()")
            # a chained call's node starts where the whole chain starts: order by where its name is written
            at = matcher.child_by_field_name("name")
            args = _arguments(node) if not ignoring and name == "hasRole" and mode == "required" else []
            role = self.constants.value(args[0], source, clazz) if len(args) == 1 else None
            found.append((at.start_byte, PathRule(patterns, methods, mode, call, clazz.file, at.start_point.row + 1,
                                                  patterns_known=known,
                                                  exact_ant_paths=_exact_ant_paths(matcher, source, patterns), role=role)))
        return [rule for _, rule in sorted(found, key=lambda item: item[0])]

    def _decision(self, clazz: JavaClass, name: str, node: Node) -> str:
        args = _arguments(node)
        if name in ROLE_ACTIONS:
            values = [self.constants.value(arg, clazz.source, clazz) for arg in args]
            if any(value is not None and "ANONYMOUS" in value.upper() for value in values):
                return "unknown"   # the anonymous role lets unauthenticated callers in
        if name in ACTIONS:
            return ACTIONS[name]
        if name != "access":
            return "unknown"      # hasIpAddress, not(), a custom call: not read
        expression = self.constants.value(args[0], clazz.source, clazz) if len(args) == 1 else None
        if expression is None:
            return "unknown"      # an AuthorizationManager or a computed expression
        requires = spel_requires_authentication(expression)
        return "unknown" if requires is None else "required" if requires else "anonymous"

    def _patterns(self, clazz: JavaClass, matcher: Node
                  ) -> tuple[tuple[str, ...] | None, frozenset[str] | None, bool, bool]:
        """(patterns, HTTP methods, all arguments known). anyRequest(), or only an HTTP method, gives no path limit
        (None); a static-resource helper alone gives no pattern ((), …): it never selects an API. The last value says
        the patterns only bound the requests (an Actuator endpoint matcher), so they do not decide one."""
        if _name(matcher, clazz.source) in {"anyRequest", "anyExchange"}:
            return None, None, True, False
        patterns, methods, known, helpers, approximate = self._parse(clazz, _arguments(matcher))
        if any(not pattern.startswith("/") for pattern in patterns):
            known = False          # a pattern without a leading slash is matched differently by each matcher
        if not patterns and methods and not helpers:
            return None, frozenset(methods), known, approximate
        return tuple(patterns), frozenset(methods) if methods else None, known, approximate

    def _parse(self, clazz: JavaClass, args: list[Node]) -> tuple[list[str], set[str], bool, bool, bool]:
        source = clazz.source
        patterns: list[str] = []
        methods: set[str] = set()
        known, helpers, approximate = True, False, False
        for arg in args:
            text = _text(arg, source)
            calls = {_name(n, source) for n in _walk(arg) if n.type == "method_invocation"}
            if arg.type == "field_access" and text.rsplit(".", 1)[-1] in HTTP_METHODS and "HttpMethod" in text:
                methods.add(text.rsplit(".", 1)[-1])
            elif calls & NON_API_HELPERS or (arg.type == "method_reference" and text.endswith("isPreFlightRequest")):
                helpers = True
            elif "EndpointRequest" in text and calls & ACTUATOR_HELPERS:
                patterns.append("/actuator/**")
                approximate = True     # which endpoints, under the default base path
            elif (arg.type == "method_invocation" and _name(arg, source) in {"pathMatchers", "antMatcher"}) or (
                    arg.type == "object_creation_expression"
                    and _text(arg.child_by_field_name("type"), source).endswith(
                        ("AntPathRequestMatcher", "PathPatternParserServerWebExchangeMatcher"))):
                inner = _arguments(arg)
                inner_patterns, inner_methods, inner_known, _, _ = self._parse(clazz, inner[:1] if inner and
                                                                            arg.type == "object_creation_expression"
                                                                            else inner)
                if arg.type == "object_creation_expression" and len(inner) > 2:
                    inner_known = False    # the case-sensitivity flag: matching is not read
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
        return patterns, methods, known, helpers, approximate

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
    def _chain_for(path: str, chains: list[SecurityChain], *, boot_2: bool) -> SecurityChain | None:
        """The chain Spring's FilterChainProxy picks: the first, by @Order, whose securityMatcher matches. A chain that
        is not read, or that takes only part of the API's requests, before the pick leaves it undecided; so do two
        chains at the same order that could both take the request, and an unread @Order among several chains."""
        if len(chains) > 1 and any(not chain.order_known for chain in chains):
            return None
        candidates = sorted(chains, key=lambda c: (c.order is None, c.order or 0))
        for index, chain in enumerate(candidates):
            selects = chain.selects(path, boot_2=boot_2)
            if selects is None or selects == PARTIAL:
                return None
            if selects == NONE:
                continue
            rival = any(other.order == chain.order and other.selects(path, boot_2=boot_2) != NONE
                        for other in candidates[index + 1:])
            return None if rival else chain
        return None

    @staticmethod
    def _first_match(rules: list[PathRule], path: str, method: str, *, boot_2: bool) -> PathRule | None:
        """The rule that decides: the first one that takes all of the API's requests. A rule that takes some, or
        whose decision is not read and may take any, stops the search with no decision."""
        for rule in rules:
            if rule.mode == "skip":
                continue
            relation = rule.relation(path, method, boot_2=boot_2)
            if relation == NONE:
                continue
            return rule if relation == MATCH and rule.mode != "unknown" else None
        return None

    def decide_url(self, mine, module: str, path: str, method: str, *, boot_2: bool = False) -> tuple[str | None, list[dict]]:
        mode, declarations, _, _ = self._url_evidence(mine, module, path, method, boot_2=boot_2)
        return mode, declarations

    def _url_evidence(self, mine, module: str, path: str, method: str, *, boot_2: bool,
                      boot: tuple[int, ...] | None = None
                      ) -> tuple[str | None, list[dict], SecurityChain | None, PathRule | None]:
        """What the URL rules of the classes `mine` accepts decide for requests to `path`: ("required" | "anonymous" |
        "unknown", declarations), or (None, []) when none of them is set up there. Each layer (the Spring Security
        filter chain, every Sa-Token filter or interceptor) runs on the request: one that requires a login decides;
        "anonymous" needs every layer to let the request through and nothing unread that could check it."""
        layers: list[tuple[str, list[dict]]] = []
        chain, spring_rule = None, None
        ignoring = [rule for clazz, rule in self.ignoring if mine(clazz)]
        chains = [self._placed(c, boot) for c in self.chains if mine(c.owner)]
        if ignoring or chains:
            stopped = any(rule.mode != "skip" and rule.relation(path, method, boot_2=boot_2) != NONE for rule in ignoring)
            spring: tuple[str, list[dict]] = ("unknown", [])
            if rule := self._first_match(ignoring, path, method, boot_2=boot_2):
                spring = ("anonymous", [_declaration("web.ignoring()." + rule.call, rule)])
            elif not stopped and (chain := self._chain_for(path, chains, boot_2=boot_2)):
                if spring_rule := self._first_match(chain.rules, path, method, boot_2=boot_2):
                    spring = (spring_rule.mode, [_declaration(spring_rule.call, spring_rule)])
            layers.append(spring)
        gates = [decided for gate in self.sa_token if mine(gate.owner) and (decided := gate.decide(path, method))]
        layers.extend((gate_mode, [declaration]) for gate_mode, declaration in gates)
        if any(mode != "anonymous" for mode, _ in gates):
            chain = None   # a second authentication mechanism can also be required
        if not layers:
            return None, [], chain, spring_rule
        if required := [found for layer_mode, found in layers if layer_mode == "required"]:
            return "required", [item for found in required for item in found], chain, spring_rule
        if all(layer_mode == "anonymous" for layer_mode, _ in layers) and (
                ignoring or chains or not self.unread_auth(module)):
            return "anonymous", [item for _, found in layers for item in found], chain, spring_rule
        return "unknown", [item for layer_mode, found in layers if layer_mode == "unknown" for item in found], chain, spring_rule

    @staticmethod
    def _filter_authentication(chain: SecurityChain | None, handler: str, path: str, method: str
                               ) -> tuple[dict | None, dict | None]:
        """Framework filters can handle these requests before URL authorization runs."""
        if chain is None or chain.oauth2_login is None:
            return None, None
        login_paths = {"spring-security:oauth2-authorization": "/oauth2/authorization/*",
                       "spring-security:oauth2-callback": "/login/oauth2/code/*"}
        if chain.default_login_page:
            login_paths["spring-security:login-page"] = "/login"
        if method == "GET" and (pattern := login_paths.get(handler)) and path_matches(pattern, path):
            return ({"mode": "anonymous", "declarations": [chain.oauth2_login], "conditions": [], "checks": []},
                    {"mode": "anonymous", "mechanism": "oauth2-login"})
        if chain.logout and handler == "spring-security:logout" and method == "POST" and path == chain.logout["values"][0]:
            return ({"mode": "anonymous", "declarations": [chain.logout], "conditions": [], "checks": []},
                    {"mode": "anonymous"})
        return None, None

    def evidence(self, application, module: str, path: str | None, method: str, access_declarations: list[dict],
                 *, servlet_path: bool = False, boot_2: bool = False, filter_handler: str | None = None
                 ) -> tuple[dict | None, dict | None]:
        """auth_evidence for one API. An undecided method declaration must not become a verdict downstream.
        With spring.mvc.servlet.path set, matchers see a path the API path does not carry: URL rules are not read."""
        if not path:
            return None, None

        def mine(clazz: JavaClass) -> bool:
            return application.scans(clazz) is True if application is not None else clazz.module == module

        declarations: list[dict] = []
        mode = None
        chain, rule = None, None
        if not servlet_path:
            boot = self.boot_version(application) if application is not None and self.boot_version else None
            decided, found, chain, rule = self._url_evidence(mine, module, path, method, boot_2=boot_2, boot=boot)
            if filter_handler:
                return self._filter_authentication(chain, filter_handler, path, method)
            if decided in ("required", "anonymous"):
                mode = decided
                declarations.extend(found)
        elif filter_handler:
            return None, None
        enabled = {kind for clazz, kinds in self.method_security if mine(clazz) for kind in kinds}
        checks: dict[str, list[dict]] = {}
        for item in access_declarations:
            name = item["name"]
            if kind := METHOD_SECURITY_KIND.get(name):
                # PreAuthorize and PostAuthorize share an enable flag but run separate checks.
                checks.setdefault(kind if kind == "jsr250" else name, []).append(item)
        requiring, undecided = [], False
        for items in checks.values():
            for scope in METHOD_SECURITY_SCOPES:
                effective = [item for item in items if item["scope"] == scope]
                if effective:
                    break
            if not effective:
                undecided = True
                continue
            item = effective[0]
            verdict = _annotation_requires_authentication(item)
            signatures = {(candidate["name"], tuple(candidate["arguments"])) for candidate in effective}
            if METHOD_SECURITY_KIND[item["name"]] not in enabled or len(signatures) != 1 or verdict is None:
                undecided = True
            elif verdict:
                requiring.append(item)
        if requiring:
            declarations.extend({"name": "@" + item["name"], "values": list(item.get("arguments") or []),
                                 "source": dict(item["source"])} for item in requiring)
            mode = "required"
        elif mode != "required" and checks and (undecided or mode is None):
            mode, declarations = "unknown", []
        if mode is None:
            return None, None
        auth = {"mode": mode, "conditions": [], "declarations": declarations, "checks": []}
        if (rule and rule.call.endswith(".denyAll()")) or any(item["name"] == "DenyAll" for item in requiring):
            return auth, {"mode": "denied"}
        if chain and chain.custom_authentication:
            return auth, None
        if mode == "anonymous":
            # a filter or interceptor the application reads (its own module or a shared one) may still check logins
            # outside the chain
            hooks = getattr(self.unread_auth, "hooked_classes", None)
            if hooks is not None:
                hooked = any(mine(clazz) for clazz in hooks)
            else:
                hooked = module in getattr(self.unread_auth, "hooked", ())
            return auth, None if hooked else {"mode": "anonymous"}
        if mode != "required":
            return auth, None
        roles = {rule.role} if rule and rule.role else set()
        for item in requiring:
            if item["name"] == "PreAuthorize" and len(values := item["arguments"]) == 1:
                if role := re.fullmatch(r"hasRole\(\s*['\"]([A-Za-z0-9_.:-]+)['\"]\s*\)", values[0]):
                    roles.add(role[1])
        security = {"mode": "required", "scheme": chain.scheme if chain and rule else None,
                    **({"roles": sorted(roles)} if roles else {})}
        if chain and rule and chain.oauth2_login:
            declarations.append(chain.oauth2_login)
            security["mechanism"] = "oauth2-login"
        return auth, security


def _exact_ant_paths(matcher: Node, source: bytes, patterns: tuple[str, ...] | None) -> frozenset[str]:
    if not patterns:
        return frozenset()
    explicit_ant = any(
        (node.type == "method_invocation" and _name(node, source) in {"antMatcher", "antMatchers"})
        or (node.type == "object_creation_expression"
            and _text(node.child_by_field_name("type"), source).rsplit(".", 1)[-1] == "AntPathRequestMatcher")
        for node in (matcher, *(child for arg in _arguments(matcher) for child in _walk(arg)))
    )
    return frozenset(path for path in patterns if not re.search(r"[*?{}]", path)) if explicit_ant else frozenset()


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
