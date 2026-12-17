"""Call graph and personal-data flows from each API handler, read from Java source (no build).

call_graph     handler -> the methods it calls, as the analyzer resolved them.
privacy        per API (code.privacy_taint) and for the whole scan (code_flow.privacy_flows): request values whose
               name, or whose request type's fields, match the team's Data Types rules (sade_common.sensitive joined
               with the saved rules), followed statement by statement through locals, fields of request objects,
               records, calls and return values, to a log, the API response, a database or an outbound HTTP call.
               Request data read by key (request.getParameter("email"), a Map body) is a source too.

Sources and sinks are the analyzer's; the value model (field paths, Jackson READ_ONLY / WRITE_ONLY / @JsonIgnore,
short-circuit evaluation, complete / partial / not_analyzed) is the privacy_taint model.
Anything the model does not read is listed in `unresolved` and makes the result partial: also servlet / WebFlux
filters, Spring's request logging filter, handler interceptors, body advice and aspects in the source, which run
around every handler and are not followed. JDK digests, MACs and signatures are the only calls judged one-way.
Not runtime proof.
"""

import re
from collections.abc import Callable, Collection
from dataclasses import dataclass, field, replace
from typing import Any, Literal

from tree_sitter import Node

from sade_code_worker.scan.return_summary import return_indices
from sade_code_worker.scan.control_flow import loop_entry
from sade_code_worker.scan.spring_boot.local_heap import LocalHeap

from sade_code_worker.scan.spring_boot import jdk_models as jdk
from sade_code_worker.scan.spring_boot.call_resolution import invocation_arguments
from sade_code_worker.scan.spring_boot.expression_types import ExpressionTypes, getter_field, lambda_parameters
from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, _annotation_attribute, _annotations, _literal_strings, _media_types, _receiver_type, _resolve_class, _text,
    _walk,
)

MAX_GRAPH_EDGES = 50000
_MAX_STEPS = 1800
_LOOP_PASSES = 6           # a loop body (or a lambda that may run again) is run until what it assigns stops growing,
                           # this often at most: past that the result is partial (analysis_limit)
_MAX_CHAIN = 14
_INDEXED_LISTS = {"java.util.List", "java.util.ArrayList", "java.util.LinkedList",
                  "java.util.concurrent.CopyOnWriteArrayList"}
_MAX_FLOWS = 32            # per API
_MAX_SCAN_FLOWS = 2000

# A bare `name` field counts only inside a person type, as code-worker's sensitive rules decide (rules.PERSON).
PERSON = {"customer", "person", "people", "patient", "employee", "user", "profile", "owner", "recipient", "sender", "contact",
          "member", "account", "applicant", "student", "mentor", "mentee", "guest", "buyer", "seller"}
TYPE_SUFFIXES = {"request", "response", "dto", "entity", "model", "form", "vo", "info", "data", "detail", "details", "record",
                 "body", "command", "payload", "resource", "view", "summary", "input", "output", "params", "schema"}
_STRING_TYPES = {"String", "java.lang.String"}
_SCALAR_TYPES = _STRING_TYPES | {
    "boolean", "byte", "char", "double", "float", "int", "long", "short",
    "Boolean", "Byte", "Character", "Double", "Float", "Integer", "Long", "Short", "UUID", "BigDecimal", "LocalDate"}
# request-body field types that hold one plain value, no request object inside: judged by the field's name
_LEAF_TYPES = _SCALAR_TYPES | {
    "Date", "LocalDateTime", "ZonedDateTime", "OffsetDateTime", "Instant", "LocalTime", "OffsetTime", "YearMonth", "Year",
    "Duration", "Period", "BigInteger", "Number", "MultipartFile", "FilePart", "URI", "URL", "Currency",
    "ZoneId", "Locale", "byte[]"}
_CONTAINERS = {"List", "Set", "Collection", "Iterable", "ArrayList", "LinkedList", "HashSet", "LinkedHashSet", "TreeSet",
               "SortedSet", "Queue", "Deque", "Optional"}
_MAPS = {"Map", "HashMap", "LinkedHashMap", "TreeMap", "SortedMap"}
_BINDINGS = {"RequestBody", "RequestParam", "PathVariable", "RequestHeader", "CookieValue", "ModelAttribute"}
# request data read by key: the parameter's type, and the methods that read one key
_BAG_TYPES = re.compile(r"^(?:Http)?(?:Servlet)?Request$|^(?:Native)?WebRequest$|^ServerRequest$|^(?:Multi|Linked)?(?:Value)?Map$"
                        r"|^HttpHeaders$")
_MAP_TYPES = re.compile(r"^(?:Multi|Linked|Hash|Tree|Sorted)?(?:Value)?Map$|^HttpHeaders$")
_REQUEST_TYPES = re.compile(r"^(?:Http)?(?:Servlet)?Request$|^(?:Native)?WebRequest$|^Server(?:Http)?Request$|^ServerWebExchange$|^\w*RequestWrapper$")
_BAG_READS = {"getParameter", "getHeader", "getAttribute", "get", "getFirst", "getOrDefault", "queryParam", "pathVariable",
              "param", "header", "firstHeader", "getHeaderValues", "getParameterValues", "getCookie"}
# calls on a request read by key that give another view of the same request (still read by key)
_BAG_VIEWS = {"exchange", "headers", "queryParams", "pathVariables", "getRequest", "getHeaders", "getQueryParams",
              "cookies", "getCookies", "asHttpHeaders", "getParameterMap", "getNativeRequest"}
# calls on the request that read no request value (path, method, client address) or that hand it on to code that
# does not (Spring Security's authentication details, request matchers)
_BAG_SAFE = {"getRequestURI", "getRequestURL", "getServletPath", "getPathInfo", "getMethod", "getMethodValue",
             "getContextPath", "getScheme", "getServerName", "getServerPort", "getRemoteAddr", "getRemoteHost",
             "getRemotePort", "getLocalAddr", "getLocale", "isSecure", "getDispatcherType", "getContentType",
             "getContentLength", "getCharacterEncoding", "getProtocol", "getPath", "getURI", "getId", "method", "path",
             "uri", "getSession", "getResponse", "getUserPrincipal", "getPrincipal", "isAsyncStarted", "getAuthType", "getDescription",
             "getRequestPath", "getRemoteUser", "getLocaleContext", "getAttributes"}
_BAG_SAFE_CONSUMERS = {"buildDetails", "matches", "getLookupPathForRequest", "getPathWithinApplication",
                       "isPreFlightRequest", "isCorsRequest", "sendRedirect", "saveRequest", "getRedirectUri",
                       "removeMatchingRequest"}
_FILTER_CHAINS = {"FilterChain", "WebFilterChain", "GatewayFilterChain"}
# the whole request body read as bytes or text: what it holds is each API's own request body
_BODY_READS = {"getInputStream", "getReader", "getContentAsByteArray", "getContentAsString", "getCachedBody", "getBody"}
_BODY = "<request body>"
_EXCEPTION = "<exception>"                 # an exception handler's exception: what its message may show
# Spring's form-login filter reads these two request parameters
# an exception's structure (its errors and violations): what is read from it is not its message until a value is
_PART = "#part"
_EXCEPTION_PARTS = {"getBindingResult", "getFieldErrors", "getAllErrors", "getGlobalErrors", "getFieldError",
                    "getConstraintViolations", "getParameterValidationResults", "getResolvableErrors",
                    "getValueResults", "getBeanResults", "getDetailMessageArguments"}
_EXCEPTION_STEPS = {"stream", "map", "flatMap", "filter", "forEach", "collect", "toList", "sorted", "distinct", "get",
                    "iterator", "findFirst", "orElse", "ifPresent", "getFirst", "toArray"}
_EXCEPTION_TEXT = {"getField", "getDefaultMessage", "getMessage", "getRootBean", "getCode", "getCodes", "getObjectName", "getPropertyPath",
                   "getMessageTemplate", "getParameterName", "getMethodParameter", "getParameter", "getContainerIndex",
                   "getContainerKey", "getRootBeanClass", "getStatusCode", "getStatus", "getErrorCount", "hasErrors",
                   "getConstraintDescriptor", "getArguments"}
_FORM_LOGIN = {"obtainUsername": "username", "obtainPassword": "password"}
_FILTER_METHODS = {"doFilter", "doFilterInternal", "filter", "preHandle", "postHandle", "afterCompletion",
                   "attemptAuthentication", "successfulAuthentication", "unsuccessfulAuthentication"}
# constraints only an empty value fails (and annotations that are not constraints): the rejected value shows nothing
_EMPTINESS_CHECKS = {"NotNull", "NotBlank", "NotEmpty", "Null", "Valid", "JsonProperty", "JsonIgnore", "JsonAlias",
                     "Schema", "Column", "Id", "Getter", "Setter", "Nullable", "NonNull", "Deprecated", "JsonFormat",
                     "DateTimeFormat", "Builder.Default", "ToString.Exclude", "EqualsAndHashCode.Exclude"}
_ANY_EXCEPTION = {"Exception", "RuntimeException", "Throwable"}
# what a database call may raise: driver and constraint messages can echo the values written or looked up
_DB_EXCEPTIONS = _ANY_EXCEPTION | {
    "DataAccessException", "DataIntegrityViolationException", "DuplicateKeyException", "PersistenceException",
    "ConstraintViolationException", "SQLException", "SQLIntegrityConstraintViolationException",
    "NonTransientDataAccessException", "TransactionSystemException", "JpaSystemException", "UncategorizedSQLException",
    "InvalidDataAccessApiUsageException", "EntityExistsException"}
# what Spring raises when @Valid request data fails binding: its message shows the rejected value (a bean
# validation ConstraintViolationException shows the property path and the constraint message only)
_REQUEST_EXCEPTIONS = {"MethodArgumentNotValidException", "BindException", "WebExchangeBindException",
                       "MethodArgumentTypeMismatchException"}
_FRAMEWORK = {"HttpServletResponse", "ServletResponse", "Model", "ModelMap", "BindingResult", "Errors", "Principal",
              "Authentication", "Pageable", "Sort", "Locale", "HttpSession", "MultipartFile", "UriComponentsBuilder"}
_LOG_TYPES = {"org.slf4j.Logger", "java.util.logging.Logger", "org.apache.logging.log4j.Logger", "org.apache.commons.logging.Log"}
_LOMBOK_LOGS = {"Slf4j", "Log4j2", "Log4j", "CommonsLog", "Log", "XSlf4j", "JBossLog", "Flogger"}
_LOG_METHODS = {"trace", "debug", "info", "warn", "error", "fatal", "log", "warning", "fine", "finer", "finest", "severe"}
_VIEW_TYPES = {"ModelAndView", "View", "RedirectView", "Rendering", "AbstractView"}
_RESPONSE_TYPES = {"org.springframework.http.ResponseEntity", "org.springframework.http.HttpEntity"}
_JACKSON_PROPERTY = "com.fasterxml.jackson.annotation.JsonProperty"
_JACKSON_ACCESS = re.compile(r"[(,]\s*access\s*=\s*(?:[\w$]+\s*\.\s*)*(READ_ONLY|WRITE_ONLY|READ_WRITE|AUTO)\s*[,)]")
# A write to a repository whose source is not in the scan (Spring Data, a library DAO): a database sink by its name.
_DB_METHODS = {"save", "saveall", "saveandflush", "insert", "update", "persist", "merge", "execute", "executeupdate",
               "batchupdate", "add", "create", "query"}
_SAVE_RETURNS = {"save", "saveandflush", "merge"}
_DB_RECEIVER = re.compile(r"(?i)(repository|repo|mapper|dao|jdbctemplate|entitymanager|session|template)$")
# Code Spring runs around every handler, declared in source: the trace follows the handler only, so such code keeps
# the result partial (a filter or aspect may log or send a personal value the trace never saw). Matched by the type a
# class implements or extends (and the annotation), never by its name.
_REQUEST_PATH_TYPES = {
    "filter_not_traced": {"org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter",
                          "org.springframework.security.web.authentication.AbstractAuthenticationProcessingFilter",
                          "org.springframework.security.web.server.authentication.AuthenticationWebFilter",
                          "javax.servlet.Filter", "jakarta.servlet.Filter", "javax.servlet.http.HttpFilter",
                          "jakarta.servlet.http.HttpFilter", "org.springframework.web.filter.OncePerRequestFilter",
                          "org.springframework.web.filter.GenericFilterBean", "org.springframework.web.server.WebFilter"},
    "request_logger_not_traced": {"org.springframework.web.filter.AbstractRequestLoggingFilter",
                                  "org.springframework.web.filter.CommonsRequestLoggingFilter"},
    "interceptor_not_traced": {"org.springframework.web.servlet.HandlerInterceptor",
                               "org.springframework.web.servlet.AsyncHandlerInterceptor",
                               "org.springframework.web.context.request.WebRequestInterceptor",
                               "org.springframework.web.servlet.handler.HandlerInterceptorAdapter"},
    "body_advice_not_traced": {"org.springframework.web.servlet.mvc.method.annotation.RequestBodyAdvice",
                               "org.springframework.web.servlet.mvc.method.annotation.ResponseBodyAdvice",
                               "org.springframework.web.servlet.mvc.method.annotation.RequestBodyAdviceAdapter"},
}
# Spring's own request logging filter registered as a bean: it logs the query string (and payload when asked)
_LOGGING_FILTER_BEAN = re.compile(rb"\bnew\s+((?:[\w$]+\.)*(?:Commons|ServletContext)RequestLoggingFilter)\s*\(")
_LOGGING_FILTERS = {"org.springframework.web.filter.CommonsRequestLoggingFilter",
                    "org.springframework.web.filter.ServletContextRequestLoggingFilter"}
# JDK one-way transforms: what a digest, MAC or signature gives back is not the value it was made from
_ONE_WAY_TYPES = {"java.security.MessageDigest", "javax.crypto.Mac", "java.security.Signature",
                  "javax.crypto.SecretKeyFactory"}
# their calls whose result is not the value: the one-way ones, and the void ones that only feed the object (what is fed
# comes out only through the one-way ones); getKeySpec, clone, ... are not judged
# Spring Security password encoders: encode gives a one-way hash, matches a boolean
_PASSWORD_ENCODERS = {f"org.springframework.security.crypto.{name}" for name in (
    "password.PasswordEncoder", "password.DelegatingPasswordEncoder", "bcrypt.BCryptPasswordEncoder",
    "argon2.Argon2PasswordEncoder", "scrypt.SCryptPasswordEncoder", "password.Pbkdf2PasswordEncoder",
    "factory.PasswordEncoderFactories")}
_PASSWORD_CALLS = {"encode", "matches", "upgradeEncoding"}
_EVENT_PUBLISHERS = {"org.springframework.context.ApplicationEventPublisher", "org.springframework.context.ApplicationContext",
                     "org.springframework.context.ConfigurableApplicationContext",
                     "org.springframework.web.context.WebApplicationContext"}
_ONE_WAY_CALLS = {"digest", "doFinal", "sign", "generateSecret", "update", "init", "initSign", "initVerify", "reset"}
_QUIET = {"method_reference", "class_literal", "instanceof_expression", "this", "super"}
# methods of a functional interface that are not its one abstract method (they make another function)
_FUNCTION_DEFAULTS = {"andThen", "compose", "negate", "and", "or", "reversed", "thenComparing", "thenComparingInt",
                      "thenComparingLong", "thenComparingDouble", "equals", "hashCode", "toString", "getClass"}


def name_key(name: Any) -> str:
    """The shared field-name comparison (sade_common.sensitive.name_key): camelCase split, lower case, separators removed."""
    return re.sub(r"[\W_]+", "", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(name)).lower())


def person_type(owner: str | None) -> bool:
    """UserDto, CreateCustomerRequest, PetOwner: the last word (suffixes dropped) names a person. UserGroup does not."""
    words = [w for w in re.split(r"[\W_]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(owner or "")).lower()) if w]
    while len(words) > 1 and words[-1] in TYPE_SUFFIXES:
        words.pop()
    return bool(words) and (words[-1] in PERSON or words[-1].endswith("s") and words[-1][:-1] in PERSON)


def sensitive_rules(saved: dict | None = None) -> dict[str, set[str]]:
    """{name key: {type ids}} from the shared rules joined with a saved Data Types payload."""
    from sade_common.sensitive import effective
    return {key: set(value) for key, value in effective(saved).names.items()}


class CallGraph:
    """Methods reached from API handlers and the calls between them (the analyzer reports each step it follows)."""

    def __init__(self):
        self.ids: dict[tuple[str, int], int] = {}
        self.functions: list[dict] = []
        self.edges: set[tuple[int, int, int]] = set()

    def function(self, owner: JavaClass, method: JavaMethod, service: str) -> int:
        key = (owner.file, method.node.start_byte)
        if key not in self.ids:
            self.ids[key] = len(self.functions)
            self.functions.append({"id": len(self.functions), "function": f"{owner.name}.{method.name}", "file": owner.file,
                                   "line": method.node.start_point.row + 1, "end_line": method.node.end_point.row + 1,
                                   "service": service, "entry_apis": []})
        return self.ids[key]

    def entry(self, owner: JavaClass, method: JavaMethod, service: str, api: dict | None) -> None:
        item = self.functions[self.function(owner, method, service)]
        if api and api not in item["entry_apis"]:
            item["entry_apis"].append(api)

    def call(self, caller: tuple[JavaClass, JavaMethod], callee: tuple[JavaClass, JavaMethod], line: int, service: str,
             *, compiler_resolved: bool = False) -> None:
        if len(self.edges) < MAX_GRAPH_EDGES:
            self.edges.add((self.function(*caller, service), self.function(*callee, service), line, compiler_resolved))

    def output(self) -> dict:
        return {"scope": "Calls declared in source from API handlers, resolved by receiver type, compiler binding, the "
                         "injected bean behind an interface and argument types. Not runtime proof.",
                "functions": self.functions,
                "edges": [{"from": a, "to": b, "line": line,
                           **({"compiler_resolved": True} if compiler_resolved else {})}
                          for a, b, line, compiler_resolved in sorted(self.edges)],
                "truncated": len(self.edges) >= MAX_GRAPH_EDGES}


# ---------- value model ----------
@dataclass(frozen=True)
class _Member:
    name: str
    write_only: bool = False
    entry: bool = False                      # a map entry put under this literal key (map.put("email", v))


@dataclass(frozen=True)
class _Trace:
    field: str
    types: frozenset[str]
    file: str
    line: int
    path: tuple[_Member, ...] = ()           # the value is this member path inside the traced object
    via: tuple[tuple[str, int, str], ...] = ()
    fragment: bool = False                   # only a part of the value is left (substring, charAt, replace ...)
    indices: tuple[str | None, ...] = ()  # outermost first, None may match any index
    rejectable: bool = False                 # a request field with a constraint a non-empty value can fail (@Email ..)

    def step(self, owner: JavaClass, method: JavaMethod, node: Node) -> "_Trace":
        site = (owner.file, node.start_point.row + 1, method.name)
        if self.via and self.via[-1] == site:
            return self
        return replace(self, via=(*self.via, site)[-_MAX_CHAIN:])


_Value = tuple[_Trace, ...]
_MAX_DTO_DEPTH = 3                           # request objects inside request objects, and superclasses, followed this far
_UNKNOWN_MEMBER = _Member("*")               # an object built by a constructor the model does not read


@dataclass(frozen=True)
class _Held:
    """One function a local may hold: a lambda or method reference, or None for another value (null, a parameter, a
    call's result), which code reached through the local runs as before."""
    function: Node | None
    captured: tuple[tuple[str, _Value], ...] = ()   # the locals its body reads, as they were where it was made


_OTHER = _Held(None)


@dataclass
class _Frame:
    owner: JavaClass
    method: JavaMethod
    variables: dict[str, _Value]
    receiver: _Value
    bags: frozenset[str] = frozenset()       # parameters that hold request data read by key
    objects_invalidated: bool = False
    types: dict[str, str] = field(default_factory=dict)   # lambda parameters: the element type they stand for
    created: set[str] = field(default_factory=set)        # locals holding an object made here with `new`
    nulls: frozenset[str] = frozenset()      # parameters given a null literal by this call
    constructing: bool = False                            # a constructor body: `this.f = v` builds the new object
    cleared: set[str] = field(default_factory=set)        # members of `this` set to a value with nothing personal
    # enclosing try blocks of this method: each collects the state before every statement its body runs (what a
    # catch or finally block may start from when that statement throws); copies of the frame share the lists
    watch: tuple[list, ...] = ()
    # locals that may hold a lambda or method reference: each one a path may leave there (a join keeps them all)
    callables: dict[str, tuple[_Held, ...]] = field(default_factory=dict)

    heap: LocalHeap = field(default_factory=LocalHeap)

    def branch(self) -> "_Frame":
        return replace(self, heap=self.heap.fork(), created=self.created.copy(), cleared=self.cleared.copy(),
                       variables=self.variables.copy(), types=self.types.copy(), callables=self.callables.copy())


def _created(frame: _Frame, name: str, value: Node | None) -> None:
    if value is not None and value.type in {"object_creation_expression", "array_creation_expression", "array_initializer"}:
        frame.created.add(name)
        declared = _text(value.child_by_field_name("type"), frame.owner.source)
        concrete = value.type == "object_creation_expression" and not any(
            c.type == "class_body" for c in value.named_children)
        frame.heap.allocate(name, value.start_byte, declared if concrete else "")
    else:
        frame.heap.bind(name, _text_of(value, frame) if value and value.type == "identifier" else None)
        frame.created.discard(name)
    held = _held(frame, value)
    if held:
        frame.callables[name] = held               # Runnable r = () -> ..: its body runs where r is called
    else:
        frame.callables.pop(name, None)


def _held(frame: _Frame, value: Node | None) -> tuple[_Held, ...]:
    """The functions a value assigned to a local is: a lambda or method reference (with the locals its body reads),
    or what another local holding one may hold (r2 = r); empty for any other value."""
    function = _function(value)
    if function is not None:
        names = {_text_of(item, frame) for item in _walk(function) if item.type == "identifier"}
        return (_Held(function, tuple((name, frame.variables[name]) for name in sorted(names)
                                      if name in frame.variables)),)
    if value is not None and value.type == "identifier":
        return frame.callables.get(_text_of(value, frame), ())
    return ()


def _function(value: Node | None) -> Node | None:
    """The lambda or method reference an initializer is (casts and parentheses unwrapped), else None."""
    while value is not None and value.type in {"parenthesized_expression", "cast_expression"}:
        value = value.child_by_field_name("value") if value.type == "cast_expression" else _first_expression(value)
    return value if value is not None and value.type in {"lambda_expression", "method_reference"} else None


def _text_of(node: Node, frame: _Frame) -> str:
    return _text(node, frame.owner.source)


def _fragments(value: _Value) -> _Value:
    return tuple(replace(trace, fragment=True) for trace in value)


def _indexed(value: _Value, key: str | None) -> _Value:
    return tuple(replace(t, indices=(key, *t.indices[:7])) for t in value)


def _element(value: _Value, key: str | None) -> _Value:
    return tuple(replace(t, indices=t.indices[1:]) for t in value
                 if key is None or not t.indices or t.indices[0] in (None, key))


def _reindex(value: _Value, move: Callable[[int], int] | None = None) -> _Value:
    """Transform only the outer index. A negative target drops a removed element.
    Unknown positions may match any read, including after an unknown permutation.
    """
    result = []
    for trace in value:
        if not trace.indices or trace.indices[0] is None:
            result.append(trace)
            continue
        old = trace.indices[0]
        index = move(int(old)) if move and old.isdecimal() and len(old) <= 10 else None
        if index is None or index >= 0:
            key = None if index is None else str(index)
            result.append(replace(trace, indices=(key, *trace.indices[1:])))
    return tuple(result)


def _position(node, source):
    key = _index(_text(node, source))
    return int(key) if key is not None and len(key) <= 10 else None


def _range_value(value, bounds, source):
    start, end = (_position(arg, source) for arg in bounds)
    if start is None or end is None:
        return _reindex(value)
    if start >= end:
        return ()
    return _reindex(value, lambda i: i - start if i < end else -1)


def _index(raw: str) -> str | None:
    return raw if re.fullmatch(r"0|[1-9][0-9]*", raw) else None


def _member(value: _Value, name: str) -> _Value:
    return tuple(replace(trace, path=trace.path[1:]) for trace in value if trace.path and trace.path[0].name == name)


def _columns(trace: _Trace, bindings: tuple | None, values: list[_Value],
             elements: dict[int, list[_Value]]) -> tuple[str, ...] | None:
    """The columns a SQL call stores this value in, from the argument (or array element) it is passed as: () when it
    only fills WHERE placeholders, None when that is not known (no bindings, or the value is also in an argument or
    placeholder whose column is not read, such as the SQL text itself or LOWER(?))."""
    if not bindings:
        return None
    by_position = {(argument, element): (column, stored) for argument, element, column, stored in bindings}
    reached = [(index, None) for index, value in enumerate(values) if index not in elements and trace in value]
    reached += [(index, element) for index, parts in elements.items()
                for element, value in enumerate(parts) if trace in value]
    columns: list[str] = []
    for position in reached:
        if position not in by_position:
            return None
        column, stored = by_position[position]
        if stored and column is None:
            return None
        if column and column not in columns:
            columns.append(column)
    return tuple(columns)


def _stored(name: str, sink: dict, values: list[_Value]) -> _Value:
    """repository.save(owner) returns the entity it stored: the same values go on (return repository.save(x))."""
    return values[0] if sink.get("kind") == "database" and name.lower() in _SAVE_RETURNS and len(values) == 1 else ()


def _plain_setter(target: JavaClass, method: JavaMethod) -> bool:
    """A setter whose body is only `this.x = x` (or `x = x` on a field)."""
    body = method.node.child_by_field_name("body")
    statements = [child for child in (body.named_children if body else []) if not child.is_extra]
    if len(method.params) != 1 or len(statements) != 1 or statements[0].type != "expression_statement":
        return False
    assignment = _first_expression(statements[0])
    if assignment is None or assignment.type != "assignment_expression" or _text(
            assignment.child_by_field_name("operator"), target.source) != "=":
        return False
    left, right = assignment.child_by_field_name("left"), assignment.child_by_field_name("right")
    field = _text(left.child_by_field_name("field"), target.source) if left.type == "field_access" else _text(left, target.source)
    return field in target.fields and right.type == "identifier" and _text(right, target.source) == method.params[0][0]


def _mapstruct(target: JavaClass, method: JavaMethod) -> bool:
    """An abstract method of a MapStruct @Mapper (not a MyBatis @Mapper, which is a database call)."""
    return method.node.child_by_field_name("body") is None and any(
        name == "Mapper" and (target.imports.get("Mapper") == "org.mapstruct.Mapper" or raw.startswith("@org.mapstruct."))
        for name, raw, _ in target.annotations)


def _jackson_access(owner: JavaClass, annotations: Collection[tuple[str, str, int]]) -> set[str]:
    modes = set()
    for name, raw, _ in annotations:
        written = raw.partition("(")[0].strip().removeprefix("@")
        if name != "JsonProperty" or owner.imports.get(written, written) != _JACKSON_PROPERTY:
            continue
        if access := _JACKSON_ACCESS.search(re.sub(r'"(?:\\.|[^"\\])*"', '""', raw)):
            modes.add(access[1])
    return modes


def _json_ignored(annotations: Collection[tuple[str, str, int]]) -> bool:
    return any(name == "JsonIgnore" and not re.search(r"\bfalse\b", raw) for name, raw, _ in annotations)


def _json_reincluded(owner: JavaClass, field: str) -> bool:
    """Jackson drops a property one member ignores unless another member of it names it explicitly: an ignored field
    with a @JsonProperty setter or getter is still bound through that setter (or read like one). A @JsonProperty
    accessor of that bean name, or one that names the field, keeps the field; an accessor that is itself ignored
    does not."""
    for methods in owner.methods.values():
        for method in methods:
            explicit = [raw for name, raw, _ in method.annotations if name == "JsonProperty"]
            if not explicit or _json_ignored(method.annotations):
                continue
            accessor = re.fullmatch(r"(?:get|is|set)([A-Z]\w*)", method.name)
            bean = re.sub(r"^[A-Z]+", lambda match: match[0].lower(), accessor[1]) if accessor else None
            named = {value for raw in explicit for value in _literal_strings(raw)}
            if (bean == field or field in named) and len(method.params) <= 1:
                return True
    return False


def _null_check(node: Node | None, nulls: frozenset[str], source: bytes) -> bool | None:
    """`request != null` on a parameter this call gave null: known false (and `== null` true)."""
    while node is not None and node.type == "parenthesized_expression":
        node = _first_expression(node)
    if node is None or node.type != "binary_expression" or not nulls:
        return None
    operator = _text(node.child_by_field_name("operator"), source)
    sides = [node.child_by_field_name("left"), node.child_by_field_name("right")]
    if operator not in {"==", "!="} or not any(side is not None and side.type == "null_literal" for side in sides):
        return None
    if not any(side is not None and side.type == "identifier" and _text(side, source) in nulls for side in sides):
        return None
    return operator == "=="


def _marker(trace: _Trace) -> bool:
    return trace.field == _EXCEPTION


def _first_expression(node: Node) -> Node | None:
    return next((child for child in node.named_children if not child.is_extra), None)


def _constant_boolean(node: Node | None, source: bytes) -> bool | None:
    if node is None:
        return None
    if node.type in {"true", "false"}:
        return node.type == "true"
    if node.type == "parenthesized_expression":
        return _constant_boolean(_first_expression(node), source)
    operator = _text(node.child_by_field_name("operator"), source)
    if node.type == "unary_expression" and operator == "!":
        operand = _constant_boolean(node.child_by_field_name("operand"), source)
        return None if operand is None else not operand
    if node.type == "binary_expression" and operator in {"&&", "||"}:
        stopping = operator == "||"
        left = _constant_boolean(node.child_by_field_name("left"), source)
        if left is stopping:
            return left
        right = _constant_boolean(node.child_by_field_name("right"), source)
        if left is not None or right is stopping:
            return right
    return None


def _type_name(owner: JavaClass, declared: str | None) -> str:
    name = (declared or "").split("<", 1)[0].strip()
    return owner.imports.get(name, name)


def _full_type(owner: JavaClass, declared: str | None) -> str:
    """The qualified name of a type written in `owner`: its import, a JDK / Spring package it imports with *, or as written."""
    name = _type_name(owner, declared)
    if "." not in name:
        for package in owner.wildcard_imports:
            if any(f"{package}.{name}" in group for group in (*_REQUEST_PATH_TYPES.values(), _ONE_WAY_TYPES, _LOGGING_FILTERS, _PASSWORD_ENCODERS,
                                                   {"javax.crypto.Cipher"})):
                return f"{package}.{name}"
    return name


def _is_static(method: JavaMethod) -> bool:
    modifier = next((item for item in method.node.named_children if item.type == "modifiers"), None)
    return modifier is not None and any(part.type == "static" for part in modifier.children)


def _simple(declared: str | None) -> str:
    return (declared or "").split("<", 1)[0].strip().removesuffix("[]").rsplit(".", 1)[-1]


def _binding(annotations: list[tuple[str, str, int]]) -> tuple[str, str | None, int] | None:
    for name, raw, line in annotations:
        if name not in _BINDINGS:
            continue
        values = _annotation_attribute(raw, "name") or _annotation_attribute(raw, "value")
        if not values and re.fullmatch(r'@[\w.]+\(\s*"[^"]*"\s*\)', raw):
            values = _literal_strings(raw)
        return name, values[0] if len(values) == 1 else None, line
    return None


_BINDER_TYPES = {"WebDataBinder", "DataBinder", "WebExchangeDataBinder", "ServletRequestDataBinder",
                 "ExtendedServletRequestDataBinder"}
_BINDER_LISTS = {"setAllowedFields": "allowed", "setDisallowedFields": "disallowed",
                 "allowedFields": "allowed", "disallowedFields": "disallowed"}
_BINDER_LITERALS = rb'\s*((?:"[^"\\]*"\s*,\s*)*"[^"\\]*")\s*,?\s*\)'
_UNREAD = "?"                                     # an @InitBinder name list that is not read
# a binder call under one of these may not run (or run more than once): its list is not known to apply
_BINDER_CONDITIONAL = {
    "if_statement", "if_expression", "when_expression", "when_entry", "switch_expression", "switch_statement",
    "switch_block_statement_group", "switch_rule", "ternary_expression", "conditional_expression", "elvis_expression",
    "binary_expression", "for_statement", "enhanced_for_statement", "while_statement", "do_statement",
    "do_while_statement", "try_statement", "try_with_resources_statement", "try_expression", "catch_clause",
    "catch_block", "finally_clause", "finally_block", "lambda_expression", "lambda_literal", "annotated_lambda",
    "anonymous_function", "function_declaration", "local_class_declaration", "class_body", "object_literal",
    "labeled_statement", "labeled_expression"}
_BINDER_JUMPS = {"return_statement", "return_expression", "throw_statement", "throw_expression", "jump_expression"}
_COMMENTS = {"line_comment", "block_comment", "multiline_comment", "comment"}


def _init_binder(clazz: JavaClass, method: JavaMethod) -> tuple[set[str] | str | None, dict[str, set[str]] | None]:
    """An @InitBinder method: the model attribute names it is for (None: every one, _UNREAD: not read) and the field
    lists it leaves set ({"allowed": .., "disallowed": ..}; None: not read, as a list built in code, a call that may
    not run, or the binder handed on). Each setter replaces its list, as in Spring: the last call of a kind wins."""
    raw = next(raw for name, raw, _ in method.annotations if name == "InitBinder")
    inner = raw[raw.index("(") + 1:raw.rindex(")")] if "(" in raw and ")" in raw else ""
    names: set[str] | str | None = set(_literal_strings(inner)) or None
    if re.sub(r'"(?:\\.|[^"\\])*"|\bvalue\s*=|[\s{}\[\],]', "", inner):
        names = _UNREAD                               # @InitBinder(SOME_CONSTANT)
    binder = next((name for name, declared, _ in method.params if _simple(declared) in _BINDER_TYPES), None)
    body = method.node.child_by_field_name("body") or next(
        (item for item in method.node.named_children if item.type == "function_body"), None)
    if binder is None or body is None:
        return names, {}
    # comments blanked in place: offsets stay those of the syntax tree
    written = bytearray(clazz.source[body.start_byte:body.end_byte])
    jumps = []
    for node in _walk(body):
        if node.type in _COMMENTS:
            written[node.start_byte - body.start_byte:node.end_byte - body.start_byte] = \
                b" " * (node.end_byte - node.start_byte)
        elif node.type in _BINDER_JUMPS or node.type == "identifier" and _text(node, clazz.source) in {"return", "throw"}:
            jumps.append(node.start_byte)
    written = bytes(written)
    lists: dict[str, set[str]] = {}
    read = 0
    for use in re.finditer(rb"\b" + re.escape(binder.encode()) + rb"\b", written):
        at = body.start_byte + use.start()
        node = body.descendant_for_byte_range(at, at + len(binder.encode()))
        if node is None or node.type not in {"identifier", "simple_identifier"}:
            continue                                  # the name inside a string
        member = re.match(rb"\s*\??\.\s*(\w+)", written[use.end():])
        if member is None:
            return names, None                        # the binder handed to other code
        kind = _BINDER_LISTS.get(member.group(1).decode())
        if kind is None:
            continue                                  # a validator, an editor, declarative binding: no field list
        cursor = node.parent
        while cursor is not None and cursor != body:
            if cursor.type in _BINDER_CONDITIONAL:
                return names, None                    # set under a condition, in a loop or a callback: may not apply
            cursor = cursor.parent
        if any(jump < at for jump in jumps):
            return names, None                        # an early return may skip it
        rest = written[use.end() + member.end():]
        argument = re.match(rb"\s*\(" + _BINDER_LITERALS, rest) if member.group(1).startswith(b"set") else \
            re.match(rb"\s*=\s*arrayOf\s*\(" + _BINDER_LITERALS, rest)
        values = _literal_strings(argument.group(1).decode("utf-8", "replace")) if argument else []
        if not values:
            return names, None                        # a list built in code
        lists[kind] = set(values)                     # setAllowedFields replaces the list: the last call wins
        read += 1
    if read != len(re.findall(rb"\b(?:set)?(?:[Aa]llowed|[Dd]isallowed)Fields\b", written)):
        return names, None                            # a field list set some other way (apply { .. }, a helper)
    return names, lists


def _canonical_property(name: str) -> str:
    """Spring's PropertyAccessorUtils.canonicalPropertyName: map['key'] and map["key"] are map[key]."""
    return re.sub(r"\[(['\"])([^\]]*?)\1\]", r"[\2]", name)


def _simple_match(pattern: str, value: str, ignore_case: bool = False) -> bool:
    """Spring's PatternMatchUtils.simpleMatch: `*` stands for any text (none included), the rest is literal."""
    if ignore_case:
        pattern, value = pattern.lower(), value.lower()
    return re.fullmatch(".*".join(re.escape(part) for part in pattern.split("*")), value, re.S) is not None


def _binder_names(path: tuple[str, ...], indexed: list[bool], index: str) -> list[str]:
    """The request parameter names that may bind this field path: a step that holds a list, an array or a map (or
    one whose type is not read) with or without an index (items[0].email, map[key])."""
    names = [""]
    for position, step in enumerate(path):
        joined = [name + ("." if position else "") + step for name in names]
        names = [*joined, *(name + index for name in joined)] if position >= len(indexed) or indexed[position] \
            else joined
    return names


def _attribute_name(declared: str | None) -> str | None:
    """Spring's default model attribute name for a parameter type (Member -> member, URLForm -> URLForm)."""
    simple = _simple(declared)
    if not simple or not re.fullmatch(r"[A-Za-z_]\w*", simple) or "<" in (declared or ""):
        return None
    return simple if len(simple) > 1 and simple[:2].isupper() else simple[0].lower() + simple[1:]


class _Review:
    """One API handler: values, findings and what the model could not read."""

    def __init__(self, flows: "PrivacyFlows", module: str):
        self.flows, self.module = flows, module
        self.stack: set[tuple[str, int]] = set()
        self.steps = 0
        self.unresolved: set[str] = set()
        self.findings: dict[tuple, dict] = {}
        self.raised: list[tuple[set[str], _Value]] = []      # exceptions the path may raise, and what they carry
        self.expression_types = ExpressionTypes(flows.classes, self.resolve)

    # ----- sources -----
    def types(self, name: str, owner_type: str | None = None, declared: str | None = None) -> frozenset[str]:
        """Exact rule names, else compound ones (newEmail, userPhone: sade_common.sensitive Ruleset.source_types).
        A bare `name` counts only inside a person type, unless a person declared it (Ruleset.user_types)."""
        found = set(self.flows.ruleset.source_types(name, declared))
        if name_key(name) == "name" and not person_type(owner_type):
            found -= {"name"} - self.flows.ruleset.user_types(name)
        return frozenset(found)

    def write_only_member(self, owner: JavaClass, field: str) -> _Member:
        if _jackson_access(owner, owner.field_annotations.get(field, [])) != {"WRITE_ONLY"}:
            return _Member(field)
        if owner.superclass or any(name in {"JsonSerialize", "JsonAutoDetect"} for name, _, _ in owner.annotations):
            return _Member(field)
        getters = {field, "get" + field[:1].upper() + field[1:]}
        for methods in owner.methods.values():
            for method in methods:
                if method.params:
                    continue
                if any(name in {"JsonGetter", "JsonValue", "JsonAnyGetter"} for name, _, _ in method.annotations):
                    return _Member(field)
                if method.name in getters and _jackson_access(owner, method.annotations) - {"WRITE_ONLY"}:
                    return _Member(field)
        return _Member(field, write_only=True)

    def resolve(self, owner: JavaClass, declared: str) -> JavaClass | None:
        target = _resolve_class(self.flows.classes, owner, declared)
        return target if target is not None and target.module in self.flows.reachable(self.module) else None

    def seeds(self, owner: JavaClass, method: JavaMethod, route: JavaMethod) -> tuple[dict[str, _Value], frozenset[str]]:
        seeded: dict[str, _Value] = {}
        bags = set()
        for index, (name, declared, annotations) in enumerate(method.params):
            binding = _binding(annotations)
            inherited = binding is None and index < len(route.params) and route is not method
            if inherited:
                binding = _binding(route.params[index][2])
            simple = _simple(declared)
            if _BAG_TYPES.search(simple) and (binding is None or binding[0] in {"RequestParam", "RequestBody", "RequestHeader"}):
                bags.add(name)
                continue
            if binding is None:
                if simple in _FRAMEWORK or any(a[0] in {"AuthenticationPrincipal", "CurrentUser", "PathVariable"}
                                               for a in annotations) or self.flows.resolved_argument(owner, declared):
                    continue
                # Spring binds an unannotated simple value as a request parameter, an object as @ModelAttribute
                binding = ("RequestParam" if simple in _SCALAR_TYPES else "ModelAttribute", None, method.node.start_point.row + 1)
            kind, wire_name, line = binding
            if inherited:
                line = method.node.start_point.row + 1
            if simple in _SCALAR_TYPES:
                if found := self.types(wire_name or name, None, simple):
                    seeded[name] = (_Trace(wire_name or name, found, owner.file, line),)
                continue
            if kind not in {"RequestBody", "ModelAttribute"}:
                continue
            # @RequestBody List<@Valid Item> / Item[]: each element is a request object, read like one
            element = self.held_type(owner, re.sub(r"@[\w.]+\s*", "", declared or "")) if kind == "RequestBody" else declared
            if element is not None and element != declared and _simple(element) in _LEAF_TYPES:
                if found := self.types(wire_name or name, None, _simple(element)):
                    seeded[name] = (_Trace(wire_name or name, found, owner.file, line),)
                continue
            dto = self.resolve(owner, element) if element is not None else None
            if dto is None:
                self.unresolved.add("request_type_unresolved")
                continue
            if traces := self.dto_traces(dto, kind, owner.file, line, (), frozenset({dto.name})):
                if kind == "ModelAttribute":       # form binding: @InitBinder field lists (a JSON body ignores them)
                    traces = self.bound(owner, wire_name or _attribute_name(element), traces, dto)
                seeded[name] = tuple(traces)
        return seeded, frozenset(bags)

    def bound(self, controller: JavaClass, attribute: str | None, traces: list[_Trace],
              dto: JavaClass | None = None) -> list[_Trace]:
        """The request fields @InitBinder methods let Spring bind into the model attribute `attribute`: those of the
        controller (and its superclasses) and of the @ControllerAdvice classes that take it. Several lists of one
        kind are read the widest way (any allowed list keeps a field, a field is dropped only when every disallowed
        list names it); a binder that is not read keeps every field, init_binder_unresolved."""
        allowed, disallowed, unknown = [], [], False
        classes, current, seen = [], controller, set()
        while current is not None and (current.file, current.line) not in seen and len(seen) < _MAX_DTO_DEPTH:
            seen.add((current.file, current.line))
            classes.append((current, True))
            current = self.resolve(current, current.superclass) if current.superclass else None
        reachable = self.flows.reachable(self.module)
        for clazz in self.flows.classes.values():
            if clazz.module in reachable and any(name in _ADVICE_ANNOTATIONS for name, _, _ in clazz.annotations):
                scope = _advice_scope(clazz, controller, self.flows.classes)
                if scope is not False:
                    classes.append((clazz, scope))
        for clazz, scope in classes:
            for methods in clazz.methods.values():
                for method in methods:
                    if not any(name == "InitBinder" for name, _, _ in method.annotations):
                        continue
                    names, lists = _init_binder(clazz, method)
                    if lists == {} or isinstance(names, set) and attribute is not None and attribute not in names:
                        continue                    # no field list, or a binder for another model attribute
                    if lists is None or scope is None or names == _UNREAD or names is not None and attribute is None:
                        unknown = True              # its lists, its advice scope or its names are not read
                        continue
                    if "allowed" in lists:
                        allowed.append(lists["allowed"])
                    if "disallowed" in lists:
                        disallowed.append(lists["disallowed"])
        if unknown:
            self.unresolved.add("init_binder_unresolved")
            return traces
        kept = []
        for trace in traces:
            path = tuple(member.name for member in trace.path) or (trace.field,)
            indexed = self.indexed_steps(dto, path)
            # Spring's DataBinder.isAllowed: an allowed pattern must match the whole parameter name (its index matches
            # any index here), a disallowed one (case ignored) leaves the indexes it does not name bound
            if allowed and not any(
                    _simple_match(re.sub(r"\[[^\]]*\]", "[]", _canonical_property(value)), name)
                    for values in allowed for value in values for name in _binder_names(path, indexed, "[]")):
                continue
            if disallowed and all(all(any(_simple_match(_canonical_property(value), name, ignore_case=True)
                                          for value in values) for name in _binder_names(path, indexed, "[\0]"))
                                  for values in disallowed):
                continue
            kept.append(trace)
        return kept

    def indexed_steps(self, dto: JavaClass | None, path: tuple[str, ...]) -> list[bool]:
        """For each step of a request field path: whether it holds a list, an array or a map (read by index or key).
        Steps past what is read count as indexed."""
        indexed, current = [], dto
        for step in path:
            if current is None:
                break
            declaring = next(((clazz, kind_) for clazz, name, kind_ in self.dto_fields(current) if name == step), None)
            if declaring is None:
                break
            clazz, field_type = declaring
            simple = _simple(field_type)
            indexed.append(field_type.strip().endswith("[]") or simple in _CONTAINERS | _MAPS)
            element = self.held_type(clazz, field_type)
            current = self.resolve(clazz, element) if element else None
        return indexed

    def dto_fields(self, dto: JavaClass) -> list[tuple[JavaClass, str, str]]:
        """(declaring class, field, type), the superclass chain included as far as its source is read."""
        found, current, seen = [], dto, set()
        while current is not None and current.name not in seen and len(seen) < _MAX_DTO_DEPTH:
            seen.add(current.name)
            found.extend((current, field, kind_) for field, kind_ in {**current.fields, **dict(current.record_fields)}.items())
            if not current.superclass:
                break
            parent = self.resolve(current, current.superclass)
            if parent is None:
                self.unresolved.add("request_fields_partial")
            current = parent
        if current is not None and current.name not in seen:      # the superclass chain goes deeper than read
            self.unresolved.add("request_fields_partial")
        return found

    def dto_traces(self, dto: JavaClass, kind: str, file: str, line: int, prefix: tuple[_Member, ...],
                   seen: frozenset[str]) -> list[_Trace]:
        """Personal fields of a request object, nested request objects followed (request.user().email())."""
        traces = []
        for declaring, field, field_type in self.dto_fields(dto):
            annotations = declaring.field_annotations.get(field, ())
            if kind == "RequestBody" and (
                    _jackson_access(declaring, annotations) == {"READ_ONLY"}
                    or _json_ignored(annotations) and not _json_reincluded(declaring, field)):
                continue
            path = (*prefix, self.write_only_member(declaring, field))
            label = ".".join(member.name for member in path)
            element = self.held_type(declaring, field_type)
            if element is None:
                self.unresolved.add("request_fields_partial")     # a generic the model does not read
                continue
            nested = self.resolve(declaring, element)
            if (_simple(element) in _LEAF_TYPES or _simple(field_type) in _LEAF_TYPES
                    or nested is not None and nested.kind == "enum_declaration"):
                if found := self.types(field, declaring.name, _simple(element)):
                    traces.append(_Trace(label, found, file, line, path, rejectable=any(
                        name not in _EMPTINESS_CHECKS and name[:1].isupper() for name, _, _ in annotations)))
                continue
            if nested is None or nested.name in seen or len(prefix) + 1 >= _MAX_DTO_DEPTH:
                self.unresolved.add("request_fields_partial")     # a collection, a generic or an unread type
                continue
            traces.extend(self.dto_traces(nested, kind, file, line, path, seen | {nested.name}))
        return traces

    def held_type(self, declaring: JavaClass, field_type: str) -> str | None:
        """The type a field's values have: the field type, the element of a collection, array or Optional, the value
        of a map with plain keys (a collection is read like its elements, list.get(0) keeps the value). None: a
        generic whose values are not one of these."""
        text = field_type.strip()
        while True:
            if text.endswith("[]"):
                text = text[:-2].strip()
                continue
            arguments = jdk.type_arguments(text)
            if not arguments:
                return text
            simple = _simple(text)
            if simple in _CONTAINERS and len(arguments) == 1:
                text = arguments[0]
            elif simple in _MAPS and len(arguments) == 2 and (
                    _simple(arguments[0]) in _LEAF_TYPES
                    or getattr(self.resolve(declaring, arguments[0]), "kind", None) == "enum_declaration"):
                text = arguments[1]
            elif simple in _MAPS and len(arguments) == 2:
                return None
            else:
                return None if simple in _CONTAINERS | _MAPS else text.split("<", 1)[0].strip()

    # ----- findings -----
    def merge(self, *values: _Value) -> _Value:
        unique = tuple(dict.fromkeys(trace for value in values for trace in value))
        if len(unique) > _MAX_FLOWS:
            self.unresolved.add("flow_limit")
        return unique[:_MAX_FLOWS]

    def record(self, trace: _Trace, sink: dict, frame: _Frame, node: Node) -> None:
        if _marker(trace) and any(member.name == _PART for member in trace.path):
            return                                   # an exception's structure: its field names, not its message
        line = node.start_point.row + 1
        if sink["kind"] == "database":
            self.raised.append(({"database"}, (trace,)))          # a driver or constraint message may echo it
            if sink.get("operation") == "read":
                return          # findByEmail(email), a SELECT: the value is looked up with, not stored
        key = (trace.field, trace.file, trace.line, sink["kind"], frame.owner.file, line)
        if sink.get("column"):
            key += (sink.get("table"), sink["column"])     # one finding per column the value is stored in
        if len(self.findings) >= _MAX_FLOWS and key not in self.findings:
            self.unresolved.add("finding_limit")
            return
        created = key not in self.findings
        entry = self.findings.setdefault(key, {
            "source": {"field": trace.field, "file": trace.file, "line": trace.line, "types": sorted(trace.types)},
            "sink": {**sink, "file": frame.owner.file, "line": line, "function": f"{frame.owner.name}.{frame.method.name}"},
            "via": [{"file": file, "line": line_no, "handler": handler} for file, line_no, handler in trace.via]})
        entry["source"]["types"] = sorted(set(entry["source"]["types"]) | trace.types)
        if created and trace.fragment:
            entry["fragment"] = True             # only a part of the value reaches the sink
        elif not trace.fragment:
            entry.pop("fragment", None)          # the whole value reaches it too

    def invalidate_objects(self, frame: _Frame) -> None:
        # Object mutations are outside the value model. Do not carry stale claims across them.
        frame.objects_invalidated = True
        frame.heap = LocalHeap()
        frame.receiver = ()
        for name, value in frame.variables.items():
            frame.variables[name] = tuple(trace for trace in value if not trace.path)

    # ----- expressions -----
    def anonymous_class(self, node: Node, frame: _Frame, depth: int) -> None:
        """new Callback() { void on(..) { .. } }: each method may run later, like a lambda body: followed once on a copy
        of the frame, its parameters unknown."""
        body = next((child for child in node.named_children if child.type == "class_body"), None)
        source = frame.owner.source
        for member in (body.named_children if body else ()):
            block = member.child_by_field_name("body") if member.type == "method_declaration" else None
            if block is None:
                continue
            fork = frame.branch()
            for parameter in _walk(member.child_by_field_name("parameters")):
                if parameter.type == "formal_parameter" and parameter.child_by_field_name("name") is not None:
                    fork.variables[_text(parameter.child_by_field_name("name"), source)] = ()
            self.statements(block, fork, depth)
            frame.objects_invalidated |= fork.objects_invalidated

    @staticmethod
    def assigned_fields(constructor: Node, source: bytes) -> list[str | None] | None:
        """A constructor whose body only stores its parameters (`this.f = p;`): the field each parameter goes to
        (None: not stored). None when the body does anything else."""
        names = [_text(item.child_by_field_name("name"), source)
                 for item in _walk(constructor.child_by_field_name("parameters")) if item.type == "formal_parameter"]
        fields: dict[str, str] = {}
        for statement in constructor.child_by_field_name("body").named_children:
            expression = _first_expression(statement) if statement.type == "expression_statement" else None
            if expression is None or expression.type != "assignment_expression":
                return None
            left, right = expression.child_by_field_name("left"), expression.child_by_field_name("right")
            if (left.type != "field_access" or _text(left.child_by_field_name("object"), source) != "this"
                    or right.type != "identifier" or _text(right, source) not in names
                    or _text(expression.child_by_field_name("operator"), source) != "="):
                return None
            fields[_text(right, source)] = _text(left.child_by_field_name("field"), source)
        return [fields.get(name) for name in names]

    def constructor(self, node: Node, frame: _Frame, depth: int) -> _Value:
        values = [self.expression(item, frame, depth) for item in invocation_arguments(node)]
        if any(child.type == "class_body" for child in node.named_children):
            self.anonymous_class(node, frame, depth)
        if not any(values):
            return ()
        written = _text(node.child_by_field_name("type"), frame.owner.source)
        result = self.construct(written, values, frame, node, depth)
        target = self.resolve(frame.owner, written)
        names = _supertypes(target, self.flows.classes) if target is not None else {_simple(written)}
        if any(re.search(r"(?:Exception|Error|Throwable)$", item) for item in names):
            self.raised.append((names, self.merge(*values)))       # new NotFoundException("..", email)
        return result

    def construct(self, written: str, values: list[_Value], frame: _Frame, node: Node | None = None,
                  depth: int = 0) -> _Value:
        """What `new <written>(values)` holds."""
        target = self.resolve(frame.owner, written)
        if target is None and _type_name(frame.owner, _simple(written)) in _RESPONSE_TYPES | {"ResponseEntity", "HttpEntity"}:
            return values[0]           # new ResponseEntity<>(body, headers, status): the body is the response
        library = jdk.kind_of(self.library_type(frame.owner, written)) if target is None else None
        if library in (jdk.STRING, jdk.BUILDER):
            return self.rendered(self.merge(*values), "object_rendering_unresolved")   # new StringBuilder(email)
        if library in (jdk.COLLECTION, jdk.MAP):
            return self.merge(*values)                                                   # new ArrayList<>(emails)
        body = target.node.child_by_field_name("body") if target is not None and target.record_fields and target.node else None
        if body and len(target.record_fields) == len(values) and not any(
                item.type == "constructor_declaration"
                or item.type == "compact_constructor_declaration" and self.reassigns(item, target)
                for item in body.named_children):
            members = (self.write_only_member(target, field) for field, _ in target.record_fields)
            return self.merge(*(tuple(replace(trace, path=(member, *trace.path)) for trace in value)
                                for member, value in zip(members, values, strict=True)))
        if target is not None and node is not None:
            built = self.walk_constructor(target, values, frame, node, depth)
            if built is not None:
                return built
        body = target.node.child_by_field_name("body") if target is not None and target.node else None
        constructors = [item for item in (body.named_children if body else ())
                        if item.type == "constructor_declaration"
                        and len([p for p in _walk(item.child_by_field_name("parameters")) if p.type == "formal_parameter"])
                        == len(values)]
        stored = self.assigned_fields(constructors[0], target.source) if len(constructors) == 1 else None
        if stored is not None:
            # new User(email, phone) whose constructor only does this.email = email ..: each value is that member
            return self.merge(*(tuple(replace(trace, path=(self.write_only_member(target, field), *trace.path))
                                      for trace in value)
                                for field, value in zip(stored, values) if field is not None))
        # new User(email, phone): the object holds the values somewhere; reading one member back is not modeled
        if all(_marker(trace) for value in values for trace in value):
            return self.merge(*values)          # what an exception's message makes: it still shows the message
        self.unresolved.add("constructor_unresolved")
        return self.merge(*(tuple(replace(trace, path=(_UNKNOWN_MEMBER, *trace.path)) for trace in value)
                            for value in values))

    def exception_call(self, name: str, received: _Value, values: list[_Value], arguments: list[Node], frame: _Frame,
                       depth: int) -> _Value:
        """A call on an exception handler's exception (or a part of it): the message, the cause, the stack trace and
        a rejected value show what the exception carries; its field errors and violations are its structure, whose
        field names and default messages do not; anything else is taken to show it."""
        structure = any(trace.path for trace in received)
        if name in _EXCEPTION_PARTS or structure and name in _EXCEPTION_STEPS:
            functions = [item for item in arguments if item.type in {"lambda_expression", "method_reference"}]
            parts = tuple(replace(trace, path=(_Member(_PART),)) for trace in received)
            if name in {"map", "flatMap"} and functions:
                return self.apply(functions[0], parts, None, frame, depth)
            for item in functions:
                self.apply(item, parts, None, frame, depth)          # forEach(e -> log.info(e.getRejectedValue()))
            return () if name in {"forEach", "ifPresent"} else parts
        if structure and name in _EXCEPTION_TEXT:
            return ()                                                 # error.getField(), error.getDefaultMessage()
        return tuple(replace(trace, path=()) for trace in self.merge(received, *values))

    def walk_constructor(self, target: JavaClass, values: list[_Value], frame: _Frame, node: Node,
                         depth: int) -> _Value | None:
        """new User(registry): the one constructor of that arity walked like a method; `this.f = v` and this(..) /
        super(..) build the new object. None: not one constructor of the scan, or a body the model does not read."""
        if target.language != "java" or target.node is None:
            return None
        body = target.node.child_by_field_name("body")
        constructors = []
        for item in (body.named_children if body else ()):
            if item.type != "constructor_declaration":
                continue
            params = [(_text(p.child_by_field_name("name"), target.source), _text(p.child_by_field_name("type"), target.source), [])
                      for p in _walk(item.child_by_field_name("parameters")) if p.type == "formal_parameter"]
            if len(params) == len(values):
                constructors.append(JavaMethod(target.name, target.name, item, _annotations(item, target.source), params))
        if len(constructors) != 1:
            return None
        callee = constructors[0]
        identity = (target.file, callee.node.start_byte)
        block = callee.node.child_by_field_name("body")
        if identity in self.stack or depth >= _MAX_CHAIN or block is None or block.has_error:
            return None
        owner, method = frame.owner, frame.method
        parameters = {param[0]: tuple(trace.step(owner, method, node) for trace in value)
                      for param, value in zip(callee.params, values)}
        built = _Frame(target, callee, parameters, (), constructing=True)
        self.stack.add(identity)
        try:
            self.statements(block, built, depth + 1)
        finally:
            self.stack.remove(identity)
        return None if built.objects_invalidated else built.receiver

    def delegate(self, statement: Node, frame: _Frame, depth: int) -> None:
        """this(..) / super(..) at the top of a constructor: that constructor builds the same object."""
        source = frame.owner.source
        arguments = statement.child_by_field_name("arguments")
        values = [self.expression(item, frame, depth) for item in (arguments.named_children if arguments else ())]
        head = _text(statement.child_by_field_name("constructor"), source) or _text(statement.named_children[0], source)
        if head == "this":
            target = frame.owner
        else:
            target = self.resolve(frame.owner, frame.owner.superclass) if frame.owner.superclass else None
        if not any(values):
            return
        built = self.walk_constructor(target, values, frame, statement, depth) if target is not None else None
        if built is not None:
            frame.receiver = self.merge(frame.receiver, built)
        elif target is None and head == "super" and re.search(r"(?:Exception|Error|Throwable)$", _simple(frame.owner.superclass)):
            # super(message, ..) of a JDK / library exception: getMessage() shows it
            frame.receiver = self.merge(frame.receiver, *(tuple(replace(trace, path=(_Member("message"), *trace.path))
                                                                for trace in value) for value in values))
        else:
            self.unresolved.add("constructor_unresolved")
            frame.receiver = self.merge(frame.receiver, *(tuple(replace(trace, path=(_UNKNOWN_MEMBER, *trace.path))
                                                                for trace in value) for value in values))

    @staticmethod
    def reassigns(constructor: Node, record: JavaClass) -> bool:
        """A compact constructor that assigns a component (email = email.trim()); one that only checks keeps them."""
        components = {field for field, _ in record.record_fields}
        stack = [constructor]
        while stack:
            node = stack.pop()
            if node.type == "assignment_expression" and _text(node.child_by_field_name("left"), record.source) in components:
                return True
            stack.extend(node.named_children)
        return False

    # ----- library models (jdk_models) -----
    def in_scan(self, owner: JavaClass, name: str) -> bool:
        return self.expression_types.in_scan(owner, name)

    def library_type(self, owner: JavaClass, written: str | None) -> str | None:
        return self.expression_types.library_type(owner, written)

    def rendered(self, value: _Value, reason: str) -> _Value:
        """The values a text made of `value` shows: plain values, and map entries (a map renders its entries). An
        object's own toString is not read: `reason`, and it is not followed."""
        out = []
        for trace in value:
            if _marker(trace) and any(member.name == _PART for member in trace.path):
                continue                             # an exception's structure: nothing it carries is shown
            if trace.path and not all(member.entry for member in trace.path):
                self.unresolved.add(reason)
            else:
                out.append(replace(trace, path=()) if trace.path else trace)
        return self.merge(tuple(out))

    @staticmethod
    def map_keys(value: _Value) -> _Value:
        """A map's keys: what was put without a literal key (the key and the value are not told apart there)."""
        return tuple(trace for trace in value if not (trace.path and trace.path[0].entry))

    @staticmethod
    def entry_values(value: _Value, key: str | None) -> _Value:
        """map.get(key): entries under that literal key, and values put without one (None: every value)."""
        out = []
        for trace in value:
            if trace.path and trace.path[0].entry:
                if key is None or trace.path[0].name == key:
                    out.append(replace(trace, path=trace.path[1:]))
            else:
                out.append(trace)
        return tuple(out)

    def add_to(self, receiver: Node | None, added: _Value, frame: _Frame) -> None:
        """sb.append(x) / list.add(x) / map.put(k, v): the local variable at the root of the call chain holds them."""
        node = receiver
        while node is not None and node.type == "method_invocation" and _text(
                node.child_by_field_name("name"), frame.owner.source) in jdk.BUILDER_ADD:
            node = node.child_by_field_name("object")
        if not added or node is not None and node.type == "object_creation_expression":
            return                         # new StringBuilder().append(x)...: a temporary, its value is the chain's
        name = _text(node, frame.owner.source) if node is not None and node.type == "identifier" else None
        if name in frame.variables:
            frame.variables[name] = self.merge(frame.variables[name], added)
            if name not in frame.created:
                # shortcut: a parameter or alias holds an object others see too; no alias tracking, partial instead
                self.unresolved.add("object_mutation_unresolved")
        else:
            self.unresolved.add("object_mutation_unresolved")      # a field or an expression: not tracked

    def type_of(self, node: Node | None, frame: _Frame, depth: int = 0) -> str | None:
        """The declared type of an expression (expression_types), lambda parameters bound by this trace first."""
        return self.expression_types.of(frame.owner, frame.method, node, frame.types, depth, frame.variables)

    def class_method(self, target: JavaClass, name: str, arity: int) -> tuple[JavaClass, JavaMethod] | None:
        return self.expression_types.class_method(target, name, arity)

    @staticmethod
    def getter_field(target: JavaClass, name: str) -> str | None:
        return getter_field(target, name)

    @staticmethod
    def lambda_parameters(function: Node, source: bytes) -> list[str]:
        return lambda_parameters(function, source)

    def reference_sites(self, frame, node, depth=0):
        """Resolve local references without evaluating a call or its arguments a second time."""
        if node is None or depth >= _MAX_CHAIN:
            return frozenset()
        if node.type == "identifier":
            site = frame.heap.sites.get(_text_of(node, frame))
            return frozenset({site}) if site is not None else frozenset()
        if node.type in {"cast_expression", "parenthesized_expression"}:
            return self.reference_sites(frame, node.child_by_field_name("value") or _first_expression(node), depth + 1)
        if node.type == "ternary_expression":
            # c ? l : other: either object may be the one stored or edited; None keeps the choice unproven.
            sites = {None}
            for part in (node.child_by_field_name("consequence"), node.child_by_field_name("alternative")):
                sites |= self.reference_sites(frame, part, depth + 1)
            return frozenset(sites) if sites - {None} else frozenset()
        if not frame.heap.links or node.type not in {"field_access", "method_invocation"}:
            return frozenset()
        bases = self.reference_sites(frame, node.child_by_field_name("object"), depth + 1)
        result = set()
        for site in bases:
            if site is None:
                result.add(None)
                continue
            if node.type == "field_access":
                kind, key = "field", _text_of(node.child_by_field_name("field"), frame)
            else:
                name = _text_of(node.child_by_field_name("name"), frame)
                args = invocation_arguments(node)
                declared = frame.heap.types.get(site)
                library = jdk.kind_of(self.library_type(frame.owner, declared)) if declared else None
                if name == "get" and len(args) == 1 and library == jdk.MAP:
                    kind = "key"
                    key = self.map_key(args[0], frame)
                elif name == "get" and len(args) == 1 and library == jdk.COLLECTION:
                    kind, key = "index", _position(args[0], frame.owner.source)
                elif not args and declared:
                    target = self.resolve(frame.owner, declared)
                    key = self.returned_field(target, name) if target else None
                    if not key:
                        continue
                    kind = "field"
                else:
                    continue
            targets = frame.heap.targets(site, kind, key)
            if len(bases) > 1 and not targets:
                result.add(None)
            result.update(targets)
        return frozenset(result) if result - {None} else frozenset()

    @staticmethod
    def returned_field(target, name):
        """Only a single direct field return proves that a method exposes the same object."""
        methods = [m for m in target.methods.get(name, ()) if not m.params]
        if not methods:
            return getter_field(target, name)
        if len(methods) != 1:
            return None
        body = methods[0].node.child_by_field_name("body")
        statements = [c for c in body.named_children if not c.is_extra] if body else []
        if len(statements) != 1 or statements[0].type != "return_statement":
            return None
        value = _first_expression(statements[0])
        if value is not None and value.type == "field_access" and value.child_by_field_name("object").type == "this":
            value = value.child_by_field_name("field")
        field = _text(value, target.source) if value and value.type == "identifier" else None
        return field if field in target.fields else None

    def bind_reference(self, frame, name, node):
        sites = self.reference_sites(frame, node)
        _created(frame, name, node)
        if len(sites) == 1 and None not in sites:
            frame.heap.sites[name] = next(iter(sites))
        if node is None or node.type != "object_creation_expression":
            return
        site = frame.heap.sites[name]
        declared = frame.heap.types.get(site)
        if not declared:
            return
        args = invocation_arguments(node)
        if not args:
            if self.library_type(frame.owner, declared) in _INDEXED_LISTS:
                frame.heap.lengths[site] = 0
            return
        refs = [self.reference_sites(frame, arg) for arg in args]
        if not any(refs):
            return
        target = self.resolve(frame.owner, declared)
        body = target.node.child_by_field_name("body") if target and target.node else None
        constructors = [c for c in body.named_children if c.type == "constructor_declaration" and
                        len([p for p in c.child_by_field_name("parameters").named_children
                             if p.type == "formal_parameter"]) == len(args)] if body else []
        fields = self.assigned_fields(constructors[0], target.source) if len(constructors) == 1 else None
        if fields is not None:
            for field, targets in zip(fields, refs):
                if field:
                    frame.heap.link(site, "field", field, targets)

    def track_container_call(self, frame, receiver, name, args):
        """Maintain reference slots even if the arguments currently carry no traces."""
        if name not in {"put", "putFirst", "putLast", "putIfAbsent", "clear", "remove", "add", "set",
                        "removeFirst", "removeLast", "poll", "pollFirst", "pollLast", "pop", "removeAll",
                        "removeIf", "retainAll", "sort", "push", "addFirst", "offerFirst", "addAll"}:
            return
        sites = self.reference_sites(frame, receiver)
        heap = frame.heap
        for site in sites - {None}:
            full = self.library_type(frame.owner, heap.types.get(site))
            kind = jdk.kind_of(full)
            if full not in _INDEXED_LISTS and kind != jdk.MAP:
                continue
            if name == "clear" and len(sites) == 1:
                heap.links = {k: v for k, v in heap.links.items() if k[0] != site}
                if kind == jdk.COLLECTION:
                    heap.lengths[site] = 0
            elif kind == jdk.MAP and args:
                key = self.map_key(args[0], frame)
                if name in {"put", "putFirst", "putLast", "putIfAbsent"} and len(args) == 2:
                    targets = self.reference_sites(frame, args[1])
                    if name == "putIfAbsent" or len(sites) > 1:
                        targets |= heap.targets(site, "key", key) | {None}
                    heap.link(site, "key", key, targets)
                elif name == "remove" and len(args) == 1 and len(sites) == 1 and key is not None:
                    heap.link(site, "key", key, frozenset())
            elif kind == jdk.COLLECTION:
                if name == "add" and len(args) == 1:
                    index = heap.lengths.get(site)
                    if len(sites) > 1:
                        heap.lengths.pop(site, None)
                        index = None
                    elif index is not None:
                        heap.lengths[site] += 1
                    heap.link(site, "index", index, self.reference_sites(frame, args[0]))
                elif name in {"add", "set"} and len(args) == 2:
                    index = _position(args[0], frame.owner.source) if len(sites) == 1 else None
                    if name == "add":
                        heap.shift(site, index, 1)
                    heap.link(site, "index", index, self.reference_sites(frame, args[1]))
                elif name == "remove" and len(args) == 1 and len(sites) == 1:
                    heap.shift(site, _position(args[0], frame.owner.source), -1)
                else:
                    heap.shift(site, None, 0)

    @staticmethod
    def map_key(node, frame):
        return (_literal_strings(_text_of(node, frame)) or [None])[0] if node.type == "string_literal" else None

    def update_positions(self, frame, node, value):
        if node is not None and node.type == "identifier":
            local = _text_of(node, frame)
            for alias in frame.heap.aliases(local):
                if alias in frame.variables:
                    frame.variables[alias] = value
            return
        sites = self.reference_sites(frame, node)
        for alias, site in frame.heap.sites.items():
            if site in sites and alias in frame.variables:
                current = frame.variables[alias]
                frame.variables[alias] = value if len(sites) == 1 else self.merge(current, _reindex(current))

    def escape_positions(self, frame, node, value):
        """An untracked reference can change the order observed by every local alias."""
        if frame.heap.links:
            sites = frame.heap.reachable(self.reference_sites(frame, node))
            for name, site in frame.heap.sites.items():
                if site in sites and name in frame.variables:
                    frame.variables[name] = _reindex(frame.variables[name])
            for site in sites:
                frame.heap.reorder(site)
        if not any(t.indices for t in value):
            return value
        while node is not None and node.type in {"parenthesized_expression", "cast_expression"}:
            node = node.child_by_field_name("value") or _first_expression(node)
        widened = _reindex(value)
        self.update_positions(frame, node, widened)
        return widened

    def edit_sequence(self, frame, receiver, received, name, index, values):
        """A proven positional add, removal or replacement on a mutable list."""
        def edit(current):
            if name == "add":
                moved = _reindex(current, lambda i: i + (i >= index))
            elif name in {"remove", "removeAt"}:
                return _reindex(current, lambda i: -1 if i == index else i - (i > index))
            else:
                moved = _reindex(current, lambda i: -1 if i == index else i)
            return self.merge(moved, _indexed(values[1], str(index)))

        previous = _element(received, str(index))
        sites = self.reference_sites(frame, receiver)
        if len(sites) > 1:
            # Each possible target retains its own unchanged path and its own edited path.
            for alias, site in frame.heap.sites.items():
                if site in sites and alias in frame.variables:
                    current = frame.variables[alias]
                    frame.variables[alias] = self.merge(current, edit(current))
        else:
            self.update_positions(frame, receiver, edit(received))
        return () if name == "add" else previous

    def static_sequence(self, full, name, arguments, values, frame):
        source = frame.owner.source
        if (full, name) in {("java.util.List", "of"), ("java.util.Arrays", "asList")}:
            # A single array can supply the varargs directly.
            if len(values) == 1 and any(t.indices for t in values[0]):
                return _reindex(values[0])
            return self.merge(*(_indexed(v, str(i)) for i, v in enumerate(values)))
        if full == "java.util.Arrays" and name == "copyOfRange" and len(arguments) >= 3:
            return _range_value(values[0], arguments[1:3], source)
        if arguments and (full == "java.util.Collections" and name in {
                "reverse", "swap", "shuffle", "rotate", "sort"} or
                full == "java.util.Arrays" and name in {"sort", "parallelSort"}):
            sites = self.reference_sites(frame, arguments[0])
            for site in sites - {None}:
                frame.heap.reorder(site, reverse=name == "reverse" and len(sites) == 1)
            self.update_positions(frame, arguments[0], _reindex(values[0]))
            # A user comparator can have effects. Let the ordinary reader handle it.
            if name not in {"sort", "parallelSort"} or len(arguments) == 1 or (
                    full == "java.util.Arrays" and len(arguments) == 3):
                return ()
        return None

    def library_call(self, node: Node, name: str, receiver: Node | None, received: _Value, values: list[_Value],
                     arguments: list[Node], frame: _Frame, depth: int) -> _Value | None:
        """What a JDK call does with the values (jdk_models), or None when the receiver is not such a type or the
        method is not modelled (the caller then treats it as a call it does not read)."""
        if receiver is None or receiver.type == "this":
            return None
        owner, source = frame.owner, frame.owner.source
        written = self.type_of(receiver, frame)
        if written is None:
            return None
        flowing = self.merge(*values)
        if written.startswith("static:"):
            full = self.library_type(owner, written[7:])
            if full is None:
                return None
            if (full, name) in jdk.STATIC_TEST or (full, name) in jdk.STATIC_CODERS:
                return ()
            if (full, name) in jdk.MAP_OF:
                found = []
                for index in range(0, len(arguments) - 1, 2):
                    key = (_literal_strings(_text(arguments[index], source)) or [None])[0] \
                        if arguments[index].type == "string_literal" else None
                    if key is not None:
                        found.extend(replace(trace, path=(_Member(key, entry=True), *trace.path)) for trace in values[index + 1])
                    else:
                        found.extend((*values[index], *values[index + 1]))
                return self.merge(tuple(found))
            sequence = self.static_sequence(full, name, arguments, values, frame)
            if sequence is not None:
                return sequence
            if (full, name) in jdk.STATIC_KEEP:
                if (full, name) in {("java.util.Objects", "toString"), ("java.util.Arrays", "toString")}:
                    return self.rendered(flowing, "object_rendering_unresolved")
                return self.kept_arguments(frame, arguments, values)
            return None
        full = self.library_type(owner, written)
        kind, element = jdk.kind_of(full), jdk.element_type(written)
        if kind is None:
            return None
        if kind == jdk.JSON_MAPPER:
            if name in jdk.JSON_TEXT and len(values) == 1:
                return self.merge(tuple(replace(trace, path=()) if trace.path else trace for trace in values[0]))
            return values[0] if name in jdk.JSON_SAME and values else None
        if kind == jdk.STRING:
            if name in jdk.STRING_FRAGMENT:
                return self.rendered(self.merge(_fragments(received), flowing), "object_rendering_unresolved")
            if name in jdk.STRING_KEEP:
                return self.rendered(self.merge(received, flowing), "object_rendering_unresolved")
            return () if name in jdk.STRING_TEST else None
        if kind == jdk.BUILDER:
            if name in jdk.BUILDER_ADD:
                added = self.rendered(flowing, "object_rendering_unresolved")      # append(obj) is String.valueOf(obj)
                self.add_to(receiver, added, frame)
                return self.merge(received, added)
            if name in jdk.BUILDER_FRAGMENT:
                node_name = _text(receiver, source) if receiver is not None and receiver.type == "identifier" else None
                if node_name in frame.variables:
                    frame.variables[node_name] = _fragments(frame.variables[node_name])
                if name == "replace" and len(values) == 3:          # replace(start, end, str) puts str in
                    added = self.rendered(values[2], "object_rendering_unresolved")
                    self.add_to(receiver, added, frame)
                    return self.merge(_fragments(received), added)
                return _fragments(received)
            if name in jdk.BUILDER_KEEP:
                return _fragments(received) if name in jdk.BUILDER_KEEP_FRAGMENT else received
            return () if name in jdk.BUILDER_TEST else None
        if kind == jdk.COLLECTION:
            if name == "get" and len(arguments) == 1:
                return _element(received, _index(_text(arguments[0], source)))
            if name == "subList" and len(arguments) == 2:
                self.escape_positions(frame, receiver, received)  # backed by the source
                return _range_value(received, arguments, source)
            if name == "reversed":
                return self.escape_positions(frame, receiver, received)
            if name in {"add", "set", "remove"} and len(arguments) == (1 if name == "remove" else 2):
                index = _position(arguments[0], source)
                if index is not None and full in _INDEXED_LISTS:
                    return self.edit_sequence(frame, receiver, received, name, index, values)
            if name in {"remove", "removeFirst", "removeLast", "poll", "pollFirst", "pollLast", "pop",
                        "removeAll", "removeIf", "retainAll", "sort", "push", "addFirst", "offerFirst",
                        "addAll"} or (name in {"add", "set"} and len(arguments) == 2):
                self.update_positions(frame, receiver, _reindex(received))
                received = _reindex(received)
            if name in jdk.COLLECTION_ADD:
                sites = self.reference_sites(frame, receiver)
                if sites and name == "add" and len(values) == 1 and any(
                        site in sites and alias in frame.variables for alias, site in frame.heap.sites.items()):
                    for alias, site in frame.heap.sites.items():
                        if site in sites and alias in frame.variables:
                            size = frame.heap.lengths.get(site)
                            added = _indexed(flowing, str(size - 1) if size else None)
                            frame.variables[alias] = self.merge(frame.variables[alias], added)
                    return ()
                self.add_to(receiver, _reindex(flowing), frame)
                return received if name == "set" else ()
            if name in jdk.COLLECTION_KEEP:
                if name == "toString":
                    return self.rendered(received, "object_rendering_unresolved")
                if name in {"iterator", "listIterator", "descendingIterator", "headSet", "tailSet", "subSet"}:
                    # A view or iterator may mutate its backing collection later.
                    return self.escape_positions(frame, receiver, received)
                if name in {"stream", "parallelStream", "toArray"}:
                    return received
                return _element(received, None)
            if name in {"forEach", "removeIf"} and arguments:
                self.apply(arguments[0], received, element, frame, depth)
                return ()
            return () if name in jdk.COLLECTION_TEST else None
        if kind == jdk.MAP:
            pair = jdk.type_arguments(written)
            if name in {"put", "putIfAbsent", "putFirst", "putLast"} and len(arguments) == 2:
                key = self.map_key(arguments[0], frame)
                added = tuple(replace(trace, path=(_Member(key, entry=True), *trace.path)) for trace in values[1]) \
                    if key is not None else self.merge(values[0], values[1])
                local = _text(receiver, source)
                if key is not None and name == "put" and local in frame.heap.sites:
                    previous = self.entry_values(received, key)
                    self.write_field(frame, local, _Member(key, entry=True), values[1], node)
                    return previous
                self.add_to(receiver, added, frame)
                return ()
            if name in {"putAll", "merge"}:
                self.add_to(receiver, flowing, frame)
                return ()
            if name in {"get", "getOrDefault", "remove"} and arguments:
                key = self.map_key(arguments[0], frame)
                return self.merge(self.entry_values(received, key), *values[1:])
            if name in {"keySet", "sequencedKeySet"}:
                return self.map_keys(received)
            if name in jdk.MAP_KEEP:
                return self.rendered(received, "object_rendering_unresolved") if name == "toString" \
                    else self.entry_values(received, None)
            if name == "forEach" and arguments:
                # (k, v): the key is never what was put under a literal key; a value put under another key may be either
                values_of = self.entry_values(received, None)
                self.apply(arguments[0], values_of, None, frame, depth, types=pair if len(pair) == 2 else (),
                           arity=2, arguments=[self.map_keys(received), values_of])
                return ()
            return () if name in jdk.MAP_TEST else None
        if kind == jdk.ENTRY:
            return received if name in jdk.ENTRY_KEEP else None
        if kind == jdk.ITERATOR:
            if name in jdk.ITERATOR_KEEP:
                return _element(received, None)
            if name == "remove" or name in jdk.ITERATOR_TEST:
                return ()
            return None
        if kind == jdk.STREAM:
            function = arguments[0] if arguments else None
            if name in jdk.STREAM_SAME:
                if function is not None and function.type in {"lambda_expression", "method_reference"}:
                    self.apply(function, _element(received, None), element, frame, depth)
                if name in {"skip", "limit"} and function is not None:
                    count = _position(function, source)
                    if count is not None:
                        if name == "skip":
                            return _reindex(received, lambda i: i - count)
                        return _reindex(received, lambda i: i if i < count else -1) if count else ()
                if name in {"peek", "boxed", "parallel", "sequential", "onClose"}:
                    return received
                # A stream transformation need not preserve cardinality or order.
                return _reindex(received)
            if name in jdk.STREAM_MAP and function is not None:
                return _reindex(self.apply(function, _element(received, None), element, frame, depth))
            if name in jdk.STREAM_EACH and function is not None:
                self.apply(function, received, element, frame, depth)
                return ()
            if name in jdk.STREAM_TEST:
                if function is not None:
                    self.apply(function, received, element, frame, depth)
                return ()
            if name == "collect":
                collected = self.collect(function, received, element, frame, depth)
                return _reindex(collected) if collected is not None else None
            if name in jdk.STREAM_KEEP:
                if name in {"toList", "toArray"}:
                    return received
                received = _reindex(received)
                if name == "reduce" and arguments and arguments[-1].type in {"lambda_expression", "method_reference"}:
                    return self.merge(received, self.apply(arguments[-1], received, element, frame, depth, arity=2))
                return received
            return None
        if kind == jdk.OPTIONAL:
            function = arguments[0] if arguments else None
            if name in jdk.OPTIONAL_KEEP:
                return self.merge(received, flowing)
            if name in jdk.OPTIONAL_MAP and function is not None:
                return self.apply(function, received, element, frame, depth, once=True)
            if name in jdk.OPTIONAL_SAME and function is not None:
                self.apply(function, received, element, frame, depth, once=True)
                return received
            if name in jdk.OPTIONAL_EACH:
                results = [self.apply(item, received, element, frame, depth, once=True) for item in arguments]
                return self.merge(received, *results) if name == "orElseGet" else ()
            return () if name in jdk.OPTIONAL_TEST else None
        if kind == jdk.REACTIVE:
            functions = [item for item in arguments if item.type in {"lambda_expression", "method_reference"}]
            plain = self.merge(*(value for item, value in zip(arguments, values)
                                 if item.type not in {"lambda_expression", "method_reference"}))
            if name in jdk.REACTIVE_MAP and functions:
                return self.apply(functions[0], received, element, frame, depth)
            if name in jdk.REACTIVE_SAME or name in jdk.REACTIVE_TEST or name in jdk.REACTIVE_EACH:
                for item in functions[:1]:
                    self.apply(item, received, element, frame, depth)       # a consumer or predicate may log too
                for item in functions[1:]:
                    self.apply(item, (), None, frame, depth)                 # subscribe(.., onError, onComplete)
                return received if name in jdk.REACTIVE_SAME else ()
            if name in jdk.REACTIVE_KEEP:
                results = [self.apply(item, (), None, frame, depth) for item in functions]   # fallbacks, error handlers
                if name in jdk.REACTIVE_REPLACE:
                    return self.merge(plain, *results)
                return self.merge(received, plain, *(results if name not in {"doOnError", "doFinally"} else ()))
            return None
        if kind == jdk.B64_CODER:
            if name == "withoutPadding":
                return ()
            return flowing if name in jdk.B64_KEEP else None              # Base64 is an encoding: the value is still there
        return None

    def collect(self, collector: Node | None, received: _Value, element: str | None, frame: _Frame, depth: int) -> _Value | None:
        """stream.collect(Collectors.x(...)): the elements, or what the collector's functions give for them."""
        if collector is None or collector.type != "method_invocation":
            return None
        source = frame.owner.source
        name = _text(collector.child_by_field_name("name"), source)
        holder = collector.child_by_field_name("object")
        written = _text(holder, source) if holder is not None else ""
        if holder is not None and self.library_type(frame.owner, written) != "java.util.stream.Collectors":
            return None
        if holder is None and "java.util.stream.Collectors" not in {
                item for items in frame.owner.static_imports.values() for item in items} and not any(
                item.startswith("java.util.stream.Collectors") for item in frame.owner.static_imports):
            return None
        functions = [item for item in invocation_arguments(collector) if item.type in {"lambda_expression", "method_reference"}]
        if name == "joining":
            return self.rendered(received, "object_rendering_unresolved")
        results = [self.apply(item, received, element, frame, depth) for item in functions]
        if name in {"toMap", "toUnmodifiableMap", "toConcurrentMap", "mapping", "flatMapping"} and results:
            return self.merge(*results)
        if name in {"groupingBy", "groupingByConcurrent", "partitioningBy", "toList", "toSet", "toUnmodifiableList",
                    "toUnmodifiableSet", "toCollection", "filtering", "collectingAndThen", "counting", "minBy", "maxBy",
                    "reducing"}:
            return () if name == "counting" else self.merge(received, *results)
        return None

    def apply(self, function: Node | None, elements: _Value, element: str | None, frame: _Frame, depth: int,
              *, types: tuple | list = (), arity: int = 1, arguments: list[_Value] | None = None,
              once: bool = False) -> _Value:
        """Run a lambda or method reference on the elements (each parameter stands for them, or for its own value
        in `arguments`) and return its result. What a lambda assigns outside is joined into the frame; one handed to
        code that may call it again (forEach, map) runs until that settles, `once` runs it a single time (Optional)."""
        if function is None:
            return ()
        if function.type == "lambda_expression":
            count = len(self.lambda_parameters(function, frame.owner.source))
            given = [elements] * count if arguments is None else arguments
            known = [types[index] if index < len(types) else element for index in range(count)]
            return self.run_function(function, given, frame, depth, again=not once, types=known)
        if function.type == "method_reference":
            return self.method_reference(function, elements, element, frame, depth, arity, arguments)
        self.unresolved.add("call_target_unresolved")              # a function held in a variable: not read
        return ()

    def run_function(self, function: Node, arguments: list[_Value] | None, frame: _Frame, depth: int, *,
                     again: bool, types: list[str | None] | tuple = (),
                     captured: tuple[tuple[str, _Value], ...] = ()) -> _Value:
        """A lambda run on a copy of the frame, each parameter given its argument (None: not known, nothing traced);
        what it assigns outside (list.add, an array element) is joined into the frame, which also stands for it not
        having run. `again`: it may run any number of times, so it runs until that settles. `captured`: the locals
        its body read where a local was given it (one of a block that has ended is still read). Its result."""
        source = frame.owner.source
        body = function.child_by_field_name("body")
        names = self.lambda_parameters(function, source)
        if body is None:
            return ()

        def run(fork: _Frame) -> tuple[_Value, bool]:
            for name, value in captured:
                fork.variables[name] = self.merge(fork.variables.get(name, ()), value)
            for index, name in enumerate(names):
                given = arguments[index] if arguments is not None and index < len(arguments) else ()
                fork.variables[name] = tuple(trace.step(frame.owner, frame.method, function) for trace in given)
                fork.callables.pop(name, None)
                fork.created.discard(name)
                if index < len(types) and types[index]:
                    fork.types[name] = types[index]
            result = self.statements(body, fork, depth)[0] if body.type == "block" else self.expression(body, fork, depth)
            return result, True
        if again:
            return self.repeat(frame, run)
        fork = frame.branch()
        result, _ = run(fork)
        self.join(frame, [fork])
        return result

    def call_function(self, held: _Held, values: list[_Value], frame: _Frame, holder: Node, depth: int) -> _Value:
        """r.run() / f.apply(x) on a local holding a lambda or method reference: its body runs here, with these
        arguments (typed as the local's type arguments say: Function<String, R>, BiConsumer<K, V>)."""
        function = held.function
        if function.type == "method_reference":
            return self.method_reference(function, self.merge(*values), None, frame, depth, len(values), values)
        if len(self.lambda_parameters(function, frame.owner.source)) != len(values):
            self.unresolved.add("call_target_unresolved")
            return self.run_function(function, None, frame, depth, again=True, captured=held.captured)
        written = self.type_of(holder, frame) or ""
        arguments = jdk.type_arguments(written) if not written.startswith("static:") else []
        if _simple(written) in {"UnaryOperator", "BinaryOperator"} and arguments:
            arguments = arguments * 2
        return self.run_function(function, values, frame, depth, again=False, types=arguments[:len(values)],
                                 captured=held.captured)

    def run_held(self, name: str, frame: _Frame, depth: int) -> _Value:
        """A local that may hold a lambda handed on (executor.execute(r), return r, this.task = r) or used in a way
        not followed: each lambda it may hold may run there, any number of times, with arguments not known."""
        results = [frame.variables.get(name, ())]
        for held in frame.callables[name]:
            if held.function is None:
                continue
            if held.function.type == "method_reference":
                results.append(self.method_reference(held.function, (), None, frame, depth, 1))
            else:
                results.append(self.run_function(held.function, None, frame, depth, again=True, captured=held.captured))
        return self.merge(*results)

    def join_callables(self, names: Collection[str], tables: list[dict[str, tuple[_Held, ...]]]
                       ) -> dict[str, tuple[_Held, ...]]:
        """The functions each local may hold after paths join: every one any path holds (what each read merged); a
        path holding none for the local stands for another value (_OTHER), so code reached through it runs as
        before as well."""
        joined: dict[str, tuple[_Held, ...]] = {}
        for name in names:
            if not any(name in table for table in tables):
                continue
            found: dict[Node | None, _Held] = {}
            for table in tables:
                for held in table.get(name, (_OTHER,)):
                    prior = found.get(held.function)
                    if prior is not None and prior.captured != held.captured:
                        merged = dict(prior.captured)
                        for item, value in held.captured:
                            merged[item] = self.merge(merged.get(item, ()), value)
                        held = _Held(held.function, tuple(sorted(merged.items(), key=lambda pair: pair[0])))
                    found[held.function] = held
            if any(function is not None for function in found):
                joined[name] = tuple(found.values())
        return joined

    def method_reference(self, function: Node, elements: _Value, element: str | None, frame: _Frame, depth: int,
                         arity: int, arguments: list[_Value] | None = None) -> _Value:
        owner, method, source = frame.owner, frame.method, frame.owner.source
        # each parameter's value: the elements for all of them, or one value each
        given = [elements] * arity if arguments is None else [*arguments[:arity], *[()] * (arity - len(arguments))]
        flowing = self.merge(*given)
        left = function.named_children[0] if function.named_children else None
        name = _text(function, source).rsplit("::", 1)[-1].strip()
        written = _text(left, source) if left is not None else ""
        if left is not None and left.type == "this":
            found = self.class_method(owner, name, arity)
            if found is not None:
                return self.invoke(*found, frame.receiver, given, frame, function, depth)
        elif left is not None and (left.type in {"type_identifier", "scoped_type_identifier", "generic_type"}
                                   or written[:1].isupper() and written not in frame.variables
                                   and _receiver_type(owner, method, left, source) is None):
            full = self.library_type(owner, written)
            if full == "java.lang.String":
                if name in jdk.STRING_KEEP or name == "valueOf":
                    return self.rendered(flowing, "object_rendering_unresolved")
                if name in jdk.STRING_TEST:
                    return ()
            if full == "java.util.Objects":
                if name in {"nonNull", "isNull", "hash", "hashCode", "equals"}:
                    return ()
                if name in {"toString", "requireNonNull"}:
                    return self.rendered(flowing, "object_rendering_unresolved") if name == "toString" else flowing
            target = self.resolve(owner, written) if full is None else None
            if target is not None and name == "new":
                return self.construct(written, given, frame)     # Email::new
            if target is not None:
                static = self.class_method(target, name, arity)
                if static is not None and _is_static(static[1]):
                    return self.invoke(*static, (), given, frame, function, depth)
                instance = self.class_method(target, name, arity - 1)      # User::getEmail: the element is `this`
                if instance is not None:
                    return self.invoke(*instance, given[0] if given else (), given[1:], frame, function, depth)
                field_name = self.getter_field(target, name) if arity == 1 else None
                if field_name is not None:
                    return _member(flowing, field_name)                  # Lombok getter / record accessor
        elif left is not None:
            if (self.logger(owner, method, left) and name in _LOG_METHODS) or (
                    written in {"System.out", "System.err"} and name.startswith("print")):
                for trace in self.rendered(flowing, "log_object_rendering_unresolved"):
                    self.record(trace, {"kind": "log", "call": name}, frame, function)
                return ()
            target = self.resolve(owner, self.type_of(left, frame) or "")
            found = self.class_method(target, name, arity) if target is not None else None
            if found is not None:
                return self.invoke(*found, self.expression(left, frame, depth), given, frame, function, depth)
        self.unresolved.add("call_target_unresolved")
        return ()

    def invoke(self, target: JavaClass, callee: JavaMethod, received: _Value, values: list[_Value], frame: _Frame,
               node: Node, depth: int) -> _Value:
        """Walk a method of the scan with these argument values (a method reference's target)."""
        owner, method = frame.owner, frame.method
        identity = (target.file, callee.node.start_byte)
        if identity in self.stack or depth >= _MAX_CHAIN or self.flows.may_override(target, callee, self.module):
            self.unresolved.add("call_target_unresolved")
            return ()
        if target.language == "kotlin":
            from sade_code_worker.scan.spring_boot.kotlin_privacy import KotlinPrivacy
            parameters = {param[0]: tuple(trace.step(owner, method, node) for trace in value)
                          for param, value in zip(callee.params, values)}
            native = KotlinPrivacy(self.flows, self.module)
            native.review, native.active = self, self.stack
            try:
                return native.method(_Frame(target, callee, parameters, received), depth + 1)
            except Exception:                # a Kotlin callee the review fails on: this API is partial, not the scan
                self.unresolved.add("kotlin_analysis_error")
                return ()
        body = callee.node.child_by_field_name("body")
        if body is None or body.has_error:
            self.unresolved.add("callee_parse_error")
            return ()
        parameters = {param[0]: tuple(trace.step(owner, method, node) for trace in value)
                      for param, value in zip(callee.params, values)}
        callee_frame = _Frame(target, callee, parameters, tuple(trace.step(owner, method, node) for trace in received))
        self.stack.add(identity)
        try:
            result, _ = self.statements(body, callee_frame, depth + 1)
        finally:
            self.stack.remove(identity)
        if callee_frame.objects_invalidated:
            self.invalidate_objects(frame)
        return result

    def accessor(self, owner: JavaClass, method: JavaMethod, receiver: Node | None, name: str,
                 frame: _Frame | None = None) -> bool:
        """request.city() names a record component or field of the receiver's type: a read, not a change."""
        declared = _receiver_type(owner, method, receiver, owner.source) if receiver is not None else None
        if declared is None and receiver is not None and frame is not None:
            declared = self.type_of(receiver, frame)        # request.user().name(): the type a call returns
            declared = None if declared is None or declared.startswith("static:") else declared
        target = self.resolve(owner, declared) if declared else None
        return target is not None and (name in target.fields or any(field == name for field, _ in target.record_fields))

    def static_imported(self, owner: JavaClass, name: str, flowing: _Value, arguments, values, frame) -> _Value | None:
        """valueOf(x) / ofNullable(x) / isNotBlank(x) imported with `import static`: the library static it names."""
        for declaration in owner.static_imports.get(name, []):
            full = declaration.rsplit(".", 1)[0]
            if (full, name) in jdk.STATIC_TEST:
                return ()
            if full == "java.lang.String" and name in {"valueOf", "format", "join", "copyValueOf"} or (
                    full, name) in {("java.util.Objects", "toString"), ("java.util.Arrays", "toString")}:
                return self.rendered(flowing, "object_rendering_unresolved")
            sequence = self.static_sequence(full, name, arguments, values, frame)
            if sequence is not None:
                return sequence
            if (full, name) in jdk.STATIC_KEEP:
                return self.kept_arguments(frame, arguments, values)
        return None

    def kept_arguments(self, frame, arguments, values):
        """Optional.of(list), Objects.requireNonNull(list): the result is the argument object itself, now also reachable
        through a reference this frame does not track, so later edits through it may move its elements."""
        return self.merge(*(self.escape_positions(frame, arg, value) for arg, value in zip(arguments, values)))

    def lombok_builder(self, node: Node, received: _Value, values: list[_Value], frame: _Frame) -> _Value | None:
        """Type.builder().email(x).phone(y).build() / object.toBuilder()...build() on a class of the scan Lombok gives
        a builder (@Builder / @SuperBuilder): each setter call stores its argument in that member, build() gives
        what the builder holds. None: not such a chain, or a step that is not one of the class's fields."""
        source, current = frame.owner.source, node
        while current is not None and current.type == "method_invocation":
            root = current
            current = current.child_by_field_name("object")
        root_name = _text(root.child_by_field_name("name"), source)
        holder = root.child_by_field_name("object")
        if holder is None or invocation_arguments(root) or root_name not in {"builder", "toBuilder"}:
            return None
        if root_name == "builder":
            target = self.resolve(frame.owner, _text(holder, source))
        else:
            written = self.type_of(holder, frame)
            target = self.resolve(frame.owner, written) if written and not written.startswith("static:") else None
        builders = [raw for name, raw, _ in (target.annotations if target is not None else ())
                    if name in {"Builder", "SuperBuilder"}]
        if not builders or root_name == "toBuilder" and not any(
                re.search(r"\btoBuilder\s*=\s*true", raw) for raw in builders):
            return None
        step = _text(node.child_by_field_name("name"), source)
        if node is root or step == "build" and not values:
            return received
        fields = {field for clazz in self.expression_types.chain(target)
                  for field in (*clazz.fields, *(item for item, _ in clazz.record_fields))}
        if step not in fields or len(values) != 1:
            return None
        member = self.write_only_member(target, step)
        return self.merge(tuple(trace for trace in received if not trace.path or trace.path[0].name != step),
                          tuple(replace(trace, path=(member, *trace.path)).step(frame.owner, frame.method, node)
                                for trace in values[0]))

    def mapstruct_receiver(self, owner: JavaClass, method: JavaMethod, receiver: Node | None, name: str) -> bool:
        """The call resolver finds no target for a MapStruct mapper: only the generator writes its implementation."""
        if receiver is None:
            return False
        declared = _receiver_type(owner, method, receiver, owner.source)
        mapper = self.resolve(owner, declared) if declared else None
        return mapper is not None and any(_mapstruct(mapper, candidate) for candidate in mapper.methods.get(name, ()))

    def logger(self, owner: JavaClass, method: JavaMethod, receiver: Node | None) -> bool:
        if receiver is None:
            return False
        text = _text(receiver, owner.source)
        if text in {"System.out", "System.err"}:
            return True
        declared = _receiver_type(owner, method, receiver, owner.source)
        if declared is not None:
            full = _type_name(owner, declared)
            return full in _LOG_TYPES or "." not in full and any(
                f"{package}.{full}" in _LOG_TYPES for package in owner.wildcard_imports)
        # Lombok @Slf4j and friends declare `log` without a field in the source
        return text == "log" and any(name in _LOMBOK_LOGS for name, _, _ in owner.annotations)

    def one_way(self, owner: JavaClass, method: JavaMethod, receiver: Node | None, name: str) -> bool:
        """md.digest(..) / mac.doFinal(..) / MessageDigest.getInstance("SHA-256").digest(..) on a JDK digest, MAC,
        signature or key factory, or cipher.doFinal(..) on a cipher this method sets up to encrypt: the result is
        not the personal value."""
        while receiver is not None and receiver.type == "method_invocation":
            receiver = receiver.child_by_field_name("object")    # MessageDigest.getInstance(..).digest(..)
        if receiver is None:
            return False
        declared = _receiver_type(owner, method, receiver, owner.source) if receiver.type != "identifier" or \
            _text(receiver, owner.source)[:1].islower() else _text(receiver, owner.source)
        full = _full_type(owner, declared)
        if full == "javax.crypto.Cipher":
            # a cipher gives ciphertext only when this method sets *that* cipher up to encrypt (c.init(ENCRYPT_MODE..));
            # decrypt gives the value back, and a cipher set up elsewhere (a field, another method) is not known
            if receiver.type != "identifier" or _text(receiver, owner.source) not in {
                    _text(item.child_by_field_name("name"), owner.source)
                    for item in _walk(method.node) if item.type == "variable_declarator"}:
                return False
            name = re.escape(_text(receiver, owner.source))
            modes = re.findall(rf"\b{name}\s*\.\s*init\s*\(\s*(?:(?:javax\.crypto\.)?Cipher\s*\.\s*)?(\w+)",
                               _text(method.node, owner.source))
            return bool(modes) and all(mode in {"ENCRYPT_MODE", "WRAP_MODE", "1", "3"} for mode in modes)
        return full in _ONE_WAY_TYPES and name in _ONE_WAY_CALLS or full in _PASSWORD_ENCODERS and name in _PASSWORD_CALLS

    def call(self, node: Node, frame: _Frame, depth: int) -> _Value:
        owner, method = frame.owner, frame.method
        name = _text(node.child_by_field_name("name"), owner.source)
        receiver = node.child_by_field_name("object")
        implicit_this = receiver is None or receiver.type == "this"
        arguments = invocation_arguments(node)
        if (owner.language == "kotlin" and name == "mark" and receiver is not None
                and _text(receiver, owner.source) == "KotlinUntranslated"):
            # kotlin_bridge left a Kotlin statement here it did not translate: what it does is not known
            reason = _literal_strings(_text(arguments[0], owner.source)) if arguments else []
            self.unresolved.add(reason[0] if reason else "kotlin_statement_untranslated")
            self.invalidate_objects(frame)
            return ()
        if self.bag(receiver, frame) and name in _BAG_SAFE:
            return ()                                   # request.getRequestURI(): the path, not a request value
        if self.bag(receiver, frame) and name in _BODY_READS and not arguments:
            return (_Trace(_BODY, frozenset({_BODY}), owner.file, node.start_point.row + 1),)
        if implicit_this and name in _FORM_LOGIN and len(arguments) == 1 and self.bag(arguments[0], frame):
            field_name = _FORM_LOGIN[name]               # UsernamePasswordAuthenticationFilter.obtainPassword(request)
            found = self.types(field_name)
            return (_Trace(field_name, found, owner.file, node.start_point.row + 1),) if found else ()
        if (receiver is not None and name in {"doFilter", "filter"}
                and _simple(self.type_of(receiver, frame) or "") in _FILTER_CHAINS):
            for item in arguments:
                if not self.bag(item, frame):
                    self.expression(item, frame, depth)
            return ()                                   # chain.doFilter(request, response): on to the handler
        if name in _BAG_SAFE_CONSUMERS and any(self.bag(item, frame) for item in arguments):
            return ()
        constant = _text(arguments[0], owner.source).rsplit(".", 1)[-1] if arguments and arguments[0].type in {
            "identifier", "field_access"} else ""
        if (self.bag(receiver, frame) and name in _BAG_READS and arguments
                and (arguments[0].type == "string_literal" or re.fullmatch(r"[A-Z][A-Z0-9_]*", constant))):
            # request.getHeader("X-Email"), getHeader(HttpHeaders.AUTHORIZATION): a header constant is named for it
            key = (_literal_strings(_text(arguments[0], owner.source)) or [""])[0] \
                if arguments[0].type == "string_literal" else constant
            found = self.types(key)
            return (_Trace(key, found, owner.file, node.start_point.row + 1),) if found else ()
        if (self.bag(receiver, frame)
                and name in {"bodyToMono", "bodyToFlux"} and len(arguments) == 1 and arguments[0].type == "class_literal"):
            # WebFlux request.bodyToMono(Dto.class): the request body, read like @RequestBody Dto
            dto = self.resolve(owner, _text(arguments[0], owner.source).removesuffix(".class").strip())
            if dto is None:
                self.unresolved.add("request_type_unresolved")
                return ()
            return tuple(self.dto_traces(dto, "RequestBody", owner.file, node.start_point.row + 1, (),
                                         frozenset({dto.name})))
        if (receiver is not None and receiver.type == "identifier" and _text(receiver, owner.source) in frame.callables
                and name not in _FUNCTION_DEFAULTS):
            # each function a path may have left in the local runs here; another value it may hold (null, a
            # parameter) is called as any other local is
            local = _text(receiver, owner.source)
            held = frame.callables[local]
            values = [self.expression(item, frame, depth) for item in arguments]
            result = self.merge(*(self.call_function(item, values, frame, receiver, depth)
                                  for item in held if item.function is not None))
            if all(item.function is not None for item in held):
                return result
            del frame.callables[local]
            try:
                return self.merge(result, self.call(node, frame, depth))
            finally:
                frame.callables[local] = held
        # the request handed whole to a method of the scan: that method reads it by key in turn
        handed = {index for index, item in enumerate(arguments)
                  if self.bag(item, frame)}
        received = frame.receiver if implicit_this else self.expression(receiver, frame, depth)
        bindings = self.flows.bindings.get((owner.file, node.start_byte))
        elements: dict[int, list[_Value]] = {}       # update(sql, new Object[]{a, b}): each element's value
        values = []
        for index, arg in enumerate(arguments):
            initializer = arg.child_by_field_name("value") if arg.type == "array_creation_expression" else None
            if index in handed:
                values.append(())
            elif bindings and initializer is not None and any(
                    item[0] == index and item[1] is not None for item in bindings):
                elements[index] = [self.expression(item, frame, depth)
                                   for item in initializer.named_children if not item.is_extra]
                values.append(self.merge(*elements[index]))     # what the array's own value is (its elements)
            else:
                values.append(self.expression(arg, frame, depth))
        if handed:
            targets = self.flows.resolve(owner, method, node, self.module)
            if not targets:
                self.unresolved.add("request_map_unresolved")
            elif not self.flows.sinks.get((owner.file, node.start_byte)):
                return self.merge(*(self.walk_callee(target, callee, received, values, arguments, frame, node, depth,
                                                     bags=handed) for target, callee in targets))
        self.track_container_call(frame, receiver, name, arguments)
        if not received and not any(values):
            # A clean list stored now can receive a traced value later.
            if not (name.startswith("set") and len(arguments) == 1 and
                    self.reference_sites(frame, receiver) and self.reference_sites(frame, arguments[0])):
                return ()
        flowing = self.merge(*values)
        sink = self.flows.sinks.get((owner.file, node.start_byte))   # this call node, not any call on its line
        if sink:                                  # a call the analyzer linked to a database or an outbound HTTP target
            for trace in flowing:
                columns = _columns(trace, bindings, values, elements) if sink["kind"] == "database" else None
                for column in columns or (None,):       # jdbc.update("INSERT INTO t(email) VALUES (?)", email)
                    self.record(trace, {**sink, **({"column": column} if column else {}), "call": name}, frame, node)
            return _stored(name, sink, values)
        if self.logger(owner, method, receiver) and (name in _LOG_METHODS or name.startswith("print")):
            for trace in self.rendered(flowing, "log_object_rendering_unresolved"):
                self.record(trace, {"kind": "log", "call": name}, frame, node)
            return ()
        receiver_name = _text(receiver, owner.source)
        if (receiver is not None and receiver_name not in frame.variables
                and _type_name(owner, receiver_name) in _RESPONSE_TYPES and name == "ok" and len(values) == 1):
            return values[0]
        if receiver_name == "String" and name in {"format", "valueOf", "join"} and "String" not in frame.variables:
            return self.rendered(flowing, "object_rendering_unresolved")
        if name == "publishEvent" and len(arguments) == 1 and receiver is not None and _type_name(
                owner, self.type_of(receiver, frame) or "") in _EVENT_PUBLISHERS:
            return self.publish(arguments[0], values[0], frame, node, depth)
        targets = self.flows.resolve(owner, method, node, self.module)
        # A definitely allocated receiver can disambiguate virtual dispatch.
        # Never pick the first same-arity overload, or infer the class of an
        # anonymous instance from the interface after "new".
        concrete = frame.heap.types.get(frame.heap.sites.get(receiver_name))
        exact = self.resolve(owner, concrete) if concrete else None
        if exact is not None:
            candidates = [(cls, method) for cls in self.expression_types.chain(exact, interfaces=True)
                          for method in cls.methods.get(name, ()) if len(method.params) == len(values)]
            signatures = {tuple(p[1] for p in method.params) for _, method in candidates}
            if candidates and len(signatures) == 1 and candidates[0][0] is exact:
                targets = [candidates[0]]
        if not targets:
            modelled = self.library_call(node, name, receiver, received, values, arguments, frame, depth)
            if modelled is None and receiver is None:
                modelled = self.static_imported(owner, name, flowing, arguments, values, frame)
            if modelled is not None:
                return modelled
            built = self.lombok_builder(node, received, values, frame)
            if built is not None:
                return built
            if received and all(_marker(trace) for trace in self.merge(received, *values)):
                return self.exception_call(name, received, values, arguments, frame, depth)
        if not targets and name == "getBytes" and received and not any(trace.path for trace in received):
            if self.type_of(receiver, frame) not in {"String", "java.lang.String"}:
                self.unresolved.add("call_target_unresolved")   # not shown to be String.getBytes: kept, not judged
            return tuple(trace.step(owner, method, node) for trace in received)   # String.getBytes: the same characters
        if not targets and self.one_way(owner, method, receiver, name):
            return ()
        if (receiver is not None and receiver.type == "identifier" and len(values) == 1
                and re.fullmatch(r"set[A-Z]\w*", name) and receiver_name in frame.variables
                and all(_plain_setter(target, callee) for target, callee in targets)):
            # user.setEmail(dto.getEmail()): a plain or Lombok setter stores the value in that member
            member = _Member(name[3].lower() + name[4:])
            if receiver_name in frame.heap.sites:
                frame.heap.link(frame.heap.sites[receiver_name], "field", member.name,
                                self.reference_sites(frame, arguments[0]))
                self.write_field(frame, receiver_name, member, values[0], node)
                return ()
            kept = frame.variables[receiver_name] if values[0] else tuple(      # setPassword(hash): replaced
                trace for trace in frame.variables[receiver_name] if not trace.path or trace.path[0].name != member.name)
            frame.variables[receiver_name] = self.merge(kept, tuple(
                replace(trace, path=(member, *trace.path)).step(owner, method, node) for trace in values[0]))
            return ()
        if not targets and not values and received:
            # a getter or record accessor not written in source (Lombok @Getter / @Data, records): the field itself
            field = re.sub(r"^(?:get|is)(?=[A-Z])", "", name)
            field = field[:1].lower() + field[1:] if field != name else name
            if (member := _member(received, field)) or field != name or self.accessor(owner, method, receiver, name, frame):
                return member          # dto.getCity() / record.city() on a traced object: nothing personal, nothing changed
        if not targets and name.lower() in _DB_METHODS and _DB_RECEIVER.search(receiver_name.rsplit(".", 1)[-1]):
            for trace in flowing:
                self.record(trace, {"kind": "database", "call": name, "guessed": True}, frame, node)
            return _stored(name, {"kind": "database"}, values)
        if values and (all(_mapstruct(*target) for target in targets) if targets
                       else self.mapstruct_receiver(owner, method, receiver, name)):
            # MapStruct writes the implementation at build time and copies same-named members by default; with
            # several sources (or a @MappingTarget) the result holds what any of them holds
            return tuple(trace.step(owner, method, node) for trace in flowing)
        if len(targets) > 1 and name.lower() in _DB_METHODS and _DB_RECEIVER.search(receiver_name.rsplit(".", 1)[-1]):
            # a repository interface with several implementations (JDBC, JPA, Spring Data): each one stores the value
            for trace in flowing:
                self.record(trace, {"kind": "database", "call": name, "guessed": True}, frame, node)
            return _stored(name, {"kind": "database"}, values)
        root = receiver
        while root is not None and root.type == "method_invocation":
            root = root.child_by_field_name("object")
        factory = root is not None and root.type in {"identifier", "field_access", "scoped_identifier"} and \
            _text(root, owner.source)[:1].isupper() and _text(root, owner.source) not in frame.variables
        if not targets and factory and all(_marker(trace) for trace in self.merge(received, *values)):
            # ProblemDetail.forStatusAndDetail(status, ex.getMessage()), ResponseEntity.status(..).body(..): a value
            # built from the message still shows it; an instance of unread code given the exception is not known
            return self.merge(received, *values)
        # An escaped argument may be reordered through another reference.
        # The callee sees the original order on entry, the caller cannot assume it on return.
        for arg, value in zip(arguments, values):
            self.escape_positions(frame, arg, value)
        self.escape_positions(frame, receiver, received)
        if not targets:
            self.unresolved.add("call_target_unresolved")
            if any(trace.path for trace in self.merge(received, *values)):
                self.invalidate_objects(frame)
            return ()
        # several implementations / overloads the call may mean: each is walked and what any of them does counts
        results = [self.walk_callee(target, callee, received, values, arguments, frame, node, depth,
                                    exact_receiver=target is exact) for target, callee in targets]
        return self.merge(*results)

    @staticmethod
    def bag(node: Node | None, frame: _Frame) -> bool:
        """A request read by key: a parameter that holds one, or a view of it (request.exchange(), .headers(),
        exchange.getRequest().getQueryParams() ...)."""
        while node is not None and (node.type in {"cast_expression", "parenthesized_expression"} or (
                node.type == "method_invocation" and not invocation_arguments(node) and _text(
                    node.child_by_field_name("name"), frame.owner.source) in _BAG_VIEWS)):
            node = node.child_by_field_name("value") if node.type == "cast_expression" else \
                _first_expression(node) if node.type == "parenthesized_expression" else node.child_by_field_name("object")
        if node is not None and node.type == "object_creation_expression" and re.search(
                r"RequestWrapper$|RequestDecorator$", _simple(_text(node.child_by_field_name("type"), frame.owner.source))):
            arguments = invocation_arguments(node)        # new ContentCachingRequestWrapper(request)
            return bool(arguments) and _Review.bag(arguments[0], frame)
        return node is not None and node.type == "identifier" and _text(node, frame.owner.source) in frame.bags

    def keyed(self, node: Node | None, frame: _Frame) -> bool:
        """A request value read under a literal key (body.get("user")), casts unwrapped."""
        while node is not None and node.type in {"cast_expression", "parenthesized_expression"}:
            node = node.child_by_field_name("value") if node.type == "cast_expression" else _first_expression(node)
        if node is None or node.type != "method_invocation":
            return False
        arguments = invocation_arguments(node)
        return (_text(node.child_by_field_name("name"), frame.owner.source) in _BAG_READS and bool(arguments)
                and arguments[0].type == "string_literal" and self.bag(node.child_by_field_name("object"), frame))

    def publish(self, argument: Node, value: _Value, frame: _Frame, node: Node, depth: int) -> _Value:
        """publisher.publishEvent(event): Spring calls each @EventListener / @TransactionalEventListener method (and
        ApplicationListener.onApplicationEvent) of the scan whose parameter takes the event's type, now or later
        (@Async): each one is followed with the event. An event whose type is not known reaches any of them."""
        written = self.type_of(argument, frame)
        event = self.resolve(frame.owner, written) if written and not written.startswith("static:") else None
        names = _supertypes(event, self.flows.classes) if event is not None else None
        for target, listener in self.flows.listeners(self.module):
            parameter = _simple(listener.params[0][1]) if listener.params else None
            if names is None:
                if value:
                    self.unresolved.add("call_target_unresolved")     # an event of unknown type: listeners not chosen
                    return ()
                continue
            if parameter in names or parameter in {"Object", "ApplicationEvent"} and event is not None:
                self.walk_callee(target, listener, (), [value], [argument], frame, node, depth)
        return ()

    def walk_callee(self, target: JavaClass, callee: JavaMethod, received: _Value, values: list[_Value],
                    arguments: list[Node], frame: _Frame, node: Node, depth: int, bags: Collection[int] = (),
                    *, exact_receiver: bool = False) -> _Value:
        owner, method = frame.owner, frame.method
        identity = (target.file, callee.node.start_byte)
        if identity in self.stack or depth >= _MAX_CHAIN or (
                not exact_receiver and self.flows.may_override(target, callee, self.module)):
            self.unresolved.add("call_target_unresolved")
            if any(trace.path for trace in self.merge(received, *values)):
                self.invalidate_objects(frame)
            return ()
        if not received and not bags and target.language == "java" and len(target.methods.get(callee.name, [])) == 1:
            selected = return_indices(callee.node, [p[0] for p in callee.params],
                                      [_text(a, owner.source) for a in arguments],
                                      lambda part: _text(part, target.source))
            if selected is not None and len(values) == len(arguments):
                return tuple(t.step(owner, method, node) for t in self.merge(*(values[i] for i in selected)))
        if target.language == "kotlin":
            from sade_code_worker.scan.spring_boot.kotlin_privacy import KotlinPrivacy
            parameters = {param[0]: tuple(trace.step(owner, method, node) for trace in value)
                          for param, value in zip(callee.params, values)}
            native = KotlinPrivacy(self.flows, self.module)
            native.review, native.active = self, self.stack
            try:
                return native.method(_Frame(target, callee, parameters, received), depth + 1)
            except Exception:                # a Kotlin callee the review fails on: this API is partial, not the scan
                self.unresolved.add("kotlin_analysis_error")
                return ()
        body = callee.node.child_by_field_name("body")
        if body is None or body.has_error:
            self.unresolved.add("callee_parse_error")
            self.invalidate_objects(frame)
            return ()
        parameters = {param[0]: tuple(trace.step(owner, method, node) for trace in value)
                      for param, value in zip(callee.params, values)}
        callee_frame = _Frame(target, callee, parameters, tuple(trace.step(owner, method, node) for trace in received),
                              frozenset(callee.params[index][0] for index in bags if index < len(callee.params)),
                              nulls=frozenset(param[0] for param, argument in zip(callee.params, arguments)
                                              if argument.type == "null_literal" or argument.type == "identifier"
                                              and _text(argument, owner.source) in frame.nulls))
        self.stack.add(identity)
        try:
            result, _ = self.statements(body, callee_frame, depth + 1)
        finally:
            self.stack.remove(identity)
        if callee_frame.objects_invalidated and any(trace.path for trace in self.merge(received, *values)):
            self.invalidate_objects(frame)
        if callee_frame.cleared and node.child_by_field_name("object") is not None:
            # user.encryptPassword(..) set this.password to a hash: the caller's object no longer holds the raw value
            holder = node.child_by_field_name("object")
            variable = _text(holder, owner.source) if holder.type == "identifier" else None
            if variable in frame.variables:
                for alias in frame.heap.aliases(variable):
                    frame.variables[alias] = tuple(trace for trace in frame.variables[alias]
                                                   if not trace.path or trace.path[0].name not in callee_frame.cleared)
        if not callee_frame.objects_invalidated:
            # mapper.map(owner, request) fills the owner it was given: the caller's object holds those values too
            for (param, _, _), argument in zip(callee.params, arguments):
                variable = _text(argument, owner.source) if argument.type == "identifier" else None
                filled = tuple(trace for trace in callee_frame.variables.get(param, ()) if trace.path)
                if variable in frame.variables and filled:
                    for alias in frame.heap.aliases(variable):
                        frame.variables[alias] = self.merge(frame.variables[alias], filled)
        return result

    def put_element(self, frame, name, key, value):
        for alias in frame.heap.aliases(name):
            kept = tuple(t for t in frame.variables[alias] if key is None or t.indices[:1] != (key,))
            frame.variables[alias] = self.merge(kept, _indexed(value, key))

    def write_field(self, frame, name, member, value, node):
        field_value = tuple(trace.step(frame.owner, frame.method, node) for trace in value)
        frame.heap.write(name, member.name, field_value)
        placed = tuple(replace(t, path=(member, *t.path)) for t in field_value)
        for alias in frame.heap.aliases(name):
            current = frame.variables[alias]
            kept = tuple(t for t in current if not t.path or t.path[0].name != member.name)
            frame.variables[alias] = self.merge(kept, placed)

    def expression(self, node: Node | None, frame: _Frame, depth: int) -> _Value:
        if node is None:
            return ()
        self.steps += 1
        if self.steps > _MAX_STEPS:
            self.unresolved.add("analysis_limit")
            return ()
        kind, source = node.type, frame.owner.source
        if kind == "identifier":
            name = _text(node, source)
            if name in frame.bags:
                self.unresolved.add("request_map_unresolved")   # the whole request map handed on: its keys are not read
            if name in frame.callables:
                return self.run_held(name, frame, depth)
            value = frame.variables.get(name)
            return value if value is not None else _member(frame.receiver, name)
        if kind in {"field_access", "method_invocation"} and frame.heap.links:
            # A read through a proven reference sees subsequent writes, not the stored snapshot.
            sites = self.reference_sites(frame, node)
            if len(sites) == 1 and None not in sites:
                for alias, site in frame.heap.sites.items():
                    if site in sites and alias in frame.variables:
                        return frame.variables[alias]
        if kind == "field_access":
            return _member(self.expression(node.child_by_field_name("object"), frame, depth),
                           _text(node.child_by_field_name("field"), source))
        if kind == "method_invocation":
            return self.call(node, frame, depth)
        if kind == "object_creation_expression":
            return self.constructor(node, frame, depth)
        if kind == "parenthesized_expression":
            return self.expression(_first_expression(node), frame, depth)
        if kind == "cast_expression":
            return self.expression(node.child_by_field_name("value"), frame, depth)
        if kind == "ternary_expression":
            self.expression(node.child_by_field_name("condition"), frame, depth)
            return self.merge(self.expression(node.child_by_field_name("consequence"), frame, depth),
                              self.expression(node.child_by_field_name("alternative"), frame, depth))
        if kind in {"unary_expression", "update_expression"}:
            # Unary operators and i++ / --i may read a value, but yield no raw personal value.
            operand = node.child_by_field_name("operand") if kind == "unary_expression" else _first_expression(node)
            self.expression(operand, frame, depth)
            return ()
        if kind == "assignment_expression":
            right = node.child_by_field_name("right")
            left = node.child_by_field_name("left")
            name = _text(left, source)
            operator = _text(node.child_by_field_name("operator"), source)
            # a lambda given to a local runs where the local is called or handed on; given anywhere else (a field, an
            # array element) it may run from there, so it runs here
            local = left is not None and left.type == "identifier" and name in frame.variables and operator == "="
            if local and _held(frame, right):
                value = frame.variables.get(_text(right, source), ()) if right.type == "identifier" else ()
            else:
                value = self.expression(right, frame, depth)
            if left is not None and not local and operator == "=" and right is not None:
                # Storing a reference exposes a local to writes through another path.
                # A freshly allocated row has no previous owner and keeps its inner indices.
                base = left.child_by_field_name("object") if left.type == "field_access" else None
                holder = frame.heap.sites.get(_text(base, source)) if base and base.type == "identifier" else None
                refs = self.reference_sites(frame, right)
                if holder is not None:
                    frame.heap.link(holder, "field", _text(left.child_by_field_name("field"), source), refs)
                    if not refs:
                        value = self.escape_positions(frame, right, value)
                elif left.type != "array_access" or right.type != "array_creation_expression":
                    value = self.escape_positions(frame, right, value)
            if left is not None and left.type == "identifier":
                frame.nulls = frame.nulls - {name}            # reassigned: no longer the null it was given
            if left is not None and left.type == "array_access":
                # Only replace a known index of a local allocation.
                self.expression(left.child_by_field_name("index"), frame, depth)
                local_array = _text(left.child_by_field_name("array"), source)
                if local_array in frame.heap.sites and operator == "=":
                    self.put_element(frame, local_array, _index(_text(left.child_by_field_name("index"), source)), value)
                    return value
                self.add_to(left.child_by_field_name("array"), self.merge(
                    value, self.expression(left, frame, depth) if operator != "=" else ()), frame)
                return value
            if left and left.type == "identifier" and name in frame.variables and operator == "=":
                self.bind_reference(frame, name, right)
                frame.variables[name] = tuple(trace.step(frame.owner, frame.method, node) for trace in value)
                return frame.variables[name]
            if left is not None and left.type == "field_access" and operator == "=":
                base = left.child_by_field_name("object")
                local_name = _text(base, source)
                if base.type == "identifier" and local_name in frame.heap.sites:
                    key = _text(left.child_by_field_name("field"), source)
                    self.write_field(frame, local_name, _Member(key), value, node)
                    return value
            own = operator == "=" and left is not None and (
                    left.type == "field_access" and _text(left.child_by_field_name("object"), source) == "this"
                    or left.type == "identifier" and name not in frame.variables)
            if own and (frame.constructing or not value):
                # this.email = email in a constructor builds the new object; this.password = encoder.encode(raw) stores
                # nothing personal: the member no longer holds what it held
                member = _text(left.child_by_field_name("field"), source) if left.type == "field_access" else name
                frame.receiver = tuple(trace for trace in frame.receiver if not trace.path or trace.path[0].name != member)
                if frame.constructing:
                    frame.receiver = self.merge(frame.receiver, tuple(
                        replace(trace, path=(self.write_only_member(frame.owner, member), *trace.path)) for trace in value))
                else:
                    frame.cleared.add(member)
                return value
            self.unresolved.add("object_mutation_unresolved")
            self.invalidate_objects(frame)
            if name in frame.variables:
                frame.variables[name] = ()
            return ()
        if kind == "binary_expression":
            operator = _text(node.child_by_field_name("operator"), source)
            lhs, rhs = node.child_by_field_name("left"), node.child_by_field_name("right")
            if operator in {"==", "!="} and (self.bag(lhs, frame) or self.bag(rhs, frame)):
                return ()                                  # request != null: a check, nothing read
            left = self.expression(lhs, frame, depth)
            if operator in {"&&", "||"}:
                condition = _constant_boolean(lhs, source)
                if condition is not None:
                    if condition is (operator == "&&"):
                        self.expression(rhs, frame, depth)
                    return ()
                fork = frame.branch()
                self.expression(rhs, fork, depth)
                frame.variables = {name: self.merge(value, fork.variables[name]) for name, value in frame.variables.items()}
                frame.receiver = self.merge(frame.receiver, fork.receiver)
                frame.callables = self.join_callables(frame.variables, [frame.callables, fork.callables])
                frame.objects_invalidated |= fork.objects_invalidated
                return ()
            right = self.expression(rhs, frame, depth)
            return self.rendered(self.merge(left, right), "object_rendering_unresolved") if operator == "+" else ()
        if kind == "switch_expression":
            self.switch(node, frame, depth, None)
            arms = []
            for arm in self.switch_arms(node):
                body = arm.named_children[-1] if arm.type == "switch_rule" else arm
                values = [_first_expression(body)] if body.type == "expression_statement" else [
                    _first_expression(item) for item in _walk(body) if item.type == "yield_statement"]
                arms.extend(self.expression(value, frame.branch(), depth) for value in values)
            return self.merge(*arms)
        if kind == "array_creation_expression":
            values = node.child_by_field_name("value")
            return self.expression(values, frame, depth)
        if kind == "lambda_expression":
            # handed to code the model does not read: the body may run later, any number of times, or not at all;
            # what it assigns outside is joined into the frame, what it returns is the lambda's value
            return self.run_function(node, None, frame, depth, again=True)
        if kind == "array_access":
            self.expression(node.child_by_field_name("index"), frame, depth)
            array = self.expression(node.child_by_field_name("array"), frame, depth)
            return _element(array, _index(_text(node.child_by_field_name("index"), source)))
        if kind == "array_initializer":
            elements = (child for child in node.named_children if not child.is_extra)
            return self.merge(*(_indexed(self.expression(child, frame, depth), str(i))
                                for i, child in enumerate(elements)))
        if kind.endswith("_literal") or kind in {"true", "false", "null_literal"} or kind in _QUIET:
            return ()
        self.unresolved.add("expression_unresolved")
        self.invalidate_objects(frame)
        frame.variables = dict.fromkeys(frame.variables, ())
        return ()

    # ----- statements -----
    def branches(self, frame: _Frame, depth: int, children: list[Node | None], response, *, may_skip: bool
                 ) -> tuple[_Value, bool]:
        """Run each child on its own copy of the frame and join the ones that continue (and the frame itself when the
        children may be skipped, as a loop body or a catch block)."""
        returned: _Value = ()
        outcomes = [frame.branch()] if may_skip else []
        for child in children:
            fork = frame.branch()
            result, continues = self.statements(child, fork, depth, response=response) if child else ((), True)
            returned = self.merge(returned, result)
            frame.objects_invalidated |= fork.objects_invalidated
            if continues:
                outcomes.append(fork)
        if not outcomes:
            return returned, False
        frame.heap = LocalHeap.join([fork.heap for fork in outcomes], self.merge)
        frame.created.intersection_update(*(fork.created for fork in outcomes))
        frame.variables = {name: self.merge(*(fork.variables.get(name, ()) for fork in outcomes)) for name in frame.variables}
        frame.receiver = self.merge(*(fork.receiver for fork in outcomes))
        frame.callables = self.join_callables(frame.variables, [fork.callables for fork in outcomes])
        return returned, True

    @staticmethod
    def settled(frame: _Frame) -> tuple:
        """What a frame holds, the path each value took left out: a body run again that adds nothing new to it has
        settled."""
        def shape(value: _Value) -> frozenset:
            return frozenset(replace(trace, via=()) for trace in value)
        functions = {name: frozenset((held.function, frozenset((item, shape(value)) for item, value in held.captured))
                                     for held in helds) for name, helds in frame.callables.items()}
        return ({name: shape(value) for name, value in frame.variables.items()}, shape(frame.receiver),
                functions, frame.heap.links.copy())

    def join(self, frame: _Frame, forks: list[_Frame]) -> None:
        """What forks that may each have run assigned, added to the frame (which also stands for none of them)."""
        for name in frame.variables:
            frame.variables[name] = self.merge(frame.variables[name], *(fork.variables.get(name, ()) for fork in forks))
        frame.heap = LocalHeap.join([frame.heap, *(fork.heap for fork in forks)], self.merge)
        frame.created.intersection_update(*(fork.created for fork in forks))
        frame.receiver = self.merge(frame.receiver, *(fork.receiver for fork in forks))
        frame.callables = self.join_callables(frame.variables, [frame.callables, *(fork.callables for fork in forks)])
        for fork in forks:
            frame.objects_invalidated |= fork.objects_invalidated

    def repeat(self, frame: _Frame, run: Callable[[_Frame], tuple[_Value, bool]]) -> _Value:
        """A body that may run any number of times (a loop body, a lambda handed to code that may call it again): run
        on a copy of the frame and joined into it until what it assigns no longer grows, `_LOOP_PASSES` times at
        most; a body still growing then is partial (analysis_limit). Its results, merged."""
        returned: _Value = ()
        for _ in range(_LOOP_PASSES):
            before = self.settled(frame)
            fork = frame.branch()
            result, continues = run(fork)
            returned = self.merge(returned, result)
            frame.objects_invalidated |= fork.objects_invalidated
            if continues:
                self.join(frame, [fork])
            if self.settled(frame) == before:
                return returned
        self.unresolved.add("analysis_limit")
        return returned

    def loop_statement(self, statement: Node, frame: _Frame, depth: int, response) -> _Value:
        """for / for-each / while / do: the body (then the update and the condition) any number of times."""
        kind, source = statement.type, frame.owner.source
        if kind == "enhanced_for_statement":
            items = self.expression(statement.child_by_field_name("value"), frame, depth)
            if (name := statement.child_by_field_name("name")) is not None:
                frame.variables[_text(name, source)] = tuple(
                    trace.step(frame.owner, frame.method, statement) for trace in items)
        for item in statement.children_by_field_name("init") if kind == "for_statement" else ():
            if item.type == "local_variable_declaration":
                self.statements(item, frame, depth)
            else:
                self.expression(item, frame, depth)
        condition = statement.child_by_field_name("condition")
        if kind != "do_statement":
            self.expression(condition, frame, depth)
        updates = statement.children_by_field_name("update") if kind == "for_statement" else []

        def run(fork: _Frame) -> tuple[_Value, bool]:
            body = statement.child_by_field_name("body")
            result, continues = self.statements(body, fork, depth, response=response) if body else ((), True)
            if continues:
                for item in (*updates, condition):
                    self.expression(item, fork, depth)
            return result, continues
        first = loop_entry(statement, lambda item: _text(item, source), "init")
        if first is False:
            return ()
        if first:
            initial, continues = run(frame)
            return self.merge(initial, self.repeat(frame, run)) if continues else initial
        return self.repeat(frame, run)

    def joined(self, frame: _Frame, states: list[tuple[dict[str, _Value], _Value, dict]]) -> _Frame:
        """A copy of the frame holding what any of these states (locals, receiver, functions held) held (only the
        frame's own locals)."""
        out = frame.branch()
        out.variables = {name: self.merge(*(variables.get(name, ()) for variables, _, _ in states))
                         for name in frame.variables}
        out.receiver = self.merge(*(receiver for _, receiver, _ in states))
        out.callables = self.join_callables(frame.variables, [functions for _, _, functions in states])
        return out

    def try_statement(self, statement: Node, frame: _Frame, depth: int, response) -> tuple[_Value, bool]:
        """try / catch / finally. A catch block starts from what the frame held before the try or before any statement
        of its body (the one that threw); finally runs once on what the blocks that complete leave (what follows
        the try goes on from there) and once more on any state an exception or a return leaves it with (its sinks
        count, its state does not go on)."""
        source = frame.owner.source
        state = (dict(frame.variables), frame.receiver, dict(frame.callables))
        thrown: list = [state]
        body = frame.branch()
        body.watch = (*frame.watch, thrown)
        resources = statement.child_by_field_name("resources")
        for resource in (resources.named_children if resources is not None else ()):
            name, value = resource.child_by_field_name("name"), resource.child_by_field_name("value")
            if name is not None and value is not None:      # try (var in = open(..)): a local of the body
                body.variables[_text(name, source)] = tuple(
                    trace.step(frame.owner, frame.method, resource) for trace in self.expression(value, body, depth))
            else:                                            # try (in): a resource declared before
                self.expression(_first_expression(resource) if resource.type == "resource" else resource, body, depth)
        returned, continues = self.statements(statement.child_by_field_name("body"), body, depth, response=response)
        body.watch = frame.watch
        outcomes, forks = [body] if continues else [], [body]
        left = [*thrown, *((fork.variables, fork.receiver, fork.callables) for fork in outcomes)]
        catches = [child.child_by_field_name("body") for child in statement.named_children if child.type == "catch_clause"]
        entry = self.joined(frame, thrown)
        for catch in catches:
            fork = entry.branch()
            fork.watch = (*frame.watch, left)
            result, completes = self.statements(catch, fork, depth, response=response)
            fork.watch = frame.watch
            forks.append(fork)
            returned = self.merge(returned, result)
            if completes:
                outcomes.append(fork)
                left.append((fork.variables, fork.receiver, fork.callables))
        final = next((child for child in statement.named_children if child.type == "finally_clause"), None)
        block = next((child for child in final.named_children if child.type == "block"), None) if final else None
        normal = None
        if outcomes:
            after = self.joined(frame, [(fork.variables, fork.receiver, fork.callables) for fork in outcomes])
            normal = self.settled(after)
            if block is not None:
                result, completes = self.statements(block, after, depth, response=response)
                returned = self.merge(returned, result)
                outcomes = outcomes if completes else []
                forks.append(after)
            frame.variables, frame.receiver, frame.callables = after.variables, after.receiver, after.callables
        abrupt = self.joined(frame, left) if block is not None else None
        if abrupt is not None and self.settled(abrupt) != normal:
            result, _ = self.statements(block, abrupt, depth, response=response)
            returned = self.merge(returned, result)
            forks.append(abrupt)
        for fork in forks:
            frame.objects_invalidated |= fork.objects_invalidated
        return returned, bool(outcomes)

    @staticmethod
    def switch_arms(node: Node) -> list[Node]:
        body = node.child_by_field_name("body")
        return [arm for arm in (body.named_children if body else ()) if arm.type in {"switch_block_statement_group", "switch_rule"}]

    def switch(self, node: Node, frame: _Frame, depth: int, response) -> tuple[_Value, bool]:
        """Each case on its own copy of the frame, like if/else; without a default no case may run."""
        self.expression(node.child_by_field_name("condition"), frame, depth)
        arms = self.switch_arms(node)
        has_default = any(_text(label, frame.owner.source).strip().startswith("default")
                          for arm in arms for label in arm.named_children if label.type == "switch_label")
        return self.branches(frame, depth, arms, response, may_skip=not has_default)

    @staticmethod
    def opposite_guards(left, right, frame):
        # Two adjacent ifs on the same boolean local form one exhaustive choice
        # only if the first arm cannot change that local.
        if right.type != "if_statement" or any(s.child_by_field_name("alternative") for s in (left, right)):
            return False
        source = frame.owner.source
        a, b = (re.fullmatch(r"\(\s*(!?)\s*(\w+)\s*\)", _text(s.child_by_field_name("condition"), source))
                for s in (left, right))
        if not a or not b or a[1] == b[1] or a[2] != b[2] or a[2] not in frame.variables:
            return False
        return not re.search(rf"\b{re.escape(a[2])}\b", _text(left.child_by_field_name("consequence"), source))

    def statements(self, block: Node, frame: _Frame, depth: int,
                   *, response: Literal["json", "other"] | None = None) -> tuple[_Value, bool]:
        returned: _Value = ()
        source = frame.owner.source
        if block.type in {"switch_block_statement_group", "switch_rule"}:
            children = [child for child in block.named_children if child.type != "switch_label"]
        else:
            children = block.named_children if block.type in {"block", "constructor_body"} else (block,)
        skip_next = False
        for index, statement in enumerate(children):
            if skip_next:
                skip_next = False
                continue
            self.steps += 1
            if self.steps > _MAX_STEPS:
                self.unresolved.add("analysis_limit")
                break
            kind = statement.type
            if frame.watch and kind not in {"line_comment", "block_comment", "empty_statement"}:
                state = (dict(frame.variables), frame.receiver, dict(frame.callables))
                for states in frame.watch:
                    states.append(state)              # this statement may throw before it changes anything
            if kind == "local_variable_declaration":
                for child in statement.named_children:
                    if child.type == "variable_declarator":
                        if self.bag(child.child_by_field_name("value"), frame):
                            frame.bags = frame.bags | {_text(child.child_by_field_name("name"), source)}
                            continue                   # var exchange = request.exchange(): read by key in turn
                        if self.keyed(child.child_by_field_name("value"), frame) and _MAP_TYPES.search(
                                _simple(_text(statement.child_by_field_name("type"), source))):
                            # Map<String, String> user = (Map<String, String>) body.get("user"): read by key in turn
                            frame.bags = frame.bags | {_text(child.child_by_field_name("name"), source)}
                        else:
                            frame.bags = frame.bags - {_text(child.child_by_field_name("name"), source)}
                        initial = child.child_by_field_name("value")
                        if _held(frame, initial):
                            value = (frame.variables.get(_text(initial, source), ())
                                     if initial.type == "identifier" else ())
                        else:
                            value = self.expression(initial, frame, depth)
                        self.bind_reference(frame, _text(child.child_by_field_name("name"), source), initial)
                        frame.variables[_text(child.child_by_field_name("name"), source)] = tuple(
                            trace.step(frame.owner, frame.method, child) for trace in value)
            elif kind == "return_statement":
                value = tuple(trace.step(frame.owner, frame.method, statement)
                              for trace in self.expression(_first_expression(statement), frame, depth))
                if response:
                    for trace in value:
                        if response == "json" and any(member.write_only for member in trace.path):
                            continue
                        self.record(trace, {"kind": "response"}, frame, statement)
                return self.merge(returned, value), False
            elif kind == "expression_statement":
                self.expression(_first_expression(statement), frame, depth)
            elif kind == "if_statement":
                condition = statement.child_by_field_name("condition")
                self.expression(condition, frame, depth)
                constant = _constant_boolean(condition, source)
                if constant is None:
                    constant = _null_check(condition, frame.nulls, source)
                names = ("consequence", "alternative") if constant is None else (
                    ("consequence",) if constant else ("alternative",))
                arms = [statement.child_by_field_name(n) for n in names]
                if constant is None and index + 1 < len(children) and self.opposite_guards(
                        statement, children[index + 1], frame):
                    arms[1] = children[index + 1].child_by_field_name("consequence")
                    skip_next = True
                result, continues = self.branches(frame, depth, arms, response, may_skip=False)
                returned = self.merge(returned, result)
                if not continues:
                    return returned, False
            elif kind == "switch_expression":
                result, continues = self.switch(statement, frame, depth, response)
                returned = self.merge(returned, result)
                if not continues:
                    return returned, False
            elif kind in {"break_statement", "continue_statement", "yield_statement"}:
                if kind == "yield_statement":
                    self.expression(_first_expression(statement), frame, depth)
                return returned, True
            elif kind in {"block", "synchronized_statement"}:
                body = statement if kind == "block" else statement.child_by_field_name("body")
                result, continues = self.branches(frame, depth, [body], response, may_skip=False)
                returned = self.merge(returned, result)
                if not continues:
                    return returned, False
            elif kind in {"for_statement", "enhanced_for_statement", "while_statement", "do_statement"}:
                returned = self.merge(returned, self.loop_statement(statement, frame, depth, response))
            elif kind in {"try_statement", "try_with_resources_statement"}:
                result, continues = self.try_statement(statement, frame, depth, response)
                returned = self.merge(returned, result)
                if not continues:
                    return returned, False
            elif kind == "throw_statement":
                self.expression(_first_expression(statement), frame, depth)
                return returned, False
            elif kind == "explicit_constructor_invocation" and frame.constructing:
                self.delegate(statement, frame, depth)
            elif kind not in {"line_comment", "block_comment", "empty_statement", "local_class_declaration"}:
                self.unresolved.add("statement_unresolved")
                self.invalidate_objects(frame)
                frame.variables = dict.fromkeys(frame.variables, ())
        return returned, True


class PrivacyFlows:
    def __init__(self, classes: dict[tuple[str, str], JavaClass],
                 resolve: Callable[[JavaClass, JavaMethod, Node, str], list[tuple[JavaClass, JavaMethod]]],
                 sinks: dict[tuple[str, int], dict], saved_rules: dict | None = None,  # (file, call start byte)
                 reachable: Callable[[str], Collection[str]] | None = None,
                 kotlin_beans: Callable | None = None, bindings: dict[tuple[str, int], tuple] | None = None):
        self.classes, self.resolve, self.sinks = classes, resolve, sinks
        # (file, call start byte) of a database sink -> the column each of its values is bound to
        # (jdbc_access.placeholder_bindings: argument, array element or None, column, stored)
        self.bindings = bindings or {}
        self.reachable = reachable or (lambda module: {module})
        self.kotlin_beans = kotlin_beans
        from sade_common.sensitive import effective
        self.ruleset = effective(saved_rules)
        self.rules = sensitive_rules(saved_rules)
        self.origin = "sade_common.sensitive" + (" + saved rules" if saved_rules else "")
        self.results: dict[tuple, dict] = {}
        self.flows: list[dict] = []
        self.overrides: dict[tuple, bool] = {}
        self.resolver_types: set[bytes] | None = None
        self.path_reasons: dict[str, tuple] = {}                 # module -> (reasons, aspects, exception handlers)
        self.scoped_reasons: dict[tuple, set[str]] = {}          # (module, controller) -> reasons
        self.event_listeners: dict[str, list[tuple[JavaClass, JavaMethod]]] = {}
        self.filter_findings: dict[str, list[tuple]] = {}        # module -> [(path scope or None, findings)]
        self.filter_traces: dict[tuple, tuple[bool, list[dict]]] = {}
        self.handler_traces: dict[tuple, tuple[str, list[dict], set[str]]] = {}
        self.bodies: dict[tuple, list[_Trace]] = {}                  # API -> its request body's personal fields
        self.path_scoped: dict[str, list] = {}                   # module -> [(reason, class, path scope)]

    def resolved_argument(self, owner: JavaClass, declared: str) -> bool:
        """A handler argument Spring fills from the security context or a HandlerMethodArgumentResolver in the scan,
        not from the request: a type such a resolver names (X.class), or a subclass of an authentication type."""
        if self.resolver_types is None:
            self.resolver_types = {name for clazz in self.classes.values()
                                   if any(_simple(item) == "HandlerMethodArgumentResolver" for item in clazz.interfaces)
                                   for name in re.findall(rb"\b([A-Z]\w*)\.class\b", clazz.source)}
        if _simple(declared).encode() in self.resolver_types:
            return True
        current, seen = _resolve_class(self.classes, owner, declared), set()
        while current is not None and current.superclass and current.name not in seen and len(seen) < 5:
            seen.add(current.name)
            if re.search(r"Authentication|Principal", _simple(current.superclass)):
                return True
            current = _resolve_class(self.classes, current, current.superclass)
        return False

    def request_path(self, module: str, controller: JavaClass | None = None) -> set[str]:
        """Reasons code that runs around a handler of the module is not followed: servlet / WebFlux filters, Spring's
        request logging filter, handler interceptors and body advice (every handler), and the AspectJ aspects and
        exception handlers whose scope takes `controller` (all of them when it is not known)."""
        if module not in self.path_reasons:
            reachable, found, aspects, handlers = self.reachable(module), set(), [], []
            by_path = self.path_scoped.setdefault(module, [])
            for clazz in self.classes.values():
                if clazz.module not in reachable:
                    continue
                current, seen, kinds = clazz, set(), set()
                while current is not None and (current.file, current.line) not in seen and len(seen) < 6:
                    seen.add((current.file, current.line))
                    types = {_full_type(current, t) for t in [*current.interfaces, current.superclass] if t}
                    kinds |= {reason for reason, known in _REQUEST_PATH_TYPES.items() if types & known}
                    current = _resolve_class(self.classes, current, current.superclass) if current.superclass else None
                for reason in kinds:
                    # a servlet filter or handler interceptor runs for the request paths it is registered for
                    scope = (_filter_scope(clazz, self.classes) if reason in ("filter_not_traced", "request_logger_not_traced")
                             else _interceptor_scope(clazz, self.classes) if reason == "interceptor_not_traced" else None)
                    if reason in ("filter_not_traced", "interceptor_not_traced") and kinds.isdisjoint(
                            {"request_logger_not_traced", "body_advice_not_traced"}):
                        unread, findings = self.trace_filter(clazz)
                        if not unread:     # its body was read: what it sends anywhere is a finding of the APIs it takes
                            if findings:
                                self.filter_findings.setdefault(module, []).append((scope, findings))
                            continue
                    if scope is None:
                        found.add(reason)
                    else:
                        by_path.append((reason, clazz, scope))
                if any(name == "Aspect" for name, _, _ in clazz.annotations):
                    aspects.append(clazz)
                if any(name == "ExceptionHandler" for methods in clazz.methods.values() for item in methods
                       for name, _, _ in item.annotations):
                    handlers.append(clazz)              # @ExceptionHandler (in @ControllerAdvice or a controller)
                if any(_full_type(clazz, name.decode()) in _LOGGING_FILTERS for name in _LOGGING_FILTER_BEAN.findall(clazz.source)):
                    found.add("request_logger_not_traced")
            self.path_reasons[module] = found, aspects, handlers
        found, aspects, handlers = self.path_reasons[module]
        key = (module, controller.file, controller.line) if controller else (module,)
        if key not in self.scoped_reasons:
            scoped = set(found)
            if any(controller is None or _aspect_scope(aspect, controller, self.classes) is not False for aspect in aspects):
                scoped.add("aspect_not_traced")
            if any(controller is None or _handler_scope(clazz, controller, self.classes) is not False for clazz in handlers):
                scoped.add("exception_handler_not_traced")
            self.scoped_reasons[key] = scoped
        return self.scoped_reasons[key]

    def cross_cutting(self, clazz: JavaClass, method: JavaMethod, seeds: dict[str, _Value],
                      response: Literal["json", "other"] | None) -> "_Review":
        """Walk a filter, interceptor or exception handler method like a handler: its request parameters are read
        by key, `seeds` are its other parameters' values."""
        review = _Review(self, clazz.module)
        bags = frozenset(name for name, declared, _ in method.params if _REQUEST_TYPES.search(_simple(declared)))
        body = method.node.child_by_field_name("body")
        if body is None or body.has_error:
            review.unresolved.add("callee_parse_error")
            return review
        frame = _Frame(clazz, method, {name: seeds.get(name, ()) for name, _, _ in method.params if name not in bags},
                       (), bags)
        review.stack.add((clazz.file, method.node.start_byte))
        try:
            review.statements(body, frame, 0, response=response)
        except RecursionError:
            review.unresolved.add("analysis_limit")
        return review

    def trace_filter(self, clazz: JavaClass) -> tuple[bool, list[dict]]:
        """(not read, findings) for a filter or interceptor of the scan. Its filter methods (and what they call) are
        walked with the request read by key: the path, the method, an Authorization header or chain.doFilter read
        nothing personal; a personal header or parameter is followed to its sinks; the body read whole stands for
        each API's own body. A class with no such method in source extends a Spring / servlet filter that reads no
        personal value (the form-login filter's credentials go to authentication only)."""
        key = (clazz.file, clazz.line)
        if key not in self.filter_traces:
            types = ExpressionTypes(self.classes)
            chain = list(types.chain(clazz))
            methods = [(current, item) for current in chain for name in _FILTER_METHODS
                       for item in current.methods.get(name, ()) if item.node.child_by_field_name("body") is not None]
            outside = [_full_type(current, current.superclass) for current in chain
                       if current.superclass and _resolve_class(self.classes, current, current.superclass) is None]
            library = all(name.startswith(("org.springframework.", "jakarta.servlet.", "javax.servlet."))
                          for name in outside)
            unread, findings = not library, []
            if library:
                for current, item in methods:
                    review = self.cross_cutting(current, item, {}, None)
                    unread |= bool(review.unresolved)
                    findings.extend(review.findings.values())
            self.filter_traces[key] = unread, findings
        return self.filter_traces[key]

    def trace_handler(self, clazz: JavaClass, method: JavaMethod) -> tuple[str, list[dict], set[str]]:
        """("quiet" | "exposes" | "unknown", the sinks the exception's content reaches, the exception types it
        handles) for one @ExceptionHandler method: its exception parameter stands for the exception's message."""
        key = (clazz.file, method.node.start_byte)
        if key not in self.handler_traces:
            raw = next((raw for name, raw, _ in method.annotations if name == "ExceptionHandler"), "")
            handled = {_simple(item) for item in re.findall(r"([\w.$]+)\s*\.\s*class\b", raw)}
            seeds = {}
            for name, declared, _ in method.params:
                simple = _simple(declared)
                if simple in handled or re.search(r"(?:Exception|Error|Throwable)$", simple):
                    handled |= set() if handled else {simple}
                    seeds[name] = (_Trace(_EXCEPTION, frozenset({_EXCEPTION}), clazz.file, method.node.start_point.row + 1),)
            response = None if _simple(method.returns) in _VIEW_TYPES else "json"
            review = self.cross_cutting(clazz, method, seeds, response)
            exposed = [finding for finding in review.findings.values() if finding["source"]["field"] == _EXCEPTION]
            other = len(exposed) != len(review.findings)
            state = "unknown" if review.unresolved or other or not handled else "exposes" if exposed else "quiet"
            self.handler_traces[key] = state, [finding["sink"] for finding in exposed], handled
        return self.handler_traces[key]

    def handlers_for(self, review: "_Review", module: str, controller: JavaClass, method: JavaMethod,
                     seeded: dict[str, _Value]) -> bool:
        """Apply the exception handlers that take `controller` to one traced API: a handler that shows nothing of
        the exception needs nothing; one that logs or returns its message gives a finding for each personal value
        an exception of the path may carry (one built with it, a database call with it, the request body's
        validation). False when one of them is not read."""
        _, _, handlers = self.path_reasons[module]
        raised = list(review.raised)
        validated = []
        for name, _, annotations in method.params:
            if seeded.get(name) and any(item in {"Valid", "Validated"} for item, _, _ in annotations):
                # the binding error shows the rejected value: only a field a non-empty value can fail
                validated.append(tuple(trace for trace in seeded[name] if trace.rejectable))
        if validated:
            raised.append((set(_REQUEST_EXCEPTIONS), tuple(trace for value in validated for trace in value)))
        entries = []
        for clazz in handlers:
            if _handler_scope(clazz, controller, self.classes) is False:
                continue
            for methods in clazz.methods.values():
                for item in methods:
                    if any(name == "ExceptionHandler" for name, _, _ in item.annotations):
                        state, sinks, handled = self.trace_handler(clazz, item)
                        if state == "unknown":
                            return False
                        entries.append((clazz, item, state, sinks, handled))
        for names, value in raised:
            candidates = []
            for clazz, item, state, sinks, handled in entries:
                if "database" in names:
                    match = {name for name in handled & _DB_EXCEPTIONS if not clazz.imports.get(name, "").startswith(
                        ("jakarta.validation.", "javax.validation."))}     # bean validation, not the driver
                elif names == _REQUEST_EXCEPTIONS:          # validation: checked, not a RuntimeException
                    match = handled & (_REQUEST_EXCEPTIONS | {"Exception", "Throwable"})
                else:
                    match = handled & (names | _ANY_EXCEPTION)
                if match:
                    candidates.append((match, clazz, item, state, sinks))
            # Spring picks the handler of the nearest exception type: a specific one shadows Exception / Throwable
            specific = [entry for entry in candidates if entry[0] - _ANY_EXCEPTION]
            for _, clazz, item, state, sinks in specific or candidates:
                if state != "exposes":
                    continue
                for trace in value:
                    for sink in sinks:
                        found = (trace.field, trace.file, trace.line, sink["kind"], sink["file"], sink["line"])
                        review.findings.setdefault(found, {
                            "source": {"field": trace.field, "file": trace.file, "line": trace.line,
                                       "types": sorted(trace.types)},
                            "sink": dict(sink),
                            "via": [*({"file": f, "line": l, "handler": h} for f, l, h in trace.via),
                                    {"file": clazz.file, "line": item.node.start_point.row + 1,
                                     "handler": f"{clazz.name}.{item.name}"}]})
        return True

    def listeners(self, module: str) -> list[tuple[JavaClass, JavaMethod]]:
        """Application event listener methods of the scan a publisher of `module` reaches: one parameter, the event."""
        if module not in self.event_listeners:
            reachable, found = self.reachable(module), []
            for clazz in self.classes.values():
                if clazz.module not in reachable:
                    continue
                listener_class = any(_simple(item) == "ApplicationListener" for item in clazz.interfaces)
                for methods in clazz.methods.values():
                    for item in methods:
                        if len(item.params) == 1 and (
                                any(name in {"EventListener", "TransactionalEventListener"} for name, _, _ in item.annotations)
                                or listener_class and item.name == "onApplicationEvent"):
                            found.append((clazz, item))
            self.event_listeners[module] = found
        return self.event_listeners[module]

    def may_override(self, target: JavaClass, method: JavaMethod, module: str) -> bool:
        """A subclass in the scan may override the method the source call names: the callee is not known."""
        modifier = next((item for item in method.node.named_children if item.type == "modifiers"), None)
        if (modifier and any(part.type in {"private", "static", "final"} for part in modifier.children)) \
                or target.kind == "record_declaration":
            return False
        key = (target.file, target.line, method.name, len(method.params), module)
        if key not in self.overrides:
            self.overrides[key] = False
            reachable = self.reachable(module)
            for candidate in self.classes.values():
                if candidate.module not in reachable or candidate is target or not any(
                        len(other.params) == len(method.params) for other in candidate.methods.get(method.name, ())):
                    continue
                seen, current = set(), candidate
                while current is not None and current.superclass and (current.file, current.line) not in seen:
                    seen.add((current.file, current.line))
                    current = _resolve_class(self.classes, current, current.superclass)
                    if current is target:
                        self.overrides[key] = True
                        break
        return self.overrides[key]

    def run(self, entry_api: dict | None, owner: JavaClass, method: JavaMethod, module: str,
            route: JavaMethod | None = None, controller: JavaClass | None = None) -> dict:
        """code.privacy_taint for one API handler; its findings also go to code_flow.privacy_flows."""
        key = (module, owner.file, method.node.start_byte, (route or method).node.start_byte,
               controller.file if controller else None)
        if key not in self.results:
            self.results[key] = self.analyze(owner, method, route or method, controller, module)
        result = self.results[key]
        path = (entry_api or {}).get("path")
        added = []
        for scope, findings in self.filter_findings.get(module, ()):
            if scope is not None and path is not None and not _path_in_scope(scope, path):
                continue
            for finding in findings:
                if finding["source"]["field"] != _BODY:
                    added.append(finding)
                    continue
                for trace in self.bodies.get((module, owner.file, method.node.start_byte), ()):
                    added.append({**finding, "source": {"field": trace.field, "file": trace.file, "line": trace.line,
                                                        "types": sorted(trace.types)}})
        if added:
            unresolved = result["unresolved"] if result["status"] != "not_analyzed" else sorted(
                self.request_path(module, controller or owner))
            result = {**result, "findings": [*result["findings"], *added], "unresolved": unresolved,
                      "status": "partial" if unresolved else "complete"}
        if result["status"] != "not_analyzed":
            # filters and interceptors registered for some paths: only the APIs whose path they take
            path = (entry_api or {}).get("path")
            extra = {reason for reason, _, scope in self.path_scoped.get(module, ())
                     if path is None or _path_in_scope(scope, path)} - set(result["unresolved"])
            if extra:
                result = {**result, "status": "partial", "unresolved": sorted({*result["unresolved"], *extra})}
        if entry_api:
            for finding in result["findings"]:
                if len(self.flows) < _MAX_SCAN_FLOWS:
                    self.flows.append({"entry_api": entry_api, **finding})
        return result

    def analyze(self, owner: JavaClass, method: JavaMethod, route: JavaMethod, controller: JavaClass | None,
                module: str) -> dict:
        if owner.language == "kotlin":
            from sade_code_worker.scan.spring_boot.kotlin_privacy import KotlinPrivacy
            try:
                return KotlinPrivacy(self, module).analyze(owner, method, route, controller)
            except Exception:                # an API the review fails on is partial; the other APIs are reviewed
                return {"status": "partial", "findings": [], "unresolved": ["kotlin_analysis_error"]}
        review = _Review(self, module)
        seeded, bags = review.seeds(owner, method, route)
        variables = {name: seeded.get(name, ()) for name, _, _ in method.params}
        modeled = any(variables.values()) or bool(bags)
        if modeled:
            body = method.node.child_by_field_name("body")
            if body is None:
                review.unresolved.add("handler_body_unresolved")
            elif body.has_error:
                review.unresolved.add("handler_parse_error")
            else:
                annotations = (owner.annotations + method.annotations + route.annotations
                               + (controller.annotations if controller else []))
                response = None
                # a ModelAndView / View is rendered (or redirected to) by a view, even from a @RestController: what
                # its model shows is not the JSON body (response_binding_unresolved when it holds a personal value)
                if _simple(method.returns) not in _VIEW_TYPES and (
                        any(name in {"RestController", "ResponseBody"} for name, _, _ in annotations)
                        or _type_name(owner, method.returns) in _RESPONSE_TYPES):
                    explicit = any(re.search(r"\bproduces\s*=", raw) for _, raw, _ in annotations)
                    produces = _media_types(method, owner, "produces") or _media_types(route, controller or owner, "produces")
                    mime = [value.split(";", 1)[0].strip().lower() for value in produces]
                    response = "json" if not explicit or (mime and all(
                        value == "application/json" or value.endswith("+json") for value in mime)) else "other"
                frame = _Frame(owner, method, variables, (), bags)
                review.stack.add((owner.file, method.node.start_byte))
                try:
                    result, _ = review.statements(body, frame, 0, response=response)
                    if result and not response:
                        review.unresolved.add("response_binding_unresolved")
                except RecursionError:
                    review.unresolved.add("analysis_limit")
            around = set(self.request_path(module, controller or owner))
            if "exception_handler_not_traced" in around and self.handlers_for(review, module, controller or owner,
                                                                              method, seeded):
                around.discard("exception_handler_not_traced")
            review.unresolved |= around
        self.bodies[(module, owner.file, method.node.start_byte)] = [
            trace for name, _, annotations in method.params if any(item == "RequestBody" for item, _, _ in annotations)
            for trace in seeded.get(name, ())]
        return {"status": "partial" if review.unresolved else "complete" if modeled else "not_analyzed",
                "findings": list(review.findings.values()),
                "unresolved": sorted(review.unresolved)}

    def output(self) -> dict:
        return {"status": "ran", "rules": self.origin,
                "scope": "Personal request values followed statement by statement through locals, request-object fields, "
                         "records, calls and return values to logs, API responses, databases and outbound HTTP calls in "
                         "source. Per-API status and what was not read are in each API's code.privacy_taint. Not runtime proof.",
                "flows": self.flows, "truncated": len(self.flows) >= _MAX_SCAN_FLOWS}


# ---- where aspects and exception handlers apply (request_path) ------------------------------------------------------
_ADVICE_ANNOTATIONS = {"ControllerAdvice", "RestControllerAdvice"}
_ASPECT_ADVICE = {"Around", "Before", "After", "AfterReturning", "AfterThrowing"}
_CONTROLLER_ANNOTATIONS = {"RestController", "Controller"}


def _annotation_inner(raw: str) -> str:
    return raw[raw.index("(") + 1:raw.rindex(")")] if "(" in raw and ")" in raw else ""


def _supertypes(clazz: JavaClass, classes: dict) -> set[str]:
    """Simple names of the class, its superclasses and the interfaces they implement (as far as the scan reads)."""
    names, current, seen = set(), clazz, set()
    while current is not None and (current.file, current.line) not in seen and len(seen) < 6:
        seen.add((current.file, current.line))
        names |= {current.name, *(_simple(item) for item in current.interfaces)}
        if current.superclass:
            names.add(_simple(current.superclass))
        current = _resolve_class(classes, current, current.superclass) if current.superclass else None
    return names


def _in_package(clazz: JavaClass, package: str) -> bool:
    return clazz.package == package or clazz.package.startswith(package + ".")


def _advice_scope(advice: JavaClass, controller: JavaClass, classes: dict) -> bool | None:
    """Does @ControllerAdvice / @RestControllerAdvice `advice` take `controller`? Its selectors (value / basePackages,
    basePackageClasses, assignableTypes, annotations) are OR'ed, none = every controller. None: a selector not read."""
    raw = next((raw for name, raw, _ in advice.annotations if name in _ADVICE_ANNOTATIONS), "")
    inner = _annotation_inner(raw).strip()
    if not inner:
        return True
    pairs = re.findall(r"(\w+)\s*=\s*(\{[^}]*\}|\[[^\]]*\]|[^,]+)", inner) if re.match(r"\w+\s*=", inner) \
        else [("value", inner)]
    for key, value in pairs:
        # Java {"a", "b"}, Kotlin ["a", "b"]
        items = [item.strip() for item in value.strip().strip("{}[]").split(",") if item.strip()]
        if key in ("value", "basePackages"):
            if not all(re.fullmatch(r'"[\w.$]+"', item) for item in items):
                return None
            if any(_in_package(controller, item.strip('"')) for item in items):
                return True
        elif key in ("basePackageClasses", "assignableTypes", "annotations"):
            if not all(re.fullmatch(r"[\w.$]+\.class", item) for item in items):
                return None
            names = [item.removesuffix(".class") for item in items]
            if key == "annotations":
                if {_simple(name) for name in names} & {name for name, _, _ in controller.annotations}:
                    return True
            elif key == "assignableTypes":
                if {_simple(name) for name in names} & _supertypes(controller, classes):
                    return True
            else:
                for name in names:
                    target = _resolve_class(classes, advice, name)
                    if target is None:
                        return None
                    if _in_package(controller, target.package):
                        return True
        else:
            return None
    return False


def _string_literals(text: str) -> list[str]:
    return re.findall(r'"((?:[^"\\]|\\.)*)"', text)


def _call_args(text: str, start: int) -> str | None:
    """The argument text of the call whose `(` is at `start`; None when it does not close."""
    depth = 0
    for index in range(start, min(len(text), start + 4000)):
        depth += {"(": 1, ")": -1}.get(text[index], 0)
        if depth == 0:
            return text[start + 1:index]
    return None


def _literal_args(args: str | None) -> list[str] | None:
    """String literals of an argument list written only as literals (a constant, a variable: None)."""
    if args is None:
        return None
    rest = re.sub(r'"(?:[^"\\]|\\.)*"', "", args)
    if re.sub(r"(?:new\s+String\s*\[\s*\]|List\s*\.\s*of|Arrays\s*\.\s*asList|Set\s*\.\s*of|[\s,(){}])", "", rest):
        return None
    return _string_literals(args)


def _filter_scope(clazz: JavaClass, classes: dict) -> tuple | None:
    """("servlet", [url patterns]) a servlet filter is registered for: @WebFilter(urlPatterns / value) or the
    addUrlPatterns / setUrlPatterns of a FilterRegistrationBean that names the class. None: every path (a plain
    @Component filter, a registration bean without patterns) or not known."""
    for name, raw, _ in clazz.annotations:
        if name == "WebFilter":
            inner = _annotation_inner(raw)
            if re.search(r"\bservletNames\s*=", inner):
                return None
            keyed = re.search(r"\b(?:urlPatterns|value)\s*=\s*(\{[^}]*\}|\"(?:[^\"\\]|\\.)*\")", inner)
            literal = keyed.group(1) if keyed else inner if not re.search(r"\w\s*=", inner) else ""
            patterns = _literal_args(literal) if literal else None
            return ("servlet", patterns) if patterns else None
    patterns, named = [], re.compile(r"\b" + re.escape(clazz.name) + r"\b")
    for other in classes.values():
        if b"FilterRegistrationBean" not in other.source or clazz.name.encode() not in other.source:
            continue
        for methods in other.methods.values():
            for method in methods:
                text = method.node.text.decode("utf-8", "replace") if method.node is not None else ""
                if "FilterRegistrationBean" not in text or not named.search(text):
                    continue
                calls = list(re.finditer(r"\b(?:addUrlPatterns|setUrlPatterns)\s*(?=\()", text))
                if not calls:
                    return None                  # registered without patterns: /*
                for call in calls:
                    found = _literal_args(_call_args(text, call.end()))
                    if not found:
                        return None
                    patterns += found
    return ("servlet", patterns) if patterns else None


def _interceptor_scope(clazz: JavaClass, classes: dict) -> tuple | None:
    """("ant", include patterns, exclude patterns) of the registry.addInterceptor(..) calls that name the class
    (new X(..), or a field / parameter of type X); None when none is found or a pattern is not a literal."""
    includes, excludes, found = [], [], False
    for other in classes.values():
        if b"addInterceptor" not in other.source or clazz.name.encode() not in other.source:
            continue
        text = other.source.decode("utf-8", "replace")
        names = {clazz.name} | set(re.findall(r"\b" + re.escape(clazz.name) + r"(?:<[^>]*>)?\s+([\w$]+)\s*[,;)=]", text))
        for call in re.finditer(r"\baddInterceptor\s*(?=\()", text):
            args = _call_args(text, call.end())
            if args is None:
                return None
            target = re.fullmatch(r"\s*(?:new\s+([\w$.]+)\s*\(.*\)|(?:this\s*\.\s*)?([\w$]+)(?:\s*\(\s*\))?)\s*", args, re.S)
            if target is None:
                if _named_in(clazz.name, args):
                    return None
                continue
            if _simple(target.group(1) or "") != clazz.name and (target.group(2) or "") not in names:
                continue
            found, chain = True, text[call.end() + len(args) + 2:]
            chain = chain[:chain.index(";")] if ";" in chain else chain
            includes_here = []
            for link in re.finditer(r"\.\s*(addPathPatterns|excludePathPatterns|pathMatcher)\s*(?=\()", chain):
                if link.group(1) == "pathMatcher":
                    return None
                values = _literal_args(_call_args(chain, link.end()))
                if values is None:
                    return None
                (includes_here if link.group(1) == "addPathPatterns" else excludes).extend(values)
            includes += includes_here or ["/**"]
    return ("ant", includes, excludes) if found else None


def _named_in(name: str, text: str) -> bool:
    return re.search(r"\b" + re.escape(name) + r"\b", text) is not None


def _segments_match(pattern: list[str], path: list[str], loose: bool) -> bool:
    """AntPath segments (**, *, ?, {var}) against an API path's segments; an API {var} segment takes any value when
    `loose` (the pattern may name one of its values), only a wildcard otherwise."""
    if not pattern:
        return not path
    if pattern[0] == "**":
        return any(_segments_match(pattern[1:], path[index:], loose) for index in range(len(path) + 1))
    if not path:
        return False
    head, segment = pattern[0], path[0]
    if "{" in segment:
        ok = loose or bool(re.fullmatch(r"\*|\{[^}]*\}", head))
    else:
        regex = re.sub(r"\\\{[^}]*\\\}", "[^/]+", re.escape(head)).replace(r"\*", "[^/]*").replace(r"\?", "[^/]")
        ok = re.fullmatch(regex, segment) is not None
    return ok and _segments_match(pattern[1:], path[1:], loose)


def _path_in_scope(scope: tuple, path: str) -> bool:
    """Does the request path of an API fall in a filter's servlet url patterns or an interceptor's AntPath patterns."""
    split = [part for part in path.split("/") if part]
    if scope[0] == "servlet":
        for pattern in scope[1]:
            if pattern in ("/", "/*") or (pattern.startswith("*.") and (not split or split[-1].endswith(pattern[1:])
                                                                       or "{" in split[-1])):
                return True
            if pattern.endswith("/*"):
                if _segments_match([part for part in pattern[:-2].split("/") if part] + ["**"], split, True):
                    return True
            elif not pattern.startswith("*.") and _segments_match([part for part in pattern.split("/") if part],
                                                                  split, True):
                return True
        return False
    _, includes, excludes = scope
    if any(_segments_match([part for part in item.split("/") if part], split, False) for item in excludes):
        return False
    return any(_segments_match([part for part in item.split("/") if part], split, True) for item in includes)


def _handler_scope(clazz: JavaClass, controller: JavaClass, classes: dict) -> bool | None:
    """@ExceptionHandler methods of `clazz` run for `controller`: a controller advice that takes it, or the controller
    itself and the classes it extends (a handler in another controller is that controller's own)."""
    if any(name in _ADVICE_ANNOTATIONS for name, _, _ in clazz.annotations):
        return _advice_scope(clazz, controller, classes)
    return clazz is controller or clazz.name in _supertypes(controller, classes)


def _pointcut_text(raw: str) -> str | None:
    """The pointcut expression of @Around("..") / @Before(pointcut = "..") / @Pointcut(".."), string literals joined
    with +; None when it is not written as literals."""
    inner = _annotation_inner(raw)
    keyed = re.search(r"\b(?:pointcut|value)\s*=\s*", inner)
    rest = inner[keyed.end():] if keyed else inner
    literals = re.match(r'\s*((?:"(?:[^"\\]|\\.)*"\s*\+?\s*)+)', rest)
    return "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', literals.group(1))) if literals else None


def _full_name(clazz: JavaClass) -> str:
    return ".".join(part for part in (clazz.package, clazz.qualified_name or clazz.name) if part)


def _type_matches(pattern: str, clazz: JavaClass, classes: dict) -> bool:
    """An AspectJ type pattern (com.x..*, com.x.web.*Controller, com.x.Base+) against a class of the scan."""
    regex = re.compile(re.escape(pattern.rstrip("+")).replace(r"\.\.", "\\.(?:[\\w$]+\\.)*").replace(r"\*", "[\\w$]*"))
    names = [_full_name(clazz)]
    if pattern.endswith("+"):                    # the type and its subtypes
        current, seen = clazz, set()
        while current is not None and (current.file, current.line) not in seen and len(seen) < 6:
            seen.add((current.file, current.line))
            for item in [*current.interfaces, *([current.superclass] if current.superclass else [])]:
                target = _resolve_class(classes, current, item)
                names.append(_full_name(target) if target else _simple(item))
            current = _resolve_class(classes, current, current.superclass) if current.superclass else None
    if "." not in pattern:
        names = [name.rsplit(".", 1)[-1] for name in names]
    return any(regex.fullmatch(name or "") for name in names)


_NO, _SOME, _ALL = 0, 1, 2                       # of a class's methods a pointcut takes


def _pointcut_parse(expression: str) -> list | None:
    """Tokens of a pointcut: (designator, body), "&&", "||", "!", "(", ")"; None when it does not read."""
    tokens, index = [], 0
    while index < len(expression):
        rest = expression[index:]
        if rest[0].isspace():
            index += 1
            continue
        operator = re.match(r"&&|\|\||!|\(|\)|(?:and|or|not)\b", rest)
        if operator:
            tokens.append({"and": "&&", "or": "||", "not": "!"}.get(operator.group(0), operator.group(0)))
            index += operator.end()
            continue
        call = re.match(r"(@?[\w$]+)\s*\(", rest)
        if call is None:
            return None
        depth, end = 0, None
        for position in range(index + call.end() - 1, len(expression)):
            depth += {"(": 1, ")": -1}.get(expression[position], 0)
            if depth == 0:
                end = position
                break
        if end is None:
            return None
        tokens.append((call.group(1), expression[index + call.end():end].strip()))
        index = end + 1
    return tokens


def _annotation_named(pattern: str, annotations) -> bool:
    return _simple(pattern.strip()) in {name for name, _, _ in annotations}


def _designator(name: str, body: str, clazz: JavaClass, classes: dict) -> int:
    """How much of `clazz` one designator takes; ValueError for one not read."""
    if name in ("args", "@args"):
        return _ALL                              # does not limit the type
    if name in ("within", "this", "target"):
        return _ALL if body and "@" not in body and _type_matches(body, clazz, classes) else _NO
    if name in ("@within", "@target"):
        return _ALL if _annotation_named(body, clazz.annotations) else _NO
    if name == "@annotation":
        methods = [method for items in clazz.methods.values() for method in items]
        hits = sum(_annotation_named(body, method.annotations) for method in methods)
        return _NO if not hits else _ALL if hits == len(methods) else _SOME
    if name == "bean":
        bean = clazz.name[:1].lower() + clazz.name[1:]
        regex = re.escape(body.strip()).replace(r"\*", ".*")
        return _ALL if re.fullmatch(regex, bean) or re.fullmatch(regex, clazz.name) else _NO
    if name == "execution":
        if "@" in body:
            raise ValueError(body)
        head = body.split("(", 1)[0].split()
        if not head:
            raise ValueError(body)
        declared, _, method = head[-1].rpartition(".")
        if declared and not _type_matches(declared, clazz, classes):
            return _NO
        return _ALL if method == "*" else _SOME
    raise ValueError(name)


def _pointcut_scope(tokens: list, clazz: JavaClass, classes: dict) -> int:
    """Evaluate the tokens for one class: || over && over !, with _SOME as 'maybe' (Kleene logic)."""
    position = 0

    def primary():
        nonlocal position
        token = tokens[position] if position < len(tokens) else None
        position += 1
        if token == "!":
            return _ALL - primary()
        if token == "(":
            value = disjunction()
            if position >= len(tokens) or tokens[position] != ")":
                raise ValueError("(")
            position += 1
            return value
        if isinstance(token, tuple):
            return _designator(*token, clazz, classes)
        raise ValueError(token)

    def conjunction():
        nonlocal position
        value = primary()
        while position < len(tokens) and tokens[position] == "&&":
            position += 1
            value = min(value, primary())
        return value

    def disjunction():
        nonlocal position
        value = conjunction()
        while position < len(tokens) and tokens[position] == "||":
            position += 1
            value = max(value, conjunction())
        return value

    value = disjunction()
    if position != len(tokens):
        raise ValueError(tokens[position])
    return value


def _aspect_scope(aspect: JavaClass, controller: JavaClass, classes: dict) -> bool | None:
    """Does @Aspect `aspect` run on this controller's requests? Its advice pointcuts are read through the named
    @Pointcut methods of the aspect. A type pattern that takes a class which is not a controller may wrap code a
    handler calls: it applies to every API (shortcut: following the controller's calls would narrow it).
    None: a pointcut not read."""
    named, parsed = {}, []
    advices = []
    for methods in aspect.methods.values():
        for method in methods:
            for name, raw, _ in method.annotations:
                if name == "Pointcut":
                    named[method.name] = _pointcut_text(raw)
                elif name in _ASPECT_ADVICE:
                    advices.append(_pointcut_text(raw))
    reference = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\(\s*\)")
    for expression in advices:
        for _ in range(5):                       # named pointcuts written in terms of each other
            if expression is None or not reference.search(expression):
                break
            if any(named.get(name) is None for name in reference.findall(expression)):
                return None
            expression = reference.sub(lambda match: f"({named[match.group(1)]})", expression)
        tokens = _pointcut_parse(expression) if expression is not None and not reference.search(expression) else None
        if not tokens:
            return None
        parsed.append(tokens)
    if not advices:
        return None                              # advice declared elsewhere (a superclass, XML): not read
    try:
        # the controller's own methods, or any other class (a call the handler makes may reach it: shortcut)
        return any(_pointcut_scope(tokens, clazz, classes) != _NO for tokens in parsed for clazz in [controller, *(
            other for other in classes.values()
            if not {name for name, _, _ in other.annotations} & _CONTROLLER_ANNOTATIONS)])
    except (ValueError, IndexError):
        return None                              # a designator or form not read: every API
