"""Call graph and personal-data flows from each API handler, read from Java source (no build).

call_graph     handler -> the methods it calls, as the analyzer resolved them.
privacy        per API (code.privacy_taint) and for the whole scan (code_flow.privacy_flows): request values whose
               name, or whose request type's fields, match the team's Data Types rules (sade_common.sensitive joined
               with the saved rules), followed statement by statement through locals, fields of request objects,
               records, calls and return values, to a log, the API response, a database or an outbound HTTP call.
               Request data read by key (request.getParameter("email"), a Map body) is a source too.

Sources and sinks are the analyzer's; the value model (field paths, Jackson READ_ONLY / WRITE_ONLY / @JsonIgnore,
short-circuit evaluation, complete / partial / not_analyzed) is the privacy_taint model.
Anything the model does not read is listed in `unresolved` and makes the result partial. Not runtime proof.
"""

import re
from collections.abc import Callable, Collection
from dataclasses import dataclass, replace
from typing import Any, Literal

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.call_resolution import invocation_arguments
from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, _annotation_attribute, _literal_strings, _media_types, _receiver_type, _resolve_class, _text,
    _walk,
)

MAX_GRAPH_EDGES = 50000
_MAX_STEPS = 1800
_MAX_CHAIN = 14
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
_BINDINGS = {"RequestBody", "RequestParam", "PathVariable", "RequestHeader", "CookieValue", "ModelAttribute"}
# request data read by key: the parameter's type, and the methods that read one key
_BAG_TYPES = re.compile(r"^(?:Http)?(?:Servlet)?Request$|^(?:Native)?WebRequest$|^ServerRequest$|^(?:Multi|Linked)?(?:Value)?Map$")
_BAG_READS = {"getParameter", "getHeader", "getAttribute", "get", "getFirst", "getOrDefault", "queryParam", "pathVariable",
              "param", "header"}
_FRAMEWORK = {"HttpServletResponse", "ServletResponse", "Model", "ModelMap", "BindingResult", "Errors", "Principal",
              "Authentication", "Pageable", "Sort", "Locale", "HttpSession", "MultipartFile", "UriComponentsBuilder"}
_LOG_TYPES = {"org.slf4j.Logger", "java.util.logging.Logger", "org.apache.logging.log4j.Logger", "org.apache.commons.logging.Log"}
_LOMBOK_LOGS = {"Slf4j", "Log4j2", "Log4j", "CommonsLog", "Log", "XSlf4j", "JBossLog", "Flogger"}
_LOG_METHODS = {"trace", "debug", "info", "warn", "error", "fatal", "log", "warning", "fine", "finer", "finest", "severe"}
_RESPONSE_TYPES = {"org.springframework.http.ResponseEntity", "org.springframework.http.HttpEntity"}
_JACKSON_PROPERTY = "com.fasterxml.jackson.annotation.JsonProperty"
_JACKSON_ACCESS = re.compile(r"[(,]\s*access\s*=\s*(?:[\w$]+\s*\.\s*)*(READ_ONLY|WRITE_ONLY|READ_WRITE|AUTO)\s*[,)]")
# A write to a repository whose source is not in the scan (Spring Data, a library DAO): a database sink by its name.
_DB_METHODS = {"save", "saveall", "saveandflush", "insert", "update", "persist", "merge", "execute", "executeupdate",
               "batchupdate", "add", "create", "query"}
_SAVE_RETURNS = {"save", "saveandflush", "merge"}
_DB_RECEIVER = re.compile(r"(?i)(repository|repo|mapper|dao|jdbctemplate|entitymanager|session|template)$")
_QUIET = {"method_reference", "class_literal", "instanceof_expression", "this", "super"}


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


@dataclass(frozen=True)
class _Trace:
    field: str
    types: frozenset[str]
    file: str
    line: int
    path: tuple[_Member, ...] = ()           # the value is this member path inside the traced object
    via: tuple[tuple[str, int, str], ...] = ()

    def step(self, owner: JavaClass, method: JavaMethod, node: Node) -> "_Trace":
        site = (owner.file, node.start_point.row + 1, method.name)
        if self.via and self.via[-1] == site:
            return self
        return replace(self, via=(*self.via, site)[-_MAX_CHAIN:])


_Value = tuple[_Trace, ...]
_MAX_DTO_DEPTH = 3                           # request objects inside request objects, and superclasses, followed this far
_UNKNOWN_MEMBER = _Member("*")               # an object built by a constructor the model does not read


@dataclass
class _Frame:
    owner: JavaClass
    method: JavaMethod
    variables: dict[str, _Value]
    receiver: _Value
    bags: frozenset[str] = frozenset()       # parameters that hold request data read by key
    objects_invalidated: bool = False

    def branch(self) -> "_Frame":
        return replace(self, variables=self.variables.copy())


def _member(value: _Value, name: str) -> _Value:
    return tuple(replace(trace, path=trace.path[1:]) for trace in value if trace.path and trace.path[0].name == name)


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


class _Review:
    """One API handler: values, findings and what the model could not read."""

    def __init__(self, flows: "PrivacyFlows", module: str):
        self.flows, self.module = flows, module
        self.stack: set[tuple[str, int]] = set()
        self.steps = 0
        self.unresolved: set[str] = set()
        self.findings: dict[tuple, dict] = {}

    # ----- sources -----
    def types(self, name: str, owner_type: str | None = None) -> frozenset[str]:
        found = set(self.flows.rules.get(name_key(name), set()))
        if name_key(name) == "name" and not person_type(owner_type):
            found.discard("name")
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
                if found := self.types(wire_name or name):
                    seeded[name] = (_Trace(wire_name or name, found, owner.file, line),)
                continue
            if kind not in {"RequestBody", "ModelAttribute"}:
                continue
            dto = self.resolve(owner, declared)
            if dto is None:
                self.unresolved.add("request_type_unresolved")
                continue
            if traces := self.dto_traces(dto, kind, owner.file, line, (), frozenset({dto.name})):
                seeded[name] = tuple(traces)
        return seeded, frozenset(bags)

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
                    or any(annotation == "JsonIgnore" and not re.search(r"\bfalse\b", raw)
                           for annotation, raw, _ in annotations)):
                continue
            path = (*prefix, self.write_only_member(declaring, field))
            label = ".".join(member.name for member in path)
            element = field_type.removesuffix("[]")
            if "<" in element:                  # List<String>, Set<String>: the values themselves
                inner = element.split("<", 1)[1].rsplit(">", 1)[0]
                element = inner if "," not in inner and "<" not in inner else element
            if _simple(field_type) in _SCALAR_TYPES or _simple(element) in _SCALAR_TYPES:
                if found := self.types(field, declaring.name):
                    traces.append(_Trace(label, found, file, line, path))
                continue
            nested = None if "<" in field_type or field_type.endswith("[]") else self.resolve(declaring, field_type)
            if nested is None or nested.name in seen or len(prefix) + 1 >= _MAX_DTO_DEPTH:
                self.unresolved.add("request_fields_partial")     # a collection, a generic or an unread type
                continue
            traces.extend(self.dto_traces(nested, kind, file, line, path, seen | {nested.name}))
        return traces

    # ----- findings -----
    def merge(self, *values: _Value) -> _Value:
        unique = tuple(dict.fromkeys(trace for value in values for trace in value))
        if len(unique) > _MAX_FLOWS:
            self.unresolved.add("flow_limit")
        return unique[:_MAX_FLOWS]

    def record(self, trace: _Trace, sink: dict, frame: _Frame, node: Node) -> None:
        line = node.start_point.row + 1
        key = (trace.field, trace.file, trace.line, sink["kind"], frame.owner.file, line)
        if len(self.findings) >= _MAX_FLOWS and key not in self.findings:
            self.unresolved.add("finding_limit")
            return
        entry = self.findings.setdefault(key, {
            "source": {"field": trace.field, "file": trace.file, "line": trace.line, "types": sorted(trace.types)},
            "sink": {**sink, "file": frame.owner.file, "line": line, "function": f"{frame.owner.name}.{frame.method.name}"},
            "via": [{"file": file, "line": line_no, "handler": handler} for file, line_no, handler in trace.via]})
        entry["source"]["types"] = sorted(set(entry["source"]["types"]) | trace.types)

    def invalidate_objects(self, frame: _Frame) -> None:
        # Object mutations are outside the value model. Do not carry stale claims across them.
        frame.objects_invalidated = True
        frame.receiver = ()
        for name, value in frame.variables.items():
            frame.variables[name] = tuple(trace for trace in value if not trace.path)

    # ----- expressions -----
    def constructor(self, node: Node, frame: _Frame, depth: int) -> _Value:
        values = [self.expression(item, frame, depth) for item in invocation_arguments(node)]
        if not any(values):
            return ()
        written = _text(node.child_by_field_name("type"), frame.owner.source)
        target = self.resolve(frame.owner, written)
        if target is None and _type_name(frame.owner, _simple(written)) in _RESPONSE_TYPES | {"ResponseEntity", "HttpEntity"}:
            return values[0]           # new ResponseEntity<>(body, headers, status): the body is the response
        body = target.node.child_by_field_name("body") if target is not None and target.record_fields and target.node else None
        if body and len(target.record_fields) == len(values) and not any(
                item.type == "constructor_declaration"
                or item.type == "compact_constructor_declaration" and self.reassigns(item, target)
                for item in body.named_children):
            members = (self.write_only_member(target, field) for field, _ in target.record_fields)
            return self.merge(*(tuple(replace(trace, path=(member, *trace.path)) for trace in value)
                                for member, value in zip(members, values, strict=True)))
        # new User(email, phone): the object holds the values somewhere; reading one member back is not modeled
        self.unresolved.add("constructor_unresolved")
        return self.merge(*(tuple(replace(trace, path=(_UNKNOWN_MEMBER, *trace.path)) for trace in value)
                            for value in values))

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

    def accessor(self, owner: JavaClass, method: JavaMethod, receiver: Node | None, name: str) -> bool:
        """request.city() names a record component or field of the receiver's type: a read, not a change."""
        declared = _receiver_type(owner, method, receiver, owner.source) if receiver is not None else None
        target = self.resolve(owner, declared) if declared else None
        return target is not None and (name in target.fields or any(field == name for field, _ in target.record_fields))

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

    def call(self, node: Node, frame: _Frame, depth: int) -> _Value:
        owner, method = frame.owner, frame.method
        name = _text(node.child_by_field_name("name"), owner.source)
        receiver = node.child_by_field_name("object")
        implicit_this = receiver is None or receiver.type == "this"
        arguments = invocation_arguments(node)
        if (receiver is not None and receiver.type == "identifier" and _text(receiver, owner.source) in frame.bags
                and name in _BAG_READS and arguments and arguments[0].type == "string_literal"):
            key = (_literal_strings(_text(arguments[0], owner.source)) or [""])[0]
            found = self.types(key)
            return (_Trace(key, found, owner.file, node.start_point.row + 1),) if found else ()
        received = frame.receiver if implicit_this else self.expression(receiver, frame, depth)
        values = [self.expression(arg, frame, depth) for arg in arguments]
        if not received and not any(values):
            return ()
        flowing = self.merge(*values)
        sink = self.flows.sinks.get((owner.file, node.start_point.row + 1))
        if sink:                                  # a call the analyzer linked to a database or an outbound HTTP target
            for trace in flowing:
                self.record(trace, {**sink, "call": name}, frame, node)
            return _stored(name, sink, values)
        if self.logger(owner, method, receiver) and (name in _LOG_METHODS or name.startswith("print")):
            for trace in flowing:
                if trace.path:
                    self.unresolved.add("log_object_rendering_unresolved")
                else:
                    self.record(trace, {"kind": "log", "call": name}, frame, node)
            return ()
        receiver_name = _text(receiver, owner.source)
        if (receiver is not None and receiver_name not in frame.variables
                and _type_name(owner, receiver_name) in _RESPONSE_TYPES and name == "ok" and len(values) == 1):
            return values[0]
        if receiver_name == "String" and name in {"format", "valueOf", "join"} and "String" not in frame.variables:
            return tuple(trace for trace in flowing if not trace.path)
        targets = self.flows.resolve(owner, method, node, self.module)
        if (receiver is not None and receiver.type == "identifier" and len(values) == 1
                and re.fullmatch(r"set[A-Z]\w*", name) and receiver_name in frame.variables
                and all(_plain_setter(target, callee) for target, callee in targets)):
            # user.setEmail(dto.getEmail()): a plain or Lombok setter stores the value in that member
            member = _Member(name[3].lower() + name[4:])
            frame.variables[receiver_name] = self.merge(frame.variables[receiver_name], tuple(
                replace(trace, path=(member, *trace.path)).step(owner, method, node) for trace in values[0]))
            return ()
        if not targets and not values and received:
            # a getter or record accessor not written in source (Lombok @Getter / @Data, records): the field itself
            field = re.sub(r"^(?:get|is)(?=[A-Z])", "", name)
            field = field[:1].lower() + field[1:] if field != name else name
            if (member := _member(received, field)) or field != name or self.accessor(owner, method, receiver, name):
                return member          # dto.getCity() / record.city() on a traced object: nothing personal, nothing changed
        if not targets and name.lower() in _DB_METHODS and _DB_RECEIVER.search(receiver_name.rsplit(".", 1)[-1]):
            for trace in flowing:
                self.record(trace, {"kind": "database", "call": name, "guessed": True}, frame, node)
            return _stored(name, {"kind": "database"}, values)
        if len(values) == 1 and (all(_mapstruct(*target) for target in targets) if targets
                                 else self.mapstruct_receiver(owner, method, receiver, name)):
            # MapStruct writes the implementation at build time and copies same-named members by default
            return tuple(trace.step(owner, method, node) for trace in values[0])
        if len(targets) > 1 and name.lower() in _DB_METHODS and _DB_RECEIVER.search(receiver_name.rsplit(".", 1)[-1]):
            # a repository interface with several implementations (JDBC, JPA, Spring Data): each one stores the value
            for trace in flowing:
                self.record(trace, {"kind": "database", "call": name, "guessed": True}, frame, node)
            return _stored(name, {"kind": "database"}, values)
        if len(targets) != 1:
            self.unresolved.add("call_target_unresolved")
            if any(trace.path for trace in self.merge(received, *values)):
                self.invalidate_objects(frame)
            return ()
        target, callee = targets[0]
        identity = (target.file, callee.node.start_byte)
        if identity in self.stack or depth >= _MAX_CHAIN or self.flows.may_override(target, callee, self.module):
            self.unresolved.add("call_target_unresolved")
            if any(trace.path for trace in self.merge(received, *values)):
                self.invalidate_objects(frame)
            return ()
        body = callee.node.child_by_field_name("body")
        if body is None or body.has_error:
            self.unresolved.add("callee_parse_error")
            self.invalidate_objects(frame)
            return ()
        parameters = {param[0]: tuple(trace.step(owner, method, node) for trace in value)
                      for param, value in zip(callee.params, values)}
        callee_frame = _Frame(target, callee, parameters, tuple(trace.step(owner, method, node) for trace in received))
        self.stack.add(identity)
        try:
            result, _ = self.statements(body, callee_frame, depth + 1)
        finally:
            self.stack.remove(identity)
        if callee_frame.objects_invalidated and any(trace.path for trace in self.merge(received, *values)):
            self.invalidate_objects(frame)
        elif not callee_frame.objects_invalidated:
            # mapper.map(owner, request) fills the owner it was given: the caller's object holds those values too
            for (param, _, _), argument in zip(callee.params, arguments):
                variable = _text(argument, owner.source) if argument.type == "identifier" else None
                filled = tuple(trace for trace in callee_frame.variables.get(param, ()) if trace.path)
                if variable in frame.variables and filled:
                    frame.variables[variable] = self.merge(frame.variables[variable], filled)
        return result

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
            value = frame.variables.get(name)
            return value if value is not None else _member(frame.receiver, name)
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
        if kind == "unary_expression":
            # Unary operators may read a value, but yield no raw personal value.
            self.expression(node.child_by_field_name("operand"), frame, depth)
            return ()
        if kind == "assignment_expression":
            value = self.expression(node.child_by_field_name("right"), frame, depth)
            left = node.child_by_field_name("left")
            name = _text(left, source)
            operator = _text(node.child_by_field_name("operator"), source)
            if left and left.type == "identifier" and name in frame.variables and operator == "=":
                frame.variables[name] = tuple(trace.step(frame.owner, frame.method, node) for trace in value)
                return frame.variables[name]
            self.unresolved.add("object_mutation_unresolved")
            self.invalidate_objects(frame)
            if name in frame.variables:
                frame.variables[name] = ()
            return ()
        if kind == "binary_expression":
            operator = _text(node.child_by_field_name("operator"), source)
            lhs, rhs = node.child_by_field_name("left"), node.child_by_field_name("right")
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
                frame.objects_invalidated |= fork.objects_invalidated
                return ()
            right = self.expression(rhs, frame, depth)
            return tuple(trace for trace in self.merge(left, right) if not trace.path) if operator == "+" else ()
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
            return self.merge(*(self.expression(child, frame, depth) for child in (values.named_children if values else ())))
        if kind == "lambda_expression":
            # the body may run later or not at all: follow it once on a copy of the frame, as a flow that may happen
            body = node.child_by_field_name("body")
            if body is not None:
                fork = frame.branch()
                for name in _walk(node.child_by_field_name("parameters") or node.named_children[0]):
                    if name.type == "identifier":
                        fork.variables[_text(name, source)] = ()
                if body.type == "block":
                    self.statements(body, fork, depth)
                else:
                    self.expression(body, fork, depth)
                frame.objects_invalidated |= fork.objects_invalidated
            return ()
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
        frame.variables = {name: self.merge(*(fork.variables.get(name, ()) for fork in outcomes)) for name in frame.variables}
        frame.receiver = self.merge(*(fork.receiver for fork in outcomes))
        return returned, True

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

    def statements(self, block: Node, frame: _Frame, depth: int,
                   *, response: Literal["json", "other"] | None = None) -> tuple[_Value, bool]:
        returned: _Value = ()
        source = frame.owner.source
        if block.type in {"switch_block_statement_group", "switch_rule"}:
            children = [child for child in block.named_children if child.type != "switch_label"]
        else:
            children = block.named_children if block.type in {"block", "constructor_body"} else (block,)
        for statement in children:
            self.steps += 1
            if self.steps > _MAX_STEPS:
                self.unresolved.add("analysis_limit")
                break
            kind = statement.type
            if kind == "local_variable_declaration":
                for child in statement.named_children:
                    if child.type == "variable_declarator":
                        value = self.expression(child.child_by_field_name("value"), frame, depth)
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
                names = ("consequence", "alternative") if constant is None else (
                    ("consequence",) if constant else ("alternative",))
                result, continues = self.branches(frame, depth, [statement.child_by_field_name(n) for n in names],
                                                  response, may_skip=False)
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
                if kind == "enhanced_for_statement":
                    items = self.expression(statement.child_by_field_name("value"), frame, depth)
                    if (name := statement.child_by_field_name("name")) is not None:
                        frame.variables[_text(name, source)] = tuple(
                            trace.step(frame.owner, frame.method, statement) for trace in items)
                else:
                    self.expression(statement.child_by_field_name("condition"), frame, depth)
                for _ in range(2):   # the second pass carries values assigned late in the body into the next iteration
                    result, _ = self.branches(frame, depth, [statement.child_by_field_name("body")], response, may_skip=True)
                    returned = self.merge(returned, result)
            elif kind in {"try_statement", "try_with_resources_statement"}:
                body = statement.child_by_field_name("body")
                catches = [child.child_by_field_name("body") for child in statement.named_children if child.type == "catch_clause"]
                result, continues = self.branches(frame, depth, [body], response, may_skip=False)
                returned = self.merge(returned, result)
                if catches:
                    result, _ = self.branches(frame, depth, catches, response, may_skip=True)
                    returned = self.merge(returned, result)
                final = next((child for child in statement.named_children if child.type == "finally_clause"), None)
                if final is not None:
                    self.branches(frame, depth, [_first_expression(final)], response, may_skip=False)
                if not continues and not catches:
                    return returned, False
            elif kind == "throw_statement":
                self.expression(_first_expression(statement), frame, depth)
                return returned, False
            elif kind not in {"line_comment", "block_comment", "empty_statement", "local_class_declaration"}:
                self.unresolved.add("statement_unresolved")
                self.invalidate_objects(frame)
                frame.variables = dict.fromkeys(frame.variables, ())
        return returned, True


class PrivacyFlows:
    def __init__(self, classes: dict[tuple[str, str], JavaClass],
                 resolve: Callable[[JavaClass, JavaMethod, Node, str], list[tuple[JavaClass, JavaMethod]]],
                 sinks: dict[tuple[str, int], dict], saved_rules: dict | None = None,
                 reachable: Callable[[str], Collection[str]] | None = None):
        self.classes, self.resolve, self.sinks = classes, resolve, sinks
        self.reachable = reachable or (lambda module: {module})
        self.rules = sensitive_rules(saved_rules)
        self.origin = "sade_common.sensitive" + (" + saved rules" if saved_rules else "")
        self.results: dict[tuple, dict] = {}
        self.flows: list[dict] = []
        self.overrides: dict[tuple, bool] = {}
        self.resolver_types: set[bytes] | None = None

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
        if entry_api:
            for finding in self.results[key]["findings"]:
                if len(self.flows) < _MAX_SCAN_FLOWS:
                    self.flows.append({"entry_api": entry_api, **finding})
        return self.results[key]

    def analyze(self, owner: JavaClass, method: JavaMethod, route: JavaMethod, controller: JavaClass | None,
                module: str) -> dict:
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
                if (any(name in {"RestController", "ResponseBody"} for name, _, _ in annotations)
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
        return {"status": "partial" if review.unresolved else "complete" if modeled else "not_analyzed",
                "findings": list(review.findings.values()),
                "unresolved": sorted(review.unresolved)}

    def output(self) -> dict:
        return {"status": "ran", "rules": self.origin,
                "scope": "Personal request values followed statement by statement through locals, request-object fields, "
                         "records, calls and return values to logs, API responses, databases and outbound HTTP calls in "
                         "source. Per-API status and what was not read are in each API's code.privacy_taint. Not runtime proof.",
                "flows": self.flows, "truncated": len(self.flows) >= _MAX_SCAN_FLOWS}
