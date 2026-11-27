"""6-11 for Node.js: personal request values followed from each API handler to a log, the response, a database
or an outbound HTTP call. Own engine (the Java one, scan/spring_boot/privacy_flows.py, is not used); the rules are
the shared ones (sade_common.sensitive joined with the team's saved Data Types) and the output has the Java shape.

source       req.body.x / req.query.x / req.params.x / req.headers.x (members, destructuring, aliases of req.body),
             Nest @Body() dto fields, @Body('x') / @Query('x') / @Param('x') / @Headers('x') values
propagation  assignment, destructuring, spread, object and array literals, template strings and +, string
             methods, function and method calls the evaluator resolves (arguments -> parameters, return values),
             callbacks of map / forEach / filter / then
sinks        console / winston / pino / bunyan / log4js / Nest Logger calls, res.json / res.send / res.end / a Nest
             handler's return value, and the database and HTTP calls of code_flow (same call sites)
Anything not followed makes the API `partial` with the reason in `unresolved`, never `complete`:
dynamic property access with a computed key (obj[key]), eval / new Function, calls whose target is not known
(an own function the evaluator cannot name, a library function that is neither a known sink nor a known pure
helper), and the analysis limits.
"""

import re
from dataclasses import dataclass

from sade_code_worker.scan.node.engine.node_eval import FuncV
from sade_code_worker.scan.node.engine.node_index import FUNCTION_TYPES, line_of, param_patterns, string_value, text
from sade_code_worker.scan.node.flows import BudgetExceeded

MAX_STEPS = 1800
MAX_DEPTH = 14
MAX_FINDINGS = 32
MAX_SCAN_FLOWS = 2000
PERSON = {"customer", "person", "people", "patient", "employee", "user", "profile", "owner", "recipient", "sender",
          "contact", "member", "account", "applicant", "student", "mentor", "mentee", "guest", "buyer", "seller"}
SUFFIXES = {"request", "response", "dto", "entity", "model", "form", "vo", "info", "data", "detail", "details",
            "record", "body", "command", "payload", "resource", "view", "summary", "input", "output", "params",
            "schema", "create", "update"}
LOCATIONS = {"body": "body", "query": "query", "params": "path", "headers": "header", "cookies": "cookie",
             "signedCookies": "cookie"}
NEST_SOURCES = {"Body": "body", "Query": "query", "Param": "path", "Headers": "header"}
LOG_LIBRARIES = {"winston", "pino", "bunyan", "log4js", "loglevel", "signale", "consola", "npmlog", "debug"}
LOG_METHODS = {"log", "info", "warn", "error", "debug", "trace", "fatal", "verbose", "silly", "http", "notice"}
RESPONSE_METHODS = {"json", "send", "jsonp", "end", "write", "render"}
PURE = {"JSON.stringify", "JSON.parse", "String", "Number", "Boolean", "Object.assign", "Object.values",
        "Object.entries", "Object.fromEntries", "Array.from", "Array.of", "Promise.resolve", "Promise.all",
        "structuredClone", "encodeURIComponent", "decodeURIComponent", "Buffer.from", "lodash.pick", "_.pick",
        "lodash.omit", "_.omit", "_.cloneDeep", "lodash.cloneDeep"}
SANITIZERS = re.compile(r"(?:^|\.)(?:hash|hashSync|compare|compareSync|createHash|createHmac|digest|sign|verify|"
                        r"encrypt|mask|redact|anonymi[sz]e|pseudonymi[sz]e)$")
ARRAY_CALLBACKS = {"map", "forEach", "filter", "find", "some", "every", "flatMap", "reduce", "then", "finally"}
STRING_METHODS = {"trim", "toLowerCase", "toUpperCase", "slice", "substring", "substr", "replace", "replaceAll",
                  "split", "concat", "padStart", "padEnd", "normalize", "toString", "valueOf", "join", "at", "charAt"}
IGNORED_CALLS = {"Math", "Date", "parseInt", "parseFloat", "isNaN", "setTimeout", "require", "Error", "Number.isNaN",
                 "Array.isArray", "Object.keys", "Symbol"}


def name_key(name) -> str:
    return re.sub(r"[\W_]+", "", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(name)).lower())


def person_type(owner: str | None) -> bool:
    words = [w for w in re.split(r"[\W_]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(owner or "")).lower()) if w]
    while len(words) > 1 and words[-1] in SUFFIXES:
        words.pop()
    return bool(words) and (words[-1] in PERSON or words[-1].endswith("s") and words[-1][:-1] in PERSON)


@dataclass(frozen=True)
class Trace:
    field: str
    types: frozenset
    file: str
    line: int
    path: tuple = ()             # the personal value is this member path inside the traced object
    via: tuple = ()


@dataclass(frozen=True)
class Bag:
    """A request container (req.body, a Nest @Body() DTO) whose personal members are known by name."""
    location: str
    file: str
    line: int
    prefix: tuple = ()
    fields: tuple | None = None  # personal member names (dotted for nested ones); () none, None not known
    owner: str | None = None


class _Review:
    def __init__(self, engine, framework: str):
        self.e = engine
        self.framework = framework
        self.findings: dict = {}
        self.unresolved: set[str] = set()
        self.steps = 0
        self.stack: set = set()
        self.sourced = False                   # a personal request value was read
        self.touched = False                   # request data was read at all (a request part, its members)

    # ---------- values ----------
    def tick(self):
        self.steps += 1
        if self.steps > MAX_STEPS:
            self.unresolved.add("analysis_limit")
            raise _Stop()

    def member(self, values: frozenset, name: str, node, file) -> frozenset:
        out = set()
        for item in values:
            if isinstance(item, Bag):
                self.touched = True
                prefix = (*item.prefix, name)
                dotted = ".".join(prefix)
                types = self.e.types_of(name, item.owner if len(prefix) == 1 else None)
                if types:
                    self.sourced = True
                    out.add(Trace(dotted, types, file, line_of(node)))
                elif item.fields is None or any(field.startswith(dotted + ".") for field in item.fields):
                    out.add(Bag(item.location, file, line_of(node), prefix, item.fields, item.owner))
            elif item.path and item.path[0] == name:
                out.add(Trace(item.field, item.types, item.file, item.line, item.path[1:], item.via))
            elif not item.path:
                out.add(item)                          # a member of a personal value (email.length, phone.number)
        return frozenset(out)

    def flatten(self, values: frozenset, node, file) -> frozenset:
        """Every personal value an object carries, as plain values (a whole request body becomes its fields)."""
        out = set()
        for item in values:
            if isinstance(item, Bag):
                if item.fields is None:
                    self.unresolved.add("request_fields_partial")
                    continue
                prefix = ".".join(item.prefix)
                for field in item.fields:
                    if not item.prefix or field.startswith(prefix + "."):
                        self.sourced = True
                        out.add(Trace(field, self.e.types_of(field.rsplit(".", 1)[-1], item.owner) or
                                      frozenset({"personal"}), item.file, item.line))
            else:
                out.add(Trace(item.field, item.types, item.file, item.line, (), item.via))
        return frozenset(out)

    def value(self, node, frame) -> frozenset:
        if node is None:
            return frozenset()
        self.tick()
        t, src = node.type, frame.file.src
        if t in ("parenthesized_expression", "await_expression", "as_expression", "non_null_expression",
                 "satisfies_expression", "type_assertion", "spread_element"):
            return frozenset().union(*(self.value(child, frame) for child in node.named_children)) if node.named_children else frozenset()
        if t == "identifier":
            return frame.vars.get(text(node, src), frozenset())
        if t == "member_expression":
            base = node.child_by_field_name("object")
            prop = text(node.child_by_field_name("property"), src)
            if base is not None and text(base, src) in frame.requests and prop in LOCATIONS:
                return frozenset({Bag(LOCATIONS[prop], frame.file.rel, line_of(node),
                                      fields=self.e.request_fields(frame.api, LOCATIONS[prop]),
                                      owner=self.e.body_owner(frame.api) if prop == "body" else None)})
            return self.member(self.value(base, frame), prop, node, frame.file.rel)
        if t == "subscript_expression":
            base = self.value(node.child_by_field_name("object"), frame)
            index = node.child_by_field_name("index")
            key = string_value(index, src) if index is not None else None
            if key is not None:
                if node.child_by_field_name("object") is not None and \
                        text(node.child_by_field_name("object"), src) in frame.requests and key in LOCATIONS:
                    return frozenset({Bag(LOCATIONS[key], frame.file.rel, line_of(node),
                                          fields=self.e.request_fields(frame.api, LOCATIONS[key]))})
                return self.member(base, key, node, frame.file.rel)
            if base:
                self.unresolved.add("dynamic_property_access")
                self.touched = self.touched or any(isinstance(item, Bag) for item in base)
            return self.flatten(base, node, frame.file.rel)
        if t in ("template_string", "binary_expression", "ternary_expression", "array", "unary_expression",
                 "template_substitution", "augmented_assignment_expression"):
            return frozenset().union(*(self.flatten(self.value(child, frame), child, frame.file.rel)
                                       for child in node.named_children)) if node.named_children else frozenset()
        if t == "object":
            out = set()
            for pair in node.named_children:
                if pair.type == "pair":
                    key = pair.child_by_field_name("key")
                    name = string_value(key, src) or text(key, src)
                    for item in self.value(pair.child_by_field_name("value"), frame):
                        out.add(_prefixed(item, name))
                elif pair.type == "shorthand_property_identifier":
                    name = text(pair, src)
                    for item in frame.vars.get(name, frozenset()):
                        out.add(_prefixed(item, name))
                elif pair.type == "spread_element":
                    out |= self.value(pair, frame)
            return frozenset(out)
        if t == "assignment_expression":
            result = self.value(node.child_by_field_name("right"), frame)
            self.assign(node.child_by_field_name("left"), result, frame)
            return result
        if t in ("call_expression", "new_expression"):
            return self.call(node, frame)
        if t in FUNCTION_TYPES:
            return frozenset()
        out = frozenset()
        for child in node.named_children:
            out |= self.value(child, frame)
        return out

    def assign(self, target, values: frozenset, frame) -> None:
        if target is None:
            return
        src = frame.file.src
        if target.type == "identifier":
            frame.vars[text(target, src)] = values
        elif target.type == "object_pattern":
            for prop in target.named_children:
                if prop.type == "shorthand_property_identifier_pattern":
                    name = text(prop, src)
                    frame.vars[name] = self.member(values, name, prop, frame.file.rel)
                elif prop.type == "pair_pattern":
                    key = prop.child_by_field_name("key")
                    name = string_value(key, src) or text(key, src)
                    self.assign(prop.child_by_field_name("value"), self.member(values, name, prop, frame.file.rel), frame)
                elif prop.type == "object_assignment_pattern":
                    left = prop.child_by_field_name("left")
                    name = text(left, src)
                    frame.vars[name] = self.member(values, name, prop, frame.file.rel)
                elif prop.type == "rest_pattern":
                    for child in prop.named_children:
                        self.assign(child, values, frame)
        elif target.type == "array_pattern":
            for child in target.named_children:
                self.assign(child, self.flatten(values, child, frame.file.rel), frame)
        elif target.type == "assignment_pattern":
            self.assign(target.child_by_field_name("left"), values, frame)
        elif target.type == "member_expression" and values:
            base = target.child_by_field_name("object")
            name = text(target.child_by_field_name("property"), src)
            if base is not None and base.type == "identifier":
                key = text(base, src)
                frame.vars[key] = frame.vars.get(key, frozenset()) | frozenset(_prefixed(item, name) for item in values)
        elif target.type == "subscript_expression" and values:
            self.unresolved.add("dynamic_property_access")

    # ---------- calls ----------
    def call(self, node, frame) -> frozenset:
        src = frame.file.src
        fn = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        args_node = node.child_by_field_name("arguments")
        args = [child for child in (args_node.named_children if args_node is not None else []) if child.type != "comment"]
        callee = text(fn, src) if fn is not None else ""
        if callee in ("eval", "Function") or callee.endswith(".eval"):
            self.unresolved.add("eval")
        # receivers of chained calls carry values too (dto.email.trim(), items.map(…))
        receiver_node = fn.child_by_field_name("object") if fn is not None and fn.type == "member_expression" else None
        method = text(fn.child_by_field_name("property"), src) if receiver_node is not None else callee
        receiver = self.value(receiver_node, frame) if receiver_node is not None else frozenset()
        values = [self.value(arg, frame) for arg in args]
        carried = frozenset().union(*values) if values else frozenset()
        site = (frame.file.rel, line_of(node))
        sink = self.e.sinks.get(site)
        if sink is not None:
            self.record(self.flatten(carried, node, frame.file.rel), sink, frame, node)
            return frozenset()
        if self.is_log(fn, node, frame):
            self.record(self.flatten(carried, node, frame.file.rel), {"kind": "log", "call": callee[-80:]}, frame, node)
            return frozenset()
        if self.is_response(fn, frame):
            self.record(self.flatten(carried, node, frame.file.rel), {"kind": "response"}, frame, node)
            return frozenset()
        if method in ARRAY_CALLBACKS and args and args[0].type in ("arrow_function", "function_expression", "function"):
            return self.callback(args[0], receiver, frame) | (receiver if method in ("filter", "find") else frozenset())
        if method in STRING_METHODS and receiver:
            return self.flatten(receiver, node, frame.file.rel) | carried
        target = self.e.resolve(fn, frame)
        if isinstance(target, FuncV) and target.node is not None and target.node.type in FUNCTION_TYPES:
            return self.enter(target, values, frame, node)
        if not carried:
            return frozenset()
        root = re.sub(r"\s+", "", callee)
        if root in PURE or root.split(".", 1)[0] in ("JSON", "Object", "Array", "Promise"):
            return self.flatten(carried, node, frame.file.rel) if root.startswith(("JSON.stringify", "String")) else carried
        if SANITIZERS.search(root):
            return frozenset()
        if root in IGNORED_CALLS or root.split(".", 1)[0] in IGNORED_CALLS:
            return frozenset()
        self.unresolved.add("call_target_unresolved")
        return frozenset()

    def callback(self, function, receiver: frozenset, frame) -> frozenset:
        params = [pattern for _, pattern, *_ in param_patterns(function) if pattern is not None]
        inner = _Frame(frame.file, dict(frame.vars), frame.requests, frame.responses, frame.api, frame.depth, frame.via,
                       frame.function, frame.ctx)
        if params:
            self.assign(params[0], receiver, inner)
        body = function.child_by_field_name("body")
        result = self.body(body, inner) if body is not None and body.type == "statement_block" else self.value(body, inner)
        frame.vars.update({key: value for key, value in inner.vars.items() if key in frame.vars})
        return result

    def enter(self, target: FuncV, values: list, frame, node) -> frozenset:
        key = (target.file.rel, target.node.start_byte)
        if key in self.stack:
            return frozenset()
        if frame.depth + 1 > MAX_DEPTH:
            self.unresolved.add("analysis_limit")
            return frozenset()
        via = (*frame.via, (frame.file.rel, line_of(node), target.name or "(anonymous)"))
        inner = _Frame(target.file, {}, set(), set(), frame.api, frame.depth + 1, via, target, self.e.tracer._ctx(target))
        params = [pattern for _, pattern, *_ in param_patterns(target.node)]
        for index, pattern in enumerate(params):
            if pattern is not None:
                bound = values[index] if index < len(values) else frozenset()
                self.assign(pattern, frozenset(_with_via(item, via) for item in bound), inner)
        self.stack.add(key)
        try:
            body = target.node.child_by_field_name("body")
            if body is None:
                return frozenset()
            if body.type != "statement_block":
                return self.value(body, inner)
            return self.body(body, inner)
        finally:
            self.stack.discard(key)

    def is_log(self, fn, node, frame) -> bool:
        if fn is None:
            return False
        callee = text(fn, frame.file.src)
        if re.fullmatch(r"console\.(?:log|info|warn|error|debug|trace)", callee):
            return True
        if fn.type != "member_expression" or text(fn.child_by_field_name("property"), frame.file.src) not in LOG_METHODS:
            return False
        root = self.e.library(fn, frame)
        return root is not None and (root[0] in LOG_LIBRARIES or (root[0] == "@nestjs/common" and root[1][:1] == ("Logger",)))

    def is_response(self, fn, frame) -> bool:
        if fn is None or fn.type != "member_expression" or not frame.responses:
            return False
        if text(fn.child_by_field_name("property"), frame.file.src) not in RESPONSE_METHODS:
            return False
        root = fn.child_by_field_name("object")
        while root is not None and root.type in ("call_expression", "member_expression"):
            root = root.child_by_field_name("function") if root.type == "call_expression" else root.child_by_field_name("object")
        return root is not None and text(root, frame.file.src) in frame.responses

    # ---------- statements ----------
    def body(self, block, frame) -> frozenset:
        returned = frozenset()
        stack = list(reversed(block.named_children))
        while stack:
            node = stack.pop()
            self.tick()
            t = node.type
            if t in ("lexical_declaration", "variable_declaration"):
                for declarator in node.named_children:
                    if declarator.type == "variable_declarator":
                        value = self.value(declarator.child_by_field_name("value"), frame)
                        self.assign(declarator.child_by_field_name("name"), value, frame)
            elif t == "return_statement":
                value = frozenset().union(*(self.value(child, frame) for child in node.named_children)) \
                    if node.named_children else frozenset()
                returned |= value
            elif t == "expression_statement":
                for child in node.named_children:
                    self.value(child, frame)
            elif t in FUNCTION_TYPES or t in ("class_declaration", "function_declaration"):
                continue
            else:
                for child in reversed(node.named_children):
                    if child.type in ("statement_block", "else_clause", "switch_body", "switch_case", "switch_default",
                                      "catch_clause", "finally_clause"):
                        stack.append(child)
                    elif child.type.endswith("statement") or child.type in ("lexical_declaration", "variable_declaration"):
                        stack.append(child)
                    else:
                        self.value(child, frame)
        return returned

    def record(self, values: frozenset, sink: dict, frame, node) -> None:
        for trace in values:
            if not isinstance(trace, Trace):
                continue
            key = (trace.field, trace.file, trace.line, sink["kind"], frame.file.rel, line_of(node))
            if len(self.findings) >= MAX_FINDINGS and key not in self.findings:
                self.unresolved.add("finding_limit")
                return
            entry = self.findings.setdefault(key, {
                "source": {"field": trace.field, "file": trace.file, "line": trace.line, "types": sorted(trace.types)},
                "sink": {**sink, "file": frame.file.rel, "line": line_of(node), "function": frame.function_name()},
                "via": [{"file": file, "line": line, "handler": handler} for file, line, handler in trace.via]})
            entry["source"]["types"] = sorted(set(entry["source"]["types"]) | set(trace.types))


class _Stop(Exception):
    pass


@dataclass
class _Frame:
    file: object
    vars: dict
    requests: set
    responses: set
    api: dict
    depth: int
    via: tuple = ()
    function: object = None
    ctx: object = None

    def function_name(self) -> str:
        fv = self.function
        if fv is None:
            return "(handler)"
        owner = getattr(getattr(fv, "cls", None), "name", "") or ""
        return (owner + "." if owner else "") + (fv.name or "(anonymous)")


def _prefixed(item, name: str):
    if isinstance(item, Bag):
        return item
    return Trace(item.field, item.types, item.file, item.line, (name, *item.path), item.via)


def _with_via(item, via):
    if isinstance(item, Trace):
        return Trace(item.field, item.types, item.file, item.line, item.path, via)
    return item


class NodePrivacy:
    def __init__(self, tracer, sinks: dict, definitions: dict, saved_rules: dict | None = None):
        from sade_common.sensitive import effective
        self.tracer = tracer
        self.sinks = sinks
        self.definitions = definitions
        self.rules = {key: frozenset(value) for key, value in effective(saved_rules).names.items()}
        self.origin = "sade_common.sensitive" + (" + saved rules" if saved_rules else "")
        self.flows: list[dict] = []

    def types_of(self, name: str, owner: str | None = None) -> frozenset:
        key = name_key(name)
        if key == "name" and not person_type(owner):
            return frozenset()
        return self.rules.get(key, frozenset())

    def resolve(self, fn, frame):
        if fn is None or frame.ctx is None:
            return None
        try:
            return self.tracer.ev.deref(self.tracer._value(fn, frame.ctx))
        except Exception:
            return None

    def library(self, fn, frame):
        if frame.ctx is None:
            return None
        root = self.tracer.library_root(self.tracer._value(fn, frame.ctx))
        return (root[0], tuple(name for name in root[1] if name not in ("()", "#"))) if root else None

    # ---------- request shape from the converted API row ----------
    def _schema_fields(self, schema, prefix="", depth=0) -> list[str]:
        if not isinstance(schema, dict) or depth > 4:
            return []
        if "$ref" in schema:
            return self._schema_fields(self.definitions.get(schema["$ref"].rsplit("/", 1)[-1]), prefix, depth + 1)
        out = []
        for name, child in (schema.get("properties") or {}).items():
            dotted = f"{prefix}{name}"
            out.append(dotted)
            out.extend(self._schema_fields(child, dotted + ".", depth + 1))
        if "items" in schema:
            out.extend(self._schema_fields(schema["items"], prefix, depth + 1))
        return out

    def body_owner(self, api: dict) -> str | None:
        for item in (api["fields"]["request"]["body"].get("content") or []):
            ref = (item.get("schema") or {}).get("$ref")
            if ref:
                return ref.rsplit("/", 1)[-1]
        return None

    def request_fields(self, api: dict, location: str) -> tuple | None:
        """Personal member names of a request part; None when its shape is not known (a body read but untyped)."""
        if location == "body":
            content = api["fields"]["request"]["body"].get("content") or []
            if any(not _typed(item.get("schema"), self.definitions) for item in content):
                return None
            fields = [field for item in content for field in self._schema_fields(item.get("schema"))]
        else:
            fields = [item["name"] for item in api["fields"]["request"]["parameters"] if item["in"] == location]
        owner = self.body_owner(api) if location == "body" else None
        return tuple(sorted({field for field in fields if self.types_of(field.rsplit(".", 1)[-1], owner)}))

    # ---------- per API ----------
    def run(self, entry: dict | None, handler: FuncV | None, api: dict) -> dict:
        if handler is None or handler.node is None:
            return {"status": "not_analyzed", "findings": [], "unresolved": []}
        framework = api["code"].get("framework")
        review = _Review(self, framework)
        frame = _Frame(handler.file, {}, set(), set(), api, 0, (), handler, self.tracer._ctx(handler))
        self._seed(handler, frame, api, framework)
        has_sources = any(self.request_fields(api, location) for location in ("body", "query", "path", "header", "cookie"))
        seeded = any(isinstance(item, Trace) for value in frame.vars.values() for item in value)
        body = handler.node.child_by_field_name("body")
        try:
            self.tracer.ev.begin_unit()
            if body is not None and body.type == "statement_block":
                returned = review.body(body, frame)
            else:
                returned = review.value(body, frame)
            if framework in ("nestjs", "fastify") and returned:      # the handler's return value is the response
                review.record(review.flatten(returned, body, handler.file.rel), {"kind": "response"}, frame, body)
        except (_Stop, BudgetExceeded, RecursionError):
            review.unresolved.add("analysis_limit")
        findings = list(review.findings.values())
        if entry:
            for finding in findings:
                if len(self.flows) < MAX_SCAN_FLOWS:
                    self.flows.append({"entry_api": entry, **finding})
        if not (seeded or has_sources or review.sourced or findings or review.touched and review.unresolved):
            return {"status": "not_analyzed", "findings": [], "unresolved": []}
        return {"status": "partial" if review.unresolved else "complete",
                "findings": findings, "unresolved": sorted(review.unresolved)}

    def _seed(self, handler: FuncV, frame, api: dict, framework: str) -> bool:
        src = handler.file.src
        params = param_patterns(handler.node)
        seeded = False
        if framework == "nestjs":
            for _, pattern, _, _, decorators in params:
                if pattern is None:
                    continue
                for decorator in decorators or []:
                    inner = decorator.named_children[0] if decorator.named_children else None
                    name = text(inner.child_by_field_name("function") if inner is not None and inner.type == "call_expression"
                                else inner, src).rsplit(".", 1)[-1] if inner is not None else ""
                    if name in ("Res", "Response"):
                        frame.responses.add(text(pattern, src))
                    location = NEST_SOURCES.get(name)
                    if location is None:
                        continue
                    args = inner.child_by_field_name("arguments") if inner.type == "call_expression" else None
                    key = string_value(args.named_children[0], src) if args is not None and args.named_children else None
                    line = line_of(decorator)
                    if key:
                        types = self.types_of(key, self.body_owner(api) if location == "body" else None)
                        frame.vars[text(pattern, src)] = frozenset({Trace(key, types, handler.file.rel, line)}) if types else frozenset()
                    else:
                        frame.vars[text(pattern, src)] = frozenset({Bag(location, handler.file.rel, line,
                                                                       fields=self.request_fields(api, location),
                                                                       owner=self.body_owner(api) if location == "body" else None)})
                    seeded = seeded or bool(frame.vars[text(pattern, src)])
        else:
            patterns = [pattern for _, pattern, *_ in params]
            if patterns and patterns[0] is not None:
                if patterns[0].type == "identifier":
                    frame.requests.add(text(patterns[0], src))
                else:
                    for prop in patterns[0].named_children:
                        name = text(prop, src).split(":")[0].strip()
                        if name in LOCATIONS:
                            local = text(prop, src).split(":")[-1].strip()
                            frame.vars[local] = frozenset({Bag(LOCATIONS[name], handler.file.rel, line_of(prop),
                                                               fields=self.request_fields(api, LOCATIONS[name]),
                                                               owner=self.body_owner(api) if name == "body" else None)})
            if len(patterns) > 1 and patterns[1] is not None and patterns[1].type == "identifier":
                frame.responses.add(text(patterns[1], src))
            seeded = bool(frame.requests) or any(frame.vars.values())
        return seeded

    def output(self) -> dict:
        return {"status": "ran", "rules": self.origin,
                "scope": "Personal request values of Node.js handlers followed through locals, destructuring, spread, "
                         "object literals, calls the static evaluator resolves and their return values, to logs, API "
                         "responses, databases and outbound HTTP calls in source. Per-API status and what was not read "
                         "are in each API's code.privacy_taint. Not runtime proof.",
                "flows": self.flows, "truncated": len(self.flows) >= MAX_SCAN_FLOWS}


def sink_sites(edges: list[dict], nodes: dict[str, dict]) -> dict:
    """Call sites linked to a database or an outbound HTTP target, by (file, line), in the privacy sink shape."""
    out: dict = {}
    for edge in edges:
        site = edge["evidence"][0] if edge.get("evidence") else None
        if not site or not site.get("line"):
            continue
        target = nodes.get(edge["to"]) if edge.get("to") else None
        if edge["kind"] == "database_access":
            detail = edge.get("database") or {}
            call = detail.get("repository_call") or {}
            out.setdefault((site["file"], site["line"]), {
                "kind": "database", "operation": detail.get("operation"), "repository": call.get("type_name"),
                **({"table": detail["tables"][0]["name"]} if detail.get("tables") else {}),
                **({"database": target.get("name") or target.get("host")} if target else {})})
        elif edge["kind"] == "http_call":
            detail = edge.get("http_call") or {}
            out.setdefault((site["file"], site["line"]), {
                "kind": "http", "method": detail.get("method"), "path": detail.get("path"),
                **({"target": target.get("name") or target.get("host")} if target else {})})
    return {key: {k: v for k, v in value.items() if v is not None} for key, value in out.items()}


def _typed(schema, definitions, depth: int = 0) -> bool:
    """A request body schema whose members are known all the way down: a property of unknown shape ({ user: ? })
    may hold personal fields, so the body's personal fields are not known then."""
    if not isinstance(schema, dict) or depth > 4:
        return False
    if "$ref" in schema:
        return _typed(definitions.get(schema["$ref"].rsplit("/", 1)[-1]), definitions, depth + 1)
    if schema.get("state") == "unresolved":
        return False
    if "properties" in schema:
        return all(_typed(child, definitions, depth + 1) or _scalar(child)
                   for child in schema["properties"].values())
    if "items" in schema:
        return _typed(schema["items"], definitions, depth + 1)
    return schema.get("type") not in ("object", None) or schema.get("additionalProperties") is False


def _scalar(schema) -> bool:
    kind = schema.get("type") if isinstance(schema, dict) else None
    kinds = kind if isinstance(kind, list) else [kind]
    return bool(kinds) and all(item in ("string", "integer", "number", "boolean", "null") for item in kinds)
