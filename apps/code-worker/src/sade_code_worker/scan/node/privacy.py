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
helper), and the analysis limits. A call is never judged by its name: what a package returns (bcrypt.hash,
jwt.sign) is not known, only Node's own crypto is modelled.
request path Express middleware and error handlers and Fastify route hooks in source are followed like the
             handler; request loggers, other packages, other hooks, Nest interceptors / filters / middleware keep
             the result partial (request_path, service_paths).
"""

from types import SimpleNamespace
import re
from dataclasses import dataclass, field, replace

from sade_code_worker.scan.node.engine.node_eval import ClassV, FuncV
from sade_code_worker.scan.node.engine.node_nest import NEST_NOT_TRACED, NEST_QUIET
from sade_code_worker.scan.node.engine.node_index import FUNCTION_TYPES, line_of, param_patterns, string_value, text
from sade_code_worker.scan.node.flows import BudgetExceeded

MAX_STEPS = 4000             # measured: the largest API of a 151-API app needs 2840 with call summaries (enter)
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
        "lodash.omit", "_.omit", "_.cloneDeep", "lodash.cloneDeep", "btoa", "atob", "util.format", "_.get", "lodash.get",
        "_.merge", "lodash.merge"}
# Node's own crypto module (the runtime, not a package): what its functions give back is fixed. A hash, HMAC,
# signature, derived key, ciphertext or comparison result is not the personal value it was made from; a decipher /
# decrypt gives the value back. Packages (bcrypt, jsonwebtoken, crypto-js ...) are not read: whatever they are
# called, a personal value handed to one makes the result partial (call_target_unresolved). jwt.sign(payload)
# returns a token anyone can decode.
CRYPTO_MODULES = {"crypto", "node:crypto"}
CRYPTO_ONE_WAY = {"createHash", "createHmac", "createCipheriv", "createCipher", "createSign", "createVerify", "sign",
                  "verify", "publicEncrypt", "privateEncrypt", "timingSafeEqual", "pbkdf2", "pbkdf2Sync", "scrypt",
                  "scryptSync", "hkdf", "hkdfSync", "hash"}
CRYPTO_GIVES_BACK = {"createDecipheriv", "createDecipher", "privateDecrypt", "publicDecrypt"}
# Code on the request path besides the handler (Express middleware and error handlers, Fastify route hooks) is
# followed like the handler when it is in source. Packages whose behaviour is fixed and that do not log or copy
# request values are passed over; request loggers and any other package or code the scan cannot read leave the
# result partial (it may log or send a personal value the trace never saw).
QUIET_MIDDLEWARE = {"cors", "helmet", "compression", "cookie-parser", "body-parser", "express", "express-session",
                    "csurf", "csrf-csrf", "lusca", "hpp", "express-mongo-sanitize", "xss-clean", "response-time",
                    "express-rate-limit", "express-slow-down", "rate-limiter-flexible", "express-brute", "multer",
                    "express-validator", "express-validator/check", "celebrate", "passport", "express-jwt",
                    "express-oauth2-jwt-bearer", "jwks-rsa", "express-openid-connect", "swagger-ui-express",
                    "serve-static", "method-override", "connect-timeout", "express-fileupload"}
REQUEST_LOGGERS = {"morgan", "pino-http", "express-winston", "express-pino-logger", "express-requests-logger",
                   "express-bunyan-logger"}
REQUEST_HOOKS = r"onRequest|preParsing|preValidation|preHandler|preSerialization|onSend|onResponse|onError|onTimeout|onRequestAbort"
ARRAY_CALLBACKS = {"map", "forEach", "filter", "find", "some", "every", "flatMap", "reduce", "then", "finally"}
STRING_METHODS = {"trim", "toLowerCase", "toUpperCase", "slice", "substring", "substr", "replace", "replaceAll",
                  "split", "concat", "padStart", "padEnd", "normalize", "toString", "valueOf", "join", "at", "charAt",
                  "match", "matchAll", "trimStart", "trimEnd", "toLocaleLowerCase", "toLocaleUpperCase", "repeat"}
# split / replace / match can leave the whole value (a separator or pattern not in it): kept, not a fragment
STRING_FRAGMENT = {"slice", "substring", "substr", "charAt", "at"}
# String methods that answer a question about the value (a boolean, a position, a code), not a part of it
VALUE_TESTS = {"includes", "startsWith", "endsWith", "indexOf", "lastIndexOf", "search", "localeCompare", "codePointAt",
               "charCodeAt", "isWellFormed"}
# Built-in collections a handler creates (new Map() / new Set() / [] / Array.from(...)): what goes in comes out.
COLLECTION_ADD = {"map": {"set"}, "set": {"add"}, "array": {"push", "unshift", "fill"}}
COLLECTION_READ = {"map": {"get", "keys", "values", "entries"}, "set": {"values", "keys", "entries"},
                   "array": {"pop", "shift", "values", "entries", "flat", "toReversed", "toSorted", "with"}}
COLLECTION_TEST = {"map": {"has", "delete", "clear"}, "set": {"has", "delete", "clear"}, "array": set()}
COLLECTION_TYPES = {"Map": "map", "WeakMap": "map", "Set": "set", "WeakSet": "set", "Array": "array"}
# Built-ins whose result still holds the value they were given (a number, a date, an error's message) and those
# that only answer a question about it. Neither drops a personal value without saying so.
VALUE_KEEPING = {"Math", "Date", "parseInt", "parseFloat", "Error", "TypeError", "RangeError", "SyntaxError",
                 "ReferenceError", "EvalError", "URIError", "AggregateError", "Symbol"}
VALUE_ASKING = {"isNaN", "isFinite", "Number.isNaN", "Number.isFinite", "Number.isInteger", "Array.isArray", "require"}
FUNCTION_LITERALS = ("arrow_function", "function_expression", "function")
# run the callback later with the extra arguments: setTimeout(fn, ms, a, b) calls fn(a, b)
CALLBACK_RUNNERS = {"setTimeout", "setInterval", "setImmediate", "queueMicrotask", "process.nextTick"}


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
    fragment: bool = False       # only a part of the value is left (slice, charAt, replace ...)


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
        self.thrown = frozenset()              # personal values thrown (or given to next(err)) and not caught here
        self.summaries: dict = {}              # (function, argument values) -> what a call of it did (enter)
        self.cut = False                       # a recursive call was cut short inside the call being read
        self.height = 0                        # deepest call depth reached inside the call being read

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
                out.add(replace(item, path=item.path[1:]))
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
                out.add(replace(item, path=()))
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
            if base and index is not None and index.type == "number":
                # email[0]: a character of a personal value, followed as a fragment; an element of an array of
                # objects (users[0].email) or of a request array keeps the member shape
                return frozenset(replace(item, fragment=True) if isinstance(item, Trace) and not item.path else item
                                 for item in base)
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
        if fn is not None and fn.type == "identifier" and callee in frame.nexts:
            self.thrown |= self.flatten(carried, node, frame.file.rel)   # next(err): on to the error handlers
            return frozenset()
        kind = frame.kinds.get(text(receiver_node, src)) if receiver_node is not None and receiver_node.type == "identifier" else None
        if kind is not None:
            local = text(receiver_node, src)
            if method in COLLECTION_ADD[kind] or kind == "array" and method == "splice":
                added = frozenset().union(*(values[2:] if method == "splice" else values)) if values else frozenset()
                frame.vars[local] = frame.vars.get(local, frozenset()) | added
                return frame.vars[local] if method in ("set", "add", "splice") else frozenset()
            if method in COLLECTION_READ[kind]:
                return receiver
            if method in COLLECTION_TEST[kind]:
                return frozenset()
            if method == "forEach" and kind in ("map", "set") and args and args[0].type in (
                    "arrow_function", "function_expression", "function"):
                return self.callback(args[0], receiver, frame)
        if method in ARRAY_CALLBACKS and args and args[0].type in ("arrow_function", "function_expression", "function"):
            return self.callback(args[0], receiver, frame) | (receiver if method in ("filter", "find") else frozenset())
        if method in ARRAY_CALLBACKS and args and receiver:
            # items.map(normalize): a function given by name runs on the elements like an inline one
            if text(args[0], src) in ("String", "Number", "Boolean"):
                return receiver if method in ("filter", "find", "some", "every") else self.flatten(receiver, node, frame.file.rel)
            given = self.e.resolve(args[0], frame)
            if isinstance(given, FuncV) and given.node is not None and given.node.type in FUNCTION_TYPES:
                result = self.enter(given, [receiver], frame, node)
                return result | (receiver if method in ("filter", "find") else frozenset())
        if method in STRING_METHODS and receiver:
            flat = self.flatten(receiver, node, frame.file.rel)
            if method in STRING_FRAGMENT:               # a part of the value is left: kept, marked fragment
                flat = frozenset(replace(item, fragment=True) if isinstance(item, Trace) else item for item in flat)
            return flat | carried
        # a function written in the call's arguments may run: read it with the variables around it
        from_callbacks = frozenset()
        runner = re.sub(r"\s+", "", callee) in CALLBACK_RUNNERS
        functions = [arg for arg in args if arg.type in FUNCTION_LITERALS]
        if functions:
            passed = frozenset().union(*(v for a, v in zip(args, values) if a.type not in FUNCTION_LITERALS)) \
                if runner else frozenset()
            for arg in functions:
                from_callbacks |= self.callback(arg, passed, frame)
        if runner:
            return frozenset()                         # a timer handle, not a value
        if fn is not None and fn.type == "identifier" and callee in frame.given:
            function, written = frame.given[callee]      # cb(x) where cb is a function the caller wrote in the call
            return self.callback(function, frozenset(), written, values)
        target = self.e.resolve(fn, frame)
        if isinstance(target, FuncV) and target.node is not None and target.node.type in FUNCTION_TYPES:
            return self.enter(target, values, frame, node)
        implementations = self.e.implementations(fn, frame)
        if implementations:                            # Nest providers behind an abstract class: every one is read
            return frozenset().union(*(self.enter(item, values, frame, node) for item in implementations))
        if implementations == [] and carried:
            self.unresolved.add("call_target_unresolved")
            return frozenset()
        if receiver and not carried:
            # a method of a personal value the scan does not model: what it returns is not known, never dropped quietly
            if method in VALUE_TESTS:
                return frozenset()                     # email.includes('@'): a boolean / position, not the value
            if method == "catch":
                return receiver                        # promise.catch(handler): the value it settles with passes on
            self.unresolved.add("call_target_unresolved")
            return frozenset()
        if not carried:
            if from_callbacks:
                self.unresolved.add("call_target_unresolved")   # a callback hands a personal value to code not read
            return frozenset()
        root = re.sub(r"\s+", "", callee)
        if node.type == "new_expression" and self.collection_kind(node, frame):
            return carried                             # new Map([['email', email]]) / new Set(emails)
        if root in PURE or root.split(".", 1)[0] in ("JSON", "Object", "Array", "Promise"):
            return self.flatten(carried, node, frame.file.rel) if root.startswith(("JSON.stringify", "String", "util.format")) \
                else carried
        crypto = self.crypto(fn, frame)
        if crypto == "one_way":
            return frozenset()
        if crypto == "gives_back":
            return self.flatten(carried, node, frame.file.rel)
        if root in VALUE_ASKING:
            return frozenset()
        library = self.e.library(fn, frame)
        if library is not None and library[0] == "@nestjs/common" and library[1][-1:] and library[1][-1].endswith("Exception"):
            return self.flatten(carried, node, frame.file.rel)  # new BadRequestException(email): its message is the value
        if root in VALUE_KEEPING or root.split(".", 1)[0] in VALUE_KEEPING:
            return self.flatten(carried, node, frame.file.rel)  # parseInt(phone), new Date(birthday), new Error(email)
        self.unresolved.add("call_target_unresolved")
        return frozenset()

    def collection_kind(self, node, frame) -> str | None:
        """new Map() / new Set() / [] / Array.from(..): a built-in collection whose methods are modelled."""
        if node is None:
            return None
        src = frame.file.src
        if node.type == "array":
            return "array"
        if node.type == "new_expression":
            constructor = node.child_by_field_name("constructor")
            name = text(constructor, src) if constructor is not None else ""
            if name in COLLECTION_TYPES and not isinstance(self.e.resolve(constructor, frame), (ClassV, FuncV)):
                return COLLECTION_TYPES[name]
        if node.type == "call_expression" and re.fullmatch(r"Array\.(?:from|of)|Object\.(?:keys|values|entries)",
                                                            text(node.child_by_field_name("function"), src) or ""):
            return "array"
        return None

    def crypto(self, fn, frame) -> str | None:
        """'one_way' / 'gives_back' for a call into Node's crypto module (crypto.createHash(...).update(v)), else None."""
        root = self.e.library(fn, frame)
        if root is None or root[0] not in CRYPTO_MODULES or not root[1]:
            return None
        if root[1][0] in CRYPTO_ONE_WAY or root[1][0] in ("webcrypto", "subtle") and root[1][-1] in ("digest", "encrypt", "sign"):
            return "one_way"
        if root[1][0] in CRYPTO_GIVES_BACK:
            return "gives_back"
        return None

    def callback(self, function, receiver: frozenset, frame, values: list | None = None) -> frozenset:
        """Run a function literal with the variables around it: its first parameter gets `receiver`, or every
        parameter its argument in `values`."""
        params = [pattern for _, pattern, *_ in param_patterns(function)]
        inner = _Frame(frame.file, dict(frame.vars), frame.requests, frame.responses, frame.api, frame.depth, frame.via,
                       frame.function, frame.ctx, frame.kinds, frame.nexts, dict(frame.given))
        for pattern, value in zip(params, values) if values is not None else \
                zip([pattern for pattern in params if pattern is not None][:1], [receiver]):
            if pattern is not None:
                self.assign(pattern, value, inner)
        body = function.child_by_field_name("body")
        result = self.body(body, inner) if body is not None and body.type == "statement_block" else self.value(body, inner)
        frame.vars.update({key: value for key, value in inner.vars.items() if key in frame.vars})
        return result

    def enter(self, target: FuncV, values: list, frame, node) -> frozenset:
        key = (target.file.rel, target.node.start_byte)
        if key in self.stack:
            self.cut = True
            return frozenset()
        if frame.depth + 1 > MAX_DEPTH:
            self.unresolved.add("analysis_limit")
            self.cut = True
            return frozenset()
        via = (*frame.via, (frame.file.rel, line_of(node), target.name or "(anonymous)"))
        # the same function called again with the same personal values (where they were read, not the call path) does
        # the same: its summary is replayed instead of reading it again
        arguments = node.child_by_field_name("arguments") if node.type in ("call_expression", "new_expression") else None
        callbacks = arguments is not None and any(
            child.type in FUNCTION_LITERALS or child.type == "identifier" and text(child, frame.file.src) in frame.given
            for child in arguments.named_children)
        shape = None if callbacks else (key, tuple(frozenset(_with_via(item, ()) for item in value) for value in values))
        summary = self.summaries.get(shape) if shape is not None else None
        if summary is not None and frame.depth + summary[5] <= MAX_DEPTH:
            self.tick()
            returned, unresolved, thrown, sourced, touched, height, first = summary
            self.height = max(self.height, frame.depth + height)
            self.unresolved |= unresolved
            self.thrown |= frozenset(_rebased(item, first, via) for item in thrown)
            self.sourced, self.touched = self.sourced or sourced, self.touched or touched
            return frozenset(_rebased(item, first, via) for item in returned)
        before = (set(self.unresolved), self.thrown, self.sourced, self.touched, self.cut, self.height)
        self.cut, self.height = False, frame.depth + 1
        try:
            returned = self._enter(target, values, frame, node, key, via)
        except _Stop:
            self.cut, self.height = before[4] or self.cut, max(before[5], self.height)
            raise
        if shape is not None and not self.cut:
            self.summaries[shape] = (returned, frozenset(self.unresolved - before[0]), self.thrown - before[1],
                                     self.sourced and not before[2], self.touched and not before[3],
                                     self.height - frame.depth, via)
        self.cut, self.height = before[4] or self.cut, max(before[5], self.height)
        return returned

    def _enter(self, target: FuncV, values: list, frame, node, key, via) -> frozenset:
        self.height = max(self.height, frame.depth + 1)
        inner = _Frame(target.file, {}, set(), set(), frame.api, frame.depth + 1, via, target, self.e.tracer._ctx(target))
        params = [pattern for _, pattern, *_ in param_patterns(target.node)]
        arguments = node.child_by_field_name("arguments") if node.type in ("call_expression", "new_expression") else None
        args = [child for child in arguments.named_children if child.type != "comment"] if arguments is not None else []
        for index, pattern in enumerate(params):
            if pattern is not None:
                bound = values[index] if index < len(values) else frozenset()
                self.assign(pattern, frozenset(_with_via(item, via) for item in bound), inner)
                if pattern.type == "identifier" and index < len(args) and len(args) == len(values):
                    if args[index].type in FUNCTION_LITERALS:            # g(email, k => log(k)): cb runs that function
                        inner.given[text(pattern, target.file.src)] = (args[index], frame)
                    elif args[index].type == "identifier" and text(args[index], frame.file.src) in frame.given:
                        inner.given[text(pattern, target.file.src)] = frame.given[text(args[index], frame.file.src)]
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
                        target = declarator.child_by_field_name("name")
                        kind = self.collection_kind(declarator.child_by_field_name("value"), frame)
                        if target is not None and target.type == "identifier":
                            if kind:
                                frame.kinds[text(target, frame.file.src)] = kind
                            else:
                                frame.kinds.pop(text(target, frame.file.src), None)
            elif t == "return_statement":
                value = frozenset().union(*(self.value(child, frame) for child in node.named_children)) \
                    if node.named_children else frozenset()
                returned |= value
            elif t == "throw_statement":
                for child in node.named_children:      # throw new Error(email): the error carries the value
                    self.thrown |= self.flatten(self.value(child, frame), child, frame.file.rel)
            elif t == "try_statement":
                outer, self.thrown = self.thrown, frozenset()
                block = node.child_by_field_name("body")
                if block is not None:
                    returned |= self.body(block, frame)
                handler = node.child_by_field_name("handler")
                if handler is not None:                # catch (e): what the block threw, caught here
                    caught, self.thrown = self.thrown, outer
                    parameter = handler.child_by_field_name("parameter")
                    if parameter is not None:
                        self.assign(parameter, caught, frame)
                    inner = handler.child_by_field_name("body")
                    if inner is not None:
                        returned |= self.body(inner, frame)
                else:
                    self.thrown |= outer
                final = node.child_by_field_name("finalizer")
                if final is not None:
                    body = final.child_by_field_name("body") or next(iter(final.named_children), None)
                    if body is not None:
                        returned |= self.body(body, frame)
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
            created = key not in self.findings
            entry = self.findings.setdefault(key, {
                "source": {"field": trace.field, "file": trace.file, "line": trace.line, "types": sorted(trace.types)},
                "sink": {**sink, "file": frame.file.rel, "line": line_of(node), "function": frame.function_name()},
                "via": [{"file": file, "line": line, "handler": handler} for file, line, handler in trace.via]})
            entry["source"]["types"] = sorted(set(entry["source"]["types"]) | set(trace.types))
            if created and trace.fragment:
                entry["fragment"] = True         # only a part of the value reaches the sink
            elif not trace.fragment:
                entry.pop("fragment", None)      # the whole value reaches it too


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
    kinds: dict = field(default_factory=dict)   # local name -> "map" / "set" / "array" (a built-in collection)
    nexts: set = field(default_factory=set)     # Express `next`: next(err) hands err to the error handlers
    given: dict = field(default_factory=dict)   # parameter -> (function literal passed for it, frame it was written in)

    def function_name(self) -> str:
        fv = self.function
        if fv is None:
            return "(handler)"
        owner = getattr(getattr(fv, "cls", None), "name", "") or ""
        return (owner + "." if owner else "") + (fv.name or "(anonymous)")


def request_path(adapter, op: dict) -> tuple[list, set]:
    """([(function, request parameter index, response parameter index, error parameter index or None)], reasons) for
    code on this API's request path besides the handler: followed when in source, a reason when it cannot be."""
    functions, reasons = [], set(adapter.unseen_paths.get(op.get("id"), ()))
    middleware, errors = adapter.middleware_descs.get(op.get("id"), ([], []))
    for d in middleware:
        if d.get("special"):
            continue
        func = d.get("func")
        if isinstance(func, FuncV) and func.node is not None:
            functions.append((func, 1, 2, 0) if d.get("error_handler") else (func, 0, 1, None))
        elif d.get("module") in REQUEST_LOGGERS:
            reasons.add("request_logger_not_traced")
        elif d.get("module") not in QUIET_MIDDLEWARE:
            reasons.add("middleware_not_traced")
    for d in errors:
        func = d.get("func")
        if isinstance(func, FuncV) and func.node is not None:
            functions.append((func, 1, 2, 0))
        elif d.get("requires") != "celebrate":
            reasons.add("middleware_not_traced")
    for func in adapter.hook_funcs.get(op.get("id"), ()):
        functions.append((func, 0, 1, None))
    wrapper = adapter.wrapper_funcs.get(op.get("id"))          # route('x', h): the wrapper's own code runs too
    if isinstance(wrapper, FuncV) and wrapper.node is not None:
        functions.append((wrapper, 0, 1, None))
    return functions, reasons


def _async(function) -> bool:
    return any(child.type == "async" for child in function.children)


def async_throws(packages, files: dict) -> dict:
    """{package directory: whether a throw in an async Express handler reaches the error handlers}: Express 5 passes the
    rejection on, Express 4 does only with express-async-errors imported (a version not known: not shown)."""
    from sade_code_worker.scan.node.gateway import _major
    out = {}
    for package in packages:
        if "express" not in package.frameworks:
            continue
        major = _major(package.manifest, "express")
        prefix = "" if package.directory == "." else package.directory + "/"
        patched = any(rel.startswith(prefix) and re.search(r"\.[cm]?[jt]sx?$", rel) and re.search(
            r"""['"]express-async-errors['"]""", raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray))
            else str(raw or "")) for rel, raw in files.items())
        out[package.directory] = major is not None and major >= 5 or patched
    return out


def _plugin_scoped(src: str, receiver: str) -> bool:
    """addHook on `receiver` is encapsulated in a plugin: the receiver is a function parameter (the plugin's instance),
    not an instance the file creates, and the file does not use fastify-plugin (which lifts hooks to the parent)."""
    name = re.escape(receiver)
    if "fastify-plugin" in src or re.search(r"\b" + name + r"\s*=\s*(?:await\s+)?(?:[\w$.]*[Ff]astify\s*\(|require\s*\(\s*['\"]fastify['\"]\s*\)\s*\()", src):
        return False
    return bool(re.search(r"(?:\bfunction\b[^(]*\(|[(,])\s*" + name + r"\s*[:,)=]|\b" + name + r"\s*=>", src))


# A Fastify hook that reads no request value but the URL: it can only expose what the URL carries (path and query
# parameters), so it keeps the result partial only for an API that takes some
HOOK_READS_URL = "hook_reads_url"
# ... and this API's URL may carry a personal value: hook_not_traced, and the API takes personal data
HOOK_URL_PERSONAL = "hook_url_personal"
# request properties that carry no request value (headers only read by a literal name, never the credentials)
_HOOK_SAFE_PROPS = {"id", "method", "routeOptions", "routerPath", "routeConfig", "hostname", "host", "ip", "ips",
                    "protocol", "log", "is404", "server", "headers"}
_HOOK_PAYLOAD_THIRD = {"preParsing", "preSerialization", "onSend", "onError"}


def _hook_reads(src: str, start: int, hook: str) -> str:
    """What an inline addHook function (the argument after the hook name at `start`) reads from the request: "none"
    (only properties that carry no request value), "url" (those and request.url) or "values" (anything else, or a
    function not written inline: not read)."""
    head = re.match(r"\s*,\s*(?:async\s+)?(?:function\b[^(]*\(([^)]*)\)|\(([^)]*)\)|([\w$]+))\s*(?::[^={]*)?(=>)?\s*\{",
                    src[start:])
    if head is None or (head.group(1) is None and not head.group(4)):
        return "values"
    params = [re.match(r"\s*([\w$]*)", item).group(1) for item in (head.group(1) or head.group(2) or head.group(3)).split(",")]
    depth, end = 0, None
    for index in range(start + head.end() - 1, min(len(src), start + head.end() + 20000)):
        depth += {"{": 1, "}": -1}.get(src[index], 0)
        if depth == 0:
            end = index
            break
    if end is None or not params or not params[0]:
        return "values"
    body = src[start + head.end():end]
    if re.search(r"\barguments\b|\.request\b", body):
        return "values"
    if hook in _HOOK_PAYLOAD_THIRD and len(params) > 2 and params[2]:
        rest = re.sub(r"\breturn\s+" + re.escape(params[2]) + r"\s*;?|\bdone\s*\(\s*null\s*,\s*" + re.escape(params[2])
                      + r"\s*\)", "", body)
        if re.search(r"(?<![\w$.])" + re.escape(params[2]) + r"\b", rest):
            return "values"
    reads = "none"
    for use in re.finditer(r"(?<![\w$.])" + re.escape(params[0]) + r"\b(\s*\??\.\s*([\w$]+))?", body):
        prop = use.group(2)
        if prop == "url":
            reads = "url"
        elif prop not in _HOOK_SAFE_PROPS:
            return "values"
        elif prop == "headers":
            name = re.match(r"\s*(?:\??\.\s*([\w$]+)|\[\s*['\"]([\w-]+)['\"]\s*\])", body[use.end():])
            if name is None or (name.group(1) or name.group(2)).lower() in {"authorization", "cookie", "proxy-authorization"}:
                return "values"
    return reads


def service_paths(files: dict, service_of) -> dict:
    """{(service, framework): reasons} for code that runs on every request of a service and is declared outside the
    routes: Fastify addHook and the built-in request logger, NestJS global interceptors / filters / middleware and
    packages app.use() mounts in a Nest bootstrap file. A Fastify hook added inside an encapsulated plugin is keyed
    (service, "fastify", file): it runs for the routes registered through that file."""
    out: dict = {}
    for rel, raw in files.items():
        if not re.search(r"\.[cm]?[jt]sx?$", rel):
            continue
        src = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
        found = set()
        for at in re.finditer(r"\b([\w$]+)\s*\.addHook\s*\(\s*['\"`](" + REQUEST_HOOKS + r")['\"`]", src):
            reads = _hook_reads(src, at.end(), at.group(2))
            if reads == "none":
                continue                        # never reads request values: nothing to follow
            reason = HOOK_READS_URL if reads == "url" else "hook_not_traced"
            if _plugin_scoped(src, at.group(1)):
                # an encapsulated plugin's hook: only the routes registered through this file
                out.setdefault((service_of(rel), "fastify", rel), set()).add(reason)
            else:
                found.add(("fastify", reason))
        for options in re.finditer(r"\b[Ff]astify\s*\(\s*(\{[^;]*)", src, re.S):
            # the built-in request log (url with its query string) is on unless logger is false or it is disabled;
            # keyed by the instance it configures: (service, "fastify", "instance", file, line)
            if re.search(r"\blogger\s*:\s*(?!false\b)", options.group(1)) and not re.search(
                    r"\bdisableRequestLogging\s*:\s*true\b", options.group(1)):
                line = src.count("\n", 0, options.start()) + 1
                out.setdefault((service_of(rel), "fastify", "instance", rel, line), set()).add("request_logger_not_traced")
        for kind, key in (("Interceptors", "UseInterceptors"), ("Guards", "UseGuards"), ("Pipes", "UsePipes"),
                          ("Filters", "UseFilters")):
            for at in re.finditer(r"useGlobal" + kind + r"\s*\(", src):
                if any(name not in NEST_QUIET[key] for name in _call_argument_names(src, at.end())):
                    found.add(("nestjs", NEST_NOT_TRACED[key]))
        for at in re.finditer(r"\bprovide\s*:\s*APP_(INTERCEPTOR|GUARD|PIPE|FILTER)\b", src):
            key = {"INTERCEPTOR": "UseInterceptors", "GUARD": "UseGuards", "PIPE": "UsePipes", "FILTER": "UseFilters"}[at.group(1)]
            used = re.match(r"[^{}]*?\buse(?:Class|Value|Existing)\s*:\s*(?:new\s+)?([\w$]+)", src[at.end():])
            if used is None or used.group(1) not in NEST_QUIET[key]:     # useFactory, or a class of the app
                found.add(("nestjs", NEST_NOT_TRACED[key]))
        if re.search(r"\bimplements\s+[\w\s,]*\bNestMiddleware\b|\.apply\s*\([^;]*?\)\s*\.(?:forRoutes|exclude)\s*\(", src, re.S):
            found.add(("nestjs", "middleware_not_traced"))
        if "NestFactory" in src:
            imported = _imported_modules(src)
            for call in re.findall(r"\bapp\.use\s*\(\s*([\w$]+)", src):
                module = imported.get(call)
                if module in REQUEST_LOGGERS:
                    found.add(("nestjs", "request_logger_not_traced"))
                elif module not in QUIET_MIDDLEWARE:
                    found.add(("nestjs", "middleware_not_traced"))
        if found:
            service = service_of(rel)
            for framework, reason in found:
                out.setdefault((service, framework), set()).add(reason)
    return out


def _call_argument_names(src: str, start: int) -> list[str]:
    """First identifier of each top-level argument of the call whose `(` ends at `start` (new X(...) -> X)."""
    names, depth, current, i = [], 0, "", start
    while i < len(src) and len(current) < 2000:
        char = src[i]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                break
            depth -= 1
        if char == "," and depth == 0:
            names.append(current)
            current = ""
        else:
            current += char
        i += 1
    names.append(current)
    found = [re.match(r"\s*(?:new\s+)?([\w$]*)", item).group(1) for item in names if item.strip()]
    return found


def _imported_modules(src: str) -> dict:
    """Local name -> package of the file's imports (import x / import * as x / import { a as x } / require)."""
    names = {}
    for clause, module in re.findall(r"import\s+([^;]+?)\s+from\s+['\"]([^'\"]+)['\"]", src):
        for name in re.findall(r"([\w$]+)\s*(?=,|\}|$)", clause.strip()):
            names[name] = module
    for clause, module in re.findall(r"(?:const|let|var)\s+([^=;]+?)\s*=\s*require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", src):
        for name in re.findall(r"[\w$]+", clause):
            names[name] = module
    return names


def _prefixed(item, name: str):
    if isinstance(item, Bag):
        return item
    return replace(item, path=(name, *item.path))


def _rebased(item, first: tuple, via: tuple):
    """A value a replayed call gave back, with the call path of this call instead of the one it was read through."""
    if isinstance(item, Trace) and item.via[:len(first)] == first:
        return replace(item, via=(*via, *item.via[len(first):]))
    return item


def _with_via(item, via):
    if isinstance(item, Trace):
        return replace(item, via=via)
    return item


class NodePrivacy:
    def __init__(self, tracer, sinks: dict, definitions: dict, saved_rules: dict | None = None,
                 async_throws: dict | None = None):
        from sade_common.sensitive import effective
        self.tracer = tracer
        self.async_throws = async_throws or {}      # package directory -> an async handler's throw reaches the error handlers
        self.sinks = sinks
        self.definitions = definitions
        self.ruleset = effective(saved_rules)
        self.rules = {key: frozenset(value) for key, value in self.ruleset.names.items()}
        self.origin = "sade_common.sensitive" + (" + saved rules" if saved_rules else "")
        self.flows: list[dict] = []

    def _async_throws_reach(self, rel: str) -> bool:
        owner = max((d for d in self.async_throws if d == "." or rel.startswith(d + "/")), key=len, default=None)
        return owner is None or self.async_throws[owner]

    def types_of(self, name: str, owner: str | None = None, declared: str | None = None) -> frozenset:
        """Exact rule names, else compound ones (newEmail, userPhone: sade_common.sensitive Ruleset.source_types)."""
        key = name_key(name)
        if key == "name" and not person_type(owner):
            return frozenset()
        return self.ruleset.source_types(name, declared)

    def resolve(self, fn, frame):
        if fn is None or frame.ctx is None:
            return None
        try:
            return self.tracer.ev.deref(self.tracer._value(fn, frame.ctx))
        except Exception:
            return None

    def implementations(self, fn, frame):
        """Provider classes answering this.repository.find() (flows Providers); None when it is not such a call."""
        if fn is None or frame.ctx is None or not hasattr(self.tracer, "providers"):
            return None
        try:
            found = self.tracer.providers.implementations(
                self.tracer._value(fn, frame.ctx), SimpleNamespace(cls=None, this=getattr(frame.ctx, "this", None)))
        except Exception:
            return None
        return None if found is None else found[0]      # (methods, selected by a condition): the methods

    def library(self, fn, frame):
        if frame.ctx is None:
            return None
        root = self.tracer.library_root(self.tracer._value(fn, frame.ctx))
        return (root[0], tuple(name for name in root[1] if name not in ("()", "#"))) if root else None

    def url_personal(self, api: dict, handler: FuncV | None) -> bool:
        """Whether the URL of this API may carry a personal value: a path or query parameter whose name the rules
        classify, or a query the handler reads without a schema (personal unless every key it reads is shown and none
        is classified)."""
        params = ((api.get("fields") or {}).get("request") or {}).get("parameters") or []
        names = [p.get("name") for p in params if isinstance(p, dict) and p.get("in") in ("path", "query")]
        names += [a or b for a, b in re.findall(r"\{([^}]+)\}|:([\w$]+)", api.get("path") or "")]
        if any(self.types_of(str(name)) for name in names if name):
            return True
        keys = _query_keys(handler)
        if keys is None:                         # read without its keys shown: the schema's keys, else any key
            return not any(isinstance(p, dict) and p.get("in") == "query" for p in params)
        return any(self.types_of(key) for key in keys)

    # ---------- request shape from the converted API row ----------
    def _schema_fields(self, schema, prefix="", depth=0, kinds: dict | None = None) -> list[str]:
        """Dotted member names; kinds, when given, gets each one's declared scalar type (boolean, integer, ...)."""
        if not isinstance(schema, dict) or depth > 4:
            return []
        if "$ref" in schema:
            return self._schema_fields(self.definitions.get(schema["$ref"].rsplit("/", 1)[-1]), prefix, depth + 1, kinds)
        out = []
        for name, child in (schema.get("properties") or {}).items():
            dotted = f"{prefix}{name}"
            out.append(dotted)
            if kinds is not None and isinstance(child, dict) and isinstance(child.get("type"), str):
                kinds[dotted] = child["type"]
            out.extend(self._schema_fields(child, dotted + ".", depth + 1, kinds))
        if "items" in schema:
            out.extend(self._schema_fields(schema["items"], prefix, depth + 1, kinds))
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
            kinds: dict = {}
            fields = [field for item in content for field in self._schema_fields(item.get("schema"), kinds=kinds)]
        else:
            params = [item for item in api["fields"]["request"]["parameters"] if item["in"] == location]
            fields = [item["name"] for item in params]
            kinds = {item["name"]: (item.get("schema") or {}).get("type") for item in params}
        owner = self.body_owner(api) if location == "body" else None
        return tuple(sorted({field for field in fields
                             if self.types_of(field.rsplit(".", 1)[-1], owner, kinds.get(field))}))

    # ---------- per API ----------
    def run(self, entry: dict | None, handler: FuncV | None, api: dict, path: tuple = ((), ())) -> dict:
        """path: (functions on the request path besides the handler, reasons some of it cannot be followed)."""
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
            handled = False
            for func, request, response, error in path[0]:          # middleware, error handlers, route hooks
                around = _Frame(func.file, {}, set(), set(), api, 0, (), func, self.tracer._ctx(func))
                self._seed_positional(func, around, api, request, response)
                if error is not None:                   # an error handler: err is what the route threw
                    handled = True
                    patterns = [pattern for _, pattern, *_ in param_patterns(func.node)]
                    if len(patterns) > error and patterns[error] is not None:
                        review.assign(patterns[error], review.thrown, around)
                inner = func.node.child_by_field_name("body")
                if inner is not None and inner.type == "statement_block":
                    review.body(inner, around)
                elif inner is not None:
                    review.value(inner, around)
            if review.thrown and (not handled or framework == "express" and _async(handler.node)
                                  and not self._async_throws_reach(handler.file.rel)):
                # thrown with a personal value and no error handler in source takes it (the framework's own does), or
                # thrown in an async handler on Express 4: an unhandled rejection, not the error handlers'.
                # shortcut: next(err) in such a handler does reach them, not told apart; partial either way
                review.unresolved.add("thrown_value_unresolved")
        except (_Stop, BudgetExceeded, RecursionError):
            review.unresolved.add("analysis_limit")
        url_personal = HOOK_URL_PERSONAL in path[1]
        review.unresolved |= set(path[1]) - {HOOK_URL_PERSONAL} | ({"hook_not_traced"} if url_personal else set())
        findings = list(review.findings.values())
        if entry:
            for finding in findings:
                if len(self.flows) < MAX_SCAN_FLOWS:
                    self.flows.append({"entry_api": entry, **finding})
        stopped = "analysis_limit" in review.unresolved          # stopped before it could see what the API reads
        if not (seeded or has_sources or url_personal or stopped or review.sourced or findings
                or review.touched and review.unresolved):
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
            seeded = self._seed_positional(handler, frame, api, 0, 1)
        return seeded

    def _seed_positional(self, func: FuncV, frame, api: dict, request: int, response: int) -> bool:
        """(req, res) style parameters: the one at `request` is the request (or destructured from it), `response` the reply."""
        src = func.file.src
        patterns = [pattern for _, pattern, *_ in param_patterns(func.node)]
        if len(patterns) > request and patterns[request] is not None:
            if patterns[request].type == "identifier":
                frame.requests.add(text(patterns[request], src))
            else:
                for prop in patterns[request].named_children:
                    name = text(prop, src).split(":")[0].strip()
                    if name in LOCATIONS:
                        local = text(prop, src).split(":")[-1].strip()
                        frame.vars[local] = frozenset({Bag(LOCATIONS[name], func.file.rel, line_of(prop),
                                                           fields=self.request_fields(api, LOCATIONS[name]),
                                                           owner=self.body_owner(api) if name == "body" else None)})
        if len(patterns) > response and patterns[response] is not None and patterns[response].type == "identifier":
            frame.responses.add(text(patterns[response], src))
        if len(patterns) > response + 1 and patterns[response + 1] is not None and patterns[response + 1].type == "identifier":
            frame.nexts.add(text(patterns[response + 1], src))
        return bool(frame.requests) or any(frame.vars.values())

    def output(self) -> dict:
        return {"status": "ran", "rules": self.origin,
                "scope": "Personal request values of Node.js handlers followed through locals, destructuring, spread, "
                         "object literals, calls the static evaluator resolves and their return values, to logs, API "
                         "responses, databases and outbound HTTP calls in source. Per-API status and what was not read "
                         "are in each API's code.privacy_taint. Not runtime proof.",
                "flows": self.flows, "truncated": len(self.flows) >= MAX_SCAN_FLOWS}


def _query_keys(handler: FuncV | None) -> set | None:
    """Keys the handler reads from request.query: () when it does not read it, None when it reads it some way whose
    keys are not shown (the whole object passed on, a computed key, a query parameter of its own)."""
    if handler is None or handler.node is None:
        return set()
    src = text(handler.node, handler.file.src)
    patterns = [pattern for _, pattern, *_ in param_patterns(handler.node)]
    if patterns and patterns[0] is not None and patterns[0].type != "identifier":
        return None if re.search(r"\bquery\b", text(patterns[0], handler.file.src)) else set()
    request = text(patterns[0], handler.file.src) if patterns and patterns[0] is not None else None
    if not request:
        return set()
    keys = set()
    for use in re.finditer(r"(?<![\w$.])" + re.escape(request) + r"\s*\.\s*query\b", src):
        after, before = src[use.end():], src[:use.start()]
        key = re.match(r"\s*\??\.\s*([\w$]+)|\s*\[\s*['\"]([\w$-]+)['\"]\s*\]", after)
        if key:
            keys.add(key.group(1) or key.group(2))
            continue
        destructured = re.search(r"\{([^{}]*)\}\s*=\s*$", before)
        if destructured and re.match(r"\s*(?:as\s+[\w$.<>\[\]{}:;,\s]+?)?\s*[;\n)]", after):
            for item in destructured.group(1).split(","):
                name = re.match(r"\s*([\w$]+)", item)
                if name is None or "..." in item:
                    return None
                keys.add(name.group(1))
            continue
        return None
    return keys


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
