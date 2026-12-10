"""6-11 for Node.js: personal request values followed from each API handler to a log, the response, a database
or an outbound HTTP call. Own engine (the Java one, scan/spring_boot/privacy_flows.py, is not used); the rules are
the shared ones (sade_common.sensitive joined with the team's saved Data Types) and the output has the Java shape.

source       req.body.x / req.query.x / req.params.x / req.headers.x (members, destructuring, aliases of req.body),
             Nest @Body() dto fields, @Body('x') / @Query('x') / @Param('x') / @Headers('x') values;
             schema-backed personal fields of consumed Mongoose find/findOne/findById results (distinct DB origin)
propagation  assignment, destructuring, spread, object and array literals (an element keeps its members),
             template strings and +, string methods, function and method calls the evaluator resolves (arguments ->
             parameters, return values), callbacks of map / forEach / filter / then, writes to members
             (o.a.b = v) and to this inside methods (back to the object the method was called on), closures (they
             read and write their scope's variables), getters of object literals (run when the object is made,
             and again when a local's getter is read)
control flow branches, switch, ternaries, try / catch / finally and loops join the states that reach a point; a
             catch starts from any state its try block went through; a loop body is read again until its values
             stop changing (MAX_LOOP_PASSES, past it partial)
sinks        console / winston / pino / bunyan / log4js / Nest Logger calls, res.json / res.send / res.end / a Nest
             handler's return value, and the database and HTTP calls of code_flow (same call sites)
Anything not followed makes the API `partial` with the reason in `unresolved`, never `complete`:
dynamic property access with a computed key (obj[key]), eval / new Function, calls whose target is not known
(an own function the evaluator cannot name, a library function that is neither a known sink nor a known pure
helper), and the analysis limits. A call is never judged by its name: what a package returns is not known unless
the package is modelled (Node's own crypto, bcrypt / argon2 hashes, jsonwebtoken, date-fns, big.js, lodash helpers:
VALUE_PACKAGES).
request path Express middleware and error handlers and Fastify route hooks in source are followed like the
             handler; request loggers, other packages, other hooks, Nest interceptors / filters / middleware keep
             the result partial (request_path, service_paths).
"""

from types import SimpleNamespace
import copy
import re
from dataclasses import dataclass, field, replace

from sqlglot import exp, parse
from sqlglot.errors import ParseError, TokenError

from sade_code_worker.scan.node.engine.node_eval import ArrV, CallV, ClassV, Const, ExtV, FuncV, InstV, MemberV, ObjV
from sade_code_worker.scan.node.engine.node_nest import NEST_NOT_TRACED, NEST_QUIET
from sade_code_worker.scan.node.engine.node_index import FUNCTION_TYPES, line_of, param_patterns, pattern_names, \
    string_value, text
from sade_code_worker.scan.node.flows import BudgetExceeded, chain_continues

MAX_STEPS = 12000            # measured: the largest API of a 151-API app needs 2840 with call summaries (enter)
MAX_DEPTH = 20
MAX_FINDINGS = 32
MAX_SCAN_FLOWS = 2000
MAX_TRANSFORMATIONS = 32
MAX_SCAN_TRANSFORMATIONS = 2000
MAX_TRACE_TRANSFORMATIONS = 8
MAX_LOOP_PASSES = 6          # times a loop body (or a callback changing the variables around it) is read at most
LOOP_STATEMENTS = {"for_statement", "for_in_statement", "while_statement", "do_statement"}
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
# decrypt gives the value back. Other packages are read only when modelled (VALUE_PACKAGES: bcrypt / argon2 give a
# hash or a boolean, jwt.sign a token anyone can decode); any other package a personal value is handed to makes the
# result partial (call_target_unresolved).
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
# the part of an email address after "@" is its domain, not the person's address (s.slice(s.indexOf("@") + 1),
# s.split("@")[1], s.split("@").pop()); the part before it and the whole address stay email
EMAIL_TYPES = frozenset({"email"})
AFTER_AT_METHODS = {"slice", "substring", "substr"}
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
# methods that only answer whether / where a value is in a collection or string
MEMBERSHIP_TESTS = {"includes", "indexOf", "lastIndexOf", "has", "startsWith", "endsWith", "localeCompare"}
# packages whose functions are modelled: what they give back holds the value they were given (or only answers about it)
VALUE_PACKAGES = {"date-fns": "dates", "date-fns-tz": "dates", "big.js": "numbers", "decimal.js": "numbers",
                  "bignumber.js": "numbers", "lodash": "lodash", "lodash-es": "lodash", "bcrypt": "hash",
                  "bcryptjs": "hash", "argon2": "hash", "@node-rs/argon2": "hash", "@node-rs/bcrypt": "hash",
                  "jsonwebtoken": "jwt", "zod": "schema", "joi": "schema", "yup": "schema", "valibot": "schema",
                  "superstruct": "schema", "@sinclair/typebox": "schema"}
# mail packages: the call that sends, the argument holding the message, and the message members that leave
MAIL_CALLS = {"nodemailer": ({"sendMail"}, 0), "@sendgrid/mail": ({"send", "sendMultiple"}, 0),
              "resend": ({"send"}, 0), "postmark": ({"sendEmail", "sendEmailWithTemplate", "sendEmailBatch"}, 0),
              "mailgun.js": ({"create"}, 1), "@mailchimp/mailchimp_transactional": ({"send"}, 0)}
MAIL_FIELDS = {"to", "cc", "bcc", "replyto", "subject", "text", "html", "textbody", "htmlbody", "message",
               "personalizations", "templatemodel", "variables", "dynamictemplatedata"}
# db.transaction(tx => ...), prisma.$transaction(tx => ...), db.transaction().execute(tx => ...)
TRANSACTION_METHODS = {"transaction", "$transaction", "execute"}
# work handed to code that runs later: events to @OnEvent listeners, jobs to Bull @Process handlers
EVENT_PACKAGES = {"@nestjs/event-emitter", "eventemitter2"}
QUEUE_PACKAGES = {"bull", "bullmq", "@nestjs/bull", "@nestjs/bullmq"}
# schema validators: parse / validate give back the value they checked
SCHEMA_PASS = {"parse", "parseAsync", "safeParse", "safeParseAsync", "spa", "validate", "validateAsync", "validateSync",
               "cast"}
DRIZZLE_PREDICATES = {"eq", "ne", "gt", "gte", "lt", "lte", "and", "or", "not"}
ONE_WAY_PACKAGE_CALLS = {"hash", "hashSync", "compare", "compareSync", "verify", "genSalt", "genSaltSync", "needsRehash"}
JWT_PUBLIC_OPTIONS = {"subject", "issuer", "audience", "jwtid", "header"}
JWT_CONTROL_OPTIONS = {"algorithm", "expiresIn", "notBefore", "noTimestamp", "mutatePayload", "encoding",
                       "allowInsecureKeySizes", "allowInvalidAsymmetricKeyTypes"}
# New event evidence requires the actual package API, not the broader legacy no-Trace model above.
HASH_EVENT_CALLS = {
    "bcrypt": {"hash", "hashSync", "compare", "compareSync"},
    "bcryptjs": {"hash", "hashSync", "compare", "compareSync"},
    "@node-rs/bcrypt": {"hash", "hashSync", "compare", "compareSync", "verify"},
    "argon2": {"hash", "verify"},
    "@node-rs/argon2": {"hash", "hashSync", "verify"},
}
LODASH_PASS = {"pick", "omit", "get", "merge", "cloneDeep", "clone", "assign", "defaults", "pickBy", "omitBy",
               "uniq", "uniqBy", "compact", "flatten", "flattenDeep", "groupBy", "keyBy", "sortBy", "orderBy", "first",
               "last", "head"}
# Set methods (ES2024) on a personal Set: those giving a Set of its elements, those answering a question
SET_ALGEBRA = {"difference", "intersection", "union", "symmetricDifference"}
SET_TESTS = {"isSubsetOf", "isSupersetOf", "isDisjointFrom"}
COMPARISONS = {"===", "!==", "==", "!=", "<", ">", "<=", ">=", "instanceof", "in"}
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
class DocumentTag:
    model: object
    identity: tuple
    outer: tuple = ()            # where the actual document sits inside a wrapper (array elements add no key)
    shape: int | None = None     # the consumed query's expanded value shape; absent on legacy constructed values
    arrays: int = 0              # native array wrappers outside the selected document/query shape


@dataclass(frozen=True)
class Trace:
    field: str
    types: frozenset
    file: str
    line: int
    path: tuple = ()             # the personal value is this member path inside the traced object
    via: tuple = ()
    fragment: bool = False       # only a part of the value is left (slice, charAt, replace ...)
    uncertain: bool = False      # passed through code that may drop it, not read (a replacer that is not evaluated)
    document_tag: DocumentTag | None = None    # private: serialization belongs to this document, not its scalar members
    transformations: tuple = ()              # ordered static operations that still carry this source's value
    database_origin: tuple = ()             # model name, query identity, schema-field location; never lookup arguments
    database_unchanged: bool = False         # only the originally loaded field, cleared by explicit member assignment
    collections: tuple = ()                  # (member path, literal index or None for a query's homogeneous items)
    value_shape: int | None = None           # source-proven leaf shape, used only after selecting that scalar value


@dataclass(frozen=True)
class PendingRead:
    key: int
    outer: tuple = ()
    nested: bool = False                     # await does not recursively consume queries in objects/arrays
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
    outer: tuple = ()            # the container sits at this member path of the object being followed ({ ids: dto.ids })
    removed: tuple = ()          # dotted members overwritten since (dto.password = hash): no longer the request's


@dataclass(frozen=True)
class Marker:
    """A framework object handed to followed code: "request" / "response", a Nest ExecutionContext or ArgumentsHost
    ("host") and a Nest interceptor's CallHandler ("handler")."""
    kind: str


REQUEST, RESPONSE, HOST, HANDLER = Marker("request"), Marker("response"), Marker("host"), Marker("handler")
NEXT_REQUEST, NEXT_JSON = Marker("next_request"), Marker("next_json")
POSTGRES_IDENTIFIER = r'(?:[a-zA-Z_][a-zA-Z_0-9$]*|"[a-zA-Z_][a-zA-Z_0-9$]*")'
POSTGRES_INSERT = re.compile(
    rf'\s*INSERT\s+INTO\s+(?P<table>{POSTGRES_IDENTIFIER}(?:\.{POSTGRES_IDENTIFIER})?)\s*'
    r'\((?P<columns>[^()]+)\)\s+VALUES\s*\((?P<values>[^()]+)\)\s*;?\s*', re.IGNORECASE | re.ASCII)
POSTGRES_PARAMETER = re.compile(r"[1-9][0-9]{0,5}")
# request members that hold the URL: it carries the path and query parameters
URL_PROPS = {"url", "originalUrl", "path", "baseUrl"}
# rxjs operators: those that hand each value on unchanged, those whose callback's result replaces it
RX_KEEP = {"tap", "finalize", "filter", "take", "takeUntil", "delay", "timeout", "retry", "share", "shareReplay",
           "first", "last", "skip", "distinctUntilChanged", "defaultIfEmpty", "throwIfEmpty", "observeOn"}
RX_MAP = {"map", "switchMap", "mergeMap", "concatMap", "exhaustMap", "flatMap"}


def trace_source(trace: Trace) -> dict:
    """Only public source evidence; document identities stay inside the evaluator."""
    source = {"field": trace.field, "file": trace.file, "line": trace.line, "types": sorted(trace.types)}
    if trace.database_origin:
        model, _, schema_file, schema_line = trace.database_origin
        source.update(kind="database_document", model=model,
                      schema_field={"file": schema_file, "line": schema_line})
    return source


def operation_evidence(operation: tuple) -> dict:
    kind, library, call, file, line, _ = operation
    return {"kind": kind, "library": library, "call": call, "file": file, "line": line}


def transformation_event(trace: Trace, operation: tuple) -> dict:
    return {"source": trace_source(trace), "operation": operation_evidence(operation),
            "via": [{"file": file, "line": line, "handler": handler} for file, line, handler in trace.via],
            **({"fragment": True} if trace.fragment else {}), **({"uncertain": True} if trace.uncertain else {})}


class _Review:
    def __init__(self, engine, framework: str):
        self.e = engine
        self.framework = framework
        self.findings: dict = {}
        self.transformations: dict = {}       # source -> operation, independent of plaintext sink findings
        self.unresolved: set[str] = set()
        self.steps = 0
        self.stack: set = set()
        self.sourced = False                   # a personal request value was read
        self.touched = False                   # request data was read at all (a request part, its members)
        self.thrown = frozenset()              # personal values thrown (or given to next(err)) and not caught here
        self.summaries: dict = {}              # (function, argument values) -> what a call of it did (enter)
        self.cut = False                       # a recursive call was cut short inside the call being read
        self.height = 0                        # deepest call depth reached inside the call being read
        self.handled = frozenset()             # what the handler returned: a Nest interceptor's next.handle()
        self.reading: set = set()              # getters being read (a getter reading itself is not read again)
        self.dynamic_writes: set = set()       # (file, local) written under a key not known (o[k] = v)
        self.pending_reads: dict = {}          # exact query AST/context or a source async function's returned values
        self.consumed_reads: set = set()
        self.database_reviewed = False
        self.opaque_documents: set = set()     # source documents handed to code whose mutations are not followed
        self.document_serializers: set = set()
        self.unread_document_effects = False

    # ---------- values ----------
    def tick(self):
        self.steps += 1
        if self.steps > MAX_STEPS:
            self.unresolved.add("analysis_limit")
            raise _Stop()

    def pending(self, payload, via=()):
        key = len(self.pending_reads)
        self.pending_reads[key] = payload
        return frozenset({PendingRead(key, via=via)})

    def consume_reads(self, values, frame, depth=0):
        if depth > MAX_DEPTH:
            self.unresolved.add("analysis_limit")
            return frozenset()
        out = set()
        for item in values:
            if not isinstance(item, PendingRead) or item.outer or item.nested:
                out.add(item)
                continue
            self.consumed_reads.add(item.key)
            kind, payload = self.pending_reads[item.key]
            if kind == "return":
                returned, first = payload
                out |= self.consume_reads(frozenset(_rebased(value, first, item.via) for value in returned), frame, depth + 1)
                continue
            node, written, model, supported, shape_node = payload
            self.touched = True
            self.e.database_reads = True
            if not supported or not self.e.plain_mongoose_model(model):
                self.unresolved.add("mongoose_database_source_unresolved")
                continue
            sc = self.e._mongoose.sc
            shape = self.e.mongoose_query_shape(shape_node, written)
            if shape is None:
                self.unresolved.add("mongoose_database_source_unresolved")
                continue
            self.database_reviewed = True
            shape_key = len(self.e._query_shapes)
            self.e._query_shapes[shape_key] = shape
            name = sc.deref(sc.mongoose_model_ref(model)).get("title")
            identity = (written.file.rel, node.id)
            query_site = (written.file.rel, node.start_byte)
            tag = DocumentTag(model, identity, shape=shape_key)

            def fields(schema, path=(), evidence=None, depth=0, collections=(), field_model=model, boundary=(), peers=()):
                if depth > 12:
                    self.unresolved.add("mongoose_database_source_unresolved")
                    return
                evidence = next((entry for entry in schema.get("x-sade-evidence", [])
                                 if entry.get("rule") == "mongoose-schema-path"), evidence)
                component = schema.get("x-sade-mongoose-document")
                if component:
                    field_model = sc.mongoose_models.get(component)
                    if field_model is None or not self.e.plain_mongoose_model(field_model):
                        self.unresolved.add("mongoose_database_source_unresolved")
                        return
                    boundary = path
                field_name = sc.deref(sc.mongoose_model_ref(field_model)).get("title")
                if any(key in schema for key in ("anyOf", "oneOf", "allOf")):
                    for key in ("anyOf", "oneOf", "allOf"):
                        for child in schema.get(key, []):
                            fields(child, path, evidence, depth + 1, collections, field_model, boundary, peers)
                elif schema.get("type") == "array":
                    fields(schema.get("items", {}), path, evidence, depth + 1, (*collections, (path, None)), field_model, boundary, peers)
                elif schema.get("properties") is not None:
                    for key, child in schema["properties"].items():
                        if not child.get("writeOnly"):   # select:false fields are absent from ordinary reads
                            fields(child, (*path, key), evidence, depth + 1, collections, field_model, boundary,
                                   tuple(schema["properties"]))
                elif schema.get("type") not in {"string", "number", "integer", "boolean", "null"}:
                    self.unresolved.add("mongoose_database_source_unresolved")
                elif path:
                    if schema.get("x-sade-ref-model") or schema.get("type") == "null":
                        return                        # an unpopulated ObjectId is not its referenced person's address
                    types = self.e.types_of(path[-1], field_name if len(path) == len(boundary) + 1 else None,
                                            schema.get("type"))
                    types |= self.e.mongoose_postal_types(path, peers, name, schema)
                    if types and evidence and field_name:
                        self.sourced = True
                        value_shape = self.e.mongoose_register_shape(schema)
                        out.add(Trace(".".join(path), types, written.file.rel, line_of(node), path=path,
                                      via=item.via, document_tag=tag,
                                      database_origin=(field_name, query_site, evidence["file"], evidence["line"]),
                                      database_unchanged=True, collections=collections, value_shape=value_shape))

            fields(shape)
        return frozenset(out)

    def source_return(self, values, target, node, frame):
        # The source function runs, but its async result is still a Promise until the caller consumes it.
        via = (*frame.via, (frame.file.rel, line_of(node), target.name or "(anonymous)"))
        return self.pending(("return", (values, via)), via) if values and _async(target.node) else values

    def member(self, values: frozenset, name: str, node, file) -> frozenset:
        if any(isinstance(item, Trace) and any(not path for path, _ in item.collections) for item in values):
            if name != "length": self.unresolved.add("mongoose_array_property_unresolved")
            return frozenset()                         # every value at this actual collection shares its boundary
        out = set()
        for item in values:
            if isinstance(item, PendingRead):
                if item.outer and item.outer[0] == name:
                    out.add(replace(item, outer=item.outer[1:]))
                elif not item.outer:
                    self.unresolved.add("mongoose_unconsumed_read")
                continue
            if item == REQUEST:
                out |= self.request_part(name, node, file)
                continue
            if item == NEXT_REQUEST and name in {"body", "url", "nextUrl", "headers", "cookies"}:
                self.touched = True
                self.unresolved.add("request_fields_partial")
            if isinstance(item, Marker):
                continue
            if isinstance(item, Bag) and item.outer:
                if item.outer[0] == name:
                    out.add(replace(item, outer=item.outer[1:]))
                continue
            if isinstance(item, Bag):
                self.touched = True
                prefix = (*item.prefix, name)
                dotted = ".".join(prefix)
                if _gone(dotted, item.removed):
                    continue
                types = self.header_types(name, node, file) if item.location == "header" and len(prefix) == 1 \
                    else self.e.types_of(name, item.owner if len(prefix) == 1 else None)
                if not types and item.fields and dotted in item.fields:
                    # a member the request's schema lists as personal (people.name of a body owned by a person type)
                    types = self.e.types_of(name, item.owner) or frozenset({"personal"})
                if types:
                    self.sourced = True
                    out.add(Trace(dotted, types, file, line_of(node)))
                elif item.fields is None or any(field.startswith(dotted + ".") for field in item.fields):
                    out.add(Bag(item.location, file, line_of(node), prefix, item.fields, item.owner))
            elif item.path and item.path[0] == name:
                tag = item.document_tag
                if tag is not None:
                    tag = replace(tag, outer=tag.outer[1:]) if tag.outer else self.e.mongoose_selected_tag(tag, name)
                collections = tuple((path[1:], index) for path, index in item.collections if path[:1] == (name,))
                out.add(replace(item, path=item.path[1:], document_tag=tag, collections=collections))
            elif not item.path:
                out.add(item)                          # a member of a personal value (email.length, phone.number)
        return frozenset(out)

    def collection_items(self, values, index=None):
        out = set()
        for item in values:
            if isinstance(item, PendingRead):
                out.add(replace(item, nested=False))
                continue
            if not isinstance(item, Trace):
                out.add(item)
                continue
            root = next((position for position, (path, _) in enumerate(item.collections) if not path), None)
            if root is None:
                out.add(replace(item, fragment=True) if not item.path else item)
                continue
            expected = item.collections[root][1]
            if index is not None and expected is not None and index != expected:
                continue
            tag = item.document_tag
            if tag is not None and not tag.outer:
                tag = replace(tag, arrays=tag.arrays - 1) if tag.arrays else self.e.mongoose_selected_tag(tag, indexed=True)
            out.add(replace(item, collections=(*item.collections[:root], *item.collections[root + 1:]), document_tag=tag))
        return frozenset(out)

    def array_values(self, values, index=None, force=False):
        out = set()
        for item in values:
            if isinstance(item, Trace) and (item.database_origin or force):
                tag = replace(item.document_tag, arrays=item.document_tag.arrays + 1) if item.document_tag else None
                item = replace(item, collections=(((), index), *item.collections), document_tag=tag)
            elif isinstance(item, PendingRead):
                item = replace(item, nested=True)
            elif force and isinstance(item, Bag):
                self.unresolved.add("mongoose_array_operation_unresolved")
                continue                              # shortcut: unexpanded request containers need indexed field shapes
            out.add(item)
        return frozenset(out)

    def query_collection_call(self, method, args, receiver, node, frame):
        if method not in {"map", "filter", "find", "forEach", "some", "every"} or not args:
            self.unresolved.add("mongoose_array_operation_unresolved")
            return frozenset()
        elements = self.collection_items(receiver)
        function = args[0]
        if function.type in FUNCTION_LITERALS:
            target = FuncV(function, frame.file, {}, None, "(callback)", None)
            result = self.source_return(self.callback(function, elements, frame), target, node, frame)
        else:
            target = self.e.resolve(function, frame)
            if not isinstance(target, FuncV):
                self.unresolved.add("mongoose_array_operation_unresolved")
                return frozenset()
            result = self.source_return(self.enter(target, [elements], frame, node, direct=False), target, node, frame)
        if method in {"map", "filter", "find"} and any(isinstance(item, Trace) and
                any(not path and index is not None for path, index in item.collections) for item in receiver):
            # shortcut: literal callback results need per-index evaluation; merging them invents slot provenance.
            self.unresolved.add("mongoose_literal_array_callback_unresolved")
            return frozenset()
        if method == "map":
            return self.array_values(result, force=True)
        if method == "filter":
            return receiver
        if method == "find":
            return elements
        return frozenset()                             # forEach has no result; some/every return booleans

    def header_types(self, name: str, node, file) -> frozenset:
        types = self.e.types_of(name)
        if name.lower() != "authorization" or types:
            return types
        self.touched = True
        evidence = self.api.get("code", {}).get("auth_evidence") or {}
        if (evidence.get("mode") in {"required", "optional"}
                and {"authorization_header", "token_verification"} <= set(evidence.get("conditions") or [])
                and any(check.get("kind") == "credential_read" and check.get("file") == file
                        and check.get("line") == line_of(node) for check in evidence.get("checks") or [])):
            # Reuse the enabled field rule; authentication must not restore a disabled data type or rule.
            return self.e.types_of("access_token") & frozenset({"access_token"})
        self.unresolved.add("request_fields_partial")
        return frozenset()

    def request_part(self, name: str, node, file) -> frozenset:
        """request.body / .query / ... as a Bag, request.url as the personal path and query values it carries."""
        api = self.api
        if name in LOCATIONS:
            return frozenset({Bag(LOCATIONS[name], file, line_of(node), fields=self.e.request_fields(api, LOCATIONS[name]),
                                  owner=self.e.body_owner(api) if name == "body" else None)})
        if name in URL_PROPS:
            parts = frozenset({Bag(location, file, line_of(node), fields=self.e.request_fields(api, location))
                               for location in ("path", "query")})
            self.touched = True
            return self.flatten(parts, node, file)
        return frozenset()

    def flatten(self, values: frozenset, node, file) -> frozenset:
        """Every personal value an object carries, as plain values (a whole request body becomes its fields)."""
        out = set()
        for item in values:
            if isinstance(item, PendingRead):
                self.unresolved.add("mongoose_unconsumed_read")
                continue
            if isinstance(item, Marker):
                if item == REQUEST:        # the whole request: what its parts carry
                    out |= self.flatten(frozenset().union(*(self.request_part(name, node, file)
                                                            for name in ("body", "query", "params"))), node, file)
                continue
            if isinstance(item, Bag):
                if item.fields is None:
                    self.unresolved.add("request_fields_partial")
                    continue
                prefix = ".".join(item.prefix)
                for field in item.fields:
                    if _gone(field, item.removed):
                        continue
                    if not item.prefix or field.startswith(prefix + "."):
                        self.sourced = True
                        out.add(Trace(field, self.e.types_of(field.rsplit(".", 1)[-1], item.owner) or
                                      frozenset({"personal"}), item.file, item.line))
            else:
                if item.document_tag:
                    self.unresolved.add("mongoose_document_value_unresolved")
                    out.add(replace(item, path=(), document_tag=None, uncertain=True, collections=(), value_shape=None))
                else:
                    out.add(replace(item, path=(), collections=(), value_shape=None))
        return frozenset(out)

    def value(self, node, frame) -> frozenset:
        if node is None:
            return frozenset()
        self.tick()
        t, src = node.type, frame.file.src
        if t == "await_expression":
            values = self.value(next((child for child in node.named_children if child.type != "comment"), None), frame)
            if self.framework == "nextjs" and NEXT_JSON in values:
                self.touched = True
                return (values - {NEXT_JSON}) | self.request_part("body", node, frame.file.rel)
            return self.consume_reads(values, frame)
        if t in ("parenthesized_expression", "await_expression", "as_expression", "non_null_expression",
                 "satisfies_expression", "type_assertion"):
            return frozenset().union(*(self.value(child, frame) for child in node.named_children)) if node.named_children else frozenset()
        if t == "identifier":
            return frame.vars.get(text(node, src), frozenset())
        if t in ("this", "super"):                    # what the methods of this object put on it
            return frame.vars.get("this", frozenset())
        if t == "member_expression":
            base = node.child_by_field_name("object")
            prop = text(node.child_by_field_name("property"), src)
            if base is not None and text(base, src) in frame.requests and prop in LOCATIONS:
                return frozenset({Bag(LOCATIONS[prop], frame.file.rel, line_of(node),
                                      fields=self.e.request_fields(frame.api, LOCATIONS[prop]),
                                      owner=self.e.body_owner(frame.api) if prop == "body" else None)})
            if base is not None and text(base, src) in frame.requests and prop in URL_PROPS:
                return self.request_part(prop, node, frame.file.rel)
            held = self.value(base, frame)
            getter = frame.getters.get(text(base, src), {}).get(prop) \
                if base is not None and base.type == "identifier" else None
            if getter is not None and getter.id not in self.reading:
                # o.v of a local object with a getter v: it runs now
                self.reading.add(getter.id)
                try:
                    return self.member(held, prop, node, frame.file.rel) | \
                        self.callback(getter, frozenset(), frame, values=[], this=held)
                finally:
                    self.reading.discard(getter.id)
            return self.member(held, prop, node, frame.file.rel)
        if t == "subscript_expression":
            base = self.value(node.child_by_field_name("object"), frame)
            index = node.child_by_field_name("index")
            key = string_value(index, src) if index is not None else None
            if key is None and index is not None and index.type != "number" and base:
                keys = self.e.possible_keys(index, frame)       # obj[NAME.toLowerCase()], cookies[COOKIE[kind]]
                if keys and len(keys) > 1:
                    return frozenset().union(*(self.member(base, item, node, frame.file.rel) for item in keys))
                key = keys[0] if keys else None
            if key is not None:
                if node.child_by_field_name("object") is not None and \
                        text(node.child_by_field_name("object"), src) in frame.requests and key in LOCATIONS:
                    return frozenset({Bag(LOCATIONS[key], frame.file.rel, line_of(node),
                                          fields=self.e.request_fields(frame.api, LOCATIONS[key]))})
                return self.member(base, key, node, frame.file.rel)
            if base and index is not None and index.type == "number" and text(index, src) == "1" and \
                    _at_split(node.child_by_field_name("object"), src) is not None:
                return _domain_only(base)                  # email.split("@")[1]
            if base and index is not None and index.type == "number":
                # email[0]: a character of a personal value, followed as a fragment; an element of an array of
                # objects (users[0].email) or of a request array keeps the member shape
                number = text(index, src)
                if not re.fullmatch(r"\d+", number):
                    self.unresolved.add("mongoose_array_index_unresolved")
                    return frozenset()
                return self.collection_items(base, int(number))
            if any(isinstance(item, Trace) and any(not path for path, _ in item.collections) for item in base):
                self.unresolved.add("mongoose_array_index_unresolved")
                return frozenset()
            # obj[key] with a key not known: every value the object carries (flatten). That covers it when every
            # value sits at a member the trace placed it at (an object it built, members known); a request part, a
            # framework object, a personal value itself (email[i], a list of them) or an object written under a
            # key not known is still a dynamic read
            if base and (any(not isinstance(item, Trace) or not item.path for item in base) or
                         (frame.file.rel, _root_name(node.child_by_field_name("object"), src)) in self.dynamic_writes):
                self.unresolved.add("dynamic_property_access")
                self.touched = self.touched or any(isinstance(item, Bag) for item in base)
            return self.flatten(base, node, frame.file.rel)
        if t == "binary_expression":
            operator = node.child_by_field_name("operator")
            operator = operator.type if operator is not None else ""
            left = self.value(node.child_by_field_name("left"), frame)
            if operator in ("&&", "||", "??"):         # the right side may not run: the states join
                before = dict(frame.vars)
                right = self.value(node.child_by_field_name("right"), frame)
                frame.vars = _join([before, frame.vars])
            else:
                right = self.value(node.child_by_field_name("right"), frame)
            if operator in COMPARISONS:
                return frozenset()                     # a boolean, not the value
            if operator in ("&&", "||", "??"):
                return left | right                    # one of the operands, as it is
            return self.flatten(left, node, frame.file.rel) | self.flatten(right, node, frame.file.rel)
        if t == "ternary_expression":
            self.value(node.child_by_field_name("condition"), frame)
            before = dict(frame.vars)
            taken = self.value(node.child_by_field_name("consequence"), frame)
            after, frame.vars = frame.vars, dict(before)
            taken |= self.value(node.child_by_field_name("alternative"), frame)
            frame.vars = _join([after, frame.vars])
            return taken
        if t == "unary_expression" and node.child_by_field_name("operator") is not None and \
                node.child_by_field_name("operator").type in ("!", "typeof", "void", "delete"):
            self.value(node.child_by_field_name("argument"), frame)
            return frozenset()
        if t == "augmented_assignment_expression":     # s += email: s holds both now
            left = node.child_by_field_name("left")
            operator = node.child_by_field_name("operator")
            current, given = self.value(left, frame), self.value(node.child_by_field_name("right"), frame)
            result = current | given if operator is not None and operator.type in ("||=", "&&=", "??=") else \
                self.flatten(current, node, frame.file.rel) | self.flatten(given, node, frame.file.rel)
            self.assign(left, result, frame)
            return result
        if t == "array":                               # [req.body]: each element as it is (its members by name)
            values, parts, index, unknown_spread = frozenset(), [], 0, False
            for child in node.children:
                if child.type == ",": index += 1
                elif child.is_named and child.type != "comment":
                    held = self.value(child, frame)
                    unknown_spread |= child.type == "spread_element"
                    parts.append((index, held, unknown_spread))
            source_array = any(isinstance(item, Trace) and item.database_origin for _, held, _ in parts for item in held)
            for index, held, unknown in parts:
                if source_array and unknown:
                    self.unresolved.add("mongoose_array_operation_unresolved")
                    continue                           # a spread's length must be known before following later indices
                values |= self.array_values(held, index, force=source_array)
            return values
        if t in ("template_string", "unary_expression", "template_substitution"):
            return frozenset().union(*(self.flatten(self.value(child, frame), child, frame.file.rel)
                                       for child in node.named_children)) if node.named_children else frozenset()
        if t == "object":
            out = set()
            for pair in node.named_children:
                if pair.type == "pair":
                    key = pair.child_by_field_name("key")
                    name = string_value(key, src) or text(key, src)
                    found = self.value(pair.child_by_field_name("value"), frame)
                    if key.type != "computed_property_name":
                        out = set(_without(frozenset(out), name))   # { ...dto, password: hash }: the later key wins
                    for item in found:
                        out.add(_prefixed(item, name))
                elif pair.type == "shorthand_property_identifier":
                    name = text(pair, src)
                    out = set(_without(frozenset(out), name))
                    for item in frame.vars.get(name, frozenset()):
                        out.add(_prefixed(item, name))
                elif pair.type == "spread_element":
                    out |= self.value(pair, frame)
            for getter in _getters(node, src).items():   # { get v() { return email } }: v is what it returns
                name, function = getter
                found = self.callback(function, frozenset(), frame, values=[], this=frozenset(out))
                out = set(_without(frozenset(out), name)) | {_prefixed(item, name) for item in found}
            return frozenset(out)
        if t == "assignment_expression":
            result = self.value(node.child_by_field_name("right"), frame)
            self.assign(node.child_by_field_name("left"), result, frame)
            return result
        if t == "spread_element":
            values = frozenset().union(*(self.value(child, frame) for child in node.named_children))
            if any(isinstance(item, Trace) and item.document_tag and not item.document_tag.outer for item in values):
                self.unresolved.add("mongoose_document_spread_unresolved")
                return frozenset(replace(item, document_tag=None, uncertain=True) if isinstance(item, Trace) and
                                 item.document_tag and not item.document_tag.outer else item for item in values)
            return values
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
            name = text(target, src)
            parent = target.parent
            right = parent.child_by_field_name("value" if parent.type == "variable_declarator" else "right") \
                if parent is not None and parent.type in {"variable_declarator", "assignment_expression"} else None
            if right is not None:
                root_tag = any(isinstance(item, Trace) and item.document_tag and not item.document_tag.outer
                               for item in values)
                old_tag = any(isinstance(item, Trace) and item.document_tag and not item.document_tag.outer
                              for item in frame.vars.get(name, ()))
                fn = right.child_by_field_name("function") if right.type == "call_expression" else None
                serializer = fn is not None and fn.type == "member_expression" and \
                    text(fn.child_by_field_name("property"), src) in {"toJSON", "toObject"}
                if serializer:
                    receiver = fn.child_by_field_name("object")
                    held = self.lvalue(receiver, frame)
                    tagged = held not in (None, "dynamic") and any(isinstance(item, Trace) and item.document_tag and
                             item.document_tag.outer == held[1] for item in frame.vars.get(held[0], ()))
                    serializer = self.e.mongoose_document(receiver, frame) is not None or tagged
                current_model = self.e.mongoose_document(right, frame)
                if root_tag or current_model:
                    frame.plain_documents.discard(name)
                elif self.e.mongoose_plain_local(right, frame) or serializer or old_tag:
                    frame.plain_documents.add(name)
            frame.vars[name] = values
            frame.getters.pop(name, None)
            if REQUEST in values:
                frame.requests.add(name)
            if RESPONSE in values:
                frame.responses.add(name)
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
        elif target.type in ("member_expression", "subscript_expression"):
            values = frozenset(replace(item, database_unchanged=False) if isinstance(item, Trace) and
                               item.database_origin else item for item in values)
            found = self.lvalue(target, frame)
            if found == "dynamic":
                if values:
                    self.unresolved.add("dynamic_property_access")
                self.dynamic_writes.add((frame.file.rel, _root_name(target, src)))
                return
            if found is None:                      # make().x = email: an object that is not a local
                if any(isinstance(item, (Trace, Bag)) for item in values):
                    self.unresolved.add("object_mutation_unresolved")
                return
            key, path = found
            document = self.e.mongoose_document(target, frame)
            self.mongoose_alias_changed(key, path, document, frame)
            right = target.parent.child_by_field_name("right") if target.parent is not None and \
                target.parent.type == "assignment_expression" else None
            shape = self.e.mongoose_path_shape(document[1], document[2]) if document else None
            if shape is not None and right is not None:
                actual = self.e.resolve(right, frame)
                kind = shape.get("type")
                incompatible = kind == "array" and not isinstance(actual, ArrV) or \
                    kind == "object" and not isinstance(actual, ObjV) or \
                    kind not in {"array", "object"} and isinstance(actual, (ArrV, ObjV))
                if incompatible or any(self.e.mongoose_storage_path(document[1], (*document[2], *nested)) is None
                                       for nested, _ in self.keyed(values, target, frame.file.rel)):
                    self.opaque_documents.add((document[0].file.rel, document[0].node.id))
                    self.unresolved.add("mongoose_value_flow_unresolved")
                    return
            if path and path[-1] in {"toJSON", "toObject"}:
                base = target.child_by_field_name("object")
                document = self.e.mongoose_document(base, frame) or self.e.mongoose_value(self.e.resolve(base, frame))
                if document:
                    self.document_serializers.add((document[0].file.rel, document[0].node.id))
            old = frame.vars.get(key, frozenset())
            if old and len(path) == 1 and self.overwrites(target, key, path[0], frame):
                old = _without(old, path[0])            # obj.password = hash: the earlier value is gone from obj
            placed = _placed(values, path)
            if document:
                placed = _documented(placed, document, path[:-len(document[2])] if document[2] else path)
            if values or old is not frame.vars.get(key):
                frame.vars[key] = old | placed
            if key in frame.watched and path:
                frame.watched[key] |= placed

    def lvalue(self, node, frame):
        """(local, member path) a write to `node` lands in: o.inner.e -> ("o", ("inner", "e")), this.e -> ("this",
        ("e",)); an element (o[0]) adds no member. "dynamic" for a computed key not known, None for an object that
        is not a local (a call's result)."""
        src, path = frame.file.src, []
        while True:
            if node.type in ("parenthesized_expression", "non_null_expression", "as_expression",
                             "satisfies_expression") and node.named_children:
                node = node.named_children[0]
            elif node.type == "member_expression":
                path.insert(0, text(node.child_by_field_name("property"), src))
                node = node.child_by_field_name("object")
            elif node.type == "subscript_expression":
                index = node.child_by_field_name("index")
                if index is None or index.type != "number":
                    name = string_value(index, src) if index is not None else None
                    if name is None and index is not None:
                        name = self.e.literal(index, frame)
                    if name is None:
                        return "dynamic"
                    path.insert(0, name)
                node = node.child_by_field_name("object")
            else:
                break
            if node is None:
                return None
        if node.type == "identifier":
            return text(node, src), tuple(path)
        if node.type in ("this", "super"):
            return "this", tuple(path)
        return None

    def store(self, node, values: frozenset, frame) -> None:
        """What a method called on `node` added to its object (this.e = v inside it) goes back to that object."""
        found = self.lvalue(node, frame) if node is not None else None
        if found is None or found == "dynamic":
            if any(isinstance(item, (Trace, Bag)) for item in values):
                self.unresolved.add("object_mutation_unresolved")
            return
        key, path = found
        placed = _placed(values, path)
        document = self.e.mongoose_document(node, frame)
        self.mongoose_alias_changed(key, path, document, frame)
        if document:
            placed = _documented(placed, document, path[:-len(document[2])] if document[2] else path)
        frame.vars[key] = frame.vars.get(key, frozenset()) | placed
        if key in frame.watched:
            frame.watched[key] |= placed

    def mongoose_alias_changed(self, key, path, document, frame):
        identities = {item.document_tag.identity for item in frame.vars.get(key, ())
                      if isinstance(item, Trace) and item.document_tag and len(path) > len(item.document_tag.outer)
                      and path[:len(item.document_tag.outer)] == item.document_tag.outer}
        if document:
            identities.add((document[0].file.rel, document[0].node.id))
        for identity in identities:
            if any(local != key and any(isinstance(item, Trace) and item.document_tag and
                                       item.document_tag.identity == identity for item in held)
                   for local, held in frame.vars.items()):
                self.opaque_documents.add(identity)
                self.unresolved.add("mongoose_value_flow_unresolved")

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
        if method == "pipe" and receiver_node is not None and args:
            piped = self.rx_pipe(args, receiver, frame)
            if piped is not None:
                return piped
        if any(isinstance(item, Marker) for item in receiver):
            handled = self.framework_call(method, args, receiver, node, frame)
            if handled is not None:
                return handled
        if self.framework == "nextjs" and method == "query":
            library = self.e.library(fn, frame)
            if library and library[0] == "pg":
                self.next_postgres_query(args, node, frame)
                return frozenset()
        values = [self.value(arg, frame) for arg in args]
        carried = frozenset().union(*values) if values else frozenset()
        read = self.e.mongoose_read(node, frame)
        if read is not None:
            model, primary, supported = read
            if primary == node:
                sink = self.e.live_sink(node, frame)
                if sink is not None:
                    self.record(self.flatten(carried, node, frame.file.rel), sink, frame, node)
            pending = next((item for item in receiver if isinstance(item, PendingRead) and not item.outer), None)
            payload = ("query", (node, frame, model, supported, node))
            if pending is not None:
                self.pending_reads[pending.key] = payload
                return frozenset({pending})
            return self.pending(payload, frame.via)
        pending = next((item for item in receiver if isinstance(item, PendingRead) and not item.outer), None)
        if pending is not None and method == "exec" and not args and self.pending_reads[pending.key][0] == "query":
            _, (_, written, model, supported, shape_node) = self.pending_reads[pending.key]
            self.pending_reads[pending.key] = ("query", (node, written, model, supported, shape_node))
            return frozenset({pending})
        document = self.e.mongoose_document(node if node.type == "new_expression" else receiver_node, frame)
        if method == "save" and document is None:
            value = self.e.resolve(receiver_node, frame)
            if isinstance(value, CallV) and any(key in self.consumed_reads and kind == "query" and
                    payload[0].id == value.node.id for key, (kind, payload) in self.pending_reads.items()):
                # shortcut: consumed query aliases need a document link before their save paths can be proved.
                self.unresolved.add("mongoose_value_flow_unresolved")
                return frozenset()
        if method == "save" and receiver_node is not None and document is None and self.e.mongoose_value(
                self.e.resolve(receiver_node, frame)):
            self.unresolved.add("mongoose_value_flow_unresolved")
            return frozenset()                         # a rejected Promise/generator candidate is not a fallback sink
        if document and node.type == "new_expression":
            if len(args) <= 1 and self.e.plain_mongoose_model(document[1]):
                return _documented(self.mongoose_values(carried, document[1], node, frame, args[0] if args else None), document)
            self.unresolved.add("mongoose_value_flow_unresolved")
            return frozenset()
        if document and not document[2] and method == "save":
            identity = (document[0].file.rel, document[0].node.id)
            if args or self.unread_document_effects or identity in self.opaque_documents or not self.e.plain_mongoose_model(document[1]):
                self.unresolved.add("mongoose_value_flow_unresolved")
                return frozenset()
            sink = self.e.live_sink(node, frame)
            if sink is not None:
                stored = self.mongoose_values(receiver, document[1], node, frame)
                for path, trace in self.keyed(stored, node, frame.file.rel):
                    if trace.database_unchanged and trace.database_origin[1] == (
                            document[0].file.rel, document[0].node.start_byte) and tuple(trace.field.split(".")) == path:
                        continue                       # a loaded field is not evidence that save changed that path
                    self.record(frozenset({trace}), {**sink, **({"column": ".".join(path)} if path else {})}, frame, node)
                return self.pending(("return", (_documented(stored, document), frame.via)), frame.via)
        if document and not document[2] and method in {"toJSON", "toObject"}:
            if args or (document[0].file.rel, document[0].node.id) in self.opaque_documents | self.document_serializers:
                self.unresolved.add("mongoose_serialization_unresolved")
                return frozenset()
            return self.serialized(_documented(receiver, document), method)
        if (document is None or document[2]) and method in {"toJSON", "toObject"} and receiver:
            tags = {item.document_tag for item in receiver if isinstance(item, Trace)}
            whole = len(tags) == 1 and None not in tags and not next(iter(tags)).outer
            array = any(isinstance(item, Trace) and any(not path for path, _ in item.collections) for item in receiver)
            if whole and not array and not args and not isinstance(self.e.resolve(receiver_node, frame), (ArrV, ObjV)) and \
                    frame.kinds.get(text(receiver_node, src)) != "array":
                return self.serialized(receiver, method)
            if whole:
                self.unresolved.add("mongoose_serialization_unresolved")
                return frozenset()
        if document and document[2] and self.e.mongoose_array(document):
            if method in {"push", "unshift", "splice"}:
                if not self.e.plain_mongoose_model(document[1]) or method == "splice" and receiver:
                    self.opaque_documents.add((document[0].file.rel, document[0].node.id))
                    self.unresolved.add("mongoose_value_flow_unresolved")
                    return frozenset()
                added = frozenset().union(*(values[2:] if method == "splice" else values)) if values else frozenset()
                self.store(receiver_node, added, frame)
                return frozenset()                    # push returns a length; splice returns removed, not inserted values
            if method in MEMBERSHIP_TESTS:
                return frozenset()
        scalar = receiver and all(isinstance(item, Trace) and item.database_origin and not item.path and
                                  not item.collections and not item.document_tag for item in receiver)
        string_shape = self.e.mongoose_string_shape(receiver_node, frame) if scalar and method in STRING_METHODS else None
        if scalar and method in STRING_METHODS and string_shape is False:
            self.unresolved.add("mongoose_scalar_shape_unresolved")
            return frozenset()                         # a known conversion takes precedence over the source leaf type
        leaf_string = string_shape is None and all(item.value_shape is not None and
            self.e._query_shapes[item.value_shape].get("type") == "string" for item in receiver if isinstance(item, Trace))
        if receiver and method in STRING_METHODS and (
                document and document[2] and (self.e.mongoose_path_shape(document[1], document[2]) or {}).get("type") == "string"
                or scalar and (string_shape is True or leaf_string)):
            flat = self.flatten(receiver, node, frame.file.rel)
            if method in STRING_FRAGMENT:
                flat = frozenset(replace(item, fragment=True) for item in flat)
            return flat | carried                       # a schema-proven scalar method is not a Model database call
        if any(isinstance(item, Trace) and item.database_origin and any(not path for path, _ in item.collections)
               for item in receiver):
            return self.query_collection_call(method, args, receiver, node, frame)
        site = (frame.file.rel, line_of(node))
        sink = self.e.live_sink(node, frame) if self.framework != "nextjs" and site in self.e.sinks else None
        if sink is not None:
            self.record(self.flatten(carried, node, frame.file.rel), sink, frame, node)
            return frozenset()
        if self.is_log(fn, node, frame):
            self.record(self.redacted(carried, fn, node, frame), {"kind": "log", "call": callee[-80:]}, frame, node)
            return frozenset()
        if self.is_response(fn, frame):
            safe = self.response_values(args, values, frame)
            self.record(self.flatten(safe, node, frame.file.rel), {"kind": "response"}, frame, node)
            return frozenset()
        mail = self.e.mail_call(fn, frame) if carried and fn is not None and fn.type == "member_expression" else None
        if mail is not None:                           # transport.sendMail({ to, subject, text }): sent out
            package, method_name, position = mail
            given = values[position] if position < len(values) else frozenset()
            sent = frozenset(trace for keys, trace in self.keyed(given, node, frame.file.rel)
                             if not keys or re.sub(r"[\W_]", "", keys[0]).lower() in MAIL_FIELDS)
            self.record(sent, {"kind": "http", "method": "SMTP" if package == "nodemailer" else "POST",
                               "call": method_name, "library": package}, frame, node)
            return frozenset()
        if fn is not None and fn.type == "identifier" and callee in frame.nexts:
            self.thrown |= self.flatten(carried, node, frame.file.rel)   # next(err): on to the error handlers
            return frozenset()
        kind = frame.kinds.get(text(receiver_node, src)) if receiver_node is not None and receiver_node.type == "identifier" else None
        field_kind = self.e.field_collection(receiver_node, frame) if kind is None else None
        if field_kind is not None and method in COLLECTION_ADD[field_kind] | COLLECTION_READ[field_kind] | \
                COLLECTION_TEST[field_kind] | {"splice", "delete", "clear", "forEach"}:
            # an instance's own Map / Set / array: kept in memory, not a sink; what it held before this request is
            # not this request's value
            return frozenset()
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
                result = self.enter(given, [receiver], frame, node, direct=False)
                return result | (receiver if method in ("filter", "find") else frozenset())
        if method in ("test", "exec") and receiver_node is not None and len(args) == 1 and \
                _regex(receiver_node, src) is not None:
            if method == "test":                      # /<html[\s>]/i.test(s): a boolean
                return frozenset()
            return frozenset(replace(item, fragment=True) if isinstance(item, Trace) else item
                             for item in self.flatten(carried, node, frame.file.rel))   # the match and its groups
        if method in ("replace", "replaceAll") and receiver_node is not None and len(args) == 2 and \
                args[1].type in FUNCTION_LITERALS:
            groups = _pattern_groups(args[0], src)
            if groups is not None:                     # text.replace(/{{(\w+)}}/g, (all, name) => vars[name])
                return self.replaced_with(args[1], groups, receiver, node, frame)
        if receiver and receiver_node is not None and _at_split(receiver_node, src) is not None and (
                method == "pop" and not args or method == "at" and len(args) == 1 and
                re.fullmatch(r"-\s*1|1", text(args[0], src).strip())):
            return _domain_only(receiver)              # email.split("@").pop(), .at(-1)
        if method in AFTER_AT_METHODS and receiver and len(args) == 1 and _after_at(args[0], receiver_node, src):
            return _domain_only(self.flatten(receiver, node, frame.file.rel))   # email.slice(email.indexOf("@") + 1)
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
            bind = self.e.transaction_handle(fn, method, frame) if method in TRANSACTION_METHODS else None
            for arg in functions:
                from_callbacks |= self.callback(arg, passed, frame, bind=bind)
        if runner:
            return frozenset()                         # a timer handle, not a value
        if fn is not None and fn.type == "identifier" and callee in frame.given:
            function, written = frame.given[callee]      # cb(x) where cb is a function the caller wrote in the call
            returned = self.callback(function, frozenset(), written, values)
            target = FuncV(function, written.file, {}, None, "(callback)", None)
            return self.source_return(returned, target, node, frame)
        target = self.e.resolve(fn, frame)
        this = receiver if receiver_node is not None else None
        if isinstance(target, FuncV) and target.node is not None and target.node.type in FUNCTION_TYPES:
            if any(child.type == "*" for child in target.node.children):
                self.unresolved.add("mongoose_database_source_unresolved")
                self.touched = True
                return frozenset()
            if self.e._mongoose.sc.mongoose_models and (target.is_bound or any(
                    default is not None and (index >= len(args) or text(args[index], src) == "undefined")
                    for index, _, _, default, _ in param_patterns(target.node))):
                self.unread_document_effects = True
            return self.source_return(self.enter(target, values, frame, node, this), target, node, frame)
        implementations = self.e.implementations(fn, frame)
        if implementations:                            # Nest providers behind an abstract class: every one is read
            return frozenset().union(*(self.enter(item, values, frame, node, this) for item in implementations))
        if fn is not None and fn.type == "member_expression" and carried and method in ("emit", "emitAsync", "add", "addBulk"):
            queued = self.handed_on(fn, method, args, values, frame, node)
            if queued is not None:
                return queued
        if fn is not None and fn.type == "member_expression" and (carried or receiver):
            dispatched = self.e.interface_methods(fn, frame)
            if dispatched:                             # deps.mailer.send(mail): every class implementing Mailer
                return frozenset().union(*(self.enter(item, values, frame, node, this) for item in dispatched))
        if isinstance(target, ClassV) and target.node is not None and node.type == "new_expression":
            # new Event({ userId }): its constructor in source is read; the instance holds what it was given
            ctor = next((m for m in self.e.tracer.ev.class_body_members(target) if m.type == "method_definition"
                         and self.e.tracer.ev.member_name(m, target.file.src) == "constructor"), None)
            if ctor is not None:
                self.enter(FuncV(ctor, target.file, {}, InstV(target, target.node, typed=True), "constructor", target),
                           values, frame, node)
            elif re.search(r"\bextends\b", text(target.node, target.file.src).split("{", 1)[0]) and carried:
                self.unresolved.add("call_target_unresolved")      # the inherited constructor is not read
            return self.document_plain_values(carried)
        if method in MEMBERSHIP_TESTS and receiver_node is not None and not (receiver & carried):
            return frozenset()                         # list.includes(email), set.has(id): a boolean or a position
        if callee.startswith("super.") and self.quiet_super(frame):
            return frozenset()                         # super.canActivate(context) of a package guard
        library = self.e.library(fn, frame)
        if (carried or receiver) and library is not None and library[1]:
            if library[0] == "drizzle-orm" and len(library[1]) == 1 and library[1][0] in DRIZZLE_PREDICATES:
                return self.document_plain_values(carried)  # SQL predicates retain bound values for the query sink.
            known = VALUE_PACKAGES.get(library[0].split("/", 1)[0] if not library[0].startswith("@") else library[0])
            name = library[1][-1]
            if known == "hash" and name in ONE_WAY_PACKAGE_CALLS:
                root = self.e.tracer.library_root(self.e.value_of(fn, frame))
                if root and root[1] == (name,) and name in HASH_EVENT_CALLS.get(library[0], ()):
                    kind = "hash" if name in {"hash", "hashSync"} else "compare"
                    # Hash options/salt are not the value hashed; comparisons consume their first two operands.
                    inputs = values[:1] if kind == "hash" else values[:2]
                    self.transformation(frozenset().union(*inputs), library, kind, node, frame)
                return frozenset()                     # bcrypt.hash(password) / compare: a hash or a boolean
            if known == "jwt" and name in ("sign", "verify", "decode"):
                return self.jwt_call(fn, name, args, values, node, frame)
            if known == "lodash" and re.match(r"is[A-Z]", name):
                return frozenset()
            if known == "lodash" and name in ("set", "setWith") and args and args[0].type == "identifier":
                local = text(args[0], src)            # set(obj, path, value): obj holds the value now
                frame.vars[local] = frame.vars.get(local, frozenset()) | carried
                return frame.vars[local]
            if known == "dates":                       # date-fns: isAfter / isValid answer, parseISO / format keep
                return frozenset() if re.match(r"is[A-Z]", name) else self.flatten(carried | receiver, node, frame.file.rel)
            if known == "numbers":                     # new Big(price).mul(qty): the number it was given
                return self.flatten(carried | receiver, node, frame.file.rel)
            if known == "lodash" and name in LODASH_PASS:
                return self.document_plain_values(carried)
            if known == "schema" and name in SCHEMA_PASS:
                return self.validated(name, carried, node, frame)
        if (carried or receiver) and fn is not None and fn.type == "member_expression" and \
                method in SCHEMA_PASS and self.e.schema_holder(fn.child_by_field_name("object"), frame):
            return self.validated(method, carried, node, frame)       # SCHEMAS[kind].safeParse(body)
        if carried or receiver:
            live = self.e.live_sink(node, frame)
            if live is not None:                       # a database / HTTP call code_flow did not reach from this API
                if self.framework == "nextjs" and live["kind"] == "database":
                    self.unresolved.add("database_value_flow_unresolved")
                else:
                    self.record(self.flatten(carried | receiver, node, frame.file.rel), live, frame, node)
                return frozenset()
        if callee not in PURE:
            self.opaque_documents |= {item.document_tag.identity for item in carried | receiver
                                      if isinstance(item, Trace) and item.document_tag}
            for argument in [*args, *([receiver_node] if receiver_node is not None else [])]:
                identities = self.e._mongoose.mongoose_serialization.instance_identities(self.e.resolve(argument, frame))
                if identities:
                    self.opaque_documents |= identities
                held = self.e.mongoose_document(argument, frame)
                if held:
                    self.opaque_documents.add((held[0].file.rel, held[0].node.id))
                    self.unresolved.add("mongoose_value_flow_unresolved")
        if implementations == [] and carried:
            self.unresolved.add("call_target_unresolved")
            return frozenset()
        if receiver and not carried:
            # a method of a personal value the scan does not model: what it returns is not known, never dropped quietly
            if method in VALUE_TESTS or method in SET_TESTS:
                return frozenset()                     # email.includes('@'): a boolean / position, not the value
            if method in SET_ALGEBRA:
                return receiver                        # ids.difference(owned): a Set of the values it held
            if method == "catch":
                return receiver                        # promise.catch(handler): the value it settles with passes on
            self.unresolved.add("call_target_unresolved")
            return frozenset()
        if not carried:
            if from_callbacks:
                self.unresolved.add("call_target_unresolved")   # a callback hands a personal value to code not read
            return frozenset()
        root = re.sub(r"\s+", "", callee)
        if root == "JSON.stringify" and args and not self.e.mongoose_response_safe(
                args[0], frame, self.opaque_documents | self.document_serializers,
                any(isinstance(item, Trace) and item.document_tag for item in values[0])):
            self.unresolved.add("mongoose_serialization_unresolved")
            return frozenset()
        if root == "JSON.stringify":
            values = [self.serialized(value) for value in values]
            carried = frozenset().union(*values) if values else frozenset()
        if root == "JSON.stringify" and len(args) > 1 and text(args[1], src) not in ("null", "undefined"):
            return self.stringified(values[0], args[1], node, frame)
        if root == "Object.assign" and args and args[0].type == "identifier" and \
                all(arg.type == "object" for arg in args[1:]):
            target_document = self.e.mongoose_document(args[0], frame)
            if target_document:
                self.opaque_documents.add((target_document[0].file.rel, target_document[0].node.id))
            local = text(args[0], src)                 # Object.assign(user, { password: hash }): later keys win
            current = frame.vars.get(local, frozenset())
            for arg, value in zip(args[1:], values[1:]):
                for pair in arg.named_children:
                    key = pair.child_by_field_name("key") if pair.type == "pair" else pair if \
                        pair.type == "shorthand_property_identifier" else None
                    name = (string_value(key, src) or text(key, src)) if key is not None else None
                    if name and self.overwrites(node, local, name, frame):
                        current = _without(current, name)
                current |= value
            frame.vars[local] = self.document_plain_values(current)
            return frame.vars[local]
        if library is not None and library[0] in QUIET_MIDDLEWARE and carried <= {REQUEST, RESPONSE}:
            return frozenset()                         # helmet(options)(req, res, next): a package that keeps to itself
        if node.type == "new_expression" and self.collection_kind(node, frame):
            return carried                             # new Map([['email', email]]) / new Set(emails)
        if root in PURE or root.split(".", 1)[0] in ("JSON", "Object", "Array", "Promise"):
            return self.flatten(carried, node, frame.file.rel) if root.startswith(("JSON.stringify", "String", "util.format")) \
                else self.document_plain_values(carried)
        crypto = self.crypto(fn, frame)
        if crypto == "one_way":
            root = self.e.tracer.library_root(self.e.value_of(fn, frame))
            path = root[1] if root else ()       # Keep factory calls: createHash.update is not createHash().update.
            position = None
            if len(path) >= 3 and path[0] in {"createHash", "createHmac"} and path[-1] == "update" and \
                    all(name == "()" for name in path[1::2]) and all(name == "update" for name in path[2::2]):
                position = 0
            elif path in {("hash",), ("subtle", "digest"), ("webcrypto", "subtle", "digest")}:
                position = 1
            if position is not None and len(values) > position:
                self.transformation(values[position], library, "hash", node, frame)
            return frozenset()
        if crypto == "gives_back":
            return self.flatten(carried, node, frame.file.rel)
        if root in VALUE_ASKING:
            return frozenset()
        if library is not None and library[0] == "@nestjs/common" and library[1][-1:] and library[1][-1].endswith("Exception"):
            return self.flatten(carried, node, frame.file.rel)  # new BadRequestException(email): its message is the value
        if root in VALUE_KEEPING or root.split(".", 1)[0] in VALUE_KEEPING:
            return self.flatten(carried, node, frame.file.rel)  # parseInt(phone), new Date(birthday), new Error(email)
        self.unresolved.add("call_target_unresolved")
        return frozenset()

    def replaced_with(self, function, groups: tuple, receiver: frozenset, node, frame) -> frozenset:
        """String.prototype.replace / replaceAll with a function: it runs for each match with (match, ...groups,
        offset, whole string[, named groups]) and what it returns goes in place of the match. The match and the
        groups are parts of the string, the offset a number; the result is the string and what the function
        returned."""
        whole = self.flatten(receiver, node, frame.file.rel)
        part = frozenset(replace(item, fragment=True) if isinstance(item, Trace) else item for item in whole)
        count, named = groups
        values = [part] * (count + 1) + [frozenset(), whole] + ([part] if named else [])
        returned = self.callback(function, frozenset(), frame, values=values)
        return whole | self.flatten(returned, node, frame.file.rel)

    # ---------- what passes through a replacer or a logger's redaction ----------
    def keyed(self, values: frozenset, node, file) -> list:
        """[(member path inside the value, the personal value at it)] for what an object carries."""
        out = []
        for item in values:
            if isinstance(item, Trace):
                out.append((item.path, replace(item, path=())))
            elif isinstance(item, Bag):
                if item.fields is None:
                    self.unresolved.add("request_fields_partial")
                    continue
                for field in item.fields:
                    parts = field.split(".")
                    if _gone(field, item.removed) or parts[:len(item.prefix)] != list(item.prefix):
                        continue
                    self.sourced = True
                    out.append(((*item.outer, *parts[len(item.prefix):]),
                                Trace(field, self.e.types_of(parts[-1], item.owner) or frozenset({"personal"}),
                                      item.file, item.line)))
            elif item == REQUEST:
                out.extend(((), trace) for trace in self.flatten(frozenset({item}), node, file))
        return out

    def stringified(self, value: frozenset, replacer, node, frame) -> frozenset:
        """JSON.stringify(value, replacer): an allow-list keeps only its keys; a replacer function is read for each
        key (a constant or masked value instead of the original: that key does not flow, or flows as a fragment);
        one that cannot be read keeps the value, marked uncertain."""
        pairs = self.keyed(value, node, frame.file.rel)
        allow = self.e.allow_list(replacer, frame)
        if allow is not None:
            return frozenset(trace for keys, trace in pairs if all(key in allow for key in keys))
        function = FuncV(replacer, frame.file, {}, None, "", None) if replacer.type in FUNCTION_LITERALS \
            else self.e.resolve(replacer, frame)
        if not isinstance(function, FuncV) or function.node is None or function.node.type not in FUNCTION_TYPES:
            return frozenset(replace(trace, uncertain=True) for _, trace in pairs)
        out = set()
        for keys, trace in pairs:
            verdicts = {self.e.replaced(function, key) for key in ("", *keys)}
            if "drop" in verdicts:
                continue
            if "unknown" in verdicts:
                trace = replace(trace, uncertain=True)
            if "fragment" in verdicts:
                trace = replace(trace, fragment=True)
            out.add(trace)
        return frozenset(out)

    def redacted(self, values: frozenset, fn, node, frame) -> frozenset:
        """What a log call writes once the logger's redaction (pino / Fastify `redact` paths, a winston format that
        deletes or masks keys) is applied; the values flattened."""
        rules = self.e.log_redaction(fn, frame)
        if not rules:
            return self.flatten(values, node, frame.file.rel)
        out = set()
        for keys, trace in self.keyed(values, node, frame.file.rel):
            verdict = next((how for path, how in rules if _path_match(path, keys)), None)
            if verdict == "drop":
                continue
            out.add(replace(trace, fragment=True) if verdict == "fragment" else trace)
        return frozenset(out)

    def overwrites(self, node, local: str, name: str, frame) -> bool:
        """Whether `local.name = v` here replaces the member for every path through this function: it is not inside a
        branch, a loop or a callback, or the only branch around it tests that member (if (dto.password) dto.password =
        hash: when it is not taken the member holds nothing). Otherwise the old value is kept too."""
        own = getattr(frame.function, "node", None)
        member = re.compile(r"(?<![\w$.])" + re.escape(local) + r"\s*\??\.\s*" + re.escape(name) + r"\b|(?<![\w$.])"
                            + re.escape(local) + r"\s*\[\s*['\"]" + re.escape(name) + r"['\"]")
        current, src = node, frame.file.src
        while current.parent is not None:
            parent = current.parent
            if parent.type in FUNCTION_TYPES:
                return parent == own
            if parent.type == "if_statement":
                condition = parent.child_by_field_name("condition")
                if current != parent.child_by_field_name("consequence") or condition is None or \
                        not member.search(text(condition, src)) or re.search(r"\|\||!(?!=)", text(condition, src)):
                    return False
            elif parent.type in ("else_clause", "for_statement", "for_in_statement", "while_statement", "do_statement",
                                 "switch_case", "switch_default", "ternary_expression", "catch_clause"):
                return False
            elif parent.type == "binary_expression" and current == parent.child_by_field_name("right"):
                return False
            current = parent
        return False

    def next_postgres_query(self, args, node, frame):
        """Map the values in an inline parameter array to the columns written by literal SQL."""
        query = string_value(args[0], frame.file.src) if len(args) == 2 else None
        bindings = _postgres_write_bindings(query) if query and len(query) <= 4000 else None
        if bindings and args[1].type == "array":
            table, writes, parameters = bindings
            parts = [child for child in args[1].children[1:-1] if child.type != "comment"]
            elements = parts[::2]
            if (parameters == set(range(len(elements)))
                    and all(child.is_named and child.type != "spread_element" for child in elements)
                    and all(child.type == "," for child in parts[1::2])):
                values = [self.value(element, frame) for element in elements]
                for column, position in writes:
                    sink = {"kind": "database", "operation": "write", "repository": "pg", "system": "postgresql",
                            "table": table, "column": column}
                    self.record(self.flatten(values[position], node, frame.file.rel), sink, frame, node)
                return
        values = [self.value(arg, frame) for arg in args]
        if any(values):
            self.unresolved.add("database_value_flow_unresolved")

    def mongoose_values(self, values, model, node, frame, source=None):
        kept = frozenset()
        actual = [self.e.resolve(source, frame)] if source is not None else None
        for path, trace in self.keyed(values, node, frame.file.rel):
            state = self.e.mongoose_storage_path(model, path, actual)
            if state is True:
                kept |= _placed(frozenset({replace(trace, document_tag=None)}), path)
            elif state is None:
                self.unresolved.add("mongoose_value_flow_unresolved")
        return kept

    def serialized(self, values, method="toJSON"):
        out = set()
        for item in values:
            tag = item.document_tag if isinstance(item, Trace) else None
            if tag is None:
                out.add(item)
                continue
            mask = self.e.mongoose_mask(tag.model, method, tag.shape)
            if self.unread_document_effects or tag.identity in self.opaque_documents | self.document_serializers or mask is None:
                self.unresolved.add("mongoose_serialization_unresolved")
                continue
            relative = item.path[len(tag.outer):]
            for origin, destination in mask:
                if origin == relative:
                    collections = []
                    for path, index in item.collections:
                        local = path[len(tag.outer):]
                        if path[:len(tag.outer)] == tag.outer and origin[:len(local)] == local:
                            suffix = len(origin) - len(local)
                            path = (*tag.outer, *destination[:len(destination) - suffix])
                        collections.append((path, index))
                    out.add(replace(item, path=(*tag.outer, *destination), document_tag=None, collections=tuple(collections)))
        return frozenset(out)

    def document_plain_values(self, values):
        if any(isinstance(item, Trace) and item.document_tag for item in values):
            self.unresolved.add("mongoose_document_value_unresolved")
        return frozenset(replace(item, document_tag=None, uncertain=True) if isinstance(item, Trace) and item.document_tag
                         else item for item in values)

    def response_values(self, args, values, frame):
        safe = frozenset()
        for arg, value in zip(args, values):
            tagged = any(isinstance(item, Trace) and item.document_tag for item in value)
            if self.e.mongoose_response_safe(arg, frame, self.opaque_documents | self.document_serializers, tagged):
                safe |= self.serialized(value)
            else:
                self.unresolved.add("mongoose_serialization_unresolved")
        return safe

    def framework_call(self, method: str, args: list, receiver: frozenset, node, frame) -> frozenset | None:
        """A method of a framework object (request, response, Nest context, CallHandler); None: not one of those."""
        src = frame.file.src
        out = set()
        if NEXT_REQUEST in receiver:
            if method == "json" and not args:
                out.add(NEXT_JSON)
            elif method in {"arrayBuffer", "blob", "formData", "text"}:
                self.touched = True
                self.unresolved.add("request_fields_partial")
        if HOST in receiver:
            if method in ("switchToHttp", "switchToRpc", "switchToWs"):
                out.add(HOST)
            elif method == "getRequest":
                out.add(REQUEST)
            elif method == "getResponse":
                out.add(RESPONSE)
            elif method == "getArgs":            # an HTTP call's arguments: [request, response, next]
                out |= {REQUEST, RESPONSE}
            elif method == "getArgByIndex":
                index = text(args[0], src) if args else ""
                out |= {REQUEST} if index == "0" else {RESPONSE} if index == "1" else set() if index == "2" else {REQUEST, RESPONSE}
            # getData / getContext / getClient of switchToRpc / switchToWs: on an HTTP call the response and next, no
            # request value
        if HANDLER in receiver and method == "handle":
            out |= self.handled
        if REQUEST in receiver and method in ("on", "once", "pipe", "read"):
            self.unresolved.add("request_fields_partial")    # the raw body stream, not its parsed fields
        if REQUEST in receiver and method in ("get", "header") and args:
            name = string_value(args[0], src)
            if name is None:
                self.unresolved.add("dynamic_property_access")
            else:
                types = self.header_types(name, node, frame.file.rel)
                if types:
                    self.sourced = self.touched = True
                    out.add(Trace(name, types, frame.file.rel, line_of(node)))
        if RESPONSE in receiver:
            values = self.response_values(args, [self.value(arg, frame) for arg in args], frame)
            if values:              # res.status(400).json(body), res.cookie('k', v), res.redirect(url): the reply
                self.record(self.flatten(values, node, frame.file.rel), {"kind": "response"}, frame, node)
            out.add(RESPONSE)
        if not out and not any(item for item in receiver if not isinstance(item, Marker)):
            return frozenset()      # another method of these objects (getHandler, req.is, res.headersSent ...)
        return frozenset(out) if out else None

    def rx_pipe(self, args: list, receiver: frozenset, frame) -> frozenset | None:
        """observable.pipe(map(fn), tap(fn), catchError(fn)): rxjs operators run their callback on each value."""
        current = receiver
        for arg in args:
            fn = arg.child_by_field_name("function") if arg.type == "call_expression" else None
            library = self.e.library(fn, frame) if fn is not None else None
            if library is None or not library[0].startswith("rxjs") or not library[1]:
                return None
            name = library[1][-1]
            inner = [child for child in arg.child_by_field_name("arguments").named_children if child.type != "comment"]
            given = inner[0] if inner else None
            if given is None or given.type not in FUNCTION_LITERALS:
                if inner and any(self.value(child, frame) for child in inner) or name not in RX_KEEP:
                    self.unresolved.add("call_target_unresolved")
                continue
            if name == "catchError":
                current = current | self.callback(given, self.thrown, frame)
            elif name in RX_MAP:
                current = self.callback(given, current, frame)
            else:
                self.callback(given, current, frame)
                if name not in RX_KEEP:
                    self.unresolved.add("call_target_unresolved")
        return current

    def validated(self, method: str, values: frozenset, node, frame) -> frozenset:
        values = self.document_plain_values(values)
        """schema.parse(v) gives v back; safeParse(v) gives { success, data: v } (validate: { value: v, error })."""
        if method in ("safeParse", "safeParseAsync", "spa"):
            return frozenset(_prefixed(item, "data") for item in self.flatten(values, node, frame.file.rel))
        if method in ("validate",) and self.e.library_name(node, frame) == "joi":
            return frozenset(_prefixed(item, "value") for item in self.flatten(values, node, frame.file.rel))
        return values

    def handed_on(self, fn, method: str, args: list, values: list, frame, node) -> frozenset | None:
        """eventEmitter.emit(name, payload) -> the @OnEvent(name) listeners; queue.add(name, data) -> the @Process(name)
        handlers of the @Processor classes (job.data is the data). Read like a call: work done later for this
        request is still its flow. None when the receiver is neither."""
        library = self.e.library(fn, frame) or self.e.field_library(fn, frame)
        if library is None:
            try:
                library = self.e.tracer.types.library_of(frame.file, fn)
            except Exception:
                library = None
        package = library[0] if library else None
        if package in EVENT_PACKAGES and method in ("emit", "emitAsync"):
            kind = "event"
        elif package in QUEUE_PACKAGES and method in ("add", "addBulk"):
            kind = "job"
        else:
            return None
        name = self.e.literal(args[0], frame) if args and (kind == "event" or len(args) > 1) else None
        payload = frozenset().union(*(values[1:] if kind == "event" or len(values) > 1 else values)) if values else frozenset()
        handlers = self.e.async_handlers(kind, name)
        if not handlers:
            if kind == "job":
                self.unresolved.add("call_target_unresolved")   # the consumer of this queue is not in source
            return frozenset()
        given = [payload] if kind == "event" else \
            [frozenset(_prefixed(item, "data") for item in self.flatten(payload, node, frame.file.rel))]
        for handler in handlers:
            self.enter(handler, given, frame, node, direct=False)
        return frozenset()

    def quiet_super(self, frame) -> bool:
        cls = getattr(frame.function, "cls", None)
        if cls is None or getattr(cls, "node", None) is None:
            return False
        heritage = re.search(r"\bextends\s+([\w$.]+)", text(cls.node, cls.file.src).split("{", 1)[0])
        return heritage is not None and any(heritage.group(1).rsplit(".", 1)[-1] in names for names in NEST_QUIET.values())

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

    def callback(self, function, receiver: frozenset, frame, values: list | None = None, bind=None,
                 this: frozenset | None = None) -> frozenset:
        """Run a function literal with the variables around it: its first parameter gets `receiver`, or every
        parameter its argument in `values`. `bind`: an evaluator value for its first parameter (the transaction
        handle of db.transaction(tx => ...)), so calls on it are known as the database's. What it writes to the
        variables around it is joined into them (it may run any number of times, or not at all): it is read again
        while that changes them."""
        params = [pattern for _, pattern, *_ in param_patterns(function)]
        ctx = frame.ctx
        if bind is not None and ctx is not None and params and params[0] is not None and params[0].type == "identifier":
            from sade_code_worker.scan.node.engine.node_eval import Ctx
            ctx = Ctx(ctx.file, {**ctx.env, (frame.file.rel, function.id, text(params[0], frame.file.src)): bind},
                      ctx.this, ctx.depth, ctx.conditions)
        own = _declared(function, frame.file.src)
        result = frozenset()
        for _ in range(MAX_LOOP_PASSES):
            inner = _Frame(frame.file, dict(frame.vars), frame.requests, frame.responses, frame.api, frame.depth,
                           frame.via, frame.function, ctx, frame.kinds, frame.nexts, dict(frame.given),
                           trys=frame.trys, caller=frame, getters=dict(frame.getters), watched=frame.watched,
                           plain_documents=set(frame.plain_documents))
            if this is not None:
                inner.vars["this"] = this
            for pattern, value in zip(params, values) if values is not None else \
                    zip([pattern for pattern in params if pattern is not None][:1], [receiver]):
                if pattern is not None:
                    self.assign(pattern, value, inner)
            body = function.child_by_field_name("body")
            result |= self.body(body, inner) if body is not None and body.type == "statement_block" \
                else self.value(body, inner)
            changed = False
            final = _join([*inner.exits, *([] if inner.dead else [inner.vars])])
            if self.param_written(function, params, values, receiver, final, frame):
                self.unresolved.add("object_mutation_unresolved")   # items.forEach(t => { t.e = v }): not followed
            for key, value in final.items():
                if key in own or key not in frame.vars and key != "this" or key == "this" and this is not None:
                    continue
                old = frame.vars.get(key, frozenset())
                if not value <= old:
                    frame.vars[key], changed = old | value, True
            if not changed:
                break
        else:
            self.unresolved.add("analysis_limit")
        return result

    def param_written(self, function, params: list, values: list | None, receiver: frozenset, final: dict,
                      frame) -> bool:
        """Whether a function literal run as a callback added a personal value to the object one of its parameters
        holds (an element of the collection, an argument of whoever calls it): that object is not a local here."""
        src = frame.file.src
        given = values if values is not None else [receiver]
        rebound = None
        for index, pattern in enumerate(params):
            if pattern is None or pattern.type != "identifier":
                continue
            name = text(pattern, src)
            rebound = _rebound(function, src) if rebound is None else rebound
            if name in rebound:
                if _member_written(function, name, src):
                    return True                        # not known which object the writes went to
                continue
            bound = given[index] if index < len(given) else frozenset()
            if any(isinstance(item, (Trace, Bag)) for item in _grown(final.get(name, frozenset()), bound)):
                return True
        return False

    def closure(self, node, frame):
        """(function node, frame it is written in) for a name standing for a function written in a running function
        (run(set) where set = () => { x = v }): where the callee calls it, it runs with that frame's variables."""
        function = self.e.resolve(node, frame)
        if not isinstance(function, FuncV) or function.node is None or \
                function.node.type not in (*FUNCTION_LITERALS, "function_declaration"):
            return None
        scope = self.scope_of(function, frame)
        return (function.node, scope) if scope is not None and scope.file.rel == function.file.rel else None

    def scope_of(self, target: FuncV, frame):
        """The frame of the function `target` is written in, when that function is running (a closure): the
        variables it reads and writes besides its own are that frame's."""
        node, current = target.node, frame
        while current is not None:
            own = getattr(current.function, "node", None)
            if own is not None and current.file.rel == target.file.rel and own.start_byte <= node.start_byte \
                    and node.end_byte <= own.end_byte \
                    and (own.start_byte, own.end_byte) != (node.start_byte, node.end_byte):
                return current
            current = current.caller
        return None

    def enter(self, target: FuncV, values: list, frame, node, this: frozenset | None = None,
              direct: bool = True) -> frozenset:
        """Read a call of `target` with these argument values. `this`: the values of the object a method is called
        on (obj.method()); what the method adds to its object goes back to obj, and what it adds to the object a
        parameter holds (t.e = v in fill(o, v)) goes back to that argument. `direct`: the values are those of the
        call's own arguments (not a call that runs the function later, items.map(fill))."""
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
            child.type in FUNCTION_LITERALS or child.type == "identifier" and (
                text(child, frame.file.src) in frame.given or self.closure(child, frame) is not None)
            for child in arguments.named_children)
        constants = self.constant_arguments(target, node, frame, values)
        documents = self.e.mongoose_arguments(target, node, frame, values) if direct else {}
        if target.node.type == "arrow_function":
            this = None                                # an arrow function's this is the one around it
        scope = self.scope_of(target, frame)           # a closure: it reads and writes its scope's variables
        receiver = node.child_by_field_name("function") if node.type == "call_expression" else None
        receiver = receiver.child_by_field_name("object") \
            if receiver is not None and receiver.type == "member_expression" else None
        shape = None if callbacks or scope is not None or documents else (
            key, tuple(frozenset(_with_via(item, ()) for item in value) for value in values),
            tuple(sorted((name, repr(value.value)) for name, value in constants.items())),
            None if this is None else frozenset(_with_via(item, ()) for item in this))
        summary = self.summaries.get(shape) if shape is not None else None
        if summary is not None and frame.depth + summary[5] <= MAX_DEPTH:
            self.tick()
            returned, unresolved, thrown, sourced, touched, height, first, added, written, transformations, reviewed = summary
            self.database_reviewed |= reviewed
            for trace, operation in transformations:
                self.add_transformation(_rebased(trace, first, via), operation)
            self.height = max(self.height, frame.depth + height)
            self.unresolved |= unresolved
            self.thrown |= frozenset(_rebased(item, first, via) for item in thrown)
            self.sourced, self.touched = self.sourced or sourced, self.touched or touched
            if added:
                self.store(receiver, frozenset(_rebased(item, first, via) for item in added), frame)
            for index, (grown, rebound) in written.items():
                self.written_back(index, frozenset(_rebased(item, first, via) for item in grown), rebound, node,
                                  values, frame, direct)
            return frozenset(_rebased(item, first, via) for item in returned)
        before = (set(self.unresolved), self.thrown, self.sourced, self.touched, self.cut, self.height)
        before_transformations = set(self.transformations)
        before_reviewed = self.database_reviewed
        self.cut, self.height = False, frame.depth + 1
        try:
            returned, added, written = self._enter(target, values, frame, node, key, via, constants, this, scope, documents)
        except _Stop:
            self.cut, self.height = before[4] or self.cut, max(before[5], self.height)
            raise
        if shape is not None and not self.cut:
            self.summaries[shape] = (returned, frozenset(self.unresolved - before[0]), self.thrown - before[1],
                                     self.sourced and not before[2], self.touched and not before[3],
                                     self.height - frame.depth, via, added, written,
                                     tuple(value for key, value in self.transformations.items()
                                           if key not in before_transformations),
                                     self.database_reviewed and not before_reviewed)
        self.cut, self.height = before[4] or self.cut, max(before[5], self.height)
        if added:
            self.store(receiver, added, frame)
        for index, (grown, rebound) in written.items():
            self.written_back(index, grown, rebound, node, values, frame, direct)
        return returned

    def written_back(self, index: int, grown: frozenset, rebound: bool, node, values: list, frame, direct: bool):
        """What a callee added to the object its parameter `index` holds goes to the caller's argument: a local or a
        member of one (o, o.inner, this.x) holds it now; a literal written in the call is gone after it. Anything
        else (a call's result, a parameter the callee also assigns, a function run later by another call) is not
        followed: partial when a personal value was written."""
        if not any(isinstance(item, (Trace, Bag)) for item in grown):
            return
        arguments = node.child_by_field_name("arguments") if node.type in ("call_expression", "new_expression") else None
        args = [child for child in arguments.named_children if child.type != "comment"] if arguments is not None else []
        if rebound or not direct or len(args) != len(values) or index >= len(args):
            self.unresolved.add("object_mutation_unresolved")
            return
        arg = args[index]
        while arg.type in ("parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression") \
                and arg.named_children:
            arg = arg.named_children[0]
        if arg.type in ("object", "array"):
            return
        self.store(arg, grown, frame)

    def constant_arguments(self, target: FuncV, node, frame, values: list | None = None) -> dict:
        """{parameter: Const} for arguments the evaluator knows as literals (handleMessage(LogLevel.Warn, ...)), so a
        switch on that parameter in the callee takes its own case only, and a member read with it (headers[k] in
        h('x-id')) reads that member. Only parameters the callee never assigns, used by a switch, as a computed key
        or handed to another call (which may use them so); only when the arguments are the call's own (one value
        per argument), not those of a call that runs the function later (emit(name, payload))."""
        arguments = node.child_by_field_name("arguments") if node.type in ("call_expression", "new_expression") else None
        if arguments is None or frame.ctx is None:
            return {}
        args = [child for child in arguments.named_children if child.type != "comment"]
        if values is not None and len(values) != len(args):
            return {}
        used = _keyed_params(target.node, target.file.src)
        if not used:
            return {}
        out = {}
        for (_, pattern, *_), arg in zip(param_patterns(target.node), args):
            if pattern is None or pattern.type != "identifier" or arg.type in FUNCTION_LITERALS or \
                    text(pattern, target.file.src) not in used:
                continue
            try:
                value = self.e.tracer.ev.deref(self.e.value_of(arg, frame))
            except Exception:
                continue
            if isinstance(value, Const) and isinstance(value.value, (str, int, float, bool)):
                out[text(pattern, target.file.src)] = value
        return out

    def _enter(self, target: FuncV, values: list, frame, node, key, via, constants=None, this=None,
               scope=None, documents=None) -> tuple:
        """(what the call returns, what it added to the object `this` stands for)."""
        self.height = max(self.height, frame.depth + 1)
        ctx = self.e.tracer._ctx(target)
        if constants:
            ctx.env.update({(target.file.rel, target.node.id, name): value for name, value in constants.items()})
        if documents:
            ctx.env.update({(target.file.rel, target.node.id, name): value for name, value in documents.items()})
        arrow = target.node.type == "arrow_function"
        if scope is not None:                          # a closure starts from the variables of its scope
            inner = _Frame(target.file, dict(scope.vars), set(scope.requests), set(scope.responses), frame.api,
                           frame.depth + 1, via, target, ctx, dict(scope.kinds), set(scope.nexts), dict(scope.given),
                           caller=frame, getters=dict(scope.getters), plain_documents=set(scope.plain_documents))
            if not arrow:
                inner.vars.pop("this", None)
        else:
            inner = _Frame(target.file, {}, set(), set(), frame.api, frame.depth + 1, via, target, ctx, caller=frame)
        if this is not None:
            inner.vars["this"] = this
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
                    elif args[index].type == "identifier" and self.closure(args[index], frame) is not None:
                        inner.given[text(pattern, target.file.src)] = self.closure(args[index], frame)
        rebound = _rebound(target.node, target.file.src)
        for pattern in params:                         # f(t) { t.e = v; t = other }: the writes before t changes
            if pattern is not None and pattern.type == "identifier" and text(pattern, target.file.src) in rebound \
                    and _member_written(target.node, text(pattern, target.file.src), target.file.src):
                inner.watched[text(pattern, target.file.src)] = frozenset()
        self.stack.add(key)
        try:
            body = target.node.child_by_field_name("body")
            if body is None:
                returned = frozenset()
            elif body.type != "statement_block":
                returned = self.value(body, inner)
            else:
                returned = self.body(body, inner)
        finally:
            self.stack.discard(key)
        out = _join([*inner.exits, *([] if inner.dead else [inner.vars])])
        if scope is not None:                          # what it wrote to its scope's variables (it may run again)
            own = _declared(target.node, target.file.src)
            for name, value in out.items():
                if name in own or name == "this" and not arrow or name not in scope.vars and name != "this":
                    continue
                scope.vars[name] = scope.vars.get(name, frozenset()) | value
        added = out.get("this", frozenset()) - this if this is not None else frozenset()
        # what was added to the object a parameter holds (t.e = v): it is the caller's argument object
        written = {}
        for index, pattern in enumerate(params):
            if pattern is None or pattern.type != "identifier":
                continue
            name = text(pattern, target.file.src)
            if name in inner.watched:                  # assigned as well: not followed (written_back)
                if inner.watched[name]:
                    written[index] = (inner.watched[name], True)
                continue
            if name in rebound or name not in out:
                continue
            bound = frozenset(_with_via(item, via) for item in (values[index] if index < len(values) else ()))
            grown = _grown(out[name], bound)
            if grown:
                written[index] = (grown, False)
        return returned, added, written

    def is_log(self, fn, node, frame) -> bool:
        if fn is None:
            return False
        callee = text(fn, frame.file.src)
        if re.fullmatch(r"console\.(?:log|info|warn|error|debug|trace)", callee):
            return True
        if fn.type != "member_expression" or text(fn.child_by_field_name("property"), frame.file.src) not in LOG_METHODS:
            return False
        root = self.e.library(fn, frame)
        if root is not None and (root[0] in LOG_LIBRARIES or root[0] == "fastify" and "log" in root[1] or
                                 root[0] == "@nestjs/common" and root[1][:1] in (("Logger",), ("ConsoleLogger",))):
            return True
        return self.typed_log(fn, frame) or self.inherited_log(fn, frame)

    def typed_log(self, fn, frame) -> bool:
        """log.info(x) where log is declared with a logger type of a package (FastifyBaseLogger, pino's Logger,
        request.log / app.log of a FastifyRequest / FastifyInstance), its value not being followed."""
        types = getattr(self.e.tracer, "types", None)
        if types is None:
            return False
        try:
            typed = types.library_of(frame.file, fn)
        except Exception:
            typed = None
        if typed is None:
            typed = self.e.field_library(fn, frame)
        if typed is None:
            return False
        package, names = typed
        if package in LOG_LIBRARIES:
            return True
        return package == "fastify" and (len(names) == 1 or len(names) >= 2 and names[-2] == "log")

    def inherited_log(self, fn, frame) -> bool:
        """this.logger.debug(x) where logger is an instance of a source class extending a logger of a package and the
        method is the package's (not written in the class)."""
        method = text(fn.child_by_field_name("property"), frame.file.src)
        value = self.e.resolve(fn.child_by_field_name("object"), frame)
        ev = self.e.tracer.ev
        cls = value.cls if isinstance(value, InstV) else None
        for _ in range(6):
            if not isinstance(cls, ClassV) or cls.node is None:
                return False
            if any(m.type == "method_definition" and ev.member_name(m, cls.file.src) == method
                   for m in ev.class_body_members(cls)):
                return False
            try:
                parent = ev.superclass(cls)
            except Exception:
                return False
            root = self.e.tracer.library_root(parent) if parent is not None else None
            if root is not None:
                names = tuple(name for name in root[1] if name not in ("()", "#"))
                return root[0] in LOG_LIBRARIES or root[0] == "@nestjs/common" and names[:1] in (("Logger",), ("ConsoleLogger",))
            cls = ev.deref(parent) if parent is not None else None
        return False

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
        return self.statements(block.named_children, frame)

    def statements(self, nodes, frame) -> frozenset:
        """Run statements in order; a statement no path reaches is not read. Inside a try every state is kept for
        its catch (a throw can come from any statement)."""
        returned = frozenset()
        for node in nodes:
            if frame.dead:
                break
            returned |= self.statement(node, frame)
            for seen in frame.trys:
                _merge(seen, frame.vars)
        return returned

    def statement(self, node, frame, label: str | None = None) -> frozenset:
        self.tick()
        t = node.type
        if t in ("comment", "empty_statement", "debugger_statement"):
            return frozenset()
        if t in ("lexical_declaration", "variable_declaration"):
            for declarator in node.named_children:
                if declarator.type == "variable_declarator":
                    value = self.value(declarator.child_by_field_name("value"), frame)
                    self.assign(declarator.child_by_field_name("name"), value, frame)
                    target = declarator.child_by_field_name("name")
                    kind = self.collection_kind(declarator.child_by_field_name("value"), frame)
                    literal = declarator.child_by_field_name("value")
                    while literal is not None and literal.type in ("parenthesized_expression", "as_expression",
                                                                   "satisfies_expression") and literal.named_children:
                        literal = literal.named_children[0]
                    getters = _getters(literal, frame.file.src) \
                        if literal is not None and literal.type == "object" else {}
                    if target is not None and target.type == "identifier" and getters:
                        frame.getters[text(target, frame.file.src)] = getters
                    if target is not None and target.type == "identifier":
                        if kind:
                            frame.kinds[text(target, frame.file.src)] = kind
                        else:
                            frame.kinds.pop(text(target, frame.file.src), None)
            return frozenset()
        if t == "return_statement":
            value = frozenset().union(*(self.value(child, frame) for child in node.named_children)) \
                if node.named_children else frozenset()
            frame.exits.append(dict(frame.vars))
            frame.dead = True
            return value
        if t == "throw_statement":
            for child in node.named_children:          # throw new Error(email): the error carries the value
                self.thrown |= self.flatten(self.value(child, frame), child, frame.file.rel)
            frame.exits.append(dict(frame.vars))
            frame.dead = True
            return frozenset()
        if t == "try_statement":
            return self.try_statement(node, frame)
        if t == "expression_statement":
            for child in node.named_children:
                self.value(child, frame)
            return frozenset()
        if t in FUNCTION_TYPES or t in ("class_declaration", "function_declaration"):
            return frozenset()
        if t == "statement_block":
            return self.statements(node.named_children, frame)
        if t == "if_statement":
            self.value(node.child_by_field_name("condition"), frame)
            before = dict(frame.vars)
            consequence = node.child_by_field_name("consequence")
            returned = self.statement(consequence, frame) if consequence is not None else frozenset()
            ends = [] if frame.dead else [frame.vars]
            frame.vars, frame.dead = dict(before), False
            self.falsy(node.child_by_field_name("condition"), frame)
            alternative = node.child_by_field_name("alternative")
            if alternative is not None:
                returned |= self.statements(alternative.named_children if alternative.type == "else_clause"
                                            else [alternative], frame)
            if not frame.dead:
                ends.append(frame.vars)
            self.land(frame, ends)
            return returned
        if t == "switch_statement":
            return self.switch_statement(node, frame, label)
        if t == "labeled_statement":
            name = node.child_by_field_name("label")
            inner = node.child_by_field_name("body")
            name = text(name, frame.file.src) if name is not None else None
            if inner is None:
                return frozenset()
            if inner.type in LOOP_STATEMENTS:
                return self.statement(inner, frame, name)
            target = _Target(name, "block")
            frame.targets.append(target)
            try:
                returned = self.statement(inner, frame)
            finally:
                frame.targets.pop()
            self.land(frame, ([] if frame.dead else [frame.vars]) + target.breaks)
            return returned
        if t in ("break_statement", "continue_statement"):
            name = node.child_by_field_name("label")
            name = text(name, frame.file.src) if name is not None else None
            for target in reversed(frame.targets):
                if name is not None and target.label != name or name is None and target.kind == "block":
                    continue
                if t == "continue_statement" and target.kind != "loop":
                    continue
                (target.breaks if t == "break_statement" else target.continues).append(dict(frame.vars))
                break
            frame.dead = True
            return frozenset()
        if t in LOOP_STATEMENTS:
            return self.loop_statement(node, frame, label)
        returned = frozenset()
        for child in node.named_children:
            if child.type.endswith("statement") or child.type in ("lexical_declaration", "variable_declaration",
                                                                 "statement_block"):
                returned |= self.statement(child, frame)
            else:
                self.value(child, frame)
        return returned

    def falsy(self, condition, frame) -> None:
        """On the path where `if (obj.member)` is not taken the member holds nothing (empty, null, 0): it no longer
        carries the personal value."""
        while condition is not None and condition.type == "parenthesized_expression" and condition.named_children:
            condition = condition.named_children[0]
        if condition is None or condition.type != "member_expression":
            return
        base = condition.child_by_field_name("object")
        if base is None or base.type not in ("identifier", "this"):
            return
        local = text(base, frame.file.src) if base.type == "identifier" else "this"
        if local in frame.vars:
            member = text(condition.child_by_field_name("property"), frame.file.src)
            frame.vars[local] = _without(frame.vars[local], member)

    def land(self, frame, ends: list) -> None:
        """Continue from where the paths in `ends` meet; none: no path gets past this point."""
        if ends:
            frame.vars, frame.dead = _join(ends), False
        else:
            frame.dead = True

    def try_statement(self, node, frame) -> frozenset:
        """try / catch / finally: the catch starts from any state the try block went through (the one before it
        and the one after each of its statements). finally is read from any state of the try and the catch (a throw
        runs it too); the code after it continues only from the try or catch that completed: it is read again from
        those states for that."""
        outer, self.thrown = self.thrown, frozenset()
        seen = dict(frame.vars)
        frame.trys.append(seen)
        returned = frozenset()
        try:
            block = node.child_by_field_name("body")
            if block is not None:
                returned |= self.body(block, frame)
        finally:
            _pop(frame.trys, seen)
        ends = [] if frame.dead else [frame.vars]
        handler = node.child_by_field_name("handler")
        if handler is not None:                    # catch (e): what the block threw, caught here
            caught, self.thrown = self.thrown, outer
            frame.vars, frame.dead = dict(seen), False
            frame.trys.append(seen)
            try:
                parameter = handler.child_by_field_name("parameter")
                if parameter is not None:
                    self.assign(parameter, caught, frame)
                inner = handler.child_by_field_name("body")
                if inner is not None:
                    returned |= self.body(inner, frame)
            finally:
                _pop(frame.trys, seen)
            if not frame.dead:
                ends.append(frame.vars)
        else:
            self.thrown |= outer
        final = node.child_by_field_name("finalizer")
        if final is not None:
            body = final.child_by_field_name("body") or next(iter(final.named_children), None)
            if body is not None:
                frame.vars, frame.dead = _join([seen, *ends]), False
                returned |= self.body(body, frame)
                if not ends:
                    frame.dead = True              # finally runs, then the throw / return goes on
                elif _join([seen, *ends]) != _join(ends):
                    # a throw ends after finally: what follows starts from the blocks that completed
                    frame.vars, frame.dead = _join(ends), False
                    returned |= self.body(body, frame)
                return returned
        self.land(frame, ends)
        return returned

    def switch_statement(self, node, frame, label: str | None) -> frozenset:
        """A case starts from the state before the switch or the case falling into it; a break leaves the switch.
        When the value and the labels are literals the evaluator knows, only the case taken is read."""
        returned = frozenset()
        target = _Target(label, "switch")
        frame.targets.append(target)
        try:
            known = self.e.switch_case(node, frame)
            if known is not None:
                self.value(node.child_by_field_name("value"), frame)
                returned |= self.statements(known, frame)
                ends = [] if frame.dead else [frame.vars]
            else:
                self.value(node.child_by_field_name("value"), frame)
                before = dict(frame.vars)
                body = node.child_by_field_name("body")
                cases = [case for case in (body.named_children if body is not None else [])
                         if case.type in ("switch_case", "switch_default")]
                falling = None
                for case in cases:
                    frame.vars, frame.dead = _join([before] + ([falling] if falling is not None else [])), False
                    if case.type == "switch_case":
                        self.value(case.child_by_field_name("value"), frame)
                    returned |= self.statements([child for child in case.named_children
                                                 if child != case.child_by_field_name("value")], frame)
                    falling = None if frame.dead else frame.vars
                ends = [falling] if falling is not None else []
                if not any(case.type == "switch_default" for case in cases):
                    ends.append(before)            # no case matched
        finally:
            frame.targets.pop()
        self.land(frame, ends + target.breaks)
        return returned

    def loop_statement(self, node, frame, label: str | None) -> frozenset:
        """for / for-in / for-of / while / do: the body is read again from the join of the states that reach the
        loop head until they stop changing (MAX_LOOP_PASSES; past it the result is partial)."""
        t, src = node.type, frame.file.src
        if t == "for_statement":
            start = node.child_by_field_name("initializer")
            if start is not None:
                if start.type.endswith("statement") or start.type in ("lexical_declaration", "variable_declaration"):
                    self.statement(start, frame)
                else:
                    self.value(start, frame)
        elements = frozenset()
        if t == "for_in_statement":
            # for (const x of items): x is each element (an element of a request array keeps its member names);
            # for (const k in obj): k is a key, not a value
            elements = self.value(node.child_by_field_name("right"), frame)
            if not any(child.type == "of" for child in node.children):
                elements = frozenset()
        target = _Target(label, "loop")
        frame.targets.append(target)
        head, returned = dict(frame.vars), frozenset()
        tested = []                                # do: the states once the condition was read (it may be false)
        try:
            for _ in range(MAX_LOOP_PASSES):
                frame.vars, frame.dead = dict(head), False
                target.continues = []
                condition = node.child_by_field_name("condition")
                if t in ("for_statement", "while_statement") and condition is not None:
                    if condition.type.endswith("statement"):
                        self.statement(condition, frame)
                    else:
                        self.value(condition, frame)
                    target.breaks.append(dict(frame.vars))      # the condition is false: the loop ends here
                if t == "for_in_statement" and node.child_by_field_name("left") is not None:
                    self.assign(node.child_by_field_name("left"), elements, frame)
                inner = node.child_by_field_name("body")
                if inner is not None:
                    returned |= self.statement(inner, frame)
                ends = ([] if frame.dead else [frame.vars]) + target.continues
                if ends:
                    frame.vars, frame.dead = _join(ends), False
                    if t == "for_statement" and node.child_by_field_name("increment") is not None:
                        self.value(node.child_by_field_name("increment"), frame)
                    if t == "do_statement" and condition is not None:
                        self.value(condition, frame)
                    ends = [frame.vars]
                    if t == "do_statement":
                        tested.append(dict(frame.vars))
                joined = _join([head, *ends])
                if joined == head:
                    break
                head = joined
            else:
                self.unresolved.add("analysis_limit")          # still changing after MAX_LOOP_PASSES passes
        finally:
            frame.targets.pop()
        if t == "for_in_statement":
            target.breaks.append(head)            # the elements run out
        if t == "do_statement":                   # the body runs once: the loop ends where its condition is false
            self.land(frame, tested + target.breaks)
            return returned
        self.land(frame, target.breaks or [head])
        return returned

    def jwt_call(self, fn, name, args, values, node, frame) -> frozenset:
        root = self.e.tracer.library_root(self.e.value_of(fn, frame))
        if root is None or root[0] != "jsonwebtoken" or root[1] != (name,):
            self.unresolved.add("jwt_call_unresolved")
            return frozenset()
        minimum = 1 if name == "decode" else 2
        if len(args) < minimum:
            self.unresolved.add("jwt_call_unresolved")
            return frozenset()
        option_index = 1 if name == "decode" else 2
        if name != "decode" and len(args) > 2 and (
                len(args) > 3 or args[-1].type in FUNCTION_LITERALS or
                isinstance(self.e.resolve(args[-1], frame), FuncV) or text(args[-1], frame.file.src) in frame.given):
            self.unresolved.add("jwt_callback_unresolved")   # callbacks receive the result; the call does not return it
            return frozenset()
        if len(args) > option_index + 1:
            self.unresolved.add("jwt_call_unresolved")
            return frozenset()
        options = None
        if len(args) > option_index:
            options = self.e.resolve(args[option_index], frame)
            if isinstance(options, Const) and options.value is None:
                options = None
            elif not isinstance(options, ObjV) or not options.complete or \
                    self.e.tracer.ev.object_keys(options) is None or \
                    (frame.file.rel, _root_name(args[option_index], frame.file.src)) in self.dynamic_writes:
                self.unresolved.add("jwt_options_unresolved")
                return frozenset()
        carried = values[0]
        if name == "sign":
            if options is not None and self.e.tracer.ev.object_keys(options) - JWT_PUBLIC_OPTIONS - JWT_CONTROL_OPTIONS - {"keyid"}:
                self.unresolved.add("jwt_options_unresolved")
                return frozenset()                      # sign rejects unknown keys even when they carry no source value
            # jsonwebtoken rejects a root Document; valid plain wrappers serialize their nested documents.
            root_document = any(isinstance(item, Trace) and item.document_tag and not item.document_tag.outer
                                for item in carried)
            header_document = options is not None and any(
                isinstance(item, Trace) and item.document_tag and item.document_tag.outer == ("header",)
                for item in values[option_index])
            if root_document or header_document:
                self.unresolved.add("jwt_document_input_unresolved")
                return frozenset()
            carried = self.response_values(args[:1], values[:1], frame)  # the same document JSON boundary as res.json
            if options is not None:
                keys = self.e.tracer.ev.object_keys(options)
                if "mutatePayload" in keys:
                    mutate = self.e.tracer.ev.deref(self.e.tracer.ev.obj_get(options, "mutatePayload"))
                    if not isinstance(mutate, Const) or mutate.value is not False:
                        self.unresolved.add("jwt_payload_mutation_unresolved")
                safe = self.response_values([args[option_index]], [values[option_index]], frame)
                for path, trace in self.keyed(safe, node, frame.file.rel):
                    if path and path[0] in JWT_PUBLIC_OPTIONS:
                        carried |= frozenset({trace})
                    elif not path or path[0] not in JWT_CONTROL_OPTIONS:
                        self.unresolved.add("jwt_options_unresolved")
        operation = ("token_" + name, "jsonwebtoken", name, frame.file.rel, line_of(node), node.start_byte)
        out = set()
        for trace in self.flatten(carried, node, frame.file.rel):
            self.add_transformation(replace(trace, via=frame.via), operation)
            if operation not in trace.transformations:
                if len(trace.transformations) >= MAX_TRACE_TRANSFORMATIONS:
                    self.unresolved.add("transformation_step_limit")
                    trace = replace(trace, uncertain=True)
                else:
                    trace = replace(trace, transformations=(*trace.transformations, operation))
            out.add(trace)
        return frozenset(out)

    def transformation(self, values: frozenset, library: tuple, kind: str, node, frame) -> None:
        operation = (kind, library[0], ".".join(library[1]), frame.file.rel, line_of(node), node.start_byte)
        for trace in sorted(self.flatten(values, node, frame.file.rel),
                            key=lambda item: (item.file, item.line, item.field)):
            self.add_transformation(replace(trace, via=frame.via), operation)

    def add_transformation(self, trace: Trace, operation: tuple) -> None:
        key = (trace.field, trace.file, trace.line, operation, trace.via, trace.database_origin)
        if key not in self.transformations and len(self.transformations) >= MAX_TRANSFORMATIONS:
            self.unresolved.add("transformation_limit")
            return
        previous = self.transformations.get(key)
        if previous:
            old = previous[0]
            trace = replace(trace, types=old.types | trace.types, fragment=old.fragment and trace.fragment,
                            uncertain=old.uncertain and trace.uncertain)
        self.transformations[key] = (trace, operation)

    def record(self, values: frozenset, sink: dict, frame, node) -> None:
        for trace in values:
            if not isinstance(trace, Trace):
                continue
            key = (trace.field, trace.file, trace.line, sink["kind"], frame.file.rel, node.start_byte,
                   trace.transformations, trace.database_origin)
            if sink.get("column"):
                key += (sink.get("table"), sink["column"])
            if len(self.findings) >= MAX_FINDINGS and key not in self.findings:
                self.unresolved.add("finding_limit")
                return
            created = key not in self.findings
            entry = self.findings.setdefault(key, {
                "source": trace_source(trace),
                "sink": {**sink, "file": frame.file.rel, "line": line_of(node), "function": frame.function_name()},
                "via": [{"file": file, "line": line, "handler": handler} for file, line, handler in trace.via]})
            entry["source"]["types"] = sorted(set(entry["source"]["types"]) | set(trace.types))
            if trace.transformations:
                entry["transformations"] = [operation_evidence(operation) for operation in trace.transformations]
            if created and trace.fragment:
                entry["fragment"] = True         # only a part of the value reaches the sink
            elif not trace.fragment:
                entry.pop("fragment", None)      # the whole value reaches it too
            if created and trace.uncertain:
                entry["uncertain"] = True        # it went through code that may drop it, not read
            elif not trace.uncertain:
                entry.pop("uncertain", None)


class _Stop(Exception):
    pass


@dataclass
class _Target:
    """A statement break / continue go to: the states that leave it early, joined where they land."""
    label: str | None
    kind: str                                   # "loop", "switch" or "block" (a labelled statement)
    breaks: list = field(default_factory=list)
    continues: list = field(default_factory=list)


def _join(states) -> dict:
    """The variables after paths meet: a name holds what it holds on any of them."""
    out: dict = {}
    for state in states:
        for key, value in state.items():
            out[key] = out[key] | value if key in out else value
    return out


def _merge(into: dict, state: dict) -> None:
    for key, value in state.items():
        into[key] = into[key] | value if key in into else value


def _pop(items: list, item) -> None:
    for index in range(len(items) - 1, -1, -1):
        if items[index] is item:
            del items[index]
            return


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
    # control flow: the variables are one state per program point; branches and loops join the states that reach a point
    dead: bool = False                          # no path reaches the current statement (after return / throw / break)
    exits: list = field(default_factory=list)   # states at each return / throw of this function
    targets: list = field(default_factory=list) # enclosing loops, switches and labelled statements (_Target)
    trys: list = field(default_factory=list)    # states seen inside the try blocks around (what a catch can start from)
    caller: object = None                       # the frame this one was entered from (closures read their scope's)
    getters: dict = field(default_factory=dict) # local -> {member: getter function} of an object literal it holds
    watched: dict = field(default_factory=dict) # parameter the function also assigns -> what was written to its members
    plain_documents: set = field(default_factory=set) # runtime plain results override an old static document binding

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
    for key, node, file in getattr(adapter, "nest_components", {}).get(op.get("id"), ()):
        found = nest_component(adapter, key, node, file)
        if isinstance(found, FuncV):
            functions.append((found, NEST_ROLES[key][1], None, None))
        elif found is None:
            reasons.add(NEST_NOT_TRACED[key])
    wrapper = adapter.wrapper_funcs.get(op.get("id"))          # route('x', h): the wrapper's own code runs too
    if isinstance(wrapper, FuncV) and wrapper.node is not None:
        functions.append((wrapper, 0, 1, None))
    return functions, reasons


# Nest components: the method the framework calls and how privacy.run reads it
NEST_ROLES = {"UseGuards": ("canActivate", "guard"), "UseInterceptors": ("intercept", "interceptor"),
              "UsePipes": ("transform", "pipe"), "UseFilters": ("catch", "filter"), "middleware": ("use", None)}


def nest_component(adapter, key: str, node, file):
    """The method of a Nest guard / interceptor / pipe / filter / middleware class in source (a FuncV), "quiet" for one
    the framework or a known package provides (ValidationPipe, AuthGuard ...), None when it is not known."""
    ev = adapter.ev
    target = node.child_by_field_name("constructor") if node.type == "new_expression" else node
    try:
        value = ev.deref(ev.ev(target, ev.top_ctx(file)))
    except Exception:
        return None
    if node.type == "call_expression" and not isinstance(value, ClassV):
        value = _factory_class(ev, node, file) or value   # SomeGuard('x'): the class the factory returns
    method, quiet = NEST_ROLES[key][0], NEST_QUIET.get(key, set())
    if key == "middleware" and isinstance(value, FuncV) and value.node is not None and value.node.type in FUNCTION_TYPES:
        return value                                   # functional middleware: (req, res, next)
    for _ in range(8):
        if not isinstance(value, ClassV) or value.node is None:
            return None
        for member in ev.class_body_members(value):
            if member.type == "method_definition" and ev.member_name(member, value.file.src) == method \
                    and not ev.is_static(member):
                return FuncV(member, value.file, {}, InstV(value, value.node, typed=True), method, value)
        heritage = re.search(r"\bextends\s+([\w$.]+)", text(value.node, value.file.src).split("{", 1)[0])
        if heritage is None:
            return None
        if heritage.group(1).rsplit(".", 1)[-1] in quiet:
            return "quiet"                            # extends a package class whose method is fixed
        try:
            value = ev.deref(ev.superclass(value))
        except Exception:
            return None
    return None


def _factory_class(ev, call, file):
    """The class a factory function of the source returns: `return X`, `return mixin(X)` or a class expression, X a
    class declared in its body (Nest guard and interceptor factories)."""
    try:
        factory = ev.deref(ev.ev(call.child_by_field_name("function"), ev.top_ctx(file)))
    except Exception:
        return None
    if not isinstance(factory, FuncV) or factory.node is None or factory.node.type not in FUNCTION_TYPES:
        return None
    body = factory.node.child_by_field_name("body")
    if body is None:
        return None
    src = factory.file.src
    classes = {text(c.child_by_field_name("name"), src): c for c in _walk(body, {"class_declaration"})
               if c.child_by_field_name("name") is not None}
    returns = [r.named_children[0] for r in _walk(body, {"return_statement"}) if r.named_children] \
        if body.type == "statement_block" else [body]
    for expression in returns:
        while expression.type == "call_expression":       # mixin(X): the class given
            arguments = [a for a in expression.child_by_field_name("arguments").named_children if a.type != "comment"]
            if len(arguments) != 1:
                break
            expression = arguments[0]
        if expression.type == "class":
            return ClassV(expression, factory.file, {}, "")
        if expression.type == "identifier" and text(expression, src) in classes:
            found = classes[text(expression, src)]
            return ClassV(found, factory.file, {}, text(expression, src))
    return None


def ev_string(adapter, node, file) -> str | None:
    """A string the evaluator knows for this expression (a literal, a constant), else None."""
    if node.type == "string":
        return string_value(node, file.src)
    try:
        value = adapter.ev.deref(adapter.ev.ev(node, adapter.ev.top_ctx(file)))
    except Exception:
        return None
    return value.value if isinstance(value, Const) and isinstance(value.value, str) else None


def _catches_all(func: FuncV) -> bool:
    from sade_code_worker.scan.node.engine.node_schema import decorator_parts, decorators_of
    cls = getattr(func, "cls", None)
    if cls is None or cls.node is None:
        return False
    return any(decorator_parts(d, cls.file.src) == ("Catch", []) for d in decorators_of(cls.node))


def _unconditional(node, types: set):
    """Nodes of these types under `node` that are not inside a function or a choice (a ternary, && / || / ??, an
    if): they are part of the value every time, not only on some condition."""
    stack = [node]
    while stack:
        current = stack.pop()
        if current.type in types:
            yield current
            if current.type in FUNCTION_TYPES:
                continue
        if current is not node and current.type in FUNCTION_TYPES or current.type in ("ternary_expression",
                                                                                      "if_statement"):
            continue
        if current.type == "binary_expression" and current.child_by_field_name("operator") is not None and \
                current.child_by_field_name("operator").type in ("&&", "||", "??"):
            continue
        stack.extend(current.named_children)


def _masks(function, src) -> list:
    """[(key, "drop" | "fragment")] a format function (info) => { delete info.x; info.y = mask(info.y); ... } always
    applies: statements of its own block up to the first one that is not a plain expression or declaration."""
    params = [pattern for _, pattern, *_ in param_patterns(function)]
    body = function.child_by_field_name("body")
    if not params or params[0] is None or params[0].type != "identifier" or body is None or \
            body.type != "statement_block":
        return []
    name, out = text(params[0], src), []
    for statement in body.named_children:
        if statement.type == "comment":
            continue
        if statement.type in ("lexical_declaration", "variable_declaration"):
            continue
        if statement.type != "expression_statement":
            break                                   # an if, a loop, a return: what follows may not run
        expression = statement.named_children[0] if statement.named_children else None
        if expression is None:
            continue
        if expression.type == "unary_expression" and text(expression, src).lstrip().startswith("delete"):
            key = _member_key(expression.child_by_field_name("argument"), name, src)
            if key:
                out.append(((key,), "drop"))
        elif expression.type == "assignment_expression":
            key = _member_key(expression.child_by_field_name("left"), name, src)
            right = text(expression.child_by_field_name("right"), src)
            if key:
                out.append(((key,), "fragment" if re.search(r"(?<![\w$.])" + re.escape(name) + r"\s*(?:\.\s*"
                                                            + re.escape(key) + r"\b|\[\s*['\"]" + re.escape(key)
                                                            + r"['\"])", right) else "drop"))
    return out


def _member_key(node, name: str, src) -> str | None:
    """`x` of info.x / info['x'] where info is `name`."""
    if node is None or node.type not in ("member_expression", "subscript_expression"):
        return None
    base = node.child_by_field_name("object")
    if base is None or base.type != "identifier" or text(base, src) != name:
        return None
    if node.type == "member_expression":
        return text(node.child_by_field_name("property"), src)
    index = node.child_by_field_name("index")
    return string_value(index, src) if index is not None else None


def _fixed(node) -> bool:
    """A literal written once and never changed: it sits in a call's arguments (through enclosing object literals),
    or is the value of a const whose every other use only reads it as a value (a member of an object literal, an
    argument). Anything else (a let reassigned under a condition, a ternary arm, a returned value) is not."""
    if node is None:
        return False
    current = node
    while current.parent is not None and current.parent.type in ("pair", "object", "array", "parenthesized_expression",
                                                                  "as_expression", "satisfies_expression"):
        current = current.parent
    parent = current.parent
    if parent is None:
        return False
    if parent.type == "arguments":
        return True
    if parent.type != "variable_declarator" or parent.child_by_field_name("value") != current:
        return False
    declaration = parent.parent
    name = parent.child_by_field_name("name")
    if declaration is None or declaration.type != "lexical_declaration" or name is None or name.type != "identifier" \
            or not any(child.type == "const" for child in declaration.children):
        return False
    root = declaration
    while root.parent is not None:
        root = root.parent
    for use in _walk(root, {"identifier", "shorthand_property_identifier"}):
        if use.text != name.text or use == name:
            continue
        holder = use.parent
        if holder is None or use.type == "identifier" and not (
                holder.type == "pair" and holder.child_by_field_name("value") == use or holder.type == "arguments"):
            return False                            # paths.push(...), paths = [], paths.length = 0 ...
    return True


def _root_name(node, src) -> str | None:
    """The local a member chain starts from (o of o.a[k].b, "this" of this.x[k]); None when it starts elsewhere."""
    while node is not None:
        if node.type in ("member_expression", "subscript_expression"):
            node = node.child_by_field_name("object")
        elif node.type in ("parenthesized_expression", "non_null_expression", "as_expression", "satisfies_expression") \
                and node.named_children:
            node = node.named_children[0]
        elif node.type == "identifier":
            return text(node, src)
        elif node.type in ("this", "super"):
            return "this"
        else:
            return None
    return None


def _regex(node, src):
    """The regex literal `node` is: itself, or the value of a const of the file set to one; else None."""
    while node is not None and node.type in ("parenthesized_expression", "as_expression") and node.named_children:
        node = node.named_children[0]
    if node is not None and node.type == "identifier":
        root, name = node, text(node, src)
        while root.parent is not None:
            root = root.parent
        found = [declarator for declarator in _walk(root, {"variable_declarator"})
                 if text(declarator.child_by_field_name("name"), src) == name]
        if len(found) != 1 or found[0].parent is None or \
                not any(child.type == "const" for child in found[0].parent.children):
            return None
        node = found[0].child_by_field_name("value")
        while node is not None and node.type in ("parenthesized_expression", "as_expression") and node.named_children:
            node = node.named_children[0]
    return node if node is not None and node.type == "regex" else None


def _pattern_groups(node, src) -> tuple | None:
    """(capture groups, whether any is named) of a replace pattern: a string (none), a regex literal or a const set
    to one in the file; None for anything else."""
    if node is None:
        return None
    if node.type in ("string", "template_string") and string_value(node, src) is not None:
        return 0, False
    node = _regex(node, src)
    if node is None:
        return None
    pattern = node.child_by_field_name("pattern")
    body = text(pattern, src) if pattern is not None else ""
    count, named, escaped, in_class = 0, False, False, False
    for index, char in enumerate(body):
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        elif char == "(" and not in_class:
            rest = body[index + 1:index + 4]
            if not rest.startswith("?"):
                count += 1
            elif rest.startswith("?<") and rest[2:3] not in ("=", "!"):
                count, named = count + 1, True
    return count, named


def _domain_only(values: frozenset) -> frozenset:
    """What is left of the values once only the part after "@" is kept: no email address (its domain is not
    personal); any other personal value a part of it."""
    return frozenset(replace(item, fragment=True) if isinstance(item, Trace) else item for item in values
                     if not (isinstance(item, Trace) and item.types and item.types <= EMAIL_TYPES))


def _at_split(node, src):
    """The string node of `node` when it is s.split("@") (one separator argument, no limit), else None."""
    while node is not None and node.type in ("parenthesized_expression", "non_null_expression") and node.named_children:
        node = node.named_children[0]
    if node is None or node.type != "call_expression":
        return None
    fn = node.child_by_field_name("function")
    arguments = node.child_by_field_name("arguments")
    args = [child for child in arguments.named_children if child.type != "comment"] if arguments is not None else []
    if fn is None or fn.type != "member_expression" or text(fn.child_by_field_name("property"), src) != "split" or \
            len(args) != 1 or string_value(args[0], src) != "@":
        return None
    return fn.child_by_field_name("object")


def _at_position(node, string: str, src) -> bool:
    """Whether `node` is string.indexOf("@") or string.lastIndexOf("@") of the same expression `string`."""
    while node is not None and node.type == "parenthesized_expression" and node.named_children:
        node = node.named_children[0]
    if node is None or node.type != "call_expression":
        return False
    fn = node.child_by_field_name("function")
    arguments = node.child_by_field_name("arguments")
    args = [child for child in arguments.named_children if child.type != "comment"] if arguments is not None else []
    return fn is not None and fn.type == "member_expression" and \
        text(fn.child_by_field_name("property"), src) in ("indexOf", "lastIndexOf") and len(args) == 1 and \
        string_value(args[0], src) == "@" and re.sub(r"\s+", "", text(fn.child_by_field_name("object"), src)) == string


def _after_at(node, receiver, src) -> bool:
    """Whether `node` is the position just after the "@" of `receiver`: receiver.indexOf("@") + 1 (or lastIndexOf),
    or at + 1 where at is a const set to that. With a const, the receiver must be a local never assigned in the
    function (the position is of the string being cut)."""
    if receiver is None or node is None or node.type != "binary_expression" or \
            node.child_by_field_name("operator") is None or node.child_by_field_name("operator").type != "+":
        return False
    left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
    if text(right, src).strip() != "1":
        left, right = right, left
    if text(right, src).strip() != "1" or left is None:
        return False
    string = re.sub(r"\s+", "", text(receiver, src))
    if _at_position(left, string, src):
        return True
    if left.type != "identifier" or receiver.type != "identifier":
        return False
    function = left.parent
    while function is not None and function.type not in FUNCTION_TYPES:
        function = function.parent
    if function is None:
        return False
    name, found = text(left, src), []
    for declarator in _walk(function, {"variable_declarator"}):
        if text(declarator.child_by_field_name("name"), src) == name:
            found.append(declarator)
    if len(found) != 1 or found[0].parent is None or not any(child.type == "const" for child in found[0].parent.children):
        return False
    return _at_position(found[0].child_by_field_name("value"), string, src) and \
        text(receiver, src) not in _rebound(function, src) and \
        sum(1 for declarator in _walk(function, {"variable_declarator"})
            if text(declarator.child_by_field_name("name"), src) == text(receiver, src)) <= 1


def _rebound(function, src) -> frozenset:
    """Names `function` assigns as a whole anywhere in it (k = ..., k += ..., k++, [k] = ..., for (k of ...))."""
    out = set()
    body = function.child_by_field_name("body")
    for current in _walk(body, {"assignment_expression", "augmented_assignment_expression", "update_expression",
                                "for_in_statement"}) if body is not None else []:
        target = current.child_by_field_name("left") if current.type != "update_expression" \
            else current.child_by_field_name("argument")
        if target is not None and target.type == "identifier":
            out.add(text(target, src))
        elif target is not None and target.type in ("object_pattern", "array_pattern", "parenthesized_expression"):
            out |= {text(item, src) for item in _walk(target, {"identifier", "shorthand_property_identifier_pattern"})}
    return frozenset(out)


def _member_written(function, name: str, src) -> bool:
    """Whether `function` writes a member of the local `name` (name.e = v, name[k] = v)."""
    body = function.child_by_field_name("body")
    for current in _walk(body, {"assignment_expression", "augmented_assignment_expression"}) if body is not None else []:
        left = current.child_by_field_name("left")
        if left is not None and left.type in ("member_expression", "subscript_expression") and \
                _root_name(left, src) == name:
            return True
    return False


def _grown(values: frozenset, bound: frozenset) -> frozenset:
    """What a parameter holds at the end of a call besides what it was given. Not new: a request container that only
    lost members (dto.password = hash), a value it already held at that member (r.email = mask(r.email) leaves a
    part of what was there)."""
    bags = {replace(item, removed=()) for item in bound if isinstance(item, Bag)}
    held = {(item.field, item.path, item.database_origin, item.database_unchanged) for item in bound if isinstance(item, Trace)}
    for item in bound:                             # a request container holds its known fields at their paths
        if isinstance(item, Bag) and not item.outer and item.fields:
            held |= {(name, tuple(name.split("."))[len(item.prefix):], (), False) for name in item.fields
                     if tuple(name.split("."))[:len(item.prefix)] == item.prefix}
    return frozenset(item for item in values if item not in bound and not (
        isinstance(item, Bag) and replace(item, removed=()) in bags) and not (
        isinstance(item, Trace) and (item.field, item.path, item.database_origin, item.database_unchanged) in held))


def _keyed_params(function, src) -> frozenset:
    """Parameters of `function` whose literal argument is worth knowing: any when it has a switch, else those used as
    a computed key (obj[k]) or handed to a call (read(k)). A parameter the function assigns anywhere (k = ...,
    k += ..., k++) is left out: its value is not the argument everywhere."""
    names = {text(pattern, src) for _, pattern, *_ in param_patterns(function)
             if pattern is not None and pattern.type == "identifier"}
    body = function.child_by_field_name("body")
    if not names or body is None:
        return frozenset()
    used = set(names) if b"switch" in body.text else set()
    for current in _walk(body, {"subscript_expression", "arguments"}):
        if current.type == "subscript_expression":
            index = current.child_by_field_name("index")
            if index is not None and index.type == "identifier":
                used.add(text(index, src))
        else:
            used |= {text(arg, src) for arg in current.named_children if arg.type == "identifier"}
    return frozenset(used & names - _rebound(function, src))


def _walk(node, types: set):
    stack = [node]
    while stack:
        current = stack.pop()
        if current.type in types:
            yield current
        stack.extend(current.named_children)


def nest_paths(adapter) -> dict:
    """{service: (functions, reasons)} for Nest code that runs on every request of a service, declared outside the
    routes ({(service, mount path): ...} for app.use('/path', fn): the routes under it)
    routes: APP_GUARD / APP_INTERCEPTOR / APP_PIPE / APP_FILTER providers, app.useGlobalX(...), middleware applied to
    every route (consumer.apply(X).forRoutes('*')) and app.use(...) in a bootstrap file. Classes and functions in source
    are read (privacy.run), packages known to keep request values to themselves are passed over, the rest are reasons."""
    out: dict = {}
    globals_ = {"Interceptors": "UseInterceptors", "Guards": "UseGuards", "Pipes": "UsePipes", "Filters": "UseFilters"}
    provided = {"INTERCEPTOR": "UseInterceptors", "GUARD": "UseGuards", "PIPE": "UsePipes", "FILTER": "UseFilters"}
    for rel, f in adapter.ix.files.items():
        src = f.src
        if not re.search(rb"useGlobal|APP_(?:INTERCEPTOR|GUARD|PIPE|FILTER)|forRoutes|NestFactory|NestMiddleware", src):
            continue
        functions, reasons = out.setdefault(adapter.service_of(rel), ([], set()))
        source = src.decode("utf-8", "replace")

        def add(key, node):
            found = nest_component(adapter, key, node, f)
            if isinstance(found, FuncV):
                role = NEST_ROLES[key][1]
                functions.append((found, role, None, None) if role else (found, 0, 1, None))
            elif found is None:
                reasons.add(NEST_NOT_TRACED.get(key, "middleware_not_traced"))
        applied = False
        for call in _walk(f.root, {"call_expression"}):
            fn = call.child_by_field_name("function")
            if fn is None or fn.type != "member_expression":
                continue
            prop = text(fn.child_by_field_name("property"), src)
            args = [a for a in (call.child_by_field_name("arguments").named_children
                                if call.child_by_field_name("arguments") is not None else []) if a.type != "comment"]
            kind = re.fullmatch(r"useGlobal(Interceptors|Guards|Pipes|Filters)", prop or "")
            if kind:
                key = globals_[kind.group(1)]
                for arg in args:
                    name = re.match(r"\s*(?:new\s+)?([\w$]*)", text(arg, src)).group(1)
                    if name not in NEST_QUIET[key]:
                        add(key, arg)
            elif prop == "forRoutes":
                applied = True
                chain = fn.child_by_field_name("object")
                while chain is not None and chain.type == "call_expression" and text(
                        chain.child_by_field_name("function").child_by_field_name("property"), src) == "exclude":
                    chain = chain.child_by_field_name("function").child_by_field_name("object")
                applies = chain if chain is not None and chain.type == "call_expression" and text(
                    (chain.child_by_field_name("function").child_by_field_name("property")
                     if chain.child_by_field_name("function").type == "member_expression" else None), src) == "apply" else None
                everywhere = args and all((string_value(a, src) or "").strip("/") in ("*", "*wildcard", "(.*)", "{*splat}", "*path")
                                          for a in args)
                if applies is None or not everywhere:
                    reasons.add("middleware_not_traced")   # some routes only: which ones is not modelled
                    continue
                for arg in applies.child_by_field_name("arguments").named_children:
                    if arg.type != "comment":
                        add("middleware", arg)
            elif prop == "use" and "NestFactory" in source and args:
                imported = _imported_modules(source)
                first = args[0]
                if len(args) > 1:                          # app.use('/path', fn): the routes under that path only
                    mount = ev_string(adapter, first, f)
                    if mount is None:
                        reasons.add("middleware_not_traced")
                        continue
                    scoped = out.setdefault((adapter.service_of(rel), mount.rstrip("/")), ([], set()))
                    for arg in args[1:]:
                        found = arg if arg.type in FUNCTION_LITERALS else None
                        found = FuncV(found, f, {}, None, "", None) if found is not None else \
                            nest_component(adapter, "middleware", arg, f)
                        if isinstance(found, FuncV):
                            scoped[0].append((found, 0, 1, None))
                        elif found is None:
                            scoped[1].add("middleware_not_traced")
                    continue
                named = first.child_by_field_name("function") if first.type == "call_expression" else first
                module = imported.get(text(named, src).split(".")[0]) if named is not None else None
                if module in REQUEST_LOGGERS:
                    reasons.add("request_logger_not_traced")
                elif module in QUIET_MIDDLEWARE:
                    continue
                elif first.type in FUNCTION_LITERALS:
                    functions.append((FuncV(first, f, {}, None, "", None), 0, 1, None))
                else:
                    add("middleware", first)
        for pair in _walk(f.root, {"object"}):
            body = text(pair, src)
            kind = re.search(r"\bprovide\s*:\s*APP_(INTERCEPTOR|GUARD|PIPE|FILTER)\b", body)
            if kind is None or body.count("provide") != 1:
                continue
            key = provided[kind.group(1)]
            used = next((p.child_by_field_name("value") for p in pair.named_children if p.type == "pair" and
                         text(p.child_by_field_name("key"), src) in ("useClass", "useValue", "useExisting")), None)
            if used is None:
                reasons.add(NEST_NOT_TRACED[key])          # useFactory: what it builds is not read
            elif re.match(r"\s*(?:new\s+)?([\w$]*)", text(used, src)).group(1) not in NEST_QUIET[key]:
                add(key, used)
        if not applied and re.search(rb"\bimplements\s+[\w\s,]*\bNestMiddleware\b", src) and not any(
                b"forRoutes" in other.src for other in adapter.ix.files.values()):
            reasons.add("middleware_not_traced")         # a Nest middleware applied some way not read
    return {key: value for key, value in out.items() if value[0] or value[1]}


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
    routes: Fastify addHook and the built-in request logger (NestJS: nest_paths). A Fastify hook added inside an encapsulated plugin is keyed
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
        if found:
            service = service_of(rel)
            for framework, reason in found:
                out.setdefault((service, framework), set()).add(reason)
    return out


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


def _path_match(pattern: tuple, keys: tuple) -> bool:
    """A redact path ('user.email', '*.password', 'req.headers["authorization"]') against a member path; a value
    under a redacted member is redacted with it."""
    return len(keys) >= len(pattern) > 0 and all(part == "*" or part == key for part, key in zip(pattern, keys))


def _gone(field: str, removed: tuple) -> bool:
    return any(field == item or field.startswith(item + ".") for item in removed)


def _without(values: frozenset, name: str) -> frozenset:
    """The values of an object once its member `name` is replaced: values held at that member are dropped, a request
    container placed at the object's top loses that member."""
    out = set()
    for item in values:
        if isinstance(item, PendingRead) and item.outer[:1] == (name,):
            continue
        if isinstance(item, Trace) and item.path[:1] == (name,):
            continue
        if isinstance(item, Bag):
            if item.outer[:1] == (name,):
                continue
            if not item.outer:
                item = replace(item, removed=(*item.removed, ".".join((*item.prefix, name))))
        out.add(item)
    return frozenset(out)


def _placed(values: frozenset, path: tuple) -> frozenset:
    """The values as members at `path` of an object."""
    for name in reversed(path):
        values = frozenset(_prefixed(item, name) for item in values)
    return values


def _getters(node, src) -> dict:
    """{member: function} of the getters an object literal declares (get v() { ... })."""
    out = {}
    for member in node.named_children:
        if member.type == "method_definition" and any(child.type == "get" for child in member.children):
            key = member.child_by_field_name("name")
            if key is not None:
                out[string_value(key, src) or text(key, src)] = member
    return out


def _declared(function, src) -> frozenset:
    """Names a function binds itself (parameters, declarations of its own block, var anywhere in it): a write to
    one of them inside it is not a write to the variable of the same name around it."""
    names = {name for _, pattern, *_ in param_patterns(function) for name, *_ in pattern_names(pattern, src)}
    body = function.child_by_field_name("body")
    stack = [(child, True) for child in body.named_children] \
        if body is not None and body.type == "statement_block" else []
    while stack:
        node, top = stack.pop()
        if node.type in FUNCTION_TYPES or node.type in ("class", "class_declaration"):
            if top and node.child_by_field_name("name") is not None and node.type != "method_definition":
                names.add(text(node.child_by_field_name("name"), src))
            continue
        if node.type == "variable_declaration" or node.type == "lexical_declaration" and top:
            for declarator in node.named_children:
                if declarator.type == "variable_declarator":
                    names |= {name for name, *_ in pattern_names(declarator.child_by_field_name("name"), src)}
        stack.extend((child, False) for child in node.named_children)
    return frozenset(names)


def _prefixed(item, name: str):
    if isinstance(item, PendingRead):
        return replace(item, outer=(name, *item.outer))
    if isinstance(item, Bag):
        return replace(item, outer=(name, *item.outer))
    if not isinstance(item, Trace):
        return item
    tag = replace(item.document_tag, outer=(name, *item.document_tag.outer)) if item.document_tag else None
    return replace(item, path=(name, *item.path), document_tag=tag,
                   collections=tuple(((name, *path), index) for path, index in item.collections))


def _documented(values, document, outer=()):
    tag = DocumentTag(document[1], (document[0].file.rel, document[0].node.id), outer)
    return frozenset(replace(item, document_tag=replace(tag, shape=item.document_tag.shape)
                            if item.document_tag and item.document_tag.identity == tag.identity else tag)
                     if isinstance(item, Trace) else item for item in values)


def _rebased(item, first: tuple, via: tuple):
    """A value a replayed call gave back, with the call path of this call instead of the one it was read through."""
    if isinstance(item, (Trace, PendingRead)) and item.via[:len(first)] == first:
        return replace(item, via=(*via, *item.via[len(first):]))
    return item


def _with_via(item, via):
    if isinstance(item, (Trace, PendingRead)):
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
        self.transformations: list[dict] = []
        self.transformations_truncated = False
        self._live: dict = {}
        self._dispatch: dict = {}
        self._replaced: dict = {}
        self._values: dict = {}
        self._switch: dict = {}
        self._redaction: dict = {}
        self._handlers: list | None = None
        from sade_code_worker.scan.node.engine.node_handler import HandlerAnalyzer
        self._mongoose = HandlerAnalyzer(tracer.ix, tracer.ev, tracer.a.schemas)
        self._query_analyzer = HandlerAnalyzer(tracer.ix, tracer.ev, tracer.a.schemas, response_evidence=True)
        self._query_shapes: dict = {}
        self._selected_shapes: dict = {}
        self._plain_models: dict = {}
        self._mongoose_masks: dict = {}
        self.database_reads = False

    def mongoose_read(self, node, frame):
        """Recognize source model identity; reuse its schema instead of borrowing query predicate values."""
        if node.type != "call_expression":
            return None
        from sade_code_worker.scan.node.engine.node_handler import Frame
        context = Frame(frame.file, getattr(frame.function, "node", None), frame.ctx)
        calls, root = [], node
        while root is not None and root.type == "call_expression":
            fn = root.child_by_field_name("function")
            if fn is None or fn.type != "member_expression":
                break
            calls.insert(0, (text(fn.child_by_field_name("property"), frame.file.src),
                             self.tracer.ev.args_of(root), root))
            root = fn.child_by_field_name("object")
        if not calls or root is None:
            return None
        model = self._mongoose.model_value(root, context)
        if model is None or model[0] != "mongoose":
            return None
        name, args, primary = calls[0]
        if name not in {"find", "findOne", "findById"}:
            return None
        value = self.resolve(root, frame)
        if not isinstance(value, CallV) or self._mongoose.sc.library_of(value) != "mongoose-model":
            return None
        # shortcut: projections/options and lean remain partial; populate paths are checked by HandlerAnalyzer.
        supported = len(args) <= 1 and all(
            method == "exec" and not arguments or method == "populate" and len(arguments) == 1 and
            string_value(arguments[0], frame.file.src) is not None for method, arguments, _ in calls[1:])
        return value, primary, supported

    def mongoose_query_shape(self, node, frame):
        from sade_code_worker.scan.node.engine.node_handler import Frame
        context = Frame(frame.file, getattr(frame.function, "node", None), frame.ctx)
        shape = self._query_analyzer.model_call_shape(node, context, 0, awaited=True)

        def expand(schema, refs=(), depth=0):
            if not isinstance(schema, dict) or depth > 20 or schema.get("x-sade-unknown"):
                return None
            schema = copy.deepcopy(schema)
            reference = schema.pop("$ref", None)
            if reference:
                component = reference.rsplit("/", 1)[-1]
                if component in refs or component not in self._mongoose.sc.components:
                    return None
                base = expand(self._mongoose.sc.components[component], (*refs, component), depth + 1)
                if base is None: return None
                schema = {**base, **schema}             # reference siblings carry the actual document boundary
            for key in ("anyOf", "oneOf", "allOf", "prefixItems"):
                if key in schema:
                    schema[key] = [expand(child, refs, depth + 1) for child in schema[key]]
                    if any(child is None for child in schema[key]): return None
            if "items" in schema:
                schema["items"] = expand(schema["items"], refs, depth + 1)
                if schema["items"] is None: return None
            if "properties" in schema:
                schema["properties"] = {name:expand(child, refs, depth + 1) for name, child in schema["properties"].items()}
                if any(child is None for child in schema["properties"].values()): return None
            return schema

        return expand(shape)

    def mongoose_string_shape(self, node, frame):
        from sade_code_worker.scan.node.engine.node_handler import Frame
        context = Frame(frame.file, getattr(frame.function, "node", None), frame.ctx)
        shape = self._query_analyzer.infer(node, context)
        kind = self._mongoose.sc.deref(shape or {}).get("type")
        return kind == "string" if kind is not None else None

    def mongoose_register_shape(self, shape):
        key = len(self._query_shapes)
        self._query_shapes[key] = shape
        return key

    def mongoose_selected_tag(self, tag, name=None, *, indexed=False):
        if tag.shape is None:
            return tag if indexed else None
        cache_key = (tag.shape, name, indexed)
        if cache_key not in self._selected_shapes:
            def select(schema):
                choices = [child for key in ("anyOf", "oneOf", "allOf") for child in schema.get(key, [])]
                if choices:
                    selected = [found for child in choices if (found := select(child)) is not None]
                    return selected[0] if len(selected) == 1 else {'anyOf':selected} if selected else None
                return schema.get('items') if indexed and schema.get('type') == 'array' else \
                    schema.get('properties', {}).get(name) if not indexed else None

            selected = select(self._query_shapes[tag.shape])
            serialization = self._mongoose.mongoose_serialization
            if selected is None or not serialization.contains_document(selected):
                self._selected_shapes[cache_key] = None
            else:
                components = set()
                def roots(schema):
                    if component := schema.get('x-sade-mongoose-document'):
                        components.add(component)
                    if 'items' in schema: roots(schema['items'])
                    for key in ('anyOf','oneOf','allOf'):
                        for child in schema.get(key, []): roots(child)
                roots(selected)
                model = self._mongoose.sc.mongoose_models.get(next(iter(components))) if len(components) == 1 else None
                self._selected_shapes[cache_key] = self.mongoose_register_shape(selected), model
        selected = self._selected_shapes[cache_key]
        if selected is None:
            return None
        shape, model = selected
        return replace(tag, model=model or tag.model, shape=shape)

    def mongoose_postal_types(self, path, peers, owner, schema):
        from sade_code_worker.analysis.sensitive import rules
        role = rules.model_role(owner)
        address = next((entry for entry in self.ruleset.types if entry['id'] == 'address' and entry['enabled']), None)
        if schema.get('type') != 'string' or role not in rules.PERSON or not address or not address['fields']:
            return frozenset()
        peer_keys = {rules.normalize(name) for name in peers}
        if not (peer_keys & rules.POSTAL_LINES and peer_keys & rules.POSTAL_PARTS):
            return frozenset()
        tokens = list(path)
        if len(tokens) > 1:
            parent = rules.normalize(tokens[-2])
            aliases = {rules.normalize(name) for name in address['fields']}
            if parent.endswith('es') and parent[:-2] in aliases:
                tokens[-2] = parent[:-2]               # an actual address-array use keeps the same postal role
        field = rules.Field('response.body', tuple(tokens), None, peers, owner_model=role)
        reasons = rules.builtin(field, 'address', address['fields'], False, contextual=True)
        return frozenset({'address'}) if reasons else frozenset()

    def mongoose_document(self, node, frame):
        """A source-backed constructed/awaited document and the member path read from it; never a lean object."""
        if node is None or self.mongoose_plain_local(node, frame):
            return None
        document = self.mongoose_value(self.resolve(node, frame))
        return document if document and self.mongoose_consumed(node, frame) else None

    def mongoose_plain_local(self, node, frame):
        while node is not None:
            if node.type in {"member_expression", "subscript_expression"}:
                node = node.child_by_field_name("object")
            elif node.type in {"parenthesized_expression", "await_expression", "as_expression", "non_null_expression"} \
                    and node.named_children:
                node = node.named_children[0]
            else:
                return node.type in {"identifier", "shorthand_property_identifier"} and \
                    text(node, frame.file.src) in getattr(frame, "plain_documents", ())
        return False

    def mongoose_consumed(self, node, frame, awaited=False, depth=0):
        """Check source result consumption without conflating document field writes with Promise consumption."""
        if node is None or depth > 8:
            return False
        if node.type in {"parenthesized_expression", "await_expression", "as_expression", "non_null_expression",
                         "satisfies_expression"} and node.named_children:
            return self.mongoose_consumed(node.named_children[0], frame, awaited or node.type == "await_expression", depth + 1)
        if node.type == "new_expression":
            return True
        if node.type in {"member_expression", "subscript_expression"}:
            return self.mongoose_consumed(node.child_by_field_name("object"), frame, awaited, depth + 1)
        if node.type in {"identifier", "shorthand_property_identifier"}:
            name = text(node, frame.file.src)
            binding = self.tracer.ix.lookup(frame.file, node, name)
            if binding is None:
                return False
            if binding.kind == "param":
                return isinstance(frame.ctx.env.get((binding.file.rel, binding.node.id, name)), CallV)
            if binding.kind != "var" or binding.path or binding.file.rel != frame.file.rel:
                return False
            return self.mongoose_consumed(binding.node.child_by_field_name("value"), frame, awaited, depth + 1)
        if node.type == "call_expression":
            target = self.resolve(node.child_by_field_name("function"), frame)
            if not isinstance(target, FuncV):
                return awaited
            if any(child.type == "*" for child in target.node.children) or _async(target.node) and not awaited:
                return False
            ctx = self.tracer._ctx(target)
            args = self.tracer.ev.args_of(node)
            bound = self.mongoose_arguments(target, node, frame, [None] * len(args))
            ctx.env.update({(target.file.rel, target.node.id, name): value for name, value in bound.items()})
            sub = SimpleNamespace(file=target.file, function=target, ctx=ctx)
            returns = self._mongoose.return_exprs(target.node)
            return bool(returns) and all(self.mongoose_consumed(value, sub, awaited, depth + 1) for value in returns)
        return False

    def mongoose_value(self, value):
        path = []
        while isinstance(value, MemberV):
            path.insert(0, value.prop)
            value = self.tracer.ev.deref(value.base)
        if not isinstance(value, CallV):
            return None
        if isinstance(value.callee, MemberV) and value.callee.prop == "save" and isinstance(value.callee.base, CallV):
            value = value.callee.base
        model = self._mongoose.mongoose_document_model(value)
        return (value, model, tuple(path)) if isinstance(model, CallV) and len(model.args) > 1 else None

    def mongoose_response_safe(self, node, frame, opaque, tagged=False):
        if self.mongoose_plain_local(node, frame):
            return True
        def documents(value, depth=0):
            if depth > 8:
                return None
            value = self.tracer.ev.deref(value)
            document = self.mongoose_value(value)
            if document:
                return [document] if not document[2] else []
            if tagged and isinstance(value, ObjV) and "toJSON" in value.props:
                return None                            # a wrapper's own serializer is not the embedded document's mask
            children = [self.tracer.ev.obj_get(value, key) for key in value.props] if isinstance(value, ObjV) else \
                value.items if isinstance(value, ArrV) else []
            out = []
            for child in children:
                found = documents(child, depth + 1)
                if found is None:
                    return None
                out.extend(found)
            return out

        held = documents(self.resolve(node, frame))
        if held is None:
            return False
        if not held:
            return True
        if any(not self.plain_mongoose_model(model) or (value.file.rel, value.node.id) in opaque
               for value, model, _ in held):
            return False
        if tagged:
            return True                               # followed values carry exact instance identities and mutation guards
        from sade_code_worker.scan.node.engine.node_handler import Frame
        context = Frame(frame.file, frame.function.node if frame.function else None, frame.ctx, res=set(frame.responses))
        return not self._mongoose.mongoose_instance_changed(node, context)

    def mongoose_mask(self, model, method, query_shape=None):
        key = (model.file.rel, model.node.id, method, query_shape)
        if key in self._mongoose_masks:
            return self._mongoose_masks[key]
        self._mongoose_masks[key] = None
        sc, serialization = self._mongoose.sc, self._mongoose.mongoose_serialization
        reference = sc.mongoose_model_ref(model)
        component = reference.get("$ref", "").rsplit("/", 1)[-1]
        options = serialization.model_options(component) if component else None
        if options is None or options.get(method) is False:
            return None
        origin_key = "x-sade-mongoose-taint-origin"

        def mark(shape, path=()):
            shape[origin_key] = path
            for name, child in shape.get("properties", {}).items():
                mark(child, (*path, name))
            if "items" in shape:
                mark(shape["items"], path)
            for key in ("anyOf", "oneOf", "allOf", "prefixItems"):
                for child in shape.get(key, []): mark(child, path)

        shape = copy.deepcopy(self._query_shapes[query_shape] if query_shape is not None else sc.deref(reference))
        mark(shape)
        if query_shape is not None:
            shape = serialization.serialize(shape, method)
        elif options.get(method) is not None:
            shape = serialization.transform(options[method], shape)
        pending = [shape]
        while pending:
            child = pending.pop()
            if isinstance(child, dict):
                if child.get("x-sade-unknown"):
                    return None
                pending.extend(child.values())
            elif isinstance(child, list):
                pending.extend(child)
        paths = set()

        def collect(shape, path=()):
            if origin_key in shape:
                paths.add((shape[origin_key], path))
            for name, child in shape.get("properties", {}).items():
                collect(child, (*path, name))
            if "items" in shape:
                collect(shape["items"], path)
            for key in ("anyOf", "oneOf", "allOf", "prefixItems"):
                for child in shape.get(key, []): collect(child, path)

        collect(shape)
        self._mongoose_masks[key] = paths
        return paths

    def mongoose_arguments(self, target, node, frame, values):
        arguments = node.child_by_field_name("arguments")
        args = [arg for arg in arguments.named_children if arg.type != "comment"] if arguments is not None else []
        if len(args) != len(values):
            return {}
        out = {}
        for (_, pattern, *_), arg in zip(param_patterns(target.node), args):
            document = self.mongoose_document(arg, frame)
            if document and not document[2] and pattern is not None and pattern.type == "identifier":
                out[text(pattern, target.file.src)] = document[0]
        return out

    def mongoose_array(self, document):
        return (self.mongoose_path_shape(document[1], document[2]) or {}).get("type") == "array"

    def mongoose_path_shape(self, model, path):
        sc = self._mongoose.sc
        shape = sc.mongoose_model_ref(model)
        for name in path:
            shape = sc.deref(shape)
            if shape.get("type") == "array" and re.fullmatch(r"\d+", name):
                shape = sc.deref(shape.get("items", {}))
                continue                              # an actual numeric element selection consumes one array level
            while shape.get("type") == "array":
                shape = sc.deref(shape.get("items", {}))
            if name not in shape.get("properties", {}):
                return None
            shape = shape["properties"][name]
        return sc.deref(shape)

    def mongoose_storage_path(self, model, path, actual=None):
        """True: declared string value, False: strict-discarded field, None: unsupported structure/cast."""
        sc, ev = self._mongoose.sc, self.tracer.ev

        def elements(shape, values):
            shape = sc.deref(shape)
            while shape.get("type") == "array":
                if values is not None:
                    if any(not isinstance(value, ArrV) for value in values):
                        return None, None
                    values = [item for value in values for item in value.items]
                shape = sc.deref(shape.get("items", {}))
            return shape, values

        shape = sc.mongoose_model_ref(model)
        for name in path:
            shape, actual = elements(shape, actual)
            if shape is None or shape.get("type") != "object":
                return None
            if name not in shape.get("properties", {}):
                return False
            if actual is not None:
                if any(not isinstance(value, ObjV) for value in actual):
                    return None
                actual = [ev.deref(ev.obj_get(value, name)) for value in actual]
            shape = shape["properties"][name]
        shape, actual = elements(shape, actual)
        if shape is None or shape.get("type") != "string" or actual is not None and any(
                isinstance(value, (ObjV, ArrV)) for value in actual):
            return None
        return True

    def plain_mongoose_model(self, model):
        """Bounded identity handoff: custom schema/serialization effects stay partial instead of claiming plaintext."""
        key = (model.file.rel, model.node.id)
        if key in self._plain_models:
            return self._plain_models[key]
        self._plain_models[key] = False
        sc, ev = self._mongoose.sc, self.tracer.ev
        ref = sc.mongoose_model_ref(model)
        pending = [sc.deref(ref)]
        while pending:
            shape = pending.pop()
            if isinstance(shape, dict):
                if shape.get("x-sade-unknown"):
                    return False
                pending.extend(shape.values())
            elif isinstance(shape, list):
                pending.extend(shape)
        component = ref.get("$ref", "").rsplit("/", 1)[-1]
        if not component or self._mongoose.mongoose_serialization.model_options(component) is None:
            return False
        schema = ev.deref(ev.ev(model.args[1], model.ctx))
        if not isinstance(schema, CallV) or not schema.args or sc.library_of(schema) != "mongoose-schema":
            return False
        if len(schema.args) > 1:
            options = ev.deref(ev.ev(schema.args[1], schema.ctx))
            if not isinstance(options, ObjV) or not options.complete or options.spreads:
                return False
            strict = ev.deref(ev.obj_get(options, "strict")) if "strict" in options.props else Const(True)
            if not isinstance(strict, Const) or strict.value is not True:
                return False

        def plain(value, depth=0, option=None):
            if depth > 12:
                return False
            value = ev.deref(value)
            if option == "default":
                native = value.callee if isinstance(value, CallV) and not value.args else value
                if isinstance(native, ExtV) and native.module == "global" and native.path == ("Date", "now"):
                    return True                         # native date initialization has no document/PII mutation
            if isinstance(value, ObjV):
                return value.complete and not value.spreads and not (
                    {"set", "cast", "get", "lowercase", "uppercase", "trim"} & value.props.keys()) and all(
                    plain(ev.obj_get(value, name), depth + 1, name) for name in value.props)
            if isinstance(value, ArrV):
                return value.complete and all(plain(item, depth + 1) for item in value.items)
            if isinstance(value, ExtV):
                from sade_code_worker.scan.node.engine.node_schema import MONGOOSE_TYPES
                return value.module == "global" and value.path in {
                    (name,) for name in ("String", "Number", "Boolean", "Date", "Buffer", "Object", "Array", "Map", "BigInt")
                } or value.module == "mongoose" and value.path[:2] == ("Schema", "Types") and value.path[-1] in MONGOOSE_TYPES
            return isinstance(value, Const)

        fields = ev.deref(ev.ev(schema.args[0], schema.ctx))
        self._plain_models[key] = isinstance(fields, ObjV) and plain(fields)
        return self._plain_models[key]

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
            return self.tracer.ev.deref(self.value_of(fn, frame))
        except Exception:
            return None

    def interface_methods(self, fn, frame) -> list:
        """x.method() where x is declared with a TypeScript interface or class of the source: the methods of that name
        in that class, every class implementing or extending it and object literals returned as it. [] when not known."""
        types = getattr(self.tracer, "types", None)
        if types is None:
            return []
        method = text(fn.child_by_field_name("property"), frame.file.src)
        root, names = types.root_chain(fn.child_by_field_name("object"), frame.file.src)
        if root is None or "()" in names or root.type == "this" and not names:
            return []
        try:
            if root.type == "this":                  # this.repo.find(): the class field's (or parameter property's) type
                found = self.field_declaration(names[0], frame)
                from sade_code_worker.scan.node.ts_types import _unwrap
                type_node, type_file = (_unwrap(found[1]), frame.function.cls.file) if found and found[1] is not None \
                    else (None, None)
                names = names[1:]
            else:
                type_node, type_file = types.annotation(frame.file, root, text(root, frame.file.src))
            for name in names:
                if type_node is None:
                    return []
                type_node, type_file = types.member_type(type_node, type_file, name)
            declaration, decl_file = types.declaration(type_node, type_file) if type_node is not None else (None, None)
        except Exception:
            return []
        if declaration is None or declaration.type not in ("interface_declaration", "abstract_class_declaration",
                                                            "class_declaration"):
            return []
        name = text(declaration.child_by_field_name("name"), decl_file.src)
        key = (name, method)
        if key not in self._dispatch:
            self._dispatch[key] = self._implementations_of(name, method)
        return self._dispatch[key]

    def _implementations_of(self, name: str, method: str) -> list:
        found = []
        pattern = re.compile(r"\b(?:implements|extends)\s+[^{]*?\b" + re.escape(name) + r"\b|\bclass\s+" + re.escape(name) + r"\b")
        returns = re.compile(r"\)\s*:\s*(?:Promise\s*<\s*)?" + re.escape(name) + r"\b")
        needle = name.encode()
        for f in self.tracer.ev.ix.files.values():
            if needle not in f.src:
                continue
            for cls in _walk(f.root, {"class_declaration", "class"}):
                head = text(cls, f.src).split("{", 1)[0]
                if not pattern.search(head):
                    continue
                body = cls.child_by_field_name("body")
                for member in body.named_children if body is not None else []:
                    if member.type == "method_definition" and text(member.child_by_field_name("name"), f.src) == method:
                        owner = ClassV(cls, f, {}, text(cls.child_by_field_name("name"), f.src) if cls.child_by_field_name("name") else "")
                        found.append(FuncV(member, f, {}, InstV(owner, cls, typed=True), method, owner))
            for function in _walk(f.root, set(FUNCTION_TYPES)):
                body = function.child_by_field_name("body")
                if body is None or not returns.search(text(function, f.src).split("{", 1)[0]):
                    continue
                for ret in _walk(body, {"return_statement"}):
                    for obj in (child for child in ret.named_children if child.type == "object"):
                        for member in obj.named_children:
                            if member.type == "method_definition" and text(member.child_by_field_name("name"), f.src) == method:
                                found.append(FuncV(member, f, {}, None, method, None))
                            elif member.type == "pair" and text(member.child_by_field_name("key"), f.src) == method and \
                                    member.child_by_field_name("value").type in FUNCTION_LITERALS:
                                found.append(FuncV(member.child_by_field_name("value"), f, {}, None, method, None))
        return found

    def field_declaration(self, name: str, frame):
        """The declaration of `this.name` in the class of the function being read: a class field or a constructor
        parameter property; (node, type node, value node) or None."""
        cls = getattr(frame.function, "cls", None)
        if cls is None or getattr(cls, "node", None) is None:
            return None
        body = cls.node.child_by_field_name("body")
        for member in body.named_children if body is not None else []:
            if member.type == "public_field_definition" and text(member.child_by_field_name("name"), cls.file.src) == name:
                return member, member.child_by_field_name("type"), member.child_by_field_name("value")
            if member.type == "method_definition" and text(member.child_by_field_name("name"), cls.file.src) == "constructor":
                for _, pattern, type_node, _, _ in param_patterns(member):
                    if pattern is not None and text(pattern, cls.file.src) == name:
                        return member, type_node, None
        return None

    def field_library(self, fn, frame):
        """(package, names) for this.field.x() typed with a package type (public log?: FastifyBaseLogger)."""
        types = getattr(self.tracer, "types", None)
        root, names = types.root_chain(fn, frame.file.src) if types is not None else (None, [])
        if root is None or root.type != "this" or not names:
            return None
        found = self.field_declaration(names[0], frame)
        if found is None or found[1] is None:
            return None
        from sade_code_worker.scan.node.ts_types import _unwrap
        package = types.package_of(_unwrap(found[1]), frame.function.cls.file)
        return (package, names[1:]) if package else None

    def field_collection(self, receiver_node, frame) -> str | None:
        """this.store where the class field is a built-in collection (new Map() / new Set() / [])."""
        if receiver_node is None or receiver_node.type != "member_expression" or \
                text(receiver_node.child_by_field_name("object"), frame.file.src) != "this":
            return None
        found = self.field_declaration(text(receiver_node.child_by_field_name("property"), frame.file.src), frame)
        value = found[2] if found else None
        if value is None:
            return None
        if value.type == "array":
            return "array"
        if value.type == "new_expression":
            name = text(value.child_by_field_name("constructor"), frame.function.cls.file.src)
            return COLLECTION_TYPES.get(name)
        return None

    def library_name(self, node, frame) -> str | None:
        fn = node.child_by_field_name("function") if node is not None else None
        root = self.library(fn, frame) if fn is not None else None
        return root[0] if root else None

    def schema_holder(self, node, frame) -> bool:
        """SCHEMAS[key]: an object whose every member is a schema of a validation package."""
        if node is None or node.type != "subscript_expression":
            return False
        holder = self.resolve(node.child_by_field_name("object"), frame)
        if not isinstance(holder, ObjV) or not holder.props or holder.spreads:
            return False
        ev = self.tracer.ev
        try:
            roots = [self.tracer.library_root(ev.obj_get(holder, name)) for name in holder.props]
        except Exception:
            return False
        return all(root is not None and VALUE_PACKAGES.get(root[0]) == "schema" for root in roots)

    def literal(self, node, frame) -> str | None:
        found = self.possible_keys(node, frame) if node.type != "string" else [string_value(node, frame.file.src)]
        return found[0] if found and len(found) == 1 else None

    def async_handlers(self, kind: str, name: str | None) -> list:
        """@OnEvent listeners ("event") or Bull @Process handlers ("job") in source whose name matches (a handler of
        no name or a name not known always matches; so does every handler when `name` is not known)."""
        if self._handlers is None:
            self._handlers = []
            ev = self.tracer.ev
            for f in ev.ix.files.values():
                if b"@OnEvent" not in f.src and b"@Process" not in f.src:
                    continue
                from sade_code_worker.scan.node.engine.node_schema import decorator_parts, decorators_of
                for cls in _walk(f.root, {"class_declaration"}):
                    owner = ClassV(cls, f, {}, text(cls.child_by_field_name("name"), f.src))
                    processor = any(decorator_parts(d, f.src)[0] == "Processor" for d in decorators_of(cls))
                    body = cls.child_by_field_name("body")
                    for member in body.named_children if body is not None else []:
                        if member.type != "method_definition":
                            continue
                        found = None
                        for decorator in decorators_of(member):
                            dname, dargs = decorator_parts(decorator, f.src)
                            if dname == "OnEvent":
                                found = ("event", ev_string(self.tracer, dargs[0], f) if dargs else None)
                            elif dname == "Process" and processor:
                                arg = dargs[0] if dargs else None
                                if arg is not None and arg.type == "object":
                                    arg = next((p.child_by_field_name("value") for p in arg.named_children if p.type == "pair"
                                                and text(p.child_by_field_name("key"), f.src) == "name"), None)
                                found = ("job", ev_string(self.tracer, arg, f) if arg is not None else None)
                        if found is None and processor and text(member.child_by_field_name("name"), f.src) == "process":
                            found = ("job", None)                     # a bullmq WorkerHost
                        if found is not None:
                            method = text(member.child_by_field_name("name"), f.src)
                            self._handlers.append((*found, FuncV(member, f, {}, InstV(owner, cls, typed=True), method, owner)))
        return [func for kind_, label, func in self._handlers
                if kind_ == kind and (name is None or label is None or label == name)]

    def possible_keys(self, index, frame) -> list | None:
        """The strings a computed key can be: a constant, or a member of an object of string constants
        (COOKIE[kind] with COOKIE = { user: 'sid', admin: 'adm' }); None when not known."""
        if index.type == "identifier":           # for (const type of ['body', 'query']) obj[type]
            name, loop = text(index, frame.file.src), index.parent
            while loop is not None and loop.type not in FUNCTION_TYPES:
                if loop.type == "for_in_statement" and text(loop.child_by_field_name("left"), frame.file.src) == name:
                    right = loop.child_by_field_name("right")
                    items = [string_value(item, frame.file.src) for item in right.named_children] \
                        if right is not None and right.type == "array" and " of " in text(loop, frame.file.src).split(")")[0] else []
                    return items if items and all(item is not None for item in items) else None
                loop = loop.parent
        value = self.resolve(index, frame)
        if isinstance(value, Const) and isinstance(value.value, str):
            return [value.value]
        if index.type == "subscript_expression" and frame.ctx is not None:
            holder = self.resolve(index.child_by_field_name("object"), frame)
            if isinstance(holder, ObjV) and holder.complete and not holder.spreads and holder.props:
                ev = self.tracer.ev
                try:
                    found = [ev.deref(ev.obj_get(holder, name)) for name in holder.props]
                except Exception:
                    return None
                if all(isinstance(item, Const) and isinstance(item.value, str) for item in found):
                    return sorted({item.value for item in found})
        return None

    def typed_root(self, node, frame):
        """(package, names) of a member chain: its value, a class field's type or the TypeScript type of its root."""
        found = self.library(node, frame) or self.field_library(node, frame)
        if found is None and getattr(self.tracer, "types", None) is not None:
            try:
                found = self.tracer.types.library_of(frame.file, node)
            except Exception:
                found = None
        return found

    def mail_call(self, fn, frame):
        found = self.typed_root(fn, frame)
        if found is None or not found[1]:
            return None
        calls = MAIL_CALLS.get(found[0])
        return (found[0], found[1][-1], calls[1]) if calls and found[1][-1] in calls[0] else None

    def transaction_handle(self, fn, method: str, frame):
        """The value a transaction callback's handle stands for: the database client it was opened on."""
        if fn is None or fn.type != "member_expression" or frame.ctx is None:
            return None
        db = fn.child_by_field_name("object")
        if method == "execute":                        # Kysely: db.transaction().execute(tx => ...)
            inner = db.child_by_field_name("function") if db is not None and db.type == "call_expression" else None
            if inner is None or inner.type != "member_expression" or \
                    text(inner.child_by_field_name("property"), frame.file.src) != "transaction":
                return None
            db = inner.child_by_field_name("object")
        from sade_code_worker.scan.node.flows import DB_LIBRARIES
        from sade_code_worker.scan.node.engine.node_eval import ExtV
        try:
            value = self.tracer._value(db, frame.ctx)
            root = self.tracer.library_root(value)
        except Exception:
            value, root = None, None
        if root is not None:
            return value if root[0] in DB_LIBRARIES or root[0].startswith("drizzle-orm") or \
                root[0] == "nestjs-prisma" else None
        typed = self.typed_root(db, frame)
        if typed is not None and (typed[0] in DB_LIBRARIES or typed[0].startswith("drizzle-orm")):
            return ExtV(typed[0], tuple(typed[1]))
        return None

    def allow_list(self, node, frame) -> list | None:
        """The keys of a JSON.stringify replacer array (literal or a constant), else None."""
        if node.type == "array":
            keys = [string_value(item, frame.file.src) for item in node.named_children]
            return keys if all(key is not None for key in keys) else None
        value = self.resolve(node, frame)
        if isinstance(value, ArrV) and value.complete:
            items = [self.tracer.ev.deref(item) for item in value.items]
            if all(isinstance(item, Const) and isinstance(item.value, str) for item in items):
                return [item.value for item in items]
        return None

    def replaced(self, function: FuncV, key: str) -> str:
        """What a replacer (key, value) => ... does with the value at `key`: "keep", "fragment" (a part of it is left),
        "drop" (a constant, a mask, nothing) or "unknown" (not read). Its conditions are evaluated with the key
        known; a condition that is not known reads both ways, and the result is the one that lets the most through."""
        cache_key = (function.file.rel, function.node.start_byte, key)
        if cache_key not in self._replaced:
            params = [pattern for _, pattern, *_ in param_patterns(function.node)]
            names = [text(pattern, function.file.src) if pattern is not None and pattern.type == "identifier" else None
                     for pattern in params[:2]] + [None, None]
            body = function.node.child_by_field_name("body")
            try:
                if body is None:
                    verdict = "unknown"
                elif body.type != "statement_block":
                    verdict = self._returned(function, names[0], names[1], key, body)
                else:
                    verdict = self._verdict(function, names[0], names[1], key, list(body.named_children)) or "drop"
            except Exception:
                verdict = "unknown"
            self._replaced[cache_key] = verdict
        return self._replaced[cache_key]

    def _verdict(self, function, key_name, value_name, key, statements) -> str | None:
        rank = {"drop": 0, "unknown": 1, "fragment": 2, "keep": 3}
        src = function.file.src
        for index, statement in enumerate(statements):
            kind = statement.type
            if kind == "comment" or kind == "empty_statement":
                continue
            if kind == "return_statement":
                expression = next((child for child in statement.named_children if child.type != "comment"), None)
                return self._returned(function, key_name, value_name, key, expression)
            if kind == "statement_block":
                found = self._verdict(function, key_name, value_name, key, list(statement.named_children))
                if found is not None:
                    return found
                continue
            if kind == "if_statement":
                condition = self._condition(function, key_name, value_name, key, statement.child_by_field_name("condition"))
                branches = []
                for part, taken in (("consequence", True), ("alternative", False)):
                    child = statement.child_by_field_name(part)
                    if child is not None and condition in (None, taken):
                        inner = list(child.named_children) if child.type in ("statement_block", "else_clause") else [child]
                        branches.append(self._verdict(function, key_name, value_name, key, inner))
                    elif condition in (None, taken):
                        branches.append(None)
                if all(item is not None for item in branches) and branches:
                    return max(branches, key=rank.get)
                rest = self._verdict(function, key_name, value_name, key, statements[index + 1:]) or "drop"
                return max([item for item in branches if item is not None] + [rest], key=rank.get)
            if kind in ("expression_statement", "lexical_declaration", "variable_declaration"):
                written = re.search(r"(?<![\w$.])(" + "|".join(re.escape(name) for name in (key_name, value_name) if name)
                                    + r")\s*(?:[-+*/%&|^]|\?\?|&&|\|\|)?=(?!=)", text(statement, src)) \
                    if key_name or value_name else None
                if written:
                    return "unknown"
                continue
            return "unknown"
        return None

    def _condition(self, function, key_name, value_name, key, node):
        from sade_code_worker.scan.node.engine.node_eval import Ctx, Unknown
        ev = self.tracer.ev
        env = dict(function.env or {})
        if key_name:
            env[(function.file.rel, function.node.id, key_name)] = Const(key)
        if value_name:
            env[(function.file.rel, function.node.id, value_name)] = Unknown("value")
        try:
            return ev.truthy(ev.deref(ev.ev(node, Ctx(function.file, env))))
        except Exception:
            return None

    def _returned(self, function, key_name, value_name, key, expression) -> str:
        if expression is None:
            return "drop"
        probe = Trace("(value)", frozenset({"probe"}), "", 0)
        review = _Review(self, "replacer")
        review.api = getattr(self, "_api", {})
        frame = _Frame(function.file, {value_name: frozenset({probe})} if value_name else {}, set(), set(), review.api,
                       0, (), function, self.tracer._ctx(function))
        try:
            result = review.flatten(review.value(expression, frame), expression, function.file.rel)
        except (_Stop, BudgetExceeded, RecursionError):
            return "unknown"
        found = [item for item in result if isinstance(item, Trace) and item.field == "(value)"]
        if any(not item.fragment for item in found):
            return "keep"
        if found:
            return "fragment"
        return "unknown" if review.unresolved else "drop"

    def log_redaction(self, fn, frame) -> list:
        """[(path, "drop" | "fragment")] a logger applies before writing: pino / Fastify `redact` (paths, or
        { paths, censor, remove }), a winston format function that deletes or rewrites keys of its info object."""
        if frame.ctx is None:
            return []
        try:
            value = self.value_of(fn, frame)
            root = self.tracer.library_root(value)
        except Exception:
            return []
        if root is None or root[0] not in ("pino", "fastify", "winston"):
            return []
        key = id(root[2]) if root[2] is not None else None
        if key is not None and key in self._redaction:
            return self._redaction[key]
        rules, ev, seen = [], self.tracer.ev, 0
        current = value
        while current is not None and seen < 40:
            seen += 1
            if isinstance(current, CallV) and current.args and current.ctx is not None:
                try:
                    options = ev.deref(self.tracer._value(current.args[0], current.ctx))
                except Exception:
                    options = None
                if isinstance(options, ObjV):
                    rules += self._redact_paths(options, "redact")
                    logger = ev.deref(ev.obj_get(options, "logger")) if "logger" in options.props else None
                    if isinstance(logger, ObjV):
                        rules += self._redact_paths(logger, "redact")
                    if root[0] == "winston":
                        rules += self._winston_masks(current)
                current = current.callee
            elif isinstance(current, MemberV):
                current = current.base
            else:
                break
        if key is not None:
            self._redaction[key] = rules
        return rules

    def _redact_paths(self, options, name) -> list:
        """pino / Fastify `redact` paths, trusted only when written once and never changed: a literal in the logger
        call, or a const bound to one and only read as a value (let paths = [...]; if (DEV) paths = []: not known)."""
        ev = self.tracer.ev
        if name not in options.props:
            return []
        value = ev.deref(ev.obj_get(options, name))
        if isinstance(value, ObjV) and "paths" in value.props:
            if not _fixed(value.node):
                return []
            value = ev.deref(ev.obj_get(value, "paths"))
        if not isinstance(value, ArrV) or not value.complete or not _fixed(value.node) or not _fixed(options.node):
            return []
        out = []
        for item in value.items:
            item = ev.deref(item)
            if isinstance(item, Const) and isinstance(item.value, str):
                out.append((tuple(part for part in re.findall(
                    r"\[\s*[\"']([^\"']+)[\"']\s*\]|(\*)|([^.\[\]]+)", item.value) for part in part if part), "drop"))
        return out

    def _winston_masks(self, call) -> list:
        """Keys a winston format function written in the createLogger options deletes (drop) or rewrites, when it
        always does: a statement of the function's own block before any other kind of statement (an if, a loop, a
        return), in a format not chosen by a condition (PROD ? mask() : json())."""
        out, src = [], call.file.src
        nodes = [arg for arg in call.args if arg is not None]
        for _ in range(2):                              # the options, and formats they name (one hop)
            more = []
            for start in nodes:
                for function in _unconditional(start, set(FUNCTION_TYPES)):
                    out += _masks(function, src)
                for ident in _unconditional(start, {"identifier"}):
                    try:
                        found = self.tracer.ev.deref(self.tracer._value(ident, call.ctx))
                    except Exception:
                        found = None
                    if isinstance(found, CallV) and found.file is call.file:
                        more.extend(found.args)
                    elif isinstance(found, FuncV) and found.node is not None and found.file is call.file:
                        more.append(found.node)
            nodes = more
        return out

    def switch_case(self, node, frame) -> list | None:
        """The statements a switch runs when its value and every case label are literals the evaluator knows: from the
        matching case (or default) on, up to a break; None when not known (every case is read)."""
        subject = node.child_by_field_name("value")
        while subject is not None and subject.type == "parenthesized_expression" and subject.named_children:
            subject = subject.named_children[0]
        function = getattr(frame.function, "node", None)
        if subject is None or subject.type != "identifier" or function is None or frame.ctx is None or not isinstance(
                frame.ctx.env.get((frame.file.rel, function.id, text(subject, frame.file.src))), Const):
            return None                                # only a parameter given a literal by the caller
        cached = self._switch.get((id(frame.ctx), node.id))
        if cached is not None and cached[0] is frame.ctx:
            return cached[1]
        found = None
        ev = self.tracer.ev
        try:
            value = ev.deref(self.value_of(node.child_by_field_name("value"), frame))
            body = node.child_by_field_name("body")
            cases = [case for case in body.named_children if case.type in ("switch_case", "switch_default")]
            labels = [ev.deref(self.value_of(case.child_by_field_name("value"), frame)) if case.type == "switch_case"
                      else None for case in cases]
            if isinstance(value, Const) and all(label is None or isinstance(label, Const) for label in labels):
                start = next((i for i, label in enumerate(labels) if label is not None and label.value == value.value),
                             next((i for i, label in enumerate(labels) if label is None), None))
                found = []
                for case in cases[start:] if start is not None else []:
                    body_parts = [child for child in case.named_children if child != case.child_by_field_name("value")]
                    ended = False
                    for statement in body_parts:
                        if statement.type == "break_statement":
                            ended = True
                            break
                        found.append(statement)
                        if statement.type in ("return_statement", "throw_statement") or statement.type == "statement_block" \
                                and any(child.type == "break_statement" for child in statement.named_children):
                            ended = True
                            break
                    if ended:
                        break
        except Exception:
            found = None
        self._switch[(id(frame.ctx), node.id)] = (frame.ctx, found)
        return found

    def value_of(self, node, frame):
        """The evaluator's value of an expression in this frame's context, read once: a call asks it for the
        target, the provider classes, the package and the logger."""
        key = (id(frame.ctx), node.id)
        found = self._values.get(key)
        if found is not None and found[0] is frame.ctx:
            return found[1]
        value = self.tracer._value(node, frame.ctx)
        self._values[key] = (frame.ctx, value)
        return value

    def live_sink(self, node, frame) -> dict | None:
        """The database or HTTP sink of a call chain (its outermost call) the flow tracer recognises, for a call
        in this frame. Line-level flow metadata enriches only a matching sink, never an unrelated call."""
        top = node
        while chain_continues(top, frame.file.src):
            top = top.parent.parent
        key = (frame.file.rel, top.start_byte, id(frame.ctx))
        if key in self._live:
            return self._live[key][1]
        found = None
        fn = top.child_by_field_name("function")
        if fn is not None and frame.ctx is not None and hasattr(self.tracer, "sink"):
            try:
                sink = self.tracer.sink(top, self.tracer._value(fn, frame.ctx), frame.ctx)
            except Exception:
                sink = None
            if sink is not None and sink.kind == "db":
                found = {"kind": "database", "operation": sink.operation, "repository": sink.receiver or sink.library,
                         "table": sink.table}
            elif sink is not None and sink.kind == "http":
                from sade_code_worker.scan.node.flows import http_target
                _, _, _, path = http_target(sink.url)
                found = {"kind": "http", "method": sink.method, "library": sink.library}
                if path is not None:
                    found["path"] = path
            found = {k: v for k, v in found.items() if v is not None} if found else None
            if found and (found["kind"] == "database" or found.get("path")):
                candidates = [candidate for candidate in self.sinks.get((frame.file.rel, line_of(top)), [])
                              if all(candidate.get(key) in (None, value) for key, value in found.items()
                                     if key != "library")]
                if candidates and all(candidate == candidates[0] for candidate in candidates):
                    if "library" not in candidates[0]:
                        found.pop("library", None)
                    found = {**candidates[0], **found}
        self._live[key] = (frame.ctx, found)       # retain the context while its identity is a cache key
        return found

    def implementations(self, fn, frame):
        """Provider classes answering this.repository.find() (flows Providers); None when it is not such a call."""
        if fn is None or frame.ctx is None or not hasattr(self.tracer, "providers"):
            return None
        try:
            found = self.tracer.providers.implementations(
                self.value_of(fn, frame), SimpleNamespace(cls=None, this=getattr(frame.ctx, "this", None)))
        except Exception:
            return None
        return None if found is None else found[0]      # (methods, selected by a condition): the methods

    def library(self, fn, frame):
        if frame.ctx is None:
            return None
        root = self.tracer.library_root(self.value_of(fn, frame))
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
        framework = api["code"].get("framework")
        if (handler is None or handler.node is None
                or framework == "nextjs" and (api["code"].get("next_route") or {}).get("router") == "pages"):
            return {"status": "not_analyzed", "findings": [], "unresolved": []}
        review = _Review(self, framework)
        review.api = api
        self._values.clear()
        self._switch.clear()
        self._live.clear()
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
            review.handled = returned
            seeds = frozenset().union(*(value for value in frame.vars.values()
                                        if any(isinstance(item, (Bag, Trace)) for item in value)))
            for func, request, response, error in path[0]:          # middleware, error handlers, route hooks
                around = _Frame(func.file, {}, set(), set(), api, 0, (), func, self.tracer._ctx(func))
                if isinstance(request, str):            # a Nest guard / interceptor / pipe / exception filter
                    handled |= self._run_nest(review, func, request, around, seeds, returned)
                    continue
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
        if set(review.pending_reads) - review.consumed_reads:
            review.touched = True
            review.unresolved.add("mongoose_unconsumed_read")
        findings = list(review.findings.values())
        transformations = [transformation_event(trace, operation) for trace, operation in review.transformations.values()]
        if entry:
            for finding in findings:
                if len(self.flows) < MAX_SCAN_FLOWS:
                    self.flows.append({"entry_api": entry, **finding})
            for event in transformations:
                if len(self.transformations) < MAX_SCAN_TRANSFORMATIONS:
                    self.transformations.append({"entry_api": entry, **event})
                else:
                    self.transformations_truncated = True
        stopped = "analysis_limit" in review.unresolved          # stopped before it could see what the API reads
        if not (seeded or has_sources or url_personal or stopped or review.sourced or findings or review.database_reviewed
                or review.touched and review.unresolved):
            return {"status": "not_analyzed", "findings": [], "unresolved": []}
        return {"status": "partial" if review.unresolved else "complete",
                "findings": findings, "unresolved": sorted(review.unresolved),
                **({"transformations": transformations} if transformations else {})}

    def _run_nest(self, review, func: FuncV, role: str, frame, seeds: frozenset, returned: frozenset) -> bool:
        """Read a Nest component's method like the handler: canActivate(context), intercept(context, next),
        transform(value), catch(exception, host), use(req, res, next). True when it is an exception filter that
        catches every exception (@Catch())."""
        patterns = [pattern for _, pattern, *_ in param_patterns(func.node)]
        given = {"guard": [frozenset({HOST})], "interceptor": [frozenset({HOST}), frozenset({HANDLER})],
                 "pipe": [seeds], "filter": [review.thrown, frozenset({HOST})]}[role]
        for pattern, value in zip(patterns, given):
            if pattern is not None:
                review.assign(pattern, value, frame)
        body = func.node.child_by_field_name("body")
        result = review.body(body, frame) if body is not None and body.type == "statement_block" else review.value(body, frame)
        if role == "interceptor":                # what it gives back is the response: values the handler did not
            known = {(item.field, item.file, item.line) for item in returned if isinstance(item, Trace)}
            fresh = frozenset(item for item in review.flatten(result, body, func.file.rel)
                              if isinstance(item, Trace) and (item.field, item.file, item.line) not in known)
            review.record(fresh, {"kind": "response"}, frame, body)
        return role == "filter" and _catches_all(func)

    def _seed(self, handler: FuncV, frame, api: dict, framework: str) -> bool:
        src = handler.file.src
        params = param_patterns(handler.node)
        seeded = False
        if framework == "nextjs":
            if params and params[0][1] is not None and params[0][1].type == "identifier":
                frame.vars[text(params[0][1], src)] = frozenset({NEXT_REQUEST})
        elif framework == "nestjs":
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
                frame.vars[text(patterns[request], src)] = frozenset({REQUEST})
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
            frame.vars[text(patterns[response], src)] = frozenset({RESPONSE})
        if len(patterns) > response + 1 and patterns[response + 1] is not None and patterns[response + 1].type == "identifier":
            frame.nexts.add(text(patterns[response + 1], src))
        return bool(frame.requests) or any(value - {REQUEST, RESPONSE} for value in frame.vars.values())

    def output(self) -> dict:
        return {"status": "ran", "rules": self.origin,
                "scope": "Personal request values of Node.js handlers followed through locals, destructuring, spread, "
                         "object literals, calls the static evaluator resolves and their return values, to logs, API "
                         "responses, databases and outbound HTTP calls in source. Per-API status and what was not read "
                         "are in each API's code.privacy_taint. Not runtime proof." +
                         (" Source-backed consumed Mongoose database documents are also followed to logs and responses; "
                          "their sources explicitly use kind=database_document." if self.database_reads else ""),
                "flows": self.flows,
                **({"transformations": self.transformations} if self.transformations else {}),
                "truncated": len(self.flows) >= MAX_SCAN_FLOWS or self.transformations_truncated}


def _postgres_name(identifier: str) -> str:
    return identifier[1:-1] if identifier.startswith('"') else identifier.lower()


def _postgres_write_bindings(query: str) -> tuple[str, list[tuple[str, int]], set[int]] | None:
    if match := POSTGRES_INSERT.fullmatch(query):
        columns = [part.strip() for part in match["columns"].split(",")]
        values = [part.strip() for part in match["values"].split(",")]
        if (len(columns) != len(values) or not all(re.fullmatch(POSTGRES_IDENTIFIER, column) for column in columns)
                or not all(value.startswith("$") and POSTGRES_PARAMETER.fullmatch(value[1:]) for value in values)):
            return None
        table = ".".join(_postgres_name(part) for part in match["table"].split("."))
        writes = [(_postgres_name(column), int(value[1:]) - 1) for column, value in zip(columns, values)]
        return table, writes, {position for _, position in writes}
    if not re.match(r"\s*UPDATE\s", query, re.IGNORECASE):
        return None
    # Separate compact positional parameters so SQLGlot cannot read them as a dollar-quoted tag.
    # Normalize only queries whose characters rule out quoted text, comments and dollar-bearing identifiers.
    if re.fullmatch(r"(?:(?<![\w$])\$[1-9][0-9]*\b|[a-zA-Z0-9_\s,.=<>!();])+", query):
        query = re.sub(r"(\$[1-9][0-9]*)\b", r"\1 ", query)
    try:
        statements = parse(query, read="postgres")
    except (ParseError, TokenError, RecursionError):
        return None
    if len(statements) != 1 or not isinstance(update := statements[0], exp.Update):
        return None
    if not isinstance(update.this, exp.Table) or any(
            value for key, value in update.args.items() if key not in {"this", "expressions", "where"}):
        return None
    parts = update.this.parts
    if not parts or not all(isinstance(part, exp.Identifier) for part in parts):
        return None
    table = ".".join(part.name if part.quoted else part.name.lower() for part in parts)
    parameters = list(update.find_all(exp.Parameter))
    if update.find(exp.Placeholder) or not all(POSTGRES_PARAMETER.fullmatch(param.name) for param in parameters):
        return None
    writes = []
    for assignment in update.expressions:
        if (not isinstance(assignment, exp.EQ) or not isinstance(assignment.this, exp.Column)
                or assignment.this.table or not isinstance(column := assignment.this.this, exp.Identifier)
                or not isinstance(parameter := assignment.expression, exp.Parameter)):
            return None
        writes.append((column.name if column.quoted else column.name.lower(), int(parameter.name) - 1))
    if len({column for column, _ in writes}) != len(writes):
        return None
    return table, writes, {int(parameter.name) - 1 for parameter in parameters}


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


def database_systems(tracer, adapter, services: dict, files: dict[str, str], sites: set) -> dict:
    """The database kind (postgresql, redis ...) of each database call site in `sites` (file, line) whose address the
    code does not give (DATABASE_URL from the environment), from its connection code: the client package (postgres,
    pg, mysql2, ioredis, mongoose) and, for drizzle, the driver adapters the package imports (drizzle-orm/postgres-js,
    /pglite ...; pg-core ... when none is). Same connections as code_flow picks for the call; read only. A connection
    of unknown kind (typeorm, prisma, knex ...) or two kinds give no entry: the kind is not guessed."""
    from sade_code_worker.scan.node.databases import CLIENTS, DatabaseFinder
    by_library = {library: system for library, system in CLIENTS.values() if system}
    by_name = {settings.name: (directory, settings) for directory, settings in services.items()}
    finders: dict = {}
    out: dict = {}
    for _, sink, site, _, service in tracer.result.edges:
        key = (site.get("file"), site.get("line"))
        if sink.kind != "db" or key not in sites or key in out:
            continue
        directory, settings = by_name.get(service, (".", None))
        if directory not in finders:
            finder = DatabaseFinder(adapter, files, settings.env if settings is not None else {})
            finders[directory] = (finder, finder.find(directory, tuple(services)))
        finder, available = finders[directory]
        family = {"drizzle": {"drizzle", "postgres", "pg", "mysql2"},
                  "kysely": {"kysely", "postgres", "pg", "mysql2"}}.get(sink.library, {sink.library})
        try:
            direct = finder.for_creator(getattr(sink, "connection_creator", None))
        except Exception:
            direct = None
        found = [direct] if direct and direct.library in family else [db for db in available if db.library in family]
        systems = set()
        if sink.library == "drizzle":
            # drizzle's own connection (embedded PGlite) says its kind through the adapter it is imported from
            found = [db for db in found if db.library != "drizzle"]
            systems = finder.drizzle_systems(directory, tuple(services),
                                             tuple(sorted({db.evidence.get("file") for db in found} - {None})))
        systems = systems | {(db.node or {}).get("system") or by_library.get(db.library) for db in found}
        if len(systems) == 1 and None not in systems:
            out[key] = next(iter(systems))
    return out


def fill_drizzle_systems(findings: list[dict], service: str, adapter, services: dict, files: dict[str, str],
                         cache: dict) -> None:
    """A drizzle database sink code_flow has no edge for (a call on the handle of db.transaction(tx => ...)) gets the
    kind the service package's drizzle driver adapters name, when they name one; `cache` keeps it per service."""
    for finding in findings:
        sink = finding["sink"]
        if sink.get("kind") != "database" or sink.get("system") or sink.get("repository") != "drizzle":
            continue
        if service not in cache:
            from sade_code_worker.scan.node.databases import DatabaseFinder
            directory = next((folder for folder, settings in services.items() if settings.name == service), ".")
            kinds = DatabaseFinder(adapter, files, {}).drizzle_systems(directory, tuple(services))
            cache[service] = next(iter(kinds)) if len(kinds) == 1 else None
        if cache[service]:
            sink["system"] = cache[service]   # shared with the scan-wide flow entry of the same finding


def sink_sites(edges: list[dict], nodes: dict[str, dict], systems: dict | None = None) -> dict:
    """Call sites linked to a database or an outbound HTTP target, by (file, line), in the privacy sink shape.
    `systems`: the database kind of call sites without a known address (database_systems)."""
    out: dict = {}
    for edge in edges:
        site = edge["evidence"][0] if edge.get("evidence") else None
        if not site or not site.get("line"):
            continue
        target = nodes.get(edge["to"]) if edge.get("to") else None
        if edge["kind"] == "database_access":
            detail = edge.get("database") or {}
            call = detail.get("repository_call") or {}
            out.setdefault((site["file"], site["line"]), []).append({
                "kind": "database", "operation": detail.get("operation"), "repository": call.get("type_name"),
                **({"table": detail["tables"][0]["name"]} if detail.get("tables") else {}),
                **({"database": target.get("name") or target.get("host")} if target else {}),
                # the database kind: the linked node's, or the one the connection code names without an address
                "system": (target or {}).get("system") or (systems or {}).get((site["file"], site["line"]))})
        elif edge["kind"] == "http_call":
            detail = edge.get("http_call") or {}
            out.setdefault((site["file"], site["line"]), []).append({
                "kind": "http", "method": detail.get("method"), "path": detail.get("path"),
                **({"target": target.get("name") or target.get("host")} if target else {})})
    return {key: [{k: v for k, v in value.items() if v is not None} for value in candidates]
            for key, candidates in out.items()}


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
        extra = schema.get("additionalProperties")
        if isinstance(extra, dict) and extra.get("state") == "unresolved":
            return False                       # members of a base class not read
        return all(_typed(child, definitions, depth + 1) or _scalar(child)
                   for child in schema["properties"].values())
    if "items" in schema:
        return _typed(schema["items"], definitions, depth + 1)
    return schema.get("type") not in ("object", None) or schema.get("additionalProperties") is False


def _scalar(schema) -> bool:
    kind = schema.get("type") if isinstance(schema, dict) else None
    kinds = kind if isinstance(kind, list) else [kind]
    return bool(kinds) and all(item in ("string", "integer", "number", "boolean", "null") for item in kinds)
