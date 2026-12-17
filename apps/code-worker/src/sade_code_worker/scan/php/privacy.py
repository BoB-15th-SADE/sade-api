"""Personal request values of PHP handlers followed to a log, the response, a database or an outbound HTTP call.

Same rules (sade_common.sensitive joined with the team's saved Data Types) and the same output shape as Spring and
Node.js (code.privacy_taint per API, code_flow privacy_flows).

source       Laravel $request->input/get/post/json/string/integer/…('k'), $request->k, query/cookie/header('k'),
             validated()/validate([...])/all()/only([...]) (rule keys known: the personal ones; else request_map),
             request('k'); Symfony #[MapRequestPayload] / #[MapQueryString] DTO properties, $request->query /
             request / headers / cookies ->get('k'), toArray()['k'], json_decode($request->getContent(), true)['k'];
             PSR-7 getParsedBody()['k'], getQueryParams()['k'], Slim $args['k']; route parameters by name
propagation  assignment (also .=, array and object properties), string concatenation and interpolation, array
             literals and keys, ?? and ?:, PHP's own string / array / encoding functions (STRING_KEEP, a part of the
             value: FRAGMENT), calls into application methods (arguments -> parameters, return values, what they set
             on $this), objects of project classes by property (constructor, __get), static properties, closures
             (called, passed as callbacks or to code not read; by-reference captures written back), library value
             containers (collections, ArrayObject, Stringable: CONTAINERS) and what a receiver holds; statements run
             in program order, so a sink sees the values at its own point (branches, loop heads and the parts of
             && || ?? ?: and match that may not run join what every path left; catch and finally blocks start from
             any point of the try block); request fields under a key that is not personal are read by name
sinks        Log facade, logger() / info() helpers, PSR-3 / Monolog loggers, error_log / syslog; the handler's return
             value and response()/view()/JsonResponse/->json()/->render()/->getBody()->write()/echo; the database and
             HTTP calls of code_flow (same call sites)
Anything not followed makes the API `partial` with the reason in `unresolved`, never `complete`: a call whose target
is not known with a personal value in it (call_target_unresolved), a request read whose keys are not known
(request_map_unresolved), a thrown value (thrown_value_unresolved), middleware / event listeners on the request path
that are not read (middleware_not_traced), a write to a place not followed (object_mutation_unresolved),
dynamic property access, and the limits. One-way functions (hash, hmac,
password_hash, crypt, openssl_encrypt, Hash::make, Crypt::encrypt…) end the value; their inverses give it back.
"""

import re
from dataclasses import dataclass, field

from tree_sitter import Node

from sade_code_worker.scan.return_summary import return_indices
from sade_code_worker.scan.control_flow import literal_boolean, loop_entry
from sade_code_worker.scan.php.handlers import FORM_REQUEST, REQUESTS, Calls, rules_schema
from sade_code_worker.scan.php.source import (CALLS, FUNCTIONS, Index, PhpClass, PhpFile, arguments, chain,
                                              param_name, param_type, parameters, string_value, walk)
from sade_code_worker.scan.spring_boot.privacy_flows import person_type

MAX_DEPTH = 6
MAX_FRAMES = 20000          # function bodies run for one API (calls in loops run again on each pass)
MAX_FINDINGS = 32
MAX_SCAN_FLOWS = 2000
LOOP_PASSES = 4
SHORT_CIRCUIT = {"&&", "||", "and", "or", "??"}            # operators whose right side may not run
# Library classes that hold the values they are given (collections, array objects, strings, dates): their methods
# give the values back (CONTAINER_ELEMENT one element, CONTAINER_TESTS nothing, callbacks run with the elements).
COLLECTION, STRINGABLE, DATE = "Illuminate\\Support\\Collection", "Illuminate\\Support\\Stringable", "Carbon\\Carbon"
CONTAINERS = {"Collection", "LazyCollection", "Fluent", "Stringable", "ArrayObject", "ArrayIterator", "SplFixedArray",
              "SplObjectStorage", "SplDoublyLinkedList", "SplQueue", "SplStack", "Carbon", "CarbonImmutable",
              "DateTime", "DateTimeImmutable"}
CONTAINER_TESTS = {"count", "isempty", "isnotempty", "contains", "containsstrict", "doesntcontain", "has", "hasany",
                   "offsetexists", "every", "search", "length", "exists", "keys", "startswith", "endswith", "is",
                   "isascii", "isjson", "isurl", "isuuid", "isulid", "test", "wordcount", "containsall", "sum", "avg",
                   "average", "valid", "key", "doesntstartwith", "doesntendwith", "ispast", "isfuture", "istoday",
                   "eq", "gt", "lt", "gte", "lte", "diffindays", "diffinyears", "age", "timestamp"}
CONTAINER_ELEMENT = {"first", "last", "get", "pop", "shift", "pull", "offsetget", "current", "sole", "firstwhere",
                     "random", "find", "firstorfail", "max", "min", "median", "mode", "dequeue", "top", "bottom"}
CONTAINER_PLAIN = {"toarray", "all", "getarraycopy", "jsonserialize", "values", "collapse", "flatten", "tobase",
                   "getiterator", "tostring", "__tostring", "value", "implode", "join", "tojson", "format",
                   "todatestring", "todatetimestring", "toisostring"}
CONTAINER_RETURNS = {"map", "flatmap", "mapwithkeys", "maptogroups", "mapspread", "mapinto", "transform", "reduce",
                     "pipe", "pipeinto", "pipethrough"}
CONTAINER_WHOLE = {"pipe", "pipeinto", "pipethrough", "tap", "when", "unless", "whenempty", "whennotempty"}
CONTAINER_MUTATORS = {"push", "put", "add", "prepend", "offsetset", "append", "transform", "splice", "exchangearray",
                      "enqueue", "attach", "set", "setdate", "settime"}
MAP_KINDS = {"map", "dto", "body", "input", "query"}
REQUEST_RANK = {"input": 5, "map": 4, "dto": 3, "body": 3, "query": 3, "nested": 1}
STRING_KEEP = {"strtolower", "strtoupper", "mb_strtolower", "mb_strtoupper", "ucfirst", "lcfirst", "ucwords", "trim",
               "ltrim", "rtrim", "sprintf", "vsprintf", "implode", "join", "json_encode", "json_decode", "serialize",
               "unserialize", "var_export", "print_r", "htmlspecialchars", "htmlentities", "strip_tags", "addslashes",
               "stripslashes", "urlencode", "rawurlencode", "urldecode", "rawurldecode", "base64_encode",
               "base64_decode", "str_replace", "str_ireplace", "preg_replace", "str_pad", "nl2br", "strval", "trim",
               "array_merge", "array_merge_recursive", "array_values", "array_combine", "array_replace", "array_unique",
               "array_reverse", "array_slice", "array_filter", "array_pad", "compact", "iterator_to_array",
               "str_repeat", "wordwrap", "mb_convert_case", "mb_convert_encoding", "iconv", "explode", "str_split",
               "array_pop", "array_shift", "current", "reset", "end", "openssl_decrypt", "sodium_crypto_secretbox_open",
               "gzuncompress", "gzinflate", "bin2hex", "hex2bin", "strrev", "array_change_key_case", "array_fill_keys"}
CALLBACKS = {"array_map", "array_walk", "array_walk_recursive", "array_filter", "usort", "uasort", "uksort",
             "array_reduce"}
FRAGMENT = {"substr", "mb_substr", "strstr", "stristr", "strrchr", "mb_strimwidth", "array_slice_one", "str_limit"}
VALUE_TESTS = {"strlen", "mb_strlen", "str_contains", "str_starts_with", "str_ends_with", "strpos", "stripos",
               "strrpos", "in_array", "array_key_exists", "preg_match", "preg_match_all", "is_null", "is_string",
               "is_numeric", "is_array", "count", "filter_var_bool", "ctype_digit", "ctype_alpha", "strcmp",
               "strcasecmp", "hash_equals", "password_verify", "array_search", "isset", "empty", "checkdate"}
ONE_WAY = {"hash", "hash_hmac", "md5", "sha1", "crc32", "password_hash", "crypt", "openssl_encrypt",
           "sodium_crypto_secretbox", "sodium_crypto_box_seal", "sodium_crypto_generichash", "openssl_sign",
           "openssl_digest", "uniqid", "random_bytes", "bcrypt", "gzcompress", "gzdeflate"}
STR_FACADE_KEEP = {"lower", "upper", "title", "trim", "squish", "slug", "snake", "camel", "kebab", "studly", "ucfirst",
                   "lcfirst", "replace", "replacearray", "start", "finish", "wrap", "of", "headline", "ascii"}
STR_FACADE_FRAGMENT = {"mask", "limit", "words", "substr", "before", "after", "beforelast", "afterlast", "between",
                       "excerpt", "take"}
ONE_WAY_FACADES = {("Hash", "make"), ("Crypt", "encrypt"), ("Crypt", "encryptstring")}
GIVE_BACK_FACADES = {("Crypt", "decrypt"), ("Crypt", "decryptstring")}
LOG_LEVELS = {"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug", "log", "write"}
LOGGERS = {"Psr\\Log\\LoggerInterface", "Monolog\\Logger", "Illuminate\\Log\\Logger", "Illuminate\\Log\\LogManager",
           "Psr\\Log\\AbstractLogger"}
LOG_FUNCTIONS = {"error_log", "syslog", "trigger_error", "user_error"}
RESPONSE_FUNCTIONS = {"response", "view", "json_response"}
RESPONSE_CLASSES = ("JsonResponse", "Response", "StreamedResponse")
QUIET_MIDDLEWARE = {"api", "web", "auth", "auth.basic", "auth.session", "can", "guest", "password.confirm", "signed",
                    "throttle", "verified", "bindings", "cache.headers", "precognitive", "abilities", "ability",
                    "IsGranted", "Authenticate", "Authorize", "ThrottleRequests", "SubstituteBindings",
                    "EnsureEmailIsVerified", "ValidateSignature", "HandleCors", "VerifyCsrfToken", "EncryptCookies",
                    "TrimStrings", "ConvertEmptyStringsToNull", "TrustProxies", "TrustHosts",
                    "PreventRequestsDuringMaintenance", "ValidatePostSize", "RedirectIfAuthenticated"}


@dataclass(frozen=True)
class Source:
    field: str
    file: str
    line: int
    types: tuple[str, ...]
    fragment: bool = False


@dataclass(eq=False)
class Closure:
    """A closure value: where it was made, what it captured by value then, and the frame whose variables its
    by-reference captures (use (&$x)) write to."""
    node: Node
    file: PhpFile
    owner: PhpClass | None
    env: dict
    frame: "Frame"
    via: list
    types: dict

    @property
    def key(self) -> tuple:
        return self.file.path, self.node.start_byte


@dataclass
class Value:
    """What an expression may hold: personal sources, known keys (arrays / objects) and, for a request object or a
    request map, where its keys come from (reading one is a source)."""
    sources: set = field(default_factory=set)
    keys: dict[str, "Value"] = field(default_factory=dict)
    # "input" (the request) / "map" (its fields) / "dto" / "bag:<name>" (Symfony) / "nested" (a field under a key that
    # is not personal: what is under it is read by name, e.g. $request->input('user')['email'])
    request: str | None = None
    owner: str | None = None            # DTO / FormRequest class name (whose "name" field may be a person's)
    known: tuple[str, ...] | None = None     # keys a request map is known to hold (validation rules, DTO)
    closures: tuple = ()                     # closures the value may be (called with $f(), passed as callbacks)
    site: dict | None = None                 # a query / request builder handed to a closure by a sink call
    cls: str | None = None                   # the class of an object value (a value container: CONTAINERS)

    def merge(self, other: "Value") -> "Value":
        request, known = self.request, self.known
        if other.request is not None and (request is None or REQUEST_RANK.get(other.request, 2) >
                                          REQUEST_RANK.get(request, 2)):
            request, known = other.request, other.known
        elif other.request is not None and request in MAP_KINDS and other.request in MAP_KINDS:
            # a map whose keys are not known may hold any key
            known = None if known is None or other.known is None else tuple(sorted(set(known) | set(other.known)))
        closures = self.closures + tuple(c for c in other.closures if c.key not in {d.key for d in self.closures})
        result = Value(set(self.sources) | set(other.sources), dict(self.keys), request, self.owner or other.owner,
                       known, closures, self.site or other.site, self.cls or other.cls)
        for key, value in other.keys.items():
            result.keys[key] = result.keys[key].merge(value) if key in result.keys else value
        return result

    def copy(self) -> "Value":
        return Value(set(self.sources), dict(self.keys), self.request, self.owner, self.known, self.closures, self.site,
                     self.cls)

    def fragment(self) -> "Value":
        return Value({Source(s.field, s.file, s.line, s.types, True) for s in self.all()})

    def all(self) -> set:
        found = set(self.sources)
        for value in self.keys.values():
            found |= value.all()
        return found

    def empty(self) -> bool:
        return not self.all() and self.request is None


NONE = Value()


def join(states: list[dict]) -> dict:
    """Variables after paths meet (branches, loop heads, catch blocks): each may hold what any path left in it."""
    result = dict(states[0]) if states else {}
    for state in states[1:]:
        for name, value in state.items():
            result[name] = result[name].merge(value) if name in result else value
    return result


class Thrown:
    """Where a catch or finally block may start: a throw may leave any state the try block passes through, so each
    variable may hold what it held at any point of it (noted at each statement and each write, nested blocks too)."""

    def __init__(self, state: dict):
        self.state = dict(state)
        self.seen = dict(state)              # the value last noted per variable (unchanged values are skipped)

    def note(self, env: dict) -> None:
        for name, value in env.items():
            if self.seen.get(name) is not value:
                self.seen[name] = value
                self.state[name] = self.state[name].merge(value) if name in self.state else value


def signature(state: dict) -> dict:
    return {name: (frozenset(value.all()), value.request, value.known, tuple(sorted(value.keys)),
                   tuple(sorted(c.key for c in value.closures)))
            for name, value in state.items()}


def literal_key(file: PhpFile, node: Node | None) -> str | None:
    """An array key written as a literal: a string or an integer."""
    if node is not None and node.type == "integer":
        return file.text(node)
    return string_value(file, node)


class Trace:
    """One API: the handler and the application methods it calls."""

    def __init__(self, privacy: "PhpPrivacy", entry: dict, framework: str, service: str):
        self.privacy, self.entry, self.framework, self.service = privacy, entry, framework, service
        self.findings: list[dict] = []
        self.unresolved: set[str] = set()
        self.sourced = False
        self.depth = 0
        self.stack: list[tuple] = []
        self.statics: dict[tuple, Value] = {}     # static properties (self::$cache) written during this API
        self.frames = 0

    # ------------------------------------------------------------ sources

    def source(self, field_name: str | None, file: PhpFile, node: Node, owner: str | None = None,
               nested: bool = True) -> Value:
        """A request field read by name. One whose name is not personal may still hold personal fields under it
        (nested: $request->input('user')['email'])."""
        if not field_name:
            return NONE
        types = self.privacy.types_of(field_name, owner)
        if not types:
            return Value(request="nested") if nested else NONE
        self.sourced = True
        return Value({Source(field_name, file.path, file.line(node), tuple(sorted(types)))})

    def expand(self, value: Value, file: PhpFile, node: Node) -> set:
        """Every source a value carries, a request map's known personal keys too (also one held in an array); a
        map with unknown keys makes the result partial."""
        found = set(value.sources)
        for child in value.keys.values():
            found |= self.expand(child, file, node)
        if value.request in MAP_KINDS:
            if value.known is not None:
                for key in value.known:
                    found |= self.source(key, file, node, value.owner).all()
            elif value.request in {"map", "input"}:
                self.sourced = True
                self.unresolved.add("request_map_unresolved")
        return found

    # ------------------------------------------------------------ analysis

    def function(self, owner: PhpClass | None, file: PhpFile, function: Node, env: dict[str, Value],
                 via: list[dict], handler: bool, out: dict | None = None, types: dict | None = None) -> Value:
        """Run a function body with `env` bound to its parameters; returns what it returns. `out` receives the
        variables as the function leaves them (closures' by-reference captures, an object's own $this)."""
        key = (file.path, function.start_byte)
        if key in self.stack or len(self.stack) > MAX_DEPTH or self.frames >= MAX_FRAMES:
            if len(self.stack) > MAX_DEPTH or self.frames >= MAX_FRAMES:
                self.unresolved.add("analysis_limit")
            return NONE
        self.frames += 1
        self.stack.append(key)
        types = {**(types or {}), **self.privacy.calls.types(owner, file, function)}
        frame = Frame(self, owner, file, function, env, types, via, handler)
        result = frame.run()
        self.stack.pop()
        if out is not None:
            out.update(frame.exit_env)
        return result

    def finding(self, sources: set, sink: dict, via: list[dict]) -> None:
        for source in sorted(sources, key=lambda s: (s.field, s.line, s.fragment)):
            item = {"source": {"field": source.field, "file": source.file, "line": source.line,
                               "types": list(source.types)}, "sink": sink, "via": via}
            if source.fragment:
                item["fragment"] = True
            same = [f for f in self.findings if f["source"] == item["source"] and f["sink"] == sink]
            if same:
                if not source.fragment:
                    same[0].pop("fragment", None)        # the whole value reaches the same sink
                continue
            if len(self.findings) >= MAX_FINDINGS:
                self.unresolved.add("finding_limit")
                return
            self.findings.append(item)

    def result(self) -> dict:
        if not self.sourced:
            return {"status": "not_analyzed", "findings": [], "unresolved": []}
        status = "partial" if self.unresolved else "complete"
        return {"status": status, "findings": self.findings, "unresolved": sorted(self.unresolved)}


class Frame:
    def __init__(self, trace: Trace, owner, file: PhpFile, function: Node, env, types, via, handler: bool):
        self.trace, self.owner, self.file, self.function = trace, owner, file, function
        self.env: dict[str, Value] = dict(env)
        self.types, self.via, self.handler = types, via, handler
        self.returns = NONE
        self.exits: list[dict] = []           # variables where the function returns or throws
        self.exit_env: dict[str, Value] = {}
        self.jumps: list[dict] = []           # break / continue states of the loops and switches around
        self.thrown: list[Thrown] = []        # the states a throw may leave, per try block around
        name = file.text(function.child_by_field_name("name")) if function.type == "method_declaration" else None
        self.name = f"{owner.name}.{name}" if owner is not None and name else name or "(anonymous)"

    def run(self) -> Value:
        body = self.function.child_by_field_name("body")
        if body is None:
            return NONE
        if body.type not in {"compound_statement"}:          # arrow function: its body is the returned value
            self.returns = self.eval(body)
            if self.handler:
                self.respond(self.returns, body)
            self.exit_env = dict(self.env)
            return self.returns
        if self.exec(body):
            self.exits.append(self.env)
        self.exit_env = join(self.exits)
        return self.returns

    # ------------------------------------------------------------ statements, in program order

    def exec(self, node: Node | None) -> bool:
        """Run one statement on self.env (each sink sees the values at its own point; branches join their states).
        False when control does not go on to the next statement (return, throw, break, continue, exit)."""
        if node is None:
            return True
        self.note()                         # any statement may throw: its state may reach a catch block
        kind = node.type
        if kind in {"compound_statement", "colon_block"}:
            for child in node.named_children:
                if not self.exec(child):
                    return False
            return True
        if kind == "expression_statement":
            child = node.named_children[0] if node.named_children else None
            self.eval(child)
            if child is not None and child.type == "throw_expression":
                self.exits.append(dict(self.env))
                return False
            return True
        if kind == "return_statement":
            if node.named_children:
                value = self.eval(node.named_children[0])
                self.returns = self.returns.merge(value)
                if self.handler:
                    self.respond(value, node)
            self.exits.append(dict(self.env))
            return False
        if kind == "echo_statement":
            for child in node.named_children:
                self.respond(self.eval(child), node)
            return True
        if kind == "exit_statement":
            self.respond(self._union(node.named_children), node)
            self.exits.append(dict(self.env))
            return False
        if kind == "if_statement":
            return self.branch(node)
        if kind in {"while_statement", "do_statement", "for_statement", "foreach_statement"}:
            return self.loop(node)
        if kind == "switch_statement":
            return self.switch(node)
        if kind == "try_statement":
            return self.attempt(node)
        if kind in {"break_statement", "continue_statement"}:
            if self.jumps:
                self.jumps[-1]["break" if kind == "break_statement" else "continue"].append(dict(self.env))
            return False
        if kind == "unset_statement":
            for child in node.named_children:
                if child.type == "variable_name":
                    self.env.pop(self.file.text(child), None)
            return True
        if kind == "function_static_declaration":
            for declaration in node.named_children:
                name = declaration.child_by_field_name("name")
                if name is not None:
                    value = self.eval(declaration.child_by_field_name("value"))
                    self.env[self.file.text(name)] = self.env.get(self.file.text(name), NONE).merge(value)
            return True
        if kind in FUNCTIONS | {"function_definition", "class_declaration", "interface_declaration",
                                "trait_declaration", "enum_declaration", "comment", "empty_statement",
                                "global_declaration", "namespace_use_declaration", "const_declaration"}:
            return True                     # declarations: closures run where they are called or passed
        for child in node.named_children:   # any other statement: its parts in order
            if child.type.endswith("_statement") or child.type in {"compound_statement", "colon_block"}:
                if not self.exec(child):
                    return False
            else:
                self.eval(child)
        return True

    def branch(self, node: Node) -> bool:
        self.eval(node.child_by_field_name("condition"))
        before = self.env
        outs: list[dict] = []
        self.env = dict(before)
        known = literal_boolean(self.file.text(node.child_by_field_name("condition")).lower())
        if known is True:
            return self.exec(node.child_by_field_name("body"))
        if known is None and self.exec(node.child_by_field_name("body")):
            outs.append(self.env)
        otherwise = False
        for alternative in node.children_by_field_name("alternative"):
            self.env = dict(before)
            if alternative.type == "else_if_clause":
                self.eval(alternative.child_by_field_name("condition"))
            else:
                otherwise = True
            if self.exec(alternative.child_by_field_name("body")):
                outs.append(self.env)
        if not otherwise:
            outs.append(before)
        self.env = join(outs) if outs else before
        return bool(outs)

    def loop(self, node: Node) -> bool:
        """A loop body runs until the values at its head stop changing (LOOP_PASSES at most)."""
        kind = node.type
        for child in node.children_by_field_name("initialize"):
            self.eval(child)
        collection = self.eval(node.named_children[0]) if kind == "foreach_statement" and node.named_children \
            else None
        before = self.env
        head = dict(before)
        first = loop_entry(node, self.file.text, "initialize")
        if first is False:
            return True
        breaks = []
        body = node.child_by_field_name("body")
        jumps: dict[str, list] = {"break": [], "continue": []}
        for _ in range(LOOP_PASSES):
            self.env = dict(head)
            if kind in {"while_statement", "for_statement"}:
                for child in node.children_by_field_name("condition"):
                    self.eval(child)
            if kind == "foreach_statement" and collection is not None:
                self.bind_foreach(node, collection)
            jumps = {"break": [], "continue": []}
            self.jumps.append(jumps)
            through = self.exec(body)
            self.jumps.pop()
            breaks.extend(jumps["break"])
            ends = ([self.env] if through else []) + jumps["continue"]
            if first and not ends:
                self.env = join(breaks) if breaks else before
                return bool(breaks)
            following = dict(head)
            if ends:
                self.env = join(ends)
                for child in node.children_by_field_name("update"):
                    self.eval(child)
                if kind == "do_statement":
                    self.eval(node.child_by_field_name("condition"))
                following = self.env if first else join([head, self.env])
                first = False
            done = signature(following) == signature(head)
            head = following
            if done:
                break
        else:
            self.trace.unresolved.add("analysis_limit")
        self.env = join([head] + breaks)
        return True

    def bind_foreach(self, node: Node, collection: Value) -> None:
        targets = [c for c in node.named_children[1:] if c.type not in {"compound_statement", "colon_block"}
                   and node.child_by_field_name("body") != c]
        if not targets:
            return
        target = targets[0]
        item = self.element(collection, node)
        if target.type == "pair" and len(target.named_children) >= 2:
            self.store(target.named_children[0], NONE)          # an array key is not one of its values
            target = target.named_children[-1]
        if target.type == "by_ref" and target.named_children:
            target = target.named_children[0]
        self.store(target, item)

    def element(self, collection: Value, node: Node) -> Value:
        """One element of an array, a collection or a request map."""
        if collection.request == "nested":
            return Value(request="nested")
        if collection.request in MAP_KINDS:          # a request map: its known personal keys, else read by name
            if collection.known is not None:
                return Value(self.trace.expand(collection, self.file, node))
            return Value(request="map", owner=collection.owner)
        result = Value(set(collection.sources))
        for value in collection.keys.values():
            result = result.merge(value)
        return result

    def switch(self, node: Node) -> bool:
        self.eval(node.child_by_field_name("condition"))
        before = self.env
        block = node.child_by_field_name("body")
        jumps: dict[str, list] = {"break": [], "continue": []}
        self.jumps.append(jumps)
        falling: dict | None = None
        default = False
        for case in block.named_children if block is not None else []:
            if case.type not in {"case_statement", "default_statement"}:
                continue
            default = default or case.type == "default_statement"
            self.env = join([before] + ([falling] if falling is not None else []))
            statements = case.named_children
            if case.type == "case_statement" and statements:
                self.eval(statements[0])
                statements = statements[1:]
            through = True
            for statement in statements:
                if not self.exec(statement):
                    through = False
                    break
            falling = self.env if through else None
        self.jumps.pop()
        ends = jumps["break"] + jumps["continue"] + ([falling] if falling is not None else []) + \
            ([] if default else [before])
        self.env = join(ends) if ends else before
        return bool(ends)

    def note(self) -> None:
        if self.thrown:
            self.thrown[-1].note(self.env)

    def attempt(self, node: Node) -> bool:
        """try / catch / finally. A catch block starts from any state of the try block (Thrown); finally also from
        any state of the catch blocks; only the paths that end normally go on after the statement."""
        before = self.env
        self.env = dict(before)
        caught = Thrown(before)
        self.thrown.append(caught)
        through = self.exec(node.child_by_field_name("body"))
        self.note()
        self.thrown.pop()
        outs = [self.env] if through else []
        handled = Thrown(caught.state)       # what a throw or return in the try or a catch block leaves to finally
        self.thrown.append(handled)
        for clause in node.named_children:
            if clause.type != "catch_clause":
                continue
            self.env = dict(caught.state)
            name = clause.child_by_field_name("name")
            if name is not None:
                self.env[self.file.text(name)] = NONE
            if self.exec(clause.child_by_field_name("body")):
                outs.append(self.env)
            self.note()
        self.thrown.pop()
        if self.thrown:                      # what is not caught here (or thrown again) may be caught around
            self.thrown[-1].note(handled.state)
        final = next((c for c in node.named_children if c.type == "finally_clause"), None)
        if final is not None:
            self.env = dict(handled.state)   # finally runs on every path: its sinks see them all
            self.exec(final.child_by_field_name("body"))
            if not outs:
                return False
            self.env = join(outs)            # the paths that go on after the statement
            return self.exec(final.child_by_field_name("body"))
        self.env = join(outs) if outs else before
        return bool(outs)

    # ------------------------------------------------------------ expressions

    def assign(self, node: Node) -> Value:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is None or right is None:
            return NONE
        value = self.eval(right)
        if node.type == "augmented_assignment_expression":
            value = value.merge(self.eval(left))
        self.store(left, value)
        return value

    def store(self, left: Node, value: Value) -> None:
        """Write a value to a variable, an array element or an object property (the last write wins for the
        place it names; paths that meet later join their values)."""
        self.place(left, value)
        self.note()                          # a throw later in the same statement leaves this value

    def place(self, left: Node, value: Value) -> None:
        target = left
        path: list[str | None] = []
        while target.type in {"subscript_expression", "member_access_expression"}:
            if target.type == "subscript_expression":
                index = target.named_children[1] if len(target.named_children) > 1 else None
                path.insert(0, literal_key(self.file, index) if index is not None else None)
                target = target.named_children[0]
            else:
                path.insert(0, self.file.text(target.child_by_field_name("name")))
                target = target.child_by_field_name("object")
        if target.type in {"list_literal", "array_creation_expression"} and not path:
            self.destructure(target, value)
            return
        if target.type in {"list_literal", "array_creation_expression"}:
            for child in walk(target):
                if child.type == "variable_name":
                    self.env[self.file.text(child)] = self.env.get(self.file.text(child), NONE).merge(value)
            return
        if target.type == "scoped_property_access_expression":
            # a static property is shared by every call of every request: what is written joins what it held
            key = self.static_key(target)
            holder = current = self.trace.statics.get(key, NONE).copy()
            if not path:
                self.trace.statics[key] = holder.merge(value)
                return
            self.trace.statics[key] = holder
        elif target.type != "variable_name":             # foo()->x = …, $$name = …: a place not followed
            if self.trace.expand(value, self.file, left):
                self.trace.unresolved.add("object_mutation_unresolved")
            return
        else:
            name = self.file.text(target)
            if not path:
                self.env[name] = value
                return
            previous = self.env.get(name, NONE)
            holder = current = previous.copy()
            # PHP object handles alias, ordinary arrays retain copy-on-write.
            if previous.cls and previous.cls in self.trace.privacy.index.classes:
                for alias, held in self.env.items():
                    if held is previous:
                        self.env[alias] = holder
            self.env[name] = holder
        for position, key in enumerate(path):
            if key is None:                               # $a[] = $x / $a[$i] = $x: the array holds it
                current.sources |= self.trace.expand(value, self.file, left)
                return
            if position == len(path) - 1:
                current.keys[key] = value
            else:
                child = current.keys.get(key, NONE).copy()
                current.keys[key] = child
                current = child

    def static_key(self, node: Node) -> tuple[str, str]:
        scope = self.file.text(node.child_by_field_name("scope"))
        if scope in {"self", "static"} and self.owner is not None:
            cls = self.owner.fqcn
        elif scope == "parent" and self.owner is not None:
            cls = self.owner.extends or scope
        else:
            cls = self.file.resolve(scope)
        return cls, self.file.text(node.child_by_field_name("name"))

    def destructure(self, pattern: Node, value: Value) -> None:
        """[$a, $b] = …, ['k' => $a] = …, list(, $b) = …: each target gets the element at its key or position."""
        position, key_node, groups = 0, None, []
        for child in pattern.children:
            if child.type == ",":
                position += 1
                continue
            if child.type == "=>":
                key_node = groups.pop()[1] if groups else None
                continue
            if not child.is_named:
                continue
            if key_node is not None:
                groups.append((literal_key(self.file, key_node) or None, child))
                key_node = None
            else:
                groups.append((str(position), child))
        for key, target in groups:
            if target.type == "array_element_initializer":   # [$a, $b] written as an array literal
                inner = target.named_children
                if len(inner) == 2:
                    key, target = literal_key(self.file, inner[0]), inner[1]
                elif inner:
                    target = inner[0]
            if target.type == "by_ref" and target.named_children:
                target = target.named_children[0]
            element = self.member_of(value, key, target)
            if target.type in {"list_literal", "array_creation_expression"}:
                self.destructure(target, element)
            else:
                self.store(target, element)

    def member_of(self, base: Value, key: str | None, node: Node) -> Value:
        if base.request is not None and base.request not in {"bag"}:
            if key is None:
                return self._unknown_key() if base.request != "nested" else Value(request="nested")
            return self.trace.source(key, self.file, node, base.owner)
        return self.lookup(base, key, node)

    def eval(self, node: Node | None) -> Value:
        if node is None:
            return NONE
        kind = node.type
        file = self.file
        if kind == "variable_name":
            return self.env.get(file.text(node), NONE)
        if kind in {"parenthesized_expression", "cast_expression", "unary_op_expression", "error_suppression_expression",
                    "reference_modifier", "by_ref"}:
            return self._union(node.named_children)
        if kind in {"string", "integer", "float", "boolean", "null", "name", "class_constant_access_expression",
                    "nowdoc"}:
            return NONE
        if kind in {"encapsed_string", "heredoc", "shell_command_expression"}:
            return self._union([c for c in walk(node) if c.type in {"variable_name", "member_access_expression",
                                                                    "subscript_expression"} and c.parent is not None
                                and c.parent.type in {"encapsed_string", "heredoc_body", "heredoc"}] +
                               [c for c in node.named_children if c.type not in {"string_content", "escape_sequence",
                                                                                 "string_value", "heredoc_body"}])
        if kind == "binary_expression":
            operator = file.text(node.child_by_field_name("operator")).lower()
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if operator in SHORT_CIRCUIT:                 # the right side may not run: both states meet after it
                first = self.eval(left)
                second, after = self.optional(right)
                self.env = join([self.env, after])
                both = first.merge(second)
            else:
                both = self._union([left, right])
            # comparisons and arithmetic give no personal value (their operands still run: calls, assignments)
            return both if operator in {".", "??", "+", "?:"} else NONE
        if kind == "conditional_expression":
            # c ? a : b runs one arm; c ?: b gives c or runs b
            value = self.eval(node.child_by_field_name("condition"))
            body = node.child_by_field_name("body")
            if body is not None:
                value = NONE
            outs = [] if body is not None else [self.env]
            for arm in ([body] if body is not None else []) + [node.child_by_field_name("alternative")]:
                result, after = self.optional(arm)
                value = value.merge(result)
                outs.append(after)
            self.env = join(outs)
            return value
        if kind == "match_expression":
            self.eval(node.child_by_field_name("condition"))   # the subject always runs; each arm may not
            block = node.child_by_field_name("body")
            reach, outs, value = self.env, [], NONE
            for arm in block.named_children if block is not None else []:
                if arm.type not in {"match_conditional_expression", "match_default_expression"}:
                    continue
                conditions = arm.child_by_field_name("conditional_expressions")
                for condition in conditions.named_children if conditions is not None else []:
                    _, after = self.optional(condition, reach)
                    reach = join([reach, after])
                result, after = self.optional(arm.child_by_field_name("return_expression"), reach)
                value = value.merge(result)
                outs.append(after)
            self.env = join(outs) if outs else reach
            return value
        if kind == "array_creation_expression":
            result = Value()
            position: int | None = 0
            for element in node.named_children:
                children = element.named_children
                if not children:
                    continue
                if children[0].type == "variadic_unpacking":
                    result = result.merge(self.eval(children[0].named_children[0]) if children[0].named_children
                                          else NONE)
                    position = None                       # later positions are not known
                elif len(children) == 2:
                    key = literal_key(file, children[0])
                    value = self.eval(children[1])
                    if key is not None:
                        result.keys[key] = value
                        if key.isdigit() and position is not None:
                            position = max(position, int(key) + 1)
                    else:                                 # a computed key: the key may be personal too
                        result.sources |= self.trace.expand(self.eval(children[0]), file, children[0])
                        result.sources |= self.trace.expand(value, file, children[1])
                else:
                    value = self.eval(children[0])
                    if position is not None:              # [$a, $b]: positions 0, 1 … keep each value apart
                        result.keys[str(position)] = Value(self.trace.expand(value, file, children[0])) \
                            if value.request in MAP_KINDS else value
                        position += 1
                    else:
                        result.sources |= self.trace.expand(value, file, children[0])
            return result
        if kind in {"subscript_expression", "member_access_expression", "nullsafe_member_access_expression"}:
            return self.member(node)
        if kind == "scoped_property_access_expression":
            return self.trace.statics.get(self.static_key(node), NONE)
        if kind in {"assignment_expression", "augmented_assignment_expression", "reference_assignment_expression"}:
            return self.assign(node)
        if kind == "print_intrinsic":
            self.respond(self._union(node.named_children), node)
            return NONE
        if kind == "update_expression":
            return NONE
        if kind in CALLS:
            return self.call(node)
        if kind == "function_call_expression":
            return self.function_call(node)
        if kind == "object_creation_expression":
            return self.new(node)
        if kind in FUNCTIONS:
            return Value(closures=(Closure(node, file, self.owner, dict(self.env), self, self.via, self.types),))
        if kind == "throw_expression":
            if node.named_children and self.trace.expand(self.eval(node.named_children[0]), file, node):
                self.trace.unresolved.add("thrown_value_unresolved")
            return NONE
        return self._union(node.named_children)

    def optional(self, node: Node | None, base: dict | None = None) -> tuple[Value, dict]:
        """An expression that may not run (the right side of && || ??, a ternary or match arm): it runs on a copy of
        the variables, and the caller joins the state it leaves with the states of the other paths."""
        saved = self.env
        self.env = dict(saved if base is None else base)
        value = self.eval(node)
        after, self.env = self.env, saved
        return value, after

    def _union(self, nodes) -> Value:
        result = Value()
        for child in nodes:
            if child is not None:
                result = result.merge(self.eval(child))
        return result

    def member(self, node: Node) -> Value:
        file = self.file
        if node.type == "subscript_expression":
            base_node = node.named_children[0]
            key = literal_key(file, node.named_children[1]) if len(node.named_children) > 1 else None
        else:
            base_node = node.child_by_field_name("object")
            name = node.child_by_field_name("name")
            key = file.text(name) if name is not None and name.type == "name" else None
            if name is not None and name.type != "name":
                self.trace.unresolved.add("dynamic_property_access")
        base = self.eval(base_node)
        if node.type == "subscript_expression" and len(node.named_children) > 1 and key is None:
            self.eval(node.named_children[1])             # the index expression runs too
        if base.request is not None and base.request not in {"bag"}:
            if key is None and base.request == "nested":
                return Value(request="nested")            # an element of a nested request list
            if key is None:
                self.trace.sourced = True
                self.trace.unresolved.add("request_map_unresolved")
                return NONE
            if base.request == "input" and node.type != "subscript_expression" and key in {
                    "query", "request", "headers", "cookies", "files", "attributes"}:
                return Value(request="bag:" + key)                 # Symfony $request->query …
            return self.trace.source(key, file, node, base.owner)
        return self.lookup(base, key, node)

    def lookup(self, base: Value, key: str | None, node: Node) -> Value:
        """One key or property of an array / object that is not the request. Values whose place is not known (the
        array's own sources: $a[] = …, an object built by library code) may be under any key."""
        loose = Value(set(base.sources)) if base.sources else NONE
        if key is None:
            return Value(base.all())
        if key in base.keys:
            return base.keys[key].merge(loose) if base.sources else base.keys[key]
        magic = self.trace.privacy.index.method(base.cls, "__get") if base.cls else None
        if magic is not None:                     # a magic property: run __get on this object
            owner, method = magic
            env = {"$this": base}
            for param in parameters(method)[:1]:
                env["$" + param_name(owner.file, param)] = NONE
            return self.trace.function(owner, owner.file, method, env, [*self.via, self.file.site(node)],
                                       False).merge(loose)
        return loose

    # ------------------------------------------------------------ calls

    def args(self, call: Node) -> list[Value]:
        return [self.eval(value) for _, value in arguments(self.file, call)]

    def carried(self, values: list[Value], node: Node) -> set:
        found = set()
        for value in values:
            found |= self.trace.expand(value, self.file, node)
        return found

    def sink(self, kind: str, node: Node, sources: set, **detail) -> None:
        if not sources:
            return
        sink = {"kind": kind, **{k: v for k, v in detail.items() if v is not None}, "file": self.file.path,
                "line": self.file.line(node), "function": self.name}
        self.trace.finding(sources, sink, self.via)

    def respond(self, value: Value, node: Node) -> None:
        self.sink("response", node, self.trace.expand(value, self.file, node))

    def request_call(self, base: Value, name: str, call: Node) -> Value | None:
        """A method of a request object (Laravel / Symfony / PSR-7) or of a Symfony parameter bag."""
        file = self.file
        args = [value for _, value in arguments(file, call)]
        first = string_value(file, args[0]) if args else None
        lname = name.lower()
        if base.request and base.request.startswith("bag:"):
            bag = base.request[4:]
            if lname in {"get", "getint", "getboolean", "getalpha", "getdigits", "getalnum", "getstring", "has",
                         "getenum"} and args:
                return self.trace.source(first, file, call) if first else self._unknown_key()
            if lname == "all":
                return Value(request="map") if bag in {"query", "request"} else NONE
            return NONE
        if base.request not in {"input"}:
            return None
        if lname in {"input", "get", "post", "json", "string", "str", "integer", "float", "boolean", "date", "enum",
                     "query", "cookie", "header", "file", "validated", "safe", "old", "route"} and args:
            if lname in {"has", "filled", "exists", "missing"}:
                return NONE
            if not first:
                return self._unknown_key()
            value = self.trace.source(first.lower() if lname == "header" else first, file, call, base.owner)
            if lname in {"string", "str", "date"} and value.request is None:
                value = Value(set(value.sources), cls=STRINGABLE if lname != "date" else DATE)
            return value
        if lname in {"has", "filled", "exists", "missing", "hasfile", "isjson", "ip", "user", "method", "path", "url",
                     "fullurl", "is", "routeis", "wantsjson", "expectsjson", "ajax", "accepts", "bearertoken",
                     "getmethod", "geturi", "getheaders", "getattribute", "getserverparams", "isformat"}:
            if lname == "bearertoken":
                return self.trace.source("authorization", file, call, nested=False)
            return NONE
        if lname in {"only"}:
            keys = [string_value(file, a) for a in (args if len(args) != 1 or args[0].type != "array_creation_expression"
                                                     else [v for v in walk(args[0]) if v.type in {"string",
                                                                                                  "encapsed_string"}])]
            return Value(keys={k: self.trace.source(k, file, call, base.owner) for k in keys if k})
        if lname == "validate" and args:
            rules = rules_schema(file, args[1] if file.text(call.child_by_field_name("object")) == "$this" and
                                 len(args) > 1 else args[0])
            keys = tuple((rules[0].get("properties") or {}).keys()) if rules else None
            return Value(request="map", known=keys, owner=base.owner)
        if lname in {"validated", "safe", "all", "input", "post", "json", "collect", "except", "toarray",
                     "getparsedbody", "getpayload", "getcontent"} and not args:
            known = base.known if lname in {"validated", "safe"} else None
            return Value(request="map", known=known, owner=base.owner)
        if lname in {"getqueryparams", "query"} and not args:
            return Value(request="map")
        if lname in {"getuploadedfiles", "getcookieparams", "allfiles", "cookies"}:
            return Value(request="map")
        if lname in {"getheaderline", "getheader", "hasheader"} and args:
            return self.trace.source(first.lower() if first else None, file, call) if lname != "hasheader" else NONE
        return None

    def _unknown_key(self) -> Value:
        self.trace.sourced = True
        self.trace.unresolved.add("request_map_unresolved")
        return NONE

    def call(self, node: Node) -> Value:
        file = self.file
        kind, root, calls = chain(node)
        privacy = self.trace.privacy
        # walk the chain from its root: each call sees the value of the one before
        base = self.eval(root) if kind == "object" else NONE
        static = file.resolve(file.text(root)) if kind == "static" else None
        short = static.rsplit("\\", 1)[-1] if static else None
        all_args: list[Value] = []
        result = base
        handled = None
        before = base                             # the value the last call is made on
        for position, (name, call) in enumerate(calls):
            lname = name.lower()
            values = self.args(call)
            all_args.extend(values)
            before = result
            if result.request == "nested":
                result = Value()                  # a request value under a key that is not personal
            holder = self.container(result.cls or (privacy.calls.receiver(file, root, self.types, self.owner)
                                                   if position == 0 and kind == "object" else None))
            if holder is not None:
                receiver = result if result.cls else Value(set(result.sources), dict(result.keys), result.request,
                                                           result.owner, result.known, cls=holder)
                result = handled = self.container_call(receiver, lname, values, call)
                if lname in CONTAINER_MUTATORS and position == 0 and root.type == "variable_name":
                    self.env[file.text(root)] = receiver.merge(self._union_values(values))
                    self.note()
                continue
            handled = self.request_call(result, name, call) if result.request else None
            if handled is not None:
                result = handled
                continue
            if result.request and (position > 0 or kind == "object" and privacy.calls.resolve(
                    self.owner, file, node, self.types) in {"library", "type_unknown"}):
                return self._unknown_key()        # a request method the scan does not model
            if position == 0 and kind == "static":
                if (short, lname) in ONE_WAY_FACADES:
                    return NONE
                if (short, lname) in GIVE_BACK_FACADES or short == "Str" and lname in STR_FACADE_KEEP | {"of"}:
                    result = self._union_values(values)
                    if short == "Str" and lname == "of":
                        result.cls = STRINGABLE
                    continue
                if short == "Str" and lname in STR_FACADE_FRAGMENT:
                    result = self._union_values(values).fragment()
                    continue
            result = self._union_values(values) if position == 0 and kind == "static" else result
        if handled is not None:
            return result                         # a read of the request (or of a value read from it)
        if kind == "object" and base.site is not None:
            # $q->where('email', $email) inside a closure given to a database / HTTP call: part of that call
            sources = self.carried(all_args, node)
            self.run_passed(all_args, node, rest=base)
            self.sink(base.site["kind"], node, sources, **{k: v for k, v in base.site.items() if k != "kind"})
            return base
        # sinks: a log call, a response, the code_flow database / HTTP call at this site
        sources = self.carried(all_args, node) if not isinstance(
            privacy.calls.resolve(self.owner, file, node, self.types), tuple) else set()
        # what the object the call is made on holds goes with it ($user->save(), an unknown library method); the
        # handler's own $this is not given to the framework methods it inherits
        held = set() if kind == "static" or file.text(root) == "$this" else before.all()
        names = [n.lower() for n, _ in calls]
        receiver = privacy.calls.receiver(file, root, self.types, self.owner) if kind == "object" else static
        if (kind == "static" and short == "Log" and names[-1] in LOG_LEVELS) or \
                (receiver and privacy.calls._is(receiver, LOGGERS) and names[-1] in LOG_LEVELS) or \
                (root.type == "function_call_expression" and file.text(root.child_by_field_name("function")).lstrip(
                    "\\") in {"logger", "info"} and names[-1] in LOG_LEVELS):
            self.sink("log", node, sources, call=file.text(node)[:80].split("(")[0])
            return NONE
        if names[-1] in {"json", "make", "view", "download", "streamdownload"} and root.type == "function_call_expression" \
                and file.text(root.child_by_field_name("function")).lstrip("\\") == "response" or \
                names[-1] in {"json", "render", "renderview", "file"} and file.text(root) == "$this" and \
                self.trace.framework == "symfony" or names[-1] == "write" and len(names) >= 2 and names[-2] == "getbody":
            self.sink("response", node, sources)
            return NONE
        site = privacy.sink_site(file, node)
        if site is not None:
            created = site.get("kind") == "database" and names[-1] in {"create", "forcecreate", "firstorcreate",
                                                                      "updateorcreate", "firstornew", "make"}
            self.run_passed(all_args, node, rest=Value(site=dict(site)))   # where(function ($q) {…}), transaction
            # $user->save(): the object itself is written; $user->posts()->create(…) writes only its arguments
            self.sink(site.pop("kind"), node, sources | held if len(calls) == 1 else sources, **site)
            return Value(set(sources)) if created else NONE     # the created model holds what it was given
        # application methods: arguments -> parameters, the return value back
        if kind == "static" and short in {"Str", "Arr", "Hash", "Crypt", "Log", "Http", "DB", "Cache", "Validator"} \
                and not privacy.index.find(static):
            passed = self.run_passed(all_args, node)       # DB::transaction(fn), Cache::remember(…, fn)
            if sources and not (short in {"Str", "Arr"}):
                self.trace.unresolved.add("call_target_unresolved")
            return result.merge(passed)
        target = privacy.calls.resolve(self.owner, file, node, self.types)
        if isinstance(target, tuple):
            owner, method = target
            env = self.bind(method, owner.file, all_args[:len(arguments(file, calls[0][1]))])
            if kind == "object":
                env["$this"] = base                       # a DTO's own method reads its properties
            out: dict[str, Value] = {}
            returned = self.trace.function(owner, owner.file, method, env, [*self.via, file.site(calls[0][1])], False,
                                           out)
            if kind == "object" and root.type == "variable_name" and "$this" in out:
                self.env[file.text(root)] = out["$this"]  # what the method set on the object ($box->set($email))
                self.note()
            return returned
        passed = self.run_passed(all_args, node)           # closures given to code the scan does not read
        sources |= held
        if target == "framework":
            if sources and not privacy.calls._is(static or receiver, privacy.MODELS):
                self.trace.unresolved.add("call_target_unresolved")
            return Value(set(sources)).merge(passed) if privacy.calls._is(static or receiver, privacy.MODELS) \
                else passed
        if sources:
            self.trace.unresolved.add("call_target_unresolved")
        return passed

    def container(self, cls: str | None) -> str | None:
        """The value-container class a class name is (a library class only: the project's own classes are read)."""
        if not cls:
            return None
        short = cls.rsplit("\\", 1)[-1]
        if short in CONTAINERS and (cls in {COLLECTION, STRINGABLE, DATE} or
                                    self.trace.privacy.index.find(cls) is None):
            return cls
        return None

    def container_call(self, receiver: Value, lname: str, values: list[Value], node: Node) -> Value:
        """A method of a value container (CONTAINERS): what it gives back of the values it holds."""
        plain = self._union_values([v for v in values if not v.closures])
        returned = NONE
        if any(v.closures for v in values):
            given = receiver if lname in CONTAINER_WHOLE else self.element(receiver, node)
            returned = self.run_passed(values, node, rest=given)
        if lname in CONTAINER_RETURNS:
            return Value(self.trace.expand(returned, self.file, node), cls=receiver.cls if lname not in {
                "reduce", "pipe", "pipeinto", "pipethrough"} else None)
        if lname in CONTAINER_TESTS:
            return NONE
        short = (receiver.cls or "").rsplit("\\", 1)[-1]
        if short == "Stringable" and lname in STR_FACADE_FRAGMENT:
            return Value(self.trace.expand(receiver, self.file, node), cls=receiver.cls).fragment()
        if lname in CONTAINER_ELEMENT:
            return self.element(receiver, node).merge(plain)
        if lname in CONTAINER_PLAIN:
            if lname in {"implode", "join", "tojson", "format", "tostring", "__tostring", "value"}:
                return Value(self.trace.expand(receiver, self.file, node))
            return Value(set(receiver.sources), dict(receiver.keys), receiver.request, receiver.owner, receiver.known)
        result = receiver.merge(plain)             # filter, sort, merge, only, pluck … keep what it holds
        result.cls = receiver.cls
        return result

    def _union_values(self, values: list[Value]) -> Value:
        result = Value()
        for value in values:
            result = result.merge(value)
        return result

    def bind(self, method: Node, file: PhpFile, values: list[Value]) -> dict[str, Value]:
        env = {}
        for param, value in zip(parameters(method), values):
            env["$" + param_name(file, param)] = value
        return env

    def call_local(self, target, node):
        params = parameters(target)
        names = ["$" + param_name(self.file, p) for p in params]
        env = {}
        args = list(arguments(self.file, node))
        for i, (label, arg) in enumerate(args):
            value = self.eval(arg)
            dest = "$" + label if label else names[i] if i < len(names) else None
            if dest not in names or arg.type == "variadic_unpacking":
                self.trace.unresolved.add("call_target_unresolved")
            else:
                env[dest] = value
        special = any(p.type == "variadic_parameter" or p.child_by_field_name("reference_modifier") for p in params)
        if not special and len(env) == len(names) and not any(label for label, _ in args) and (
                self.file.path, target.start_byte) not in self.trace.stack:
            selected = return_indices(target, names, [self.file.text(arg) for _, arg in args], self.file.text)
            if selected is not None:
                return self._union_values([env[names[i]] for i in selected])
        if special or (self.file.path, target.start_byte) in self.trace.stack:
            self.trace.unresolved.add("call_target_unresolved")
        if any(value.cls for value in env.values()) and any(
                n.type == "assignment_expression" and n.child_by_field_name("left") is not None
                and n.child_by_field_name("left").type == "member_access_expression" for n in walk(target)):
            self.trace.unresolved.add("object_mutation_unresolved")
        return self.trace.function(None, self.file, target, env, [*self.via, self.file.site(node)], False)

    def function_call(self, node: Node) -> Value:
        file = self.file
        function = node.child_by_field_name("function")
        name = file.text(function).lstrip("\\")
        lname = name.lower()
        args = [value for _, value in arguments(file, node)]
        if function is not None and function.type not in {"name", "qualified_name"}:    # $f(), ($this->f)()
            target = self.eval(function)
            values = [self.eval(arg) for arg in args]
            if target.closures:
                return self.invoke(target, values, node)
            if self.carried(values, node):
                self.trace.unresolved.add("call_target_unresolved")
            return NONE
        if function is not None and function.type == "name":
            target = self.trace.privacy.local_function(file, lname)
            if target is not None:
                return self.call_local(target, node)
        if lname == "request":
            first = string_value(file, args[0]) if args else None
            if not args:
                return Value(request="input")
            return self.trace.source(first, file, node) if first else self._unknown_key()
        values = [self.eval(arg) for arg in args]
        if lname in CALLBACKS:
            return self.callback(lname, args, values, node)
        if lname in {"call_user_func", "call_user_func_array"} and values and values[0].closures:
            if lname == "call_user_func":
                return self.invoke(values[0], values[1:], node)
            return self.invoke(values[0], [], node, rest=self.element(values[1], node) if len(values) > 1 else NONE)
        sources = self.carried(values, node)
        if lname in LOG_FUNCTIONS or lname in {"logger", "info"} and args:
            self.sink("log", node, sources, call=name)
            return NONE
        if lname in {"logger"} and not args:
            return NONE
        if lname in RESPONSE_FUNCTIONS:
            self.sink("response", node, sources)
            return NONE
        if lname in {"var_dump", "print_r", "printf", "dump", "dd", "var_export"} and not (
                lname in {"print_r", "var_export"} and len(args) > 1):
            self.sink("response", node, sources)
            return NONE
        if lname in VALUE_TESTS or lname in ONE_WAY:
            return NONE
        if lname in FRAGMENT:
            return Value(sources).fragment()
        if lname in STRING_KEEP:
            merged = self._union_values(values)
            if lname == "json_decode" and merged.request:
                return Value(request="map", known=merged.known, owner=merged.owner)
            return Value(self.trace.expand(merged, file, node), dict(merged.keys))
        if lname in {"collect", "str"}:
            merged = self._union_values(values)
            return Value(set(merged.sources), dict(merged.keys), merged.request, merged.owner, merged.known,
                         cls=COLLECTION if lname == "collect" else STRINGABLE)
        passed = self.run_passed(values, node)            # closures given to a function the scan does not model
        if lname in {"app", "resolve", "now", "config", "env", "route", "url", "asset", "abort", "abort_if",
                     "abort_unless", "trans", "__", "collect", "event", "dispatch", "session", "auth", "cache"}:
            if sources and lname in {"collect"}:
                return Value(set(sources))
            if sources and lname not in {"abort", "abort_if", "abort_unless", "trans", "__"}:
                self.trace.unresolved.add("call_target_unresolved")
            return passed
        if sources:
            self.trace.unresolved.add("call_target_unresolved")
        return passed

    def invoke(self, fn: Value, args: list[Value], node: Node, rest: Value = NONE) -> Value:
        """Run the closures a value may be with these arguments (`rest` for parameters past them). By-value captures
        are what the closure saw when it was made; by-reference ones are read from and written back to the
        variables of the function that made it."""
        result = Value()
        for closure in fn.closures:
            function, cfile = closure.node, closure.file
            env: dict[str, Value] = {}
            refs: list[str] = []
            if function.type == "arrow_function":
                env.update(closure.env)                   # an arrow function captures the whole scope by value
            else:
                if "$this" in closure.env:
                    env["$this"] = closure.env["$this"]
                use = next((c for c in function.named_children if c.type == "anonymous_function_use_clause"), None)
                for child in use.named_children if use is not None else []:
                    if child.type == "by_ref" and child.named_children:
                        variable = cfile.text(child.named_children[0])
                        env[variable] = closure.frame.env.get(variable, NONE)
                        refs.append(variable)
                    elif child.type == "variable_name":
                        env[cfile.text(child)] = closure.env.get(cfile.text(child), NONE)
            for position, param in enumerate(parameters(function)):
                if param.type == "variadic_parameter":
                    env["$" + param_name(cfile, param)] = self._union_values(args[position:]).merge(rest)
                else:
                    env["$" + param_name(cfile, param)] = args[position] if position < len(args) else rest
            out: dict[str, Value] = {}
            result = result.merge(self.trace.function(closure.owner, cfile, function, env, closure.via, False, out,
                                                      closure.types))
            for variable in refs:
                if variable in out:
                    closure.frame.env[variable] = closure.frame.env.get(variable, NONE).merge(out[variable])
            closure.frame.note()
        return result

    def run_passed(self, values: list[Value], node: Node, rest: Value | None = None) -> Value:
        """Closures given to a call the scan does not model may run: each parameter gets the call's other values
        (`rest` instead, when the caller knows what they receive). Returns what they return."""
        functions = [v for v in values if v.closures]
        if not functions:
            return NONE
        if rest is None:
            rest = Value(self.carried([v for v in values if not v.closures], node))
        result = Value()
        for value in functions:
            result = result.merge(self.invoke(value, [], node, rest=rest))
        return result

    def callback(self, lname: str, args: list[Node], values: list[Value], node: Node) -> Value:
        """PHP's array functions that call a callback with each element."""
        if lname == "array_map":
            fn, data = (values[0] if values else NONE), values[1:]
            named = args[0] if args else None
        else:
            fn, data = (values[1] if len(values) > 1 else NONE), values[:1]
            named = args[1] if len(args) > 1 else None
        items = [self.element(value, node) for value in data] or [NONE]
        if fn.closures:
            if lname == "array_reduce":
                initial = values[2] if len(values) > 2 else NONE
                returned = self.invoke(fn, [initial, items[0]], node)
                returned = self.invoke(fn, [initial.merge(returned), items[0]], node).merge(initial)
                return returned
            if lname in {"usort", "uasort", "uksort"}:
                self.invoke(fn, [items[0], items[0]], node)
                return NONE
            extra = [values[2]] if lname == "array_walk" and len(values) > 2 else []
            returned = self.invoke(fn, items if lname == "array_map" else [items[0], NONE, *extra], node)
            if lname == "array_map":
                return Value(self.trace.expand(returned, self.file, node))
            return data[0] if lname == "array_filter" and data else NONE
        function = string_value(self.file, named) if named is not None else None
        if function is not None and function.lower() in VALUE_TESTS | ONE_WAY:
            return data[0] if lname == "array_filter" and data else NONE
        if function is not None and function.lower() in STRING_KEEP | FRAGMENT:
            merged = self._union_values(items)
            return merged.fragment() if function.lower() in FRAGMENT else merged
        found = self.carried(data, node)
        if found and lname in {"array_map", "array_walk", "array_reduce"} and named is not None:
            self.trace.unresolved.add("call_target_unresolved")
        return Value(found) if lname in {"array_map", "array_filter", "array_reduce"} else NONE

    def new(self, node: Node) -> Value:
        values = self.args(node)
        name = self.file.text(node.named_children[0]) if node.named_children else ""
        sources = self.carried(values, node)
        if name.rsplit("\\", 1)[-1] in RESPONSE_CLASSES:
            self.sink("response", node, sources)
            return NONE
        if sources and any(c in name for c in ("Exception", "Error")):
            return Value(set(sources))                    # thrown or passed on: see throw_expression
        holder = self.container(self.file.resolve(name))
        if holder is not None:
            merged = self._union_values(values)
            return Value(set(merged.sources), dict(merged.keys), merged.request, merged.owner, merged.known,
                         cls=holder)
        index = self.trace.privacy.index
        cls = index.find(self.file.resolve(name))
        if cls is None:
            return Value(set(sources), cls=self.file.resolve(name))   # a library object holds what it is given
        # a class of the project: its properties as its constructor sets them (promoted or assigned)
        obj = Value(cls=cls.fqcn)
        lineage = index.lineage(cls.fqcn)
        found = index.method(cls.fqcn, "__construct")
        if found is not None:
            owner, constructor = found
            env = self.bind(constructor, owner.file, values)
            for param in parameters(constructor):
                if param.type == "property_promotion_parameter":
                    obj.keys[param_name(owner.file, param)] = env.get("$" + param_name(owner.file, param), NONE)
            env["$this"] = obj
            out: dict[str, Value] = {}
            self.trace.function(owner, owner.file, constructor, env, [*self.via, self.file.site(node)], False, out)
            obj = out.get("$this", obj)
            obj.cls = cls.fqcn
        elif lineage[-1] not in index.classes:            # a library parent's constructor may keep them
            obj.sources |= sources
        return obj


class PhpPrivacy:
    def local_function(self, file, name):
        """Unqualified PHP functions declared at file scope in a single namespace."""
        if file.path not in self.local_functions:
            table = {}
            roots = file.root.named_children
            if sum(n.type == "namespace_definition" for n in roots) <= 1:
                for item in roots:
                    if item.type == "function_definition":
                        key = file.text(item.child_by_field_name("name")).lower()
                        table[key] = item if key not in table else None
            self.local_functions[file.path] = table
        return self.local_functions[file.path].get(name)

    MODELS = {"Illuminate\\Database\\Eloquent\\Model", "Illuminate\\Foundation\\Auth\\User"}

    def __init__(self, index: Index, calls: Calls, edges: list[dict], nodes: dict[str, dict],
                 saved_rules: dict | None = None):
        from sade_common.sensitive import effective, name_key
        self.index, self.calls = index, calls
        self.local_functions = {}
        self.name_key = name_key
        self.ruleset = effective(saved_rules)
        self.origin = "sade_common.sensitive" + (" + saved rules" if saved_rules else "")
        self.flows: list[dict] = []
        self.sites: dict[tuple, dict] = {}
        for edge in edges:
            site = edge["evidence"][0] if edge.get("evidence") else None
            if not site:
                continue
            target = nodes.get(edge["to"]) if edge.get("to") else None
            if edge["kind"] == "database_access":
                detail = edge.get("database") or {}
                call = detail.get("repository_call") or {}
                self.sites.setdefault((site["file"], site["line"]), {
                    "kind": "database", "operation": detail.get("operation"), "repository": call.get("type_name"),
                    "table": detail["tables"][0]["name"] if detail.get("tables") else None,
                    "database": (target.get("name") or target.get("host")) if target else None})
            elif edge["kind"] == "http_call":
                detail = edge.get("http_call") or {}
                self.sites.setdefault((site["file"], site["line"]), {
                    "kind": "http", "method": detail.get("method"), "path": detail.get("path"),
                    "target": (target.get("name") or target.get("host")) if target else None})

    def types_of(self, name: str, owner: str | None = None) -> frozenset:
        """Exact rule names, else compound ones (x-user-email, newEmail: sade_common.sensitive Ruleset.source_types,
        as Node.js and Spring); a Laravel dot path (profile.phone, users.*.email) is typed by its last key. A bare
        `name` outside a person type keeps only the types a person declared for it (Ruleset.user_types)."""
        last = str(name).rsplit(".", 1)[-1] if "." in str(name) else str(name)
        if not last or last == "*" or last.isdigit():
            return frozenset()
        if self.name_key(last) == "name" and not person_type(owner):
            return self.ruleset.user_types(last)
        return self.ruleset.source_types(last)

    def sink_site(self, file: PhpFile, node: Node) -> dict | None:
        found = self.sites.get((file.path, file.line(node)))
        return {k: v for k, v in found.items() if v is not None} if found else None

    def run(self, entry: dict, service: str, framework: str, owner: PhpClass | None, file: PhpFile, function: Node,
            path: str | None, request_path: list[str]) -> dict:
        trace = Trace(self, entry, framework, service)
        env: dict[str, Value] = {}
        path_names = set(re.findall(r"\{(\w+)\}", path or ""))
        params = parameters(function)
        for position, param in enumerate(params):
            name = param_name(file, param)
            kind, _ = param_type(file, param)
            attributes = {file.resolve(file.text(a.named_children[0])).rsplit("\\", 1)[-1]
                          for a in walk(param) if a.type == "attribute" and a.named_children}
            variable = "$" + name
            if kind in REQUESTS or (kind and FORM_REQUEST in self.index.lineage(kind)) or \
                    framework == "slim" and position == 0:
                known = None
                owner_name = None
                if kind and FORM_REQUEST in self.index.lineage(kind)[1:]:
                    found = self.index.method(kind, "rules")
                    returns = [n for n in walk(found[1]) if n.type == "return_statement" and n.named_children] \
                        if found else []
                    rules = rules_schema(found[0].file, returns[0].named_children[0]) if len(returns) == 1 else None
                    known = tuple((rules[0].get("properties") or {}).keys()) if rules else None
                    owner_name = kind.rsplit("\\", 1)[-1]
                env[variable] = Value(request="input", owner=owner_name, known=known)
            elif {"MapRequestPayload", "MapQueryString"} & attributes:
                cls = self.index.find(kind)
                properties = list(_dto_properties(cls)) if cls is not None else None
                env[variable] = Value(request="dto", owner=kind.rsplit("\\", 1)[-1] if kind else None,
                                      known=tuple(properties) if properties is not None else None)
            elif "MapQueryParameter" in attributes or name in path_names:
                env[variable] = trace.source(name, file, param, nested=False)
            elif framework == "slim" and position == 2:
                env[variable] = Value(request="map", known=tuple(path_names))
        for reason in request_path:
            trace.unresolved.add(reason)
        try:
            trace.function(owner, file, function, env, [], True)
        except RecursionError:
            trace.unresolved.add("analysis_limit")
        except Exception:                # code the evaluator cannot read: this API is partial, the scan goes on
            trace.sourced = True
            trace.unresolved.add("handler_body_unresolved")
        result = trace.result()
        if result["status"] == "partial" and not trace.findings and not trace.sourced:
            result = {"status": "not_analyzed", "findings": [], "unresolved": []}
        for finding in result["findings"]:
            if len(self.flows) >= MAX_SCAN_FLOWS:
                break
            self.flows.append({"entry_api": {"service": service, "method": entry["method"], "path": entry["path"]},
                               **finding})
        return result

    def output(self) -> dict:
        return {"status": "ran", "rules": self.origin,
                "scope": "Personal request values of PHP handlers (Laravel, Symfony, Slim) followed through locals, "
                         "arrays and object properties, string concatenation, PHP's own string functions and calls into "
                         "application methods, to logs, API responses, databases and outbound HTTP calls in source. "
                         "Per-API status and what was not read are in each API's code.privacy_taint. Not runtime proof.",
                "flows": self.flows, "truncated": len(self.flows) >= MAX_SCAN_FLOWS}


def _dto_properties(cls: PhpClass):
    file = cls.file
    body = cls.node.child_by_field_name("body")
    for member in body.named_children if body is not None else []:
        if member.type == "property_declaration" and "public" in file.text(member).split("$")[0]:
            for element in member.named_children:
                if element.type == "property_element" and element.named_children:
                    yield file.text(element.named_children[0]).lstrip("$")
    if "__construct" in cls.methods:
        for param in parameters(cls.methods["__construct"]):
            if param.type == "property_promotion_parameter":
                yield param_name(file, param)


def request_path(index: Index, framework: str, project: str, middleware: list[dict]) -> list[str]:
    """Reasons the request path besides the handler is not read: middleware the scan cannot tell is quiet (it may
    log or send request values), Symfony event listeners / subscribers of the project."""
    reasons = []
    for item in middleware:
        name = item["name"].split(":")[0]
        if item.get("access") or name in QUIET_MIDDLEWARE:
            continue
        reasons.append("middleware_not_traced")
        break
    if framework == "symfony":
        for cls in index.classes.values():
            if not (project == "." or cls.file.path.startswith(project + "/")):
                continue
            text = cls.file.text(cls.node)
            if "EventSubscriberInterface" in " ".join(cls.interfaces) or "AsEventListener" in text or \
                    "kernel.request" in text or "KernelEvents::" in text:
                reasons.append("middleware_not_traced")
                break
    return reasons
