"""Source-only personal-value tracing over Kotlin expressions and lambdas."""

import re
from dataclasses import replace

from sade_code_worker.scan.return_summary import return_indices
from sade_code_worker.scan.control_flow import literal_boolean, range_entry
from sade_code_worker.scan.spring_boot.java_mapping import JavaMethod, _resolve_class
from sade_code_worker.scan.spring_boot import jdk_models
from sade_code_worker.scan.spring_boot.kotlin_native import (
    KOTLIN_LOG_TYPES, _error_count, bind_arguments, calls, child, declared_property, implicit_receiver,
    method_candidates, receiver_type, shadowed_by_import, text, top_level_call, type_name,
)
from sade_code_worker.scan.spring_boot.privacy_flows import (
    _BAG_READS, _BAG_SAFE, _BAG_SAFE_CONSUMERS, _BAG_VIEWS, _LOG_METHODS, _LOG_TYPES, _MAP_TYPES, _RESPONSE_TYPES,
    _Frame, _Member, _Review, _Trace, _member, _type_name, _element, _index, _position, _reindex,
)

# a value read through these is not the value: a size, a position, a boolean
_SIZE_MEMBERS = {"length", "size", "indices", "lastIndex", "isEmpty", "hashCode", "javaClass"}
# members of a map, a map entry or a pair read from a value the trace holds whole
_HOLDER_MEMBERS = {"key", "value", "keys", "values", "entries", "first", "second", "third"}
_PAIR_MEMBERS = ("first", "second", "third")
_COMPARISONS = {"==", "!=", "===", "!==", "<", ">", "<=", ">=", "&&", "||"}
_BOOLEAN_INFIX = {"until", "downTo", "step", "and", "or", "xor", "shl", "shr", "ushr", "matches"}
_LIST_FACTORIES = {"flowOf", "listOf", "setOf", "sequenceOf", "arrayOf", "listOfNotNull", "setOfNotNull",
                   "mutableListOf", "arrayListOf", "mutableSetOf", "hashSetOf", "linkedSetOf", "sortedSetOf"}
_MAP_FACTORIES = {"mapOf", "mutableMapOf", "hashMapOf", "linkedMapOf", "sortedMapOf"}
_MAP_READS = {"get", "getValue", "getOrDefault", "getOrElse", "getOrNull"}
_KOTLIN_STRING_TESTS = {"isNotEmpty", "isNotBlank", "isNullOrEmpty", "isNullOrBlank", "equals", "compareTo"}
# a lambda (or a function reference) run with the receiver: what the call gives back
_LAMBDA_RESULT = {"let", "run", "with", "map", "flatMap", "mapNotNull", "collect", "lazy", "flow", "runBlocking",
                  "launch", "async", "withContext", "mapIndexed", "mapIndexedNotNull"}
_LAMBDA_KEEP = {"also", "apply", "forEach", "onEach", "takeIf", "takeUnless", "filter", "filterNot", "sortedBy",
                "sortedByDescending", "distinctBy", "find", "first", "firstOrNull", "last", "lastOrNull",
                "forEachIndexed", "onEachIndexed", "filterIndexed"}
_LAMBDA_TEST = {"any", "all", "none", "count"}
# lambdas run once by the call they are given to; any other lambda may run again with what its last run assigned
_RUN_ONCE = {"let", "run", "with", "apply", "also", "takeIf", "takeUnless", "lazy", "runBlocking", "launch", "async",
             "withContext", "flow", "buildString"}
# lambdas these calls run have a receiver (or nothing), no `it`: an outer `it` stays visible inside
_NO_IT = {"run", "with", "apply", "lazy", "runBlocking", "launch", "async", "withContext", "flow", "buildString"}
_LOOP_PASSES = 4                             # a loop body (or a lambda that may run again) run this often at most
_MAX_STATEMENTS = 20000                      # statements walked for one API
# nodes that hold no value: types, labels, literals without templates
_QUIET = {"number_literal", "float_literal", "character_literal", "user_type", "nullable_type", "non_nullable_type",
          "function_type", "parenthesized_type", "type_arguments", "label", "annotation", "modifiers", "line_comment",
          "block_comment", "multiline_comment", "type_test", "class_declaration", "object_declaration", "type_alias",
          "callable_reference"}
_TEMPLATE_NAME = re.compile(r"\$([A-Za-z_]\w*)")
_NOT_INITIALIZER = {"variable_declaration", "multi_variable_declaration", "modifiers", "getter", "setter", "user_type",
                    "nullable_type", "type_parameters", "type_constraints"}
_LITERALS = {"string_literal", "number_literal", "float_literal", "character_literal"}
# top-level functions of the standard library: a call of one written without a receiver is not a call on `this`
_TOP_LEVEL_CALLS = {"require", "check", "requireNotNull", "checkNotNull", "error", "TODO", "println", "print",
                    "repeat", "maxOf", "minOf", "emptyList", "emptyMap", "emptySet", "lazy", "synchronized",
                    "assert", "runCatching", "buildList", "buildMap", "buildSet", "buildString", "suspend",
                    "coroutineScope", "supervisorScope", "runBlocking", "launch", "async", "withContext", "flow",
                    "delay"}


class _Scope:
    """Where a return goes: a function (an unlabelled return, return@name) or a lambda (return@label only)."""

    def __init__(self, function, labels):
        self.function = function
        self.labels = labels                 # None: any label (a lambda followed as a handler)
        self.values = []


class KotlinPrivacy:
    def __init__(self, flows, module):
        self.flows = flows
        self.module = module
        self.review = _Review(flows, module)
        self.active = set()
        self.local_objects = {}
        self.callables = {}                  # local functions and lambdas held in locals, by name
        self.returns = []                    # the functions and lambdas being walked, innermost last
        self.walked = 0
        self.extensions = None

    def analyze(self, owner, method, route, controller):
        seeded, bags = self.review.seeds(owner, method, route)
        modeled = bool(bags) or any(seeded.values())
        if modeled:
            frame = _Frame(owner, method, {name: seeded.get(name, ()) for name, _, _ in method.params}, (), bags)
            result = self.method(frame, 0)
            annotations = [*owner.annotations, *method.annotations, *route.annotations,
                           *(controller.annotations if controller else ())]
            if any(name in {"RestController", "ResponseBody"} for name, _, _ in annotations):
                for trace in result:
                    self.review.record(trace, {"kind": "response"}, frame, method.node)
            self.review.unresolved |= self.flows.request_path(self.module, controller or owner)
        return {"status": "partial" if self.review.unresolved else "complete" if modeled else "not_analyzed",
                "findings": list(self.review.findings.values()),
                "unresolved": sorted(self.review.unresolved)}

    def method(self, frame, depth):
        key = (frame.owner.file, frame.method.node.start_byte)
        if depth >= 10 or key in self.active:
            self.review.unresolved.add("call_target_unresolved")
            return ()
        lambda_body = frame.method.node.type == "lambda_literal"
        body = (frame.method.node if lambda_body
                else child(frame.method.node, "function_body") if frame.owner.language == "kotlin"
                else frame.method.node.child_by_field_name("body"))
        if body is None or (_error_count(body) if frame.owner.language == "kotlin" else body.has_error):
            self.review.unresolved.add("handler_body_unresolved" if depth == 0 else "callee_parse_error")
            return ()
        self.active.add(key)
        try:
            if frame.owner.language == "kotlin":
                # `= expression` gives its value, a block body what its returns give; a lambda followed as a handler
                # takes return@ any label
                return self.body(body, frame, depth, None if lambda_body else frozenset({frame.method.name}))
            return self.review.statements(body, frame, depth)[0]
        finally:
            self.active.remove(key)

    def body(self, body, frame, depth, labels):
        """A function body (or a lambda's) with its own returns: its value and what they give."""
        scope = _Scope(True, labels)
        self.returns.append(scope)
        try:
            value = self.statements(body, frame, depth) if body is not None else ()
            if body is not None and body.type == "function_body" and child(body, "block") is not None:
                value = ()                       # a block body gives only what its returns give
        finally:
            self.returns.pop()
        return self.review.merge(value, *scope.values)

    def named(self, name, frame, site=None):
        """A bare name: a local, or a member of the receiver."""
        if name in frame.bags:
            self.review.unresolved.add("request_map_unresolved")   # the request handed on: its keys are not read
        if name in frame.variables:
            return frame.variables[name]
        if frame.receiver and site is not None and self.this_member(frame, name, site):
            return self.read_member(frame.receiver, name)   # `email` in a method of the class: this.email
        return _member(frame.receiver, name)

    def this_member(self, frame, name, site):
        """Whether a bare name at site is a property of the innermost `this` (the frame's receiver): of the class, of
        the type an extension is declared on, or of the value with(x) { .. } hands its lambda."""
        declared, innermost, _ = implicit_receiver(frame.owner, frame.method, site, self.flows.classes, name)
        holder = _resolve_class(self.flows.classes, frame.owner, declared) if innermost and declared else None
        return bool(holder and name in holder.fields)

    @staticmethod
    def bag(node, frame):
        """A request read by key: a parameter or a local that holds one, or a view of it (req.headers(),
        request.parameterMap, (body as Map))."""
        while node is not None and node.type in {"parenthesized_expression", "as_expression"}:
            node = next(iter(node.named_children), None)
        if node is not None and node.type == "call_expression":
            call = next(calls(node, frame.owner.source), None)
            if call and not call.arguments and call.name in _BAG_VIEWS and call.receiver is not None:
                return KotlinPrivacy.bag(call.receiver, frame)
        if node is not None and node.type == "navigation_expression" and len(node.named_children) == 2 and not any(
                part.type == "::" for part in node.children):
            name = text(node.named_children[-1], frame.owner.source)
            if name in _BAG_VIEWS or "get" + name[:1].upper() + name[1:] in _BAG_VIEWS:
                return KotlinPrivacy.bag(node.named_children[0], frame)
        return node is not None and node.type == "identifier" and text(node, frame.owner.source) in frame.bags

    def keyed(self, node, frame):
        """A request value read under a literal key (body["user"], req.getHeader("x")), casts unwrapped."""
        while node is not None and node.type in {"parenthesized_expression", "as_expression"}:
            node = next(iter(node.named_children), None)
        if node is not None and node.type == "index_expression":
            parts = node.named_children
            return len(parts) == 2 and parts[1].type == "string_literal" and self.bag(parts[0], frame)
        if node is not None and node.type == "call_expression":
            call = next(calls(node, frame.owner.source), None)
            return bool(call and call.receiver is not None and call.name in _BAG_READS and call.arguments
                        and call.arguments[0].type == "string_literal" and self.bag(call.receiver, frame))
        return False

    @staticmethod
    def map_typed(variable, value, source):
        """A local declared or cast as a map (val u = body["user"] as Map<String, String>)."""
        types = [child(variable, "user_type", "nullable_type")]
        node = value
        while node is not None and node.type in {"parenthesized_expression", "as_expression"}:
            if node.type == "as_expression":
                types.append(child(node, "user_type", "nullable_type"))
            node = next(iter(node.named_children), None)
        return any(declared is not None and _MAP_TYPES.search(
            type_name(declared, source)[0].split("<", 1)[0].rsplit(".", 1)[-1]) for declared in types)

    def bag_read(self, key, node, frame):
        """The request value read under a literal key."""
        if any(part.type != "string_content" for part in key.named_children):
            self.review.unresolved.add("request_map_unresolved")   # req.queryParam("${prefix}email"): not known
            return ()
        written = text(key, frame.owner.source).strip('"')
        labels = self.review.types(written) if written else frozenset()
        return (_Trace(written, labels, frame.owner.file, node.start_point.row + 1),) if labels else ()

    def unknown(self, value):
        """A traced value went where the model does not follow it: the API cannot be complete."""
        if value:
            self.review.unresolved.add("expression_unresolved")
        return ()

    def read_member(self, base, name):
        """base.name: the member path the trace holds, else what reading that member of the value gives."""
        matched = _member(base, name)
        if matched or not base:
            return matched
        if name in _SIZE_MEMBERS:
            return ()                                    # email.length, emails.size: not the value
        if name == "values" and any(trace.path and trace.path[0].entry for trace in base):
            return self.review.entry_values(base, None)
        if all(trace.path and not trace.path[0].entry for trace in base):
            return ()                                    # another member of an object: it holds no traced value
        if name in _HOLDER_MEMBERS and not any(trace.path for trace in base):
            return base                                  # entry.value, pair.second of a value held whole
        return self.unknown(base)

    # ----- frames -----
    @staticmethod
    def state(frame):
        return dict(frame.variables), frame.receiver, frame.bags

    def join(self, frame, forks, skip=frozenset(), receiver=True, exhaustive=False):
        paths = forks if exhaustive else [frame, *forks]
        for name in frame.variables:
            if name not in skip:
                frame.variables[name] = self.review.merge(*(p.variables.get(name, ()) for p in paths))
        frame.heap = frame.heap.join([p.heap for p in paths], self.review.merge)
        if receiver:
            frame.receiver = self.review.merge(*(p.receiver for p in paths))
        frame.bags = (frame.bags & skip) | frozenset(name for p in paths for name in p.bags
                                                    if name in frame.variables and name not in skip)

    def branches(self, frame, depth, nodes, exhaustive=False):
        """Branches that may each run: their values, and what they assign, merged into the frame."""
        results, forks = [], []
        for item in nodes:
            fork = frame.branch()
            results.append(self.expression(item, fork, depth))
            forks.append(fork)
        self.join(frame, forks, exhaustive=exhaustive)
        return self.review.merge(*results)

    def loop(self, frame, run, skip=frozenset()):
        """A body that may run any number of times: run until what it assigns no longer grows."""
        for _ in range(_LOOP_PASSES):
            before = self.state(frame)
            fork = frame.branch()
            run(fork)
            self.join(frame, [fork], skip)
            if self.state(frame) == before:
                return
        self.review.unresolved.add("analysis_limit")

    def local(self, frame, name):
        return frame.owner.file, frame.method.node.start_byte, name

    # ----- functions and lambdas -----
    @staticmethod
    def lambda_parameters(literal):
        parameters = child(literal, "lambda_parameters")
        return [part for part in (parameters.named_children if parameters else ())
                if part.type in {"variable_declaration", "multi_variable_declaration"}]

    def parameter_names(self, parameters, arguments, source):
        if not parameters:
            return frozenset({"it"}) if arguments else frozenset()
        names = set()
        for parameter in parameters:
            parts = parameter.named_children if parameter.type == "multi_variable_declaration" else (parameter,)
            names |= {text(child(part, "identifier"), source) for part in parts if part.type == "variable_declaration"}
        return frozenset(names)

    @staticmethod
    def labels(node, source):
        """lbl@{ .. }: the label a return@lbl inside names."""
        label = child(node, "label") if node is not None else None
        return frozenset({text(label, source).strip().rstrip("@")}) if label is not None else frozenset()

    def components(self, value, count):
        """component1().. of a value: a map entry's key and value, a pair's members, the elements of a collection
        held whole. None: a shape the trace does not read."""
        if any(trace.path and trace.path[0].entry for trace in value):
            keys = tuple(trace for trace in value if not (trace.path and trace.path[0].entry))
            return [keys, self.review.entry_values(value, None), *([()] * count)][:count]
        if value and all(trace.path and trace.path[0].name in _PAIR_MEMBERS for trace in value):
            return [*(_member(value, member) for member in _PAIR_MEMBERS), *([()] * count)][:count]
        if value and not any(trace.path for trace in value):
            return [value] * count                       # the elements of a list held whole
        return None

    def bind(self, parameters, arguments, frame):
        """A lambda's parameters (or `it`) given these values; (a, b) destructured. A lambda called with nothing known
        (a receiver lambda, one handed on) binds no `it`."""
        source = frame.owner.source
        if not parameters:
            if arguments:
                frame.variables["it"] = arguments[0]
                frame.bags = frame.bags - {"it"}
            return
        for index, parameter in enumerate(parameters):
            value = arguments[index] if index < len(arguments) else ()
            if parameter.type == "multi_variable_declaration":
                names = [text(child(part, "identifier"), source) for part in parameter.named_children
                         if part.type == "variable_declaration"]
                parts = self.components(value, len(names))
                if parts is None:
                    if value:
                        self.review.unresolved.add("kotlin_destructuring_untranslated")
                    parts = [()] * len(names)
            else:
                names, parts = [text(child(parameter, "identifier"), source)], [value]
            for name, part in zip(names, parts):
                frame.variables[name] = part
            frame.bags = frame.bags - set(names)

    def run_lambda(self, literal, frame, depth, arguments, labels=frozenset(), receiver=None, repeat=True):
        """A lambda run with these arguments (and receiver, which it builds: apply { email = v }): its value (the last
        expression and what return@label gives) and the frame it ended with. What it assigns outside is added to
        the frame; a lambda that may run again is run until that no longer grows."""
        parameters = self.lambda_parameters(literal)
        names = self.parameter_names(parameters, arguments, frame.owner.source)
        results, inner = [], frame
        for _ in range(_LOOP_PASSES if repeat else 1):
            before = self.state(frame)
            inner = frame.branch()
            if receiver is not None:
                inner.receiver, inner.constructing = receiver, True
            self.bind(parameters, arguments, inner)
            scope = _Scope(False, labels)
            self.returns.append(scope)
            try:
                value = self.statements(literal, inner, depth)
            finally:
                self.returns.pop()
            results.append(self.review.merge(value, *scope.values))
            self.join(frame, [inner], names, receiver=receiver is None)
            if self.state(frame) == before:
                break
        else:
            if repeat:
                self.review.unresolved.add("analysis_limit")
        return self.review.merge(*results), inner

    def elements(self, name, received, parameters):
        """What a lambda given to `name` is called with: the receiver (let, also), each element (forEach, map), an index
        and an element (forEachIndexed), a key and a value (Map.forEach { k, v -> })."""
        if name.endswith("Indexed"):
            return [(), received]
        if len(parameters) >= 2:
            if any(trace.path and trace.path[0].entry for trace in received):
                return [tuple(trace for trace in received if not (trace.path and trace.path[0].entry)),
                        self.review.entry_values(received, None)]
            return [received] * len(parameters)
        return [received]

    def mutated(self, holder, added, frame, iterated):
        """An object a lambda gave new members (m.apply { email = v }, m.also { it.email = v }): the local that holds
        it holds them too; the caller's object, a member of another object or a collection's element is not followed."""
        while holder is not None and holder.type == "parenthesized_expression":
            holder = next(iter(holder.named_children), None)
        local = text(holder, frame.owner.source) if holder is not None and holder.type == "identifier" else None
        if not iterated and local in frame.variables:
            frame.variables[local] = self.review.merge(frame.variables[local], added)
            if any(local == parameter for parameter, _, _ in frame.method.params):
                self.review.unresolved.add("object_mutation_unresolved")
        elif iterated or holder is not None and holder.type != "call_expression":
            self.review.unresolved.add("object_mutation_unresolved")

    def function(self, node, frame, depth, arguments=None, names=None):
        """A local function, an anonymous one or a method of an object expression: its body on a copy of the frame,
        its parameters bound to the arguments of a call (unknown when it only may run later), its returns its own.
        What it assigns outside is added to the frame."""
        key = (frame.owner.file, node.start_byte)
        if key in self.active:
            self.review.unresolved.add("call_target_unresolved")
            return ()
        source = frame.owner.source
        parameters = child(node, "function_value_parameters")
        declared = [text(child(part, "identifier"), source)
                    for part in (parameters.named_children if parameters else ()) if part.type == "parameter"]
        bound, positional = {}, 0
        for name, value in zip(names or [None] * len(arguments or ()), arguments or ()):
            if name is None:
                if positional < len(declared):
                    bound[declared[positional]] = value
                positional += 1
            elif name in declared:
                bound[name] = value
        fork = frame.branch()
        for parameter in declared:
            fork.variables[parameter] = bound.get(parameter, ())
        fork.bags = fork.bags - set(declared)
        own = text(child(node, "identifier"), source)
        self.active.add(key)
        try:
            value = self.body(child(node, "function_body"), fork, depth, frozenset({own}) if own else frozenset())
        finally:
            self.active.discard(key)
        self.join(frame, [fork], frozenset(declared))
        return value

    def statements(self, node, frame, depth):
        """A block, a lambda or a function body: each statement in order; the value of the last."""
        result = ()
        source = frame.owner.source
        for statement in node.named_children:
            self.walked += 1
            if self.walked > _MAX_STATEMENTS:
                self.review.unresolved.add("analysis_limit")
                return ()
            kind = statement.type
            if kind == "property_declaration":
                self.declare(statement, frame, depth)
                result = ()
            elif kind in {"parameter", "lambda_parameters"}:
                continue
            elif kind == "function_declaration":
                name = text(child(statement, "identifier"), source)
                self.callables[self.local(frame, name)] = (statement, frozenset())
                self.function(statement, frame, depth)      # a local function: it may run where it is called
                result = ()
            elif kind in {"return_expression", "throw_expression"} or (
                    kind == "identifier" and text(statement, source) in {"break", "continue"}):
                self.expression(statement, frame, depth)
                return ()                                   # what follows does not run
            else:
                result = self.expression(statement, frame, depth)
        return result

    def declare(self, statement, frame, depth):
        owner, method = frame.owner, frame.method
        variable = child(statement, "variable_declaration")
        multi = child(statement, "multi_variable_declaration")
        value = next((item for item in statement.named_children
                      if item is not variable and item is not multi and item.type != "modifiers"), None)
        if multi is not None:
            names = [text(child(part, "identifier"), owner.source)
                     for part in multi.named_children if part.type == "variable_declaration"]
            frame.bags = frame.bags - set(names)
            initializer = value if value and value.type == "call_expression" else None
            call = next(calls(initializer, owner.source), None) if initializer else None
            known = call and (call.name in {"Pair", "Triple"} or
                              _resolve_class(self.flows.classes, owner, call.name) is not None)
            if known and len(call.arguments) >= len(names):
                for name, argument in zip(names, call.arguments):
                    frame.variables[name] = self.expression(argument, frame, depth)
                return
            declared = receiver_type(owner, method, value, self.flows.classes) if value else None
            target = _resolve_class(self.flows.classes, owner, declared) if declared else None
            fields = [name for name, _ in target.record_fields] if target else []
            source = self.expression(value, frame, depth) if value else ()
            parts = [_member(source, field) for field in fields] if fields and len(fields) >= len(names) else \
                self.components(source, len(names))
            if parts is None:
                self.review.unresolved.add("kotlin_destructuring_untranslated")
                parts = [()] * len(names)
            for name, part in zip(names, parts):
                frame.variables[name] = part
            return
        if variable is None:
            return
        name = text(child(variable, "identifier"), owner.source)
        if not name:
            return
        if value is not None and value.type != "property_delegate" and self.bag(value, frame):
            frame.variables[name] = ()
            frame.bags = frame.bags | {name}             # val qp = req.queryParams(), val p = params: read by key
            return
        nested = value is not None and self.keyed(value, frame) and self.map_typed(variable, value, owner.source)
        frame.variables[name] = self.expression(value, frame, depth)
        # a map read out of the request (val u = body["user"] as Map<..>): read by key in turn
        frame.bags = frame.bags | {name} if nested else frame.bags - {name}
        held = value
        while held is not None and held.type == "parenthesized_expression":
            held = next(iter(held.named_children), None)
        self.bind_local(frame, name, held)
        key = self.local(frame, name)
        if held is not None and held.type in {"lambda_literal", "anonymous_function"}:
            self.callables[key] = (held, frozenset())
        elif held is not None and held.type == "labeled_expression" and held.named_children and \
                held.named_children[-1].type == "lambda_literal":
            self.callables[key] = (held.named_children[-1], self.labels(held, owner.source))
        else:
            self.callables.pop(key, None)
        if value is not None and value.type == "object_literal":
            self.local_objects[key] = value

    def bind_local(self, frame, name, node):
        if node and node.type == "call_expression" and node.named_children:
            target = text(node.named_children[0], frame.owner.source)
            if _resolve_class(self.flows.classes, frame.owner, target) or re.fullmatch(
                    r"(?:Int|Byte|Short|Char|Long|Float|Double|Boolean)?Array|arrayOf|mutableListOf", target):
                frame.heap.allocate(name, node.start_byte, target)
                return
        frame.heap.bind(name, text(node, frame.owner.source) if node and node.type == "identifier" else None)

    # ----- classes -----
    @staticmethod
    def initializer(member):
        return next((item for item in member.named_children if item.type not in _NOT_INITIALIZER), None)

    @staticmethod
    def constructor_parameters(target):
        parameters = child(child(target.node, "primary_constructor"), "class_parameters")
        return [(text(child(part, "identifier"), target.source),
                 type_name(child(part, "user_type", "nullable_type"), target.source)[0])
                for part in (parameters.named_children if parameters else ()) if part.type == "class_parameter"]

    @staticmethod
    def property(target, name):
        body = child(target.node, "class_body") if target.kind != "kotlin_file" else None
        return next((member for member in (body.named_children if body else ())
                     if member.type == "property_declaration" and
                     text(child(child(member, "variable_declaration"), "identifier"), target.source) == name), None)

    def extension_property(self, receiver, name):
        """A top-level `val Receiver.name get() = ..` of the scan: (a class of its file, its getter)."""
        if self.extensions is None:
            self.extensions, seen = {}, set()
            reachable = self.flows.reachable(self.module)
            for clazz in self.flows.classes.values():
                if clazz.language != "kotlin" or clazz.node is None or clazz.module not in reachable or \
                        clazz.file in seen:
                    continue
                seen.add(clazz.file)
                root = clazz.node
                while root.parent is not None:
                    root = root.parent
                for member in root.named_children:
                    extended = child(member, "user_type") if member.type == "property_declaration" else None
                    getter = child(member, "getter")
                    if extended is None or getter is None or child(getter, "function_body") is None:
                        continue
                    key = (type_name(extended, clazz.source)[0].split("<", 1)[0].rsplit(".", 1)[-1],
                           text(child(child(member, "variable_declaration"), "identifier"), clazz.source))
                    self.extensions[key] = (clazz, getter)
        return self.extensions.get((receiver, name))

    def computed(self, base_node, base, name, frame, depth, site):
        """base.name where the object holds no traced value under that member: a property computed from others (a
        getter, an initializer, an extension property, a Java getter). None: a stored property or a type not read."""
        owner, method = frame.owner, frame.method
        declared = receiver_type(owner, method, base_node, self.flows.classes)
        target = _resolve_class(self.flows.classes, owner, declared) if declared else None
        if target is None or target.node is None:
            return None
        if target.language != "kotlin":
            capital = name[:1].upper() + name[1:]
            getters = [found for prefix in ("get", "is") for found in method_candidates(target, prefix + capital, 0)]
            if len(getters) == 1 and getters[0].node.child_by_field_name("body") is not None:
                return self.review.invoke(target, getters[0], base, [], frame, site, depth)
            return None
        member = self.property(target, name)
        if member is not None:
            getter = child(member, "getter")
            if getter is not None and child(getter, "function_body") is not None:
                return self.method(_Frame(target, JavaMethod(name, "Object", getter, [], []), {}, base), depth + 1)
            initial = self.initializer(member)
            if initial is None or initial.type in _LITERALS:
                return None
            # set when the object is made: from its constructor's parameters (its other properties are not set yet)
            parameters = self.constructor_parameters(target)
            made = JavaMethod("<init>", target.name, target.node, [], [(item, kind, []) for item, kind in parameters])
            return self.expression(initial, _Frame(target, made, {item: _member(base, item) for item, _ in parameters},
                                                   ()), depth + 1)
        extension = self.extension_property(target.name, name)
        if extension is not None:
            holder, getter = extension
            accessor = JavaMethod(name, "Object", getter, [], [], target.name)
            return self.method(_Frame(holder, accessor, {}, base), depth + 1)
        if name not in target.fields and _error_count(target.node):
            return self.unknown(base)                    # a class the grammar did not read whole: the member is not known
        return None

    def initialize(self, target, values, names, depth):
        """Name(args) of a Kotlin class of the scan: its property initializers and init blocks run with the
        constructor's arguments, so what they log or store is a flow. Returns what the object holds under its members:
        each `val`/`var` constructor parameter its argument, each initialized property its value (Box(r.email).email)."""
        if target.language != "kotlin" or target.kind == "kotlin_file" or target.node is None or depth >= 10:
            return ()
        parameters = self.constructor_parameters(target)
        made = JavaMethod("<init>", target.name, target.node, [], [(item, kind, []) for item, kind in parameters])
        bound = bind_arguments(made, tuple(names) if names else (None,) * len(values), list(values)) or {}
        held = self.review.merge(*(tuple(replace(trace, path=(_Member(item), *trace.path)) for trace in bound[item])
                                   for item, _ in parameters if item in target.constructor_fields and item in bound))
        body = child(target.node, "class_body")
        members = [member for member in (body.named_children if body else ())
                   if member.type == "anonymous_initializer" or member.type == "property_declaration" and
                   (initial := self.initializer(member)) is not None and initial.type not in _LITERALS]
        key = (target.file, target.node.start_byte)
        if not members or key in self.active:
            return held
        inner = _Frame(target, made, {item: bound.get(item, ()) for item, _ in parameters}, (), constructing=True)
        self.active.add(key)
        scope = _Scope(True, frozenset())
        self.returns.append(scope)
        try:
            for member in members:
                if member.type == "anonymous_initializer":
                    self.expression(child(member, "block"), inner, depth + 1)
                    continue
                value = self.expression(self.initializer(member), inner, depth + 1)
                field = text(child(child(member, "variable_declaration"), "identifier"), target.source)
                inner.receiver = self.review.merge(inner.receiver, tuple(
                    replace(trace, path=(_Member(field), *trace.path)) for trace in value))
        finally:
            self.returns.pop()
            self.active.discard(key)
        return self.review.merge(held, inner.receiver)

    def object_literal(self, node, frame, depth):
        """object { val e = v; init { .. }; fun f() { .. } }: the object holds its properties; its init blocks run now,
        its methods may run later."""
        body = child(node, "class_body")
        inner = frame.branch()
        inner.receiver, inner.constructing = (), True
        for member in body.named_children if body else ():
            if member.type == "property_declaration":
                getter = child(member, "getter")
                value = self.body(child(getter, "function_body"), inner.branch(), depth, frozenset()) \
                    if getter is not None else self.expression(self.initializer(member), inner, depth)
                field = text(child(child(member, "variable_declaration"), "identifier"), frame.owner.source)
                inner.receiver = self.review.merge(inner.receiver, tuple(
                    replace(trace, path=(_Member(field), *trace.path)) for trace in value))
            elif member.type == "anonymous_initializer":
                self.expression(child(member, "block"), inner, depth)
        inner.constructing = False                       # a callback runs later: what it writes is not the new object
        for member in body.named_children if body else ():
            if member.type == "function_declaration":
                self.function(member, inner, depth)      # it may run later
        self.join(frame, [inner], receiver=False)
        return inner.receiver

    def logger(self, owner, method, receiver):
        """A logger by its type: one in the Java trace's logger list, or a Kotlin logging library's."""
        if receiver is None and not method.extension_receiver:
            return False
        written = text(receiver, owner.source)              # no receiver: an extension's implicit this
        declared = receiver_type(owner, method, receiver, self.flows.classes)
        if (declared is None or declared == written) and receiver is not None and receiver.type == "identifier":
            declared = declared_property(owner, written) or declared
        if declared:
            full = owner.imports.get(declared, declared)
            known = _LOG_TYPES | KOTLIN_LOG_TYPES
            if full in known or full.endswith(".Logger") or "." not in full and any(
                    f"{package}.{full}" in known for package in owner.wildcard_imports):
                return True
        return False

    def reference(self, reference, value, frame, depth, site):
        """f(log::info), map(::convert), map(Member::email): the referenced function run on each value."""
        owner, method = frame.owner, frame.method
        parts = reference.named_children
        receiver = parts[0] if reference.type == "navigation_expression" and len(parts) >= 2 else None
        name = text(parts[-1], owner.source) if parts else ""
        if self.logger(owner, method, receiver) and (name in _LOG_METHODS or name.startswith("print")):
            for trace in value:
                self.review.record(trace, {"kind": "log", "call": name}, frame, site)
            return ()
        if not value:
            return ()
        written = text(receiver, owner.source) if receiver is not None else ""
        if written[:1].isupper():
            target = _resolve_class(self.flows.classes, owner, written)
            if target is not None and name in target.fields:
                return _member(value, name)              # Member::email reads the member
            matches = method_candidates(target, name, 0) if target else []
            if len(matches) == 1:
                return self.method(_Frame(target, matches[0], {}, value), depth + 1)
        else:
            declared = receiver_type(owner, method, receiver, self.flows.classes)
            target = _resolve_class(self.flows.classes, owner, declared) if declared else None
            candidates = [target] if target else []
            if receiver is None:
                candidates += [item for item in self.flows.classes.values()
                               if item.kind == "kotlin_file" and item.file == owner.file]
            for target in candidates:
                matches = method_candidates(target, name, 1)
                if len(matches) == 1:
                    callee = matches[0]
                    received = self.expression(receiver, frame, depth) if receiver is not None else frame.receiver
                    variables = {callee.params[0][0]: tuple(trace.step(owner, method, site) for trace in value)}
                    return self.method(_Frame(target, callee, variables, received), depth + 1)
        self.review.unresolved.add("call_target_unresolved")
        return ()

    def expression(self, node, frame, depth):
        if node is None:
            return ()
        owner, method = frame.owner, frame.method
        kind = node.type
        if kind == "identifier":
            return self.named(text(node, owner.source), frame, node)
        if kind in {"this_expression", "super_expression"}:
            return frame.receiver
        if kind in {"string_literal", "multiline_string_literal"}:
            # "${a.b}" and """$a""" are interpolation nodes; "$a" in a plain string is text the grammar splits
            result, plain = (), []
            for part in node.named_children:
                if part.type == "interpolation":
                    result = self.review.merge(result, *(self.expression(item, frame, depth)
                                                         for item in part.named_children))
                    plain.append("\0")
                elif part.type == "string_content":
                    plain.append(text(part, owner.source))
                else:
                    plain.append("\0")                  # an escape: \$a is text
            for name in _TEMPLATE_NAME.findall("".join(plain)):
                result = self.review.merge(result, self.named(name, frame, node))
            return result
        if kind == "navigation_expression":
            parts = node.named_children
            if len(parts) < 2:
                return ()
            base = self.expression(parts[0], frame, depth)
            if any(part.type == "::" for part in node.children):
                return self.unknown(base)                # a bound reference handed on: what calls it is not read
            name = text(parts[-1], owner.source)
            if base and not _member(base, name) and name not in _SIZE_MEMBERS:
                computed = self.computed(parts[0], base, name, frame, depth, node)
                if computed is not None:
                    return computed
            return self.read_member(base, name)
        if kind in {"function_body", "block"}:
            return self.statements(node, frame, depth)
        if kind == "lambda_literal":
            return self.run_lambda(node, frame, depth, [])[0]   # a lambda handed on: it may run, its arguments unknown
        if kind == "annotated_lambda":
            literal = child(node, "lambda_literal")
            if literal is None:
                return ()
            return self.run_lambda(literal, frame, depth, [], self.labels(node, owner.source))[0]
        if kind == "return_expression":
            parts = node.named_children
            labeled = bool(node.children) and node.children[0].type != "return"     # return@let value
            label = text(parts[0], owner.source) if labeled and parts else None
            value = self.expression(parts[-1] if labeled and len(parts) > 1 else None if labeled else
                                    next(iter(parts), None), frame, depth)
            # an unlabelled return leaves the innermost function (through inline lambdas), return@x the lambda x
            scope = next((scope for scope in reversed(self.returns)
                          if (scope.function if label is None else scope.labels is None or label in scope.labels)),
                         None)
            if scope is None:
                self.unknown(value)
            else:
                scope.values.append(value)
            return ()
        if kind == "property_delegate":
            delegated = child(node, "call_expression")
            call = next(calls(delegated, owner.source), None) if delegated else None
            if call and call.name == "lazy":
                return self.expression(delegated, frame, depth)
            self.review.unresolved.add("kotlin_delegated_property_untranslated")
            return ()
        if kind == "for_statement":
            parts = [part for part in node.named_children if part.type not in {"label", "annotation"}]
            variable = child(node, "variable_declaration", "multi_variable_declaration")
            rest = [part for part in parts if part is not variable]
            iterable, body = (rest[0], rest[1] if len(rest) > 1 else None) if rest else (None, None)
            values = self.expression(iterable, frame, depth)
            if variable is not None and variable.type == "multi_variable_declaration":
                names = [text(child(part, "identifier"), owner.source) for part in variable.named_children
                         if part.type == "variable_declaration"]
                items = self.components(values, len(names))     # for ((k, v) in map)
                if items is None:
                    if values:
                        self.review.unresolved.add("kotlin_destructuring_untranslated")
                    items = [()] * len(names)
            else:
                names = [text(child(variable, "identifier"), owner.source)] if variable is not None else []
                items = [values]

            def run(fork):
                for name, item in zip(names, items):
                    fork.variables[name] = item
                fork.bags = fork.bags - set(names)
                self.expression(body, fork, depth)
            first = range_entry(text(iterable, owner.source)) if iterable else None
            if first:
                fork = frame.branch()
                run(fork)
                self.join(frame, [fork], frozenset(names), exhaustive=True)
            if first is not False:
                self.loop(frame, run, frozenset(names))
            return ()
        if kind in {"while_statement", "do_while_statement"}:
            def repeat(fork):
                for part in node.named_children:
                    self.expression(part, fork, depth)   # the condition is a check, the body may run
            self.loop(frame, repeat)
            return ()
        if kind == "when_entry":
            parts = node.named_children
            for condition in parts[:-1]:
                self.expression(condition, frame, depth)     # a value compared: a check, not the result
            return self.expression(parts[-1], frame, depth) if parts else ()
        if kind == "when_expression":
            subject = child(node, "when_subject")
            if subject is not None:
                variable = child(subject, "variable_declaration")
                value = next((part for part in subject.named_children if part is not variable), None)
                held = self.expression(value, frame, depth)
                if variable is not None:
                    frame.variables[text(child(variable, "identifier"), owner.source)] = held
            return self.branches(frame, depth, [part for part in node.named_children if part.type == "when_entry"])
        if kind == "if_expression":
            condition = node.child_by_field_name("condition")
            self.expression(condition, frame, depth)
            arms = [part for part in node.named_children if part != condition and "comment" not in part.type]
            known = literal_boolean(text(condition, owner.source)) if condition else None
            if known is not None:
                arms = arms[:1] if known else arms[1:]
            return self.branches(frame, depth, arms, exhaustive=bool(arms) and (known is not None or len(arms) == 2))
        if kind == "try_expression":
            attempt = frame.branch()
            results = [self.expression(child(node, "block"), attempt, depth)]
            caught = frame.branch()
            self.join(caught, [attempt])     # a catch starts from any point of the try: before or after it assigned
            forks = [attempt]
            for part in node.named_children:
                if part.type == "catch_block":
                    fork = caught.branch()
                    results.append(self.expression(part, fork, depth))
                    forks.append(fork)
            self.join(frame, forks)
            self.expression(child(child(node, "finally_block"), "block"), frame, depth)
            return self.review.merge(*results)
        if kind == "catch_block":
            frame.variables[text(child(node, "identifier"), owner.source)] = ()
            return self.expression(child(node, "block"), frame, depth)
        if kind == "labeled_expression":
            target = node.named_children[-1] if node.named_children else None
            if target is not None and target.type == "lambda_literal":
                return self.run_lambda(target, frame, depth, [], self.labels(node, owner.source))[0]
            self.review.unresolved.add("kotlin_label_untranslated")
            return self.review.merge(*(self.expression(part, frame, depth) for part in node.named_children))
        if kind == "binary_expression":
            forks = [frame.branch() for _ in node.named_children]   # a ?: b, a && b: the right side may not run
            values = [self.expression(part, fork, depth) for part, fork in zip(node.named_children, forks)]
            self.join(frame, forks)
            operator = next((text(part, owner.source) for part in node.children if not part.is_named), "")
            return () if operator in _COMPARISONS else self.review.merge(*values)
        if kind in {"is_expression", "in_expression", "range_expression", "range_test"}:
            for part in node.named_children:
                self.expression(part, frame, depth)          # a check or a range: not the value
            return ()
        if kind in {"as_expression", "spread_expression"}:
            return self.expression(next(iter(node.named_children), None), frame, depth)
        if kind == "annotated_expression":
            return self.review.merge(*(self.expression(part, frame, depth) for part in node.named_children
                                       if part.type != "annotation"))
        if kind == "unary_expression":
            value = self.expression(next(iter(node.named_children), None), frame, depth)
            return value if any(text(part, owner.source) == "!!" for part in node.children) else ()
        if kind == "index_expression":
            parts = node.named_children
            if len(parts) == 2 and self.bag(parts[0], frame) and parts[1].type == "string_literal":
                return self.bag_read(parts[1], node, frame)  # params["email"]
            base = self.expression(parts[0], frame, depth) if parts else ()
            keys = parts[1:]
            for key in keys:
                self.expression(key, frame, depth)
            literal = text(keys[0], owner.source).strip('"') if len(keys) == 1 and keys[0].type == "string_literal" \
                and all(part.type == "string_content" for part in keys[0].named_children) else None
            if len(keys) == 1 and literal is None:
                base = _element(base, _index(text(keys[0], owner.source)))
            return self.review.entry_values(base, literal)
        if kind == "infix_expression":
            parts = node.named_children
            operator = text(parts[1], owner.source) if len(parts) == 3 else ""
            values = [self.expression(part, frame, depth) for part in (parts[0], parts[-1])] if parts else []
            if operator == "to":
                return self.review.merge(*(tuple(replace(trace, path=(_Member(member), *trace.path)) for trace in value)
                                           for member, value in zip(_PAIR_MEMBERS, values)))
            if operator in _BOOLEAN_INFIX:
                return ()
            return self.unknown(self.review.merge(*values))
        if kind == "collection_literal":
            return self.review.merge(*(self.expression(part, frame, depth) for part in node.named_children))
        if kind == "throw_expression":
            self.expression(next(iter(node.named_children), None), frame, depth)
            return ()
        if kind in {"anonymous_function", "function_declaration"}:
            value = self.function(node, frame, depth)
            return value if kind == "anonymous_function" else ()
        if kind == "object_literal":
            return self.object_literal(node, frame, depth)
        if kind == "call_expression":
            return self.call(node, frame, depth)
        if kind == "parenthesized_expression":
            return self.expression(next(iter(node.named_children), None), frame, depth)
        if kind == "assignment":
            return self.assignment(node, frame, depth)
        if kind in _QUIET or not node.named_children:
            return ()
        # a construct this trace does not read: what it does with a traced value is not known
        return self.unknown(self.review.merge(*(self.expression(part, frame, depth) for part in node.named_children)))

    def assignment(self, node, frame, depth):
        owner, method = frame.owner, frame.method
        parts = node.named_children
        if len(parts) < 2:
            return ()
        target = parts[0]
        compound = any(not part.is_named and text(part, owner.source) != "=" for part in node.children)
        this_member = target.type == "navigation_expression" and len(target.named_children) == 2 and \
            target.named_children[0].type == "this_expression"
        if this_member:
            target = target.named_children[1]            # this.email = v: the member, as a bare name writes it
        if target.type == "identifier" and not this_member and text(target, owner.source) in frame.variables:
            name = text(target, owner.source)
            if self.bag(parts[-1], frame) and not compound:
                frame.variables[name] = ()
                frame.bags = frame.bags | {name}
                return ()
            value = self.expression(parts[-1], frame, depth)
            frame.bags = frame.bags - {name}
            self.bind_local(frame, name, None if compound else parts[-1])
            frame.variables[name] = self.review.merge(frame.variables.get(name, ()), value) if compound else value
            return frame.variables[name]
        value = self.expression(parts[-1], frame, depth)
        value = self.review.escape_positions(frame, parts[-1], value)
        if target.type == "identifier":
            # a member of the implicit receiver: the object a scope function or an initializer builds, else this
            name = text(target, owner.source)
            kept = frame.receiver if compound else tuple(
                trace for trace in frame.receiver if not (trace.path and trace.path[0].name == name))
            frame.receiver = self.review.merge(kept, tuple(replace(trace, path=(_Member(name), *trace.path))
                                                           for trace in value))
            if value and not frame.constructing:
                self.review.unresolved.add("object_mutation_unresolved")   # a property of this: outlives the call
            return value
        base = target.named_children[0] if target.type in {"navigation_expression", "index_expression"} \
            and target.named_children else None
        local = text(base, owner.source) if base is not None and base.type == "identifier" else None
        if local in frame.heap.sites and target.type == "index_expression" and not compound and len(target.named_children) == 2:
            key = _index(text(target.named_children[1], owner.source))
            if key is not None:
                self.review.put_element(frame, local, key, value)
                return value
        if local in frame.heap.sites and target.type == "navigation_expression" and not compound:
            self.review.write_field(frame, local, _Member(text(target.named_children[-1], owner.source)), value, node)
            return value
        if local in frame.variables and value:
            # m.email = v / m["k"] = v on a local: the object now holds v at that member or key
            if target.type == "navigation_expression":
                member = _Member(text(target.named_children[-1], owner.source))
            else:
                keys = target.named_children[1:]
                literal = len(keys) == 1 and keys[0].type == "string_literal" and all(
                    part.type == "string_content" for part in keys[0].named_children)
                member = _Member(text(keys[0], owner.source).strip('"'), entry=True) if literal else None
            added = tuple(replace(trace, path=(member, *trace.path)) if member else trace for trace in value)
            frame.variables[local] = self.review.merge(frame.variables[local], added)
            if any(local == parameter for parameter, _, _ in method.params):
                self.review.unresolved.add("object_mutation_unresolved")   # the caller's object: not followed
        elif value:
            self.review.unresolved.add("object_mutation_unresolved")   # a field or a parameter: not tracked
        return value

    def call(self, node, frame, depth):
        owner, method = frame.owner, frame.method
        callee = next(iter(node.named_children), None)
        if callee is None:
            return ()
        call_node = node
        if callee.type == "call_expression" and child(node, "annotated_lambda"):
            call_node = callee
            callee = next(iter(callee.named_children), None)
            if callee is None:
                return ()
        if callee.type == "navigation_expression" and len(callee.named_children) >= 2:
            receiver, name_node = callee.named_children[0], callee.named_children[-1]
        else:
            receiver, name_node = None, callee
        name = text(name_node, owner.source)
        native_call = next(calls(call_node, owner.source), None)
        args = native_call.arguments if native_call else ()
        argument_names = native_call.argument_names if native_call else None
        lambda_node = child(node, "annotated_lambda")
        literal = child(lambda_node, "lambda_literal") if lambda_node is not None else None
        labels = frozenset({name}) | self.labels(lambda_node, owner.source)
        if receiver is not None and self.bag(receiver, frame) and name in _BAG_READS | {"queryParamOrNull"} and \
                args and args[0].type == "string_literal":
            return self.bag_read(args[0], node, frame)  # req.queryParam("email"), getHeader("X-Email")
        if receiver is not None and self.bag(receiver, frame) and not args and name in _BAG_SAFE:
            return ()                                    # request.getRequestURI(): the path, not a request value
        if receiver is not None and self.bag(receiver, frame) and name in _BAG_VIEWS and not args:
            self.review.unresolved.add("request_map_unresolved")   # a view of the request used whole
            return ()
        if name in _BAG_SAFE_CONSUMERS and any(self.bag(arg, frame) for arg in args):
            return ()
        # a local function, or a lambda held in a local, called here
        held = self.callables.get(self.local(frame, name)) if receiver is None and callee.type == "identifier" else \
            self.callables.get(self.local(frame, text(receiver, owner.source))) \
            if name == "invoke" and receiver is not None and receiver.type == "identifier" else None
        if held is not None:
            values = [self.expression(arg, frame, depth) for arg in args]
            if literal is not None:
                values.append(self.run_lambda(literal, frame, depth, [], labels)[0])
            target, target_labels = held
            if target.type == "lambda_literal":
                return self.run_lambda(target, frame, depth, values, target_labels, repeat=False)[0]
            return self.function(target, frame, depth, values,
                                 [*argument_names, None] if argument_names and literal is not None else argument_names)
        if receiver is None and callee.type == "identifier" and name not in _TOP_LEVEL_CALLS:
            # trim() in fun String.f(), toEntity() in with(req) { .. }: a call on the implicit `this`, which the frame
            # holds when it is the innermost one
            _, innermost, guessed = implicit_receiver(owner, method, node, self.flows.classes, name)
            received = frame.receiver if innermost else ()
            if guessed:                                 # past a type the scan cannot list: not proven
                self.review.unresolved.add("call_target_unresolved")
        else:
            received = self.expression(receiver, frame, depth)
        # the request handed whole to a method of the scan: that method reads it by key in turn
        handed = {index for index, arg in enumerate(args) if self.bag(arg, frame)}
        values = [() if index in handed else self.expression(arg, frame, depth) for index, arg in enumerate(args)]
        flowing = self.review.merge(*values)
        # partial unless a method of the scan below takes it (then its frame reads the request by key)
        taken_back = bool(handed) and "request_map_unresolved" not in self.review.unresolved
        if handed:
            self.review.unresolved.add("request_map_unresolved")
        if receiver is None and name[:1].isupper() and (made := _resolve_class(self.flows.classes, owner, name)):
            # the arguments as before, and under the members that hold them, so box.email reads r.email
            return self.review.merge(flowing, self.initialize(made, values, argument_names, depth))
        if receiver is None and values and _type_name(owner, name) in _RESPONSE_TYPES | {"ResponseEntity", "HttpEntity"}:
            return values[0]           # ResponseEntity(body, status): the body is the response, as in Java's new
        if receiver is None and name in _LIST_FACTORIES:
            return flowing
        if receiver is None and name in {"Pair", "Triple"}:
            return self.review.merge(*(tuple(replace(trace, path=(_Member(member), *trace.path)) for trace in value)
                                       for member, value in zip(_PAIR_MEMBERS, values)))
        if receiver is None and name in _MAP_FACTORIES:
            return self.review.merge(*(self.entries(arg, frame, depth) for arg in args))
        if receiver is None and name in {"emit", "send", "yield"}:
            return flowing
        sink = self.flows.sinks.get((owner.file, name_node.start_byte))
        if sink is None and name in {"bodyValue", "body", "syncBody"} and receiver:
            sink = next((found for call in calls(receiver, owner.source)
                         if (found := self.flows.sinks.get((owner.file, call.site_byte)))
                         and found["kind"] == "http"), None)
        if sink:
            for trace in flowing:
                self.review.record(trace, {**sink, "call": name}, frame, node)
            return ()
        declared = receiver_type(owner, method, receiver, self.flows.classes, site=node, name=name)
        if self.logger(owner, method, receiver) and (name in _LOG_METHODS or name.startswith("print")):
            if literal is not None:                     # logger.info { "user $email" }: the message
                flowing = self.review.merge(flowing, self.run_lambda(literal, frame, depth, [], labels,
                                                                     repeat=False)[0])
            for trace in flowing:
                self.review.record(trace, {"kind": "log", "call": name}, frame, node)
            return ()
        reference = args[0] if literal is None and len(args) == 1 and (
            args[0].type == "callable_reference" or args[0].type == "navigation_expression" and
            any(part.type == "::" for part in args[0].children)) else None
        if name in _LAMBDA_RESULT | _LAMBDA_KEEP | _LAMBDA_TEST and (literal is not None or reference is not None):
            added = ()
            if reference is not None:
                result = self.reference(reference, received, frame, depth, node)
            else:
                own = holder = None
                if name == "with" and values:
                    own, holder = values[0], args[0]
                elif name in {"run", "apply"} and receiver is not None:
                    own, holder = received, receiver      # x.run { this }: the lambda's receiver is x
                parameters = self.lambda_parameters(literal)
                arguments = [] if own is not None or name in _NO_IT else self.elements(name, received, parameters)
                result, inner = self.run_lambda(literal, frame, depth, arguments, labels, own,
                                                repeat=name not in _RUN_ONCE)
                if own is not None:
                    before, after = own, inner.receiver
                else:
                    holder = receiver
                    first = ("it" if arguments else None) if not parameters else \
                        text(child(parameters[0], "identifier"), owner.source) \
                        if parameters[0].type == "variable_declaration" else None
                    before = arguments[0] if arguments else ()
                    after = inner.variables.get(first, ()) if first else ()
                added = tuple(trace for trace in after if trace not in before)
                if added:
                    self.mutated(holder, added, frame, iterated=own is None and name not in _RUN_ONCE)
            if name in _LAMBDA_TEST:
                return ()
            if name in {"also", "apply"}:
                return self.review.merge(received, added)
            value = received if name in _LAMBDA_KEEP else result
            # Predicates, sort keys and flattened callbacks can change positions
            # in the result. They do not permute the original receiver.
            if name in _RUN_ONCE or name in {"onEach", "onEachIndexed"}:
                return value
            return _reindex(value)
        if received and name in _MAP_READS and any(trace.path and trace.path[0].entry for trace in received):
            key = args[0] if args else None
            literal_key = text(key, owner.source).strip('"') if key is not None and key.type == "string_literal" \
                and all(part.type == "string_content" for part in key.named_children) else None
            return self.review.merge(self.review.entry_values(received, literal_key), *values[1:])
        if name in {"await", "awaitAll", "toList", "asFlow", "asSequence"}:
            return received
        if receiver is not None and receiver.type == "identifier" and literal is None:
            local_name = text(receiver, owner.source)
            factory = frame.heap.types.get(frame.heap.sites.get(local_name))
            if factory in {"arrayOf", "mutableListOf"}:
                if name in {"reverse", "sort", "sortDescending", "shuffle"} and not args:
                    self.review.update_positions(frame, receiver, _reindex(received))
                    return ()
                if name in {"reversed", "sorted", "sortedDescending", "shuffled", "distinct"} and not args:
                    return _reindex(received)
                if name in {"drop", "take"} and len(args) == 1:
                    count = _position(args[0], owner.source)
                    if count is None:
                        return _reindex(received)
                    if name == "drop":
                        return _reindex(received, lambda i: i - count)
                    return _reindex(received, lambda i: i if i < count else -1) if count else ()
                if factory == "mutableListOf" and name in {"add", "removeAt", "set"} and (
                        len(args) == (1 if name == "removeAt" else 2) and not any(argument_names or ())):
                    index = _position(args[0], owner.source)
                    if index is not None:
                        return self.review.edit_sequence(frame, receiver, received, name, index, values)
        constructed = _resolve_class(self.flows.classes, owner, declared) if declared else None
        if name == "copy" and constructed and constructed.record_fields:
            made = JavaMethod("<init>", constructed.name, constructed.node, [],
                              [(item, kind, []) for item, kind in self.constructor_parameters(constructed)])
            bound = bind_arguments(made, tuple(argument_names) if argument_names else (None,) * len(values), values)
            if not bound:
                return self.review.merge(received, flowing)
            # copy(firstName = r.firstName?.trim() ?: user.firstName): each argument replaces that member, the
            # others keep what the copied object holds
            held = self.initialize(constructed, values, argument_names, depth)
            if flowing and not held:
                return self.review.merge(received, flowing)
            kept = tuple(trace for trace in received if not (trace.path and trace.path[0].name in bound))
            return self.review.merge(kept, held)
        if name == "buildString" and literal is not None:
            self.review.unresolved.add("kotlin_builder_untranslated")
            return self.run_lambda(literal, frame, depth, [], labels, repeat=False)[0]
        local = self.local_objects.get(self.local(frame, text(receiver, owner.source)))
        if local is not None:
            body = child(local, "class_body")
            members = [part for part in body.named_children if part.type == "function_declaration" and
                       text(child(part, "identifier"), owner.source) == name] if body else []
            if len(members) == 1:
                return self.function(members[0], frame, depth, values, argument_names)
        kotlin_strings = {"lowercase", "uppercase", "trimIndent", "trimMargin", "removePrefix",
                          "removeSuffix", "substringBefore", "substringAfter", "replaceFirstChar"}
        if received and name in jdk_models.STRING_TEST | _KOTLIN_STRING_TESTS and declared in {
                None, "String", "CharSequence"} and not any(trace.path for trace in received):
            return ()                                    # email.isNotBlank(): a check, not the value
        if received and name in jdk_models.STRING_KEEP | kotlin_strings and declared in {
                None, "String", "CharSequence"}:
            fragment = name in jdk_models.STRING_FRAGMENT or name in {
                "substringBefore", "substringAfter", "removePrefix", "removeSuffix"}
            return tuple(replace(trace, fragment=trace.fragment or fragment) for trace in received)
        if text(receiver, owner.source) == "ResponseEntity" and name in {
                "ok", "created", "accepted", "status"} and flowing:
            return flowing
        # Unknown methods and project extensions can write through the receiver
        # or an argument. Only explicit sequence models above preserve slots.
        self.review.escape_positions(frame, receiver, received)
        for arg, value in zip(args, values):
            self.review.escape_positions(frame, arg, value)
        target = constructed
        targets = [target] if target else []
        if target and target.kind == "interface_declaration" and self.flows.kotlin_beans:
            targets = self.flows.kotlin_beans(target, owner, method, receiver, self.module)
        if not targets and declared:
            extensions = [candidate for candidate in self.flows.classes.values()
                          if candidate.kind == "kotlin_file" and candidate.module in
                          self.flows.reachable(self.module) and any(
                              extension.extension_receiver and
                              extension.extension_receiver.rsplit(".", 1)[-1] == declared.rsplit(".", 1)[-1]
                              for extension in method_candidates(candidate, name, len(values), argument_names))]
            if len(extensions) == 1:
                targets = extensions
        # auditEmail(r.email): a top-level function no implicit receiver has a member for; it has no `this`
        top_level = None
        if receiver is None and callee.type == "identifier":
            if shadowed_by_import(self.flows.classes, owner, method, node, name):
                targets = []                            # the imported one, not the file's own function
            if not any(method_candidates(item, name, len(values), argument_names) for item in targets):
                top_level = top_level_call(self.flows.classes, owner, method, node, name, len(values),
                                           argument_names, self.flows.reachable(self.module))
        if top_level:
            if top_level[2] and (flowing or received):  # the implicit receiver may have that member: not proven
                self.review.unresolved.add("call_target_unresolved")
            targets, received = [top_level[0]], ()
        returned = []
        for target in targets:
            matches = [top_level[1]] if top_level else method_candidates(target, name, len(values), argument_names)
            if not matches:
                extensions = [(candidate, extension) for candidate in self.flows.classes.values()
                              if candidate.kind == "kotlin_file" and candidate.module in
                              self.flows.reachable(self.module)
                              for extension in method_candidates(candidate, name, len(values), argument_names)
                              if extension.extension_receiver and
                              extension.extension_receiver.rsplit(".", 1)[-1] == target.name]
                if len(extensions) == 1:
                    target, extension = extensions[0]
                    matches = [extension]
            if len(matches) == 1:
                callee = matches[0]
                bound = bind_arguments(callee, native_call.argument_names, values) if native_call else None
                argument_nodes = bind_arguments(callee, native_call.argument_names, list(args)) if native_call else None
                callee_body = child(callee.node, "function_body") if target.language == "kotlin" else None
                for parameter, argument in (argument_nodes or {}).items():
                    if argument.type != "object_literal" or callee_body is None:
                        continue
                    object_body = child(argument, "class_body")
                    for callback in calls(callee_body, target.source):
                        if text(callback.receiver, target.source) != parameter:
                            continue
                        members = [part for part in object_body.named_children
                                   if part.type == "function_declaration" and
                                   text(child(part, "identifier"), owner.source) == callback.name] \
                            if object_body else []
                        if len(members) == 1:
                            self.function(members[0], frame, depth)
                variables = {param: tuple(trace.step(owner, method, node) for trace in value)
                             for param, value in (bound or {}).items()}
                bags = frozenset(param for param, argument in (argument_nodes or {}).items()
                                 if self.bag(argument, frame))
                if handed and len(bags) == len(handed) and taken_back:
                    self.review.unresolved.discard("request_map_unresolved")
                    taken_back = False
                elif len(bags) < len(handed):
                    self.review.unresolved.add("request_map_unresolved")
                selected = None
                names = [p[0] for p in callee.params]
                if not received and not bags and argument_nodes and all(p in argument_nodes for p in names) and (
                        len(target.methods.get(callee.name, [])) == 1 and
                        (target.file, callee.node.start_byte) not in self.active):
                    selected = return_indices(callee.node, names,
                                              [text(argument_nodes[p], owner.source) for p in names],
                                              lambda part: text(part, target.source))
                if selected is None:
                    returned.append(self.method(_Frame(target, callee, variables, received, bags), depth + 1))
                else:
                    returned.append(self.review.merge(*(variables[names[i]] for i in selected)))
            if matches:
                if len(matches) != 1:
                    self.review.unresolved.add("call_target_unresolved")
        # a trailing lambda handed to a call the model does not read: it may run, any number of times
        unread = self.run_lambda(literal, frame, depth, [], labels)[0] if literal is not None else ()
        if returned:
            return self.review.merge(*returned)
        if flowing or received or unread:
            self.review.unresolved.add("kotlin_named_arguments_uncertain" if native_call and
                                       any(native_call.argument_names) else "call_target_unresolved")
        return ()

    def entries(self, argument, frame, depth):
        """One argument of mapOf(..): `"k" to v` or Pair("k", v) puts v under the literal key."""
        key = value = None
        if argument.type == "infix_expression" and len(argument.named_children) == 3 and \
                text(argument.named_children[1], frame.owner.source) == "to":
            key, _, value = argument.named_children
        elif argument.type == "call_expression":
            call = next(calls(argument, frame.owner.source), None)
            if call and call.receiver is None and call.name == "Pair" and len(call.arguments) == 2:
                key, value = call.arguments
        if key is not None and key.type == "string_literal" and all(
                part.type == "string_content" for part in key.named_children):
            return tuple(replace(trace, path=(_Member(text(key, frame.owner.source).strip('"'), entry=True),
                                              *trace.path))
                         for trace in self.expression(value, frame, depth))
        # a key that is not a literal: its value is under no known key, read by every lookup
        return tuple(replace(trace, path=trace.path[1:]) if trace.path and trace.path[0].name in _PAIR_MEMBERS[:2]
                     else trace for trace in self.expression(argument, frame, depth))
