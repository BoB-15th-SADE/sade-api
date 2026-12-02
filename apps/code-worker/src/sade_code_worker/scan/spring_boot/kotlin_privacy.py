"""Source-only personal-value tracing over Kotlin expressions and lambdas."""

import re
from dataclasses import replace

from sade_code_worker.scan.spring_boot.java_mapping import _resolve_class
from sade_code_worker.scan.spring_boot import jdk_models
from sade_code_worker.scan.spring_boot.kotlin_native import (
    KOTLIN_LOG_TYPES, _error_count, bind_arguments, calls, child, declared_property, method_candidates,
    receiver_type, text,
)
from sade_code_worker.scan.spring_boot.privacy_flows import (
    _BAG_READS, _BAG_SAFE_CONSUMERS, _BAG_VIEWS, _LOG_METHODS, _LOG_TYPES, _Frame, _Member, _Review, _Trace, _member,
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
                  "launch", "async", "withContext"}
_LAMBDA_KEEP = {"also", "apply", "forEach", "onEach", "takeIf", "takeUnless", "filter", "filterNot", "sortedBy",
                "sortedByDescending", "distinctBy", "find", "first", "firstOrNull", "last", "lastOrNull"}
_LAMBDA_TEST = {"any", "all", "none", "count"}
# nodes that hold no value: types, labels, literals without templates
_QUIET = {"number_literal", "float_literal", "character_literal", "user_type", "nullable_type", "non_nullable_type",
          "function_type", "parenthesized_type", "type_arguments", "label", "annotation", "modifiers", "line_comment",
          "block_comment", "multiline_comment", "type_test", "class_declaration", "object_declaration", "type_alias",
          "callable_reference"}
_TEMPLATE_NAME = re.compile(r"\$([A-Za-z_]\w*)")


class KotlinPrivacy:
    def __init__(self, flows, module):
        self.flows = flows
        self.module = module
        self.review = _Review(flows, module)
        self.active = set()
        self.local_objects = {}
        self.returns = []                    # per function with a block body: the values its returns give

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
        body = (frame.method.node if frame.method.node.type == "lambda_literal"
                else child(frame.method.node, "function_body") if frame.owner.language == "kotlin"
                else frame.method.node.child_by_field_name("body"))
        if body is None or (_error_count(body) if frame.owner.language == "kotlin" else body.has_error):
            self.review.unresolved.add("handler_body_unresolved" if depth == 0 else "callee_parse_error")
            return ()
        self.active.add(key)
        try:
            if frame.owner.language == "kotlin":
                if body.type != "function_body" or child(body, "block") is None:
                    return self.expression(body, frame, depth)       # `= expression`, a lambda: its value
                self.returns.append([])
                try:
                    self.expression(body, frame, depth)              # a block body gives what its returns give
                finally:
                    values = self.returns.pop()
                return self.review.merge(*values)
            return self.review.statements(body, frame, depth)[0]
        finally:
            self.active.remove(key)

    def named(self, name, frame):
        """A bare name: a local, or a member of the receiver."""
        if name in frame.bags:
            self.review.unresolved.add("request_map_unresolved")   # the request handed on: its keys are not read
        if name in frame.variables:
            return frame.variables[name]
        return _member(frame.receiver, name)

    @staticmethod
    def bag(node, frame):
        """A request read by key: a parameter that holds one, or a view of it (req.headers(), (req as X))."""
        while node is not None and node.type in {"parenthesized_expression", "as_expression"}:
            node = next(iter(node.named_children), None)
        if node is not None and node.type == "call_expression":
            call = next(calls(node, frame.owner.source), None)
            if call and not call.arguments and call.name in _BAG_VIEWS and call.receiver is not None:
                return KotlinPrivacy.bag(call.receiver, frame)
        return node is not None and node.type == "identifier" and text(node, frame.owner.source) in frame.bags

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

    def branches(self, frame, depth, nodes):
        """Branches that may each run: their values, and what they assign, merged into the frame."""
        results, forks = [], []
        for item in nodes:
            fork = frame.branch()
            results.append(self.expression(item, fork, depth))
            forks.append(fork)
        for name in frame.variables:
            frame.variables[name] = self.review.merge(frame.variables[name],
                                                      *(fork.variables.get(name, ()) for fork in forks))
        return self.review.merge(*results)

    def function(self, node, frame, depth):
        """A local function or an anonymous one: its body followed once, its parameters unknown."""
        fork = frame.branch()
        parameters = child(node, "function_value_parameters")
        for parameter in parameters.named_children if parameters else ():
            if parameter.type == "parameter":
                fork.variables[text(child(parameter, "identifier"), frame.owner.source)] = ()
        return self.expression(child(node, "function_body"), fork, depth)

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

    def logger(self, owner, method, receiver):
        """A logger the Java trace would take: a type in its logger list, or a Kotlin logging library's."""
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
        return written == "log"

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
            return self.named(text(node, owner.source), frame)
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
                result = self.review.merge(result, self.named(name, frame))
            return result
        if kind == "navigation_expression":
            parts = node.named_children
            if len(parts) < 2:
                return ()
            base = self.expression(parts[0], frame, depth)
            if any(part.type == "::" for part in node.children):
                return self.unknown(base)                # a bound reference handed on: what calls it is not read
            return self.read_member(base, text(parts[-1], owner.source))
        if kind in {"function_body", "block", "lambda_literal"}:
            result = ()
            for statement in node.named_children:
                if statement.type == "property_declaration":
                    variable = child(statement, "variable_declaration")
                    multi = child(statement, "multi_variable_declaration")
                    value = next((item for item in statement.named_children
                                  if item is not variable and item is not multi and item.type != "modifiers"), None)
                    if multi is not None:
                        names = [text(child(part, "identifier"), owner.source)
                                 for part in multi.named_children if part.type == "variable_declaration"]
                        initializer = value if value and value.type == "call_expression" else None
                        call = next(calls(initializer, owner.source), None) if initializer else None
                        known = call and (call.name in {"Pair", "Triple"} or
                                          _resolve_class(self.flows.classes, owner, call.name) is not None)
                        if known and len(call.arguments) >= len(names):
                            for name, argument in zip(names, call.arguments):
                                frame.variables[name] = self.expression(argument, frame, depth)
                        else:
                            declared = receiver_type(owner, method, value, self.flows.classes) if value else None
                            target = _resolve_class(self.flows.classes, owner, declared) if declared else None
                            fields = [name for name, _ in target.record_fields] if target else []
                            source = self.expression(value, frame, depth) if value else ()
                            if not fields and source and all(trace.path and trace.path[0].name in _PAIR_MEMBERS
                                                             for trace in source):
                                fields = list(_PAIR_MEMBERS)       # val (a, b) = pair
                            if fields and len(fields) >= len(names):
                                for name, field in zip(names, fields):
                                    frame.variables[name] = _member(source, field)
                            else:
                                self.review.unresolved.add("kotlin_destructuring_untranslated")
                                for name in names:
                                    frame.variables[name] = ()
                    elif variable is not None:
                        name = text(child(variable, "identifier"), owner.source)
                        if name:
                            frame.variables[name] = self.expression(value, frame, depth)
                            if value and value.type == "object_literal":
                                self.local_objects[(owner.file, method.node.start_byte, name)] = value
                elif statement.type == "return_expression":
                    return self.expression(statement, frame, depth)
                elif statement.type in {"parameter", "lambda_parameters"}:
                    continue
                elif statement.type == "function_declaration":
                    self.function(statement, frame, depth)      # a local function: its body, once
                else:
                    result = self.expression(statement, frame, depth)
            return result
        if kind == "return_expression":
            labeled = bool(node.children) and node.children[0].type != "return"     # return@let value
            parts = node.named_children
            value = self.expression(parts[-1] if labeled and len(parts) > 1 else None if labeled else
                                    next(iter(parts), None), frame, depth)
            if self.returns and not labeled:
                self.returns[-1].append(value)
            return value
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
                if values:
                    self.review.unresolved.add("kotlin_destructuring_untranslated")    # for ((k, v) in map)
                for part in variable.named_children:
                    frame.variables[text(child(part, "identifier"), owner.source)] = ()
            elif name := text(child(variable, "identifier"), owner.source):
                frame.variables[name] = values
            return self.expression(body, frame, depth)
        if kind in {"while_statement", "do_while_statement"}:
            for part in node.named_children:
                self.expression(part, frame, depth)          # the condition is a check, the body may run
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
            return self.branches(frame, depth, [part for part in node.named_children if part != condition])
        if kind == "try_expression":
            result = self.branches(frame, depth, [part for part in node.named_children if part.type != "finally_block"])
            self.expression(child(child(node, "finally_block"), "block"), frame, depth)
            return result
        if kind == "catch_block":
            frame.variables[text(child(node, "identifier"), owner.source)] = ()
            return self.expression(child(node, "block"), frame, depth)
        if kind == "labeled_expression":
            self.review.unresolved.add("kotlin_label_untranslated")
            return self.review.merge(*(self.expression(part, frame, depth) for part in node.named_children))
        if kind == "binary_expression":
            values = [self.expression(part, frame.branch(), depth) for part in node.named_children]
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
            return self.review.entry_values(base, literal)   # list[0] an element, map["k"] the entry under "k"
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
        if kind == "anonymous_function":
            return self.function(node, frame, depth)
        if kind == "object_literal":
            body = child(node, "class_body")
            for member in body.named_children if body else ():
                if member.type == "function_declaration":
                    self.function(member, frame, depth)      # a callback: it may run later
                elif member.type == "property_declaration":
                    self.expression(next((item for item in member.named_children if item.type not in {
                        "variable_declaration", "modifiers"}), None), frame.branch(), depth)
            return ()
        if kind == "function_declaration":
            self.function(node, frame, depth)
            return ()
        if kind == "call_expression":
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
            if receiver is not None and self.bag(receiver, frame) and name in _BAG_READS | {"queryParamOrNull"} and args and \
                    args[0].type == "string_literal":
                return self.bag_read(args[0], node, frame)  # req.queryParam("email"), getHeader("X-Email")
            if receiver is not None and self.bag(receiver, frame) and name in _BAG_VIEWS and not args:
                return ()                                    # req.headers(): read by key in turn (see bag)
            if name in _BAG_SAFE_CONSUMERS and any(self.bag(arg, frame) for arg in args):
                return ()
            received = self.expression(receiver, frame, depth)
            # the request handed whole to a method of the scan: that method reads it by key in turn
            handed = {index for index, arg in enumerate(args) if self.bag(arg, frame)}
            values = [() if index in handed else self.expression(arg, frame, depth) for index, arg in enumerate(args)]
            flowing = self.review.merge(*values)
            # partial unless a method of the scan below takes it (then its frame reads the request by key)
            taken_back = bool(handed) and "request_map_unresolved" not in self.review.unresolved
            if handed:
                self.review.unresolved.add("request_map_unresolved")
            if receiver is None and name[:1].isupper() and _resolve_class(self.flows.classes, owner, name):
                return flowing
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
            declared = receiver_type(owner, method, receiver, self.flows.classes)
            lambda_node = child(node, "annotated_lambda")
            if self.logger(owner, method, receiver) and (name in _LOG_METHODS or name.startswith("print")):
                if lambda_node:                              # logger.info { "user $email" }: the message
                    flowing = self.review.merge(flowing, self.expression(
                        child(lambda_node, "lambda_literal"), frame.branch(), depth))
                for trace in flowing:
                    self.review.record(trace, {"kind": "log", "call": name}, frame, node)
                return ()
            reference = args[0] if not lambda_node and len(args) == 1 and (
                args[0].type == "callable_reference" or args[0].type == "navigation_expression" and
                any(part.type == "::" for part in args[0].children)) else None
            if name in _LAMBDA_RESULT | _LAMBDA_KEEP | _LAMBDA_TEST and (lambda_node or reference is not None):
                if reference is not None:
                    result = self.reference(reference, received, frame, depth, node)
                else:
                    literal = child(lambda_node, "lambda_literal")
                    inner = frame.branch()
                    parameters = child(literal, "lambda_parameters")
                    variable = child(parameters, "variable_declaration") if parameters else None
                    param = text(child(variable, "identifier") or child(parameters, "identifier"), owner.source) \
                        if parameters else "it"
                    inner.variables[param or "it"] = received
                    if name == "with" and values:
                        inner.receiver = values[0]
                    elif name in {"run", "apply"} and receiver is not None:
                        inner.receiver = received            # x.run { this }: the lambda's receiver is x
                    result = self.expression(literal, inner, depth)
                if name in _LAMBDA_TEST:
                    return ()
                return self.review.merge(received, result) if name in {"also", "apply"} else \
                    received if name in _LAMBDA_KEEP else result
            if received and name in _MAP_READS and any(trace.path and trace.path[0].entry for trace in received):
                key = args[0] if args else None
                literal = text(key, owner.source).strip('"') if key is not None and key.type == "string_literal" \
                    and all(part.type == "string_content" for part in key.named_children) else None
                return self.review.merge(self.review.entry_values(received, literal), *values[1:])
            if name in {"await", "awaitAll", "toList", "asFlow", "asSequence"}:
                return received
            constructed = _resolve_class(self.flows.classes, owner, declared) if declared else None
            if name == "copy" and constructed and constructed.record_fields:
                return self.review.merge(received, flowing)
            if name == "buildString" and lambda_node:
                self.review.unresolved.add("kotlin_builder_untranslated")
                return self.expression(child(lambda_node, "lambda_literal"), frame.branch(), depth)
            local = self.local_objects.get((owner.file, method.node.start_byte, text(receiver, owner.source)))
            if local is not None:
                body = child(local, "class_body")
                members = [part for part in body.named_children if part.type == "function_declaration" and
                           text(child(part, "identifier"), owner.source) == name] if body else []
                if len(members) == 1:
                    return self.expression(child(members[0], "function_body"), frame.branch(), depth)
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
                                  for extension in method_candidates(candidate, name, len(values),
                                                                     native_call.argument_names if native_call else None))]
                if len(extensions) == 1:
                    targets = extensions
            returned = []
            for target in targets:
                matches = method_candidates(target, name, len(values),
                                            native_call.argument_names if native_call else None)
                if not matches:
                    extensions = [(candidate, extension) for candidate in self.flows.classes.values()
                                  if candidate.kind == "kotlin_file" and candidate.module in
                                  self.flows.reachable(self.module)
                                  for extension in method_candidates(candidate, name, len(values),
                                                                     native_call.argument_names if native_call else None)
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
                                self.expression(child(members[0], "function_body"), frame.branch(), depth)
                    variables = {param: tuple(trace.step(owner, method, node) for trace in value)
                                 for param, value in (bound or {}).items()}
                    bags = frozenset(param for param, argument in (argument_nodes or {}).items()
                                     if self.bag(argument, frame))
                    if handed and len(bags) == len(handed) and taken_back:
                        self.review.unresolved.discard("request_map_unresolved")
                        taken_back = False
                    elif len(bags) < len(handed):
                        self.review.unresolved.add("request_map_unresolved")
                    returned.append(self.method(_Frame(target, callee, variables, received, bags), depth + 1))
                if matches:
                    if len(matches) != 1:
                        self.review.unresolved.add("call_target_unresolved")
            # a trailing lambda handed to a call the model does not read: its body followed once, like Java's
            unread = self.expression(child(lambda_node, "lambda_literal"), frame.branch(), depth) \
                if lambda_node else ()
            if returned:
                return self.review.merge(*returned)
            if flowing or received or unread:
                self.review.unresolved.add("kotlin_named_arguments_uncertain" if native_call and
                                           any(native_call.argument_names) else "call_target_unresolved")
            return ()
        if kind == "parenthesized_expression":
            return self.expression(next(iter(node.named_children), None), frame, depth)
        if kind == "assignment":
            parts = node.named_children
            if len(parts) < 2:
                return ()
            value = self.expression(parts[-1], frame, depth)
            target = parts[0]
            compound = any(not part.is_named and text(part, owner.source) != "=" for part in node.children)
            if target.type == "identifier":
                name = text(target, owner.source)
                frame.variables[name] = self.review.merge(frame.variables.get(name, ()), value) if compound else value
                return frame.variables[name]
            base = target.named_children[0] if target.type in {"navigation_expression", "index_expression"} \
                and target.named_children else None
            local = text(base, owner.source) if base is not None and base.type == "identifier" else None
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
        if kind in _QUIET or not node.named_children:
            return ()
        # a construct this trace does not read: what it does with a traced value is not known
        return self.unknown(self.review.merge(*(self.expression(part, frame, depth) for part in node.named_children)))
