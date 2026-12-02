"""Source-only personal-value tracing over Kotlin expressions and lambdas."""

from dataclasses import replace

from sade_code_worker.scan.spring_boot.java_mapping import _resolve_class
from sade_code_worker.scan.spring_boot import jdk_models
from sade_code_worker.scan.spring_boot.kotlin_native import (
    _error_count, bind_arguments, calls, child, method_candidates, receiver_type, text,
)
from sade_code_worker.scan.spring_boot.privacy_flows import _Frame, _Review, _Trace


class KotlinPrivacy:
    def __init__(self, flows, module):
        self.flows = flows
        self.module = module
        self.review = _Review(flows, module)
        self.active = set()
        self.local_objects = {}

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
                return self.expression(body, frame, depth)
            return self.review.statements(body, frame, depth)[0]
        finally:
            self.active.remove(key)

    def expression(self, node, frame, depth):
        if node is None:
            return ()
        owner, method = frame.owner, frame.method
        kind = node.type
        if kind == "identifier":
            name = text(node, owner.source)
            if name == "this":
                return frame.receiver
            if name in frame.variables:
                return frame.variables[name]
            return tuple(replace(trace, path=trace.path[1:]) for trace in frame.receiver
                         if trace.path and trace.path[0].name == name)
        if kind == "string_literal":
            result = ()
            raw = text(node, owner.source)
            for name, value in frame.variables.items():
                if f"${name}" in raw or f"${{{name}}}" in raw:
                    result = self.review.merge(result, value)
            return result
        if kind == "navigation_expression":
            parts = node.named_children
            if len(parts) < 2:
                return ()
            base = self.expression(parts[0], frame, depth)
            name = text(parts[-1], owner.source)
            matched = [trace for trace in base if trace.path and trace.path[0].name == name]
            return tuple(replace(trace, path=trace.path[1:]) for trace in matched) if matched else base if not base else ()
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
                            if fields and len(fields) >= len(names):
                                source = self.expression(value, frame, depth)
                                for name, field in zip(names, fields):
                                    frame.variables[name] = tuple(replace(trace, path=trace.path[1:])
                                                                  for trace in source if trace.path and
                                                                  trace.path[0].name == field)
                            else:
                                self.review.unresolved.add("kotlin_destructuring_untranslated")
                                for name in names:
                                    frame.variables[name] = ()
                                self.expression(value, frame, depth)
                    elif variable is not None:
                        name = text(child(variable, "identifier"), owner.source)
                        if name:
                            frame.variables[name] = self.expression(value, frame, depth)
                            if value and value.type == "object_literal":
                                self.local_objects[(owner.file, method.node.start_byte, name)] = value
                elif statement.type == "return_expression":
                    return self.expression(next(iter(statement.named_children), None), frame, depth)
                elif statement.type in {"parameter", "lambda_parameters"}:
                    continue
                else:
                    result = self.expression(statement, frame, depth)
            return result
        if kind == "return_expression":
            return self.expression(next(iter(node.named_children), None), frame, depth)
        if kind == "property_delegate":
            delegated = child(node, "call_expression")
            call = next(calls(delegated, owner.source), None) if delegated else None
            if call and call.name == "lazy":
                return self.expression(delegated, frame, depth)
            self.review.unresolved.add("kotlin_delegated_property_untranslated")
            return ()
        if kind == "for_statement":
            parts = node.named_children
            variable = child(node, "variable_declaration")
            iterable = next((part for part in parts if part is not variable and part.type not in
                             {"block", "control_structure_body"}), None)
            values = self.expression(iterable, frame, depth)
            name = text(child(variable, "identifier"), owner.source)
            if name:
                frame.variables[name] = values
            return self.expression(child(node, "block", "control_structure_body"), frame, depth)
        if kind == "when_entry":
            parts = node.named_children
            for condition in parts[:-1]:
                self.expression(condition, frame, depth)
            return self.expression(parts[-1], frame, depth) if parts else ()
        if kind == "labeled_expression":
            self.review.unresolved.add("kotlin_label_untranslated")
            return self.review.merge(*(self.expression(part, frame, depth) for part in node.named_children))
        if kind == "binary_expression":
            return self.review.merge(*(self.expression(part, frame.branch(), depth)
                                       for part in node.named_children))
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
            received = self.expression(receiver, frame, depth)
            native_call = next(calls(call_node, owner.source), None)
            args = native_call.arguments if native_call else ()
            values = [self.expression(arg, frame, depth) for arg in args]
            flowing = self.review.merge(*values)
            if receiver is not None and text(receiver, owner.source) in frame.bags and name in {
                    "getParameter", "getHeader", "getAttribute", "get", "getFirst", "queryParam"} and args:
                key = text(args[0], owner.source).strip('"') if args[0].type == "string_literal" else ""
                labels = self.review.types(key) if key else frozenset()
                return (_Trace(key, labels, owner.file, node.start_point.row + 1),) if labels else ()
            if receiver is None and name[:1].isupper() and _resolve_class(self.flows.classes, owner, name):
                return flowing
            if receiver is None and name in {"flowOf", "listOf", "setOf", "sequenceOf", "arrayOf"}:
                return flowing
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
            qualified = owner.imports.get(declared, declared) if declared else None
            if (qualified and qualified.endswith(".Logger") or text(receiver, owner.source) == "log") \
                    and name in {"info", "warn", "error", "debug", "trace", "print", "println"}:
                for trace in flowing:
                    self.review.record(trace, {"kind": "log", "call": name}, frame, node)
                return ()
            lambda_node = child(node, "annotated_lambda")
            if name in {"let", "also", "apply", "run", "with", "map", "flatMap", "collect", "forEach",
                        "lazy", "flow", "runBlocking", "launch", "async", "withContext"} and lambda_node:
                literal = child(lambda_node, "lambda_literal")
                inner = frame.branch()
                parameters = child(literal, "lambda_parameters")
                variable = child(parameters, "variable_declaration") if parameters else None
                param = text(child(variable, "identifier") or child(parameters, "identifier"), owner.source) \
                    if parameters else "it"
                inner.variables[param or "it"] = received
                if name == "with" and values:
                    inner.receiver = values[0]
                result = self.expression(literal, inner, depth)
                return self.review.merge(received, result) if name in {"also", "apply"} else \
                    received if name == "forEach" else result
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
                    returned.append(self.method(_Frame(target, callee, variables, received), depth + 1))
                if matches:
                    if len(matches) != 1:
                        self.review.unresolved.add("call_target_unresolved")
            if returned:
                return self.review.merge(*returned)
            if flowing or received:
                self.review.unresolved.add("kotlin_named_arguments_uncertain" if native_call and
                                           any(native_call.argument_names) else "call_target_unresolved")
            return ()
        if kind == "parenthesized_expression":
            return self.expression(next(iter(node.named_children), None), frame, depth)
        if kind in {"elvis_expression", "additive_expression", "if_expression", "when_expression",
                    "try_expression", "annotated_expression"}:
            return self.review.merge(*(self.expression(part, frame.branch(), depth)
                                       for part in node.named_children))
        if kind in {"assignment", "assignment_expression"}:
            parts = node.named_children
            if len(parts) >= 2:
                value = self.expression(parts[-1], frame, depth)
                frame.variables[text(parts[0], owner.source)] = value
                return value
        return ()
