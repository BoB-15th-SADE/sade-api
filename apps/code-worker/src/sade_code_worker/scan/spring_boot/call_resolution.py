"""Conservative Java overload selection and optional compiler declarations."""

import json
import re
from dataclasses import dataclass

from tree_sitter import Node

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, _children, _receiver_binding, _receiver_type, _resolve_class, _text, _walk,
)

_PRIMITIVES = {"boolean", "byte", "char", "short", "int", "long", "float", "double"}
_JAVA_LANG = {"Boolean", "Byte", "Character", "CharSequence", "Double", "Float", "Integer", "Long",
              "Number", "Object", "Short", "String", "StringBuffer", "StringBuilder"}
_LITERAL_TYPES = {
    "string_literal": "java.lang.String",
    "character_literal": "char",
    "true": "boolean",
    "false": "boolean",
}
_INJECTION = {"org.springframework.beans.factory.annotation.Autowired",
              "javax.inject.Inject", "jakarta.inject.Inject"}
_QUALIFIER = "org.springframework.beans.factory.annotation.Qualifier"
_PRIMARY = "org.springframework.context.annotation.Primary"
_STEREOTYPES = {f"org.springframework.stereotype.{name}"
                for name in ("Component", "Repository", "Service", "Controller")}


def _spring_annotations(clazz: JavaClass, annotations: list[tuple[str, str, int]]
                        ) -> dict[str, tuple[str, int]]:
    result = {}
    for name, raw, line in annotations:
        qualified = raw.split("(", 1)[0].lstrip("@").strip()
        if "." not in qualified:
            qualified = clazz.imports.get(name, qualified)
        result[qualified] = (raw, line)
    return result


def _annotation_string(raw: str) -> str | None:
    match = re.fullmatch(r'@[^()\s]+\s*\(\s*(?:value\s*=\s*)?("(?:\\.|[^"\\])*")\s*\)', raw)
    if not match:
        return None
    try:
        return json.loads(match[1])
    except ValueError:
        return None


def _sole_constructor(owner: JavaClass) -> tuple[list[Node], Node] | None:
    body = owner.node.child_by_field_name("body") if owner.node else None
    constructors = _children(body, "constructor_declaration") if body else []
    if len(constructors) != 1:
        return None
    params = constructors[0].child_by_field_name("parameters")
    block = constructors[0].child_by_field_name("body")
    if not params or not block:
        return None
    return _children(params, "formal_parameter"), block


def _field_parameter(owner: JavaClass, field: str) -> tuple[int, Node] | None:
    """A final field assigned directly from a parameter of the sole Java constructor."""
    if "final" not in owner.field_modifiers.get(field, set()) or not (constructor := _sole_constructor(owner)):
        return None
    params, block = constructor
    source = owner.source
    parameters = {_text(p.child_by_field_name("name"), source): p for p in params}
    shadowed = field in parameters
    for statement in block.named_children:
        # A reassigned parameter no longer proves which instance reached the field.
        for node in _walk(statement):
            if node.type == "assignment_expression":
                parameters.pop(_text(node.child_by_field_name("left"), source), None)
        if statement.type == "local_variable_declaration":
            shadowed |= any(_text(v.child_by_field_name("name"), source) == field
                            for v in _children(statement, "variable_declarator"))
        if statement.type != "expression_statement":
            continue
        for assignment in _children(statement, "assignment_expression"):
            left = _text(assignment.child_by_field_name("left"), source)
            if left != f"this.{field}" and (left != field or shadowed):
                continue
            right = assignment.child_by_field_name("right")
            param = parameters.get(_text(right, source))
            if param is None or param.child_by_field_name("dimensions"):
                return None
            return params.index(param), param
    return None


def _constructor_binding(owner: JavaClass, field: str, classes: dict) -> tuple[JavaClass, int] | None:
    if binding := _field_parameter(owner, field):
        _, param = binding
        target = _resolve_class(classes, owner, _text(param.child_by_field_name("type"), owner.source))
        if target and target.kind == "class_declaration":
            return target, param.start_point.row + 1
    return None


def forwarded_field_type(owner: JavaClass, field: str, subclass: JavaClass, classes: dict) -> JavaClass | None:
    """Follow this.field = parameter back through a direct super(..., argument, ...) in the subclass."""
    if not subclass.superclass or _resolve_class(classes, subclass, subclass.superclass) is not owner:
        return None
    binding = _field_parameter(owner, field)
    constructor = _sole_constructor(subclass)
    if not binding or not constructor:
        return None
    index, _ = binding
    params, block = constructor
    calls = _children(block, "explicit_constructor_invocation")
    if len(calls) != 1 or _text(calls[0].child_by_field_name("constructor"), subclass.source) != "super":
        return None
    arguments = invocation_arguments(calls[0])
    if index >= len(arguments) or arguments[index].type != "identifier":
        return None
    name = _text(arguments[index], subclass.source)
    for param in params:
        if (_text(param.child_by_field_name("name"), subclass.source) == name
                and not param.child_by_field_name("dimensions")):
            return _resolve_class(classes, subclass, _text(param.child_by_field_name("type"), subclass.source))
    return None


def spring_field_candidate(owner: JavaClass, method: JavaMethod, receiver: Node,
                           candidates: list[JavaClass], classes: dict) -> tuple[JavaClass | None, list[dict], bool]:
    """Read direct field injection, literal qualifiers and declared component preference. A @Profile / @Conditional
    bean is chosen too: the caller decides what else may run when it is not active."""
    if owner.language == "kotlin":
        from sade_code_worker.scan.spring_boot.kotlin_native import text
        written = text(receiver, owner.source)
        field_name = written.removeprefix("this.") if written.removeprefix("this.") in owner.fields else None
    else:
        _, field_name = _receiver_binding(owner, method, receiver, owner.source)
    if field_name is None:
        return None, [], False
    field = _spring_annotations(owner, owner.field_annotations.get(field_name, []))
    injected = next((value for name, value in field.items() if name in _INJECTION), None)
    if injected is None and owner.language == "kotlin" and field_name in owner.constructor_fields:
        injected = ("@KotlinConstructor", owner.line)
    if injected is None:
        if owner.language == "java" and (binding := _constructor_binding(owner, field_name, classes)):
            target, line = binding
            if any(candidate is target for candidate in candidates):
                return target, [owner.source_ref(line, f"constructor injection {field_name}"),
                                target.source_ref(handler=f"Spring bean candidate {target.qualified_name}")], True
        return None, [], False
    qualifier = field.get(_QUALIFIER)
    requested = _annotation_string(qualifier[0]) if qualifier else None
    if qualifier and requested is None:
        return None, [], True

    choices: list[tuple[JavaClass, int]] = []
    for candidate in candidates:
        annotations = _spring_annotations(candidate, candidate.annotations)
        stereotypes = [annotations[item] for item in _STEREOTYPES if item in annotations]
        if len(stereotypes) != 1:
            continue
        if requested is not None:
            tokens = [*stereotypes]
            if _QUALIFIER in annotations:
                tokens.append(annotations[_QUALIFIER])
            matches = [line for raw, line in tokens if _annotation_string(raw) == requested]
            if matches:
                choices.append((candidate, matches[0]))
        elif _PRIMARY in annotations:
            choices.append((candidate, annotations[_PRIMARY][1]))
    if len(choices) != 1:
        return None, [], bool(qualifier)
    choice, line = choices[0]
    return choice, [owner.source_ref((qualifier or injected)[1], f"injected field {field_name}"),
                    choice.source_ref(line, f"Spring bean candidate {choice.qualified_name}")], bool(qualifier)


def _declared_type(owner: JavaClass, name: str, classes: dict) -> str | None:
    name = "".join(name.split())
    if not name or "<" in name:
        return None
    base = name.removesuffix("[]")
    arrays = name[len(base):]
    while base.endswith("[]"):
        base = base.removesuffix("[]")
        arrays += "[]"
    if base in _PRIMITIVES:
        return base + arrays
    if base in owner.imports:
        return owner.imports[base] + arrays
    if clazz := _resolve_class(classes, owner, base):
        return ".".join(filter(None, (clazz.package, clazz.qualified_name))) + arrays
    if base.startswith("java.lang.") and base.rsplit(".", 1)[-1] in _JAVA_LANG:
        return base + arrays
    if base in _JAVA_LANG:
        return "java.lang." + base + arrays
    if "." in base and base.split(".", 1)[0].islower():
        return base + arrays
    return None


_BOXES = {"boolean": "java.lang.Boolean", "byte": "java.lang.Byte", "char": "java.lang.Character",
          "short": "java.lang.Short", "int": "java.lang.Integer", "long": "java.lang.Long", "float": "java.lang.Float",
          "double": "java.lang.Double"}
_WIDENING = {"byte": {"short", "int", "long", "float", "double"}, "short": {"int", "long", "float", "double"},
             "char": {"int", "long", "float", "double"}, "int": {"long", "float", "double"}, "long": {"float", "double"},
             "float": {"double"}}


def _assignable(argument: str, parameter: str, owner: JavaClass, classes: dict) -> bool:
    """A value of type `argument` can be passed where `parameter` is declared: the same type, primitive widening,
    boxing, Object, or a class of the scan that extends / implements it."""
    if argument == parameter or parameter == "java.lang.Object" and argument not in _PRIMITIVES:
        return True
    if parameter in _WIDENING.get(argument, ()) or _BOXES.get(argument) == parameter or _BOXES.get(parameter) == argument:
        return True
    if argument == "null":
        return parameter not in _PRIMITIVES
    seen, queue = set(), [_resolve_class(classes, owner, argument)]
    while queue and len(seen) < 16:
        current = queue.pop(0)
        if current is None or (current.file, current.line) in seen:
            continue
        seen.add((current.file, current.line))
        for parent in [current.superclass, *current.interfaces]:
            if parent and _declared_type(current, parent.split("<", 1)[0], classes) == parameter:
                return True
            if parent:
                queue.append(_resolve_class(classes, current, parent))
    return False


def _argument_type(node: Node, owner: JavaClass, method: JavaMethod, classes: dict, types=None) -> str | None:
    if node.type == "null_literal":
        return "null"
    if node.type in _LITERAL_TYPES:
        return _LITERAL_TYPES[node.type]
    if node.type.endswith("_integer_literal"):
        return "long" if _text(node, owner.source).endswith(("L", "l")) else "int"
    if node.type.endswith("_floating_point_literal"):
        return "float" if _text(node, owner.source).endswith(("F", "f")) else "double"
    if node.type == "parenthesized_expression" and len(node.named_children) == 1:
        return _argument_type(node.named_children[0], owner, method, classes, types)
    type_name = types.of(owner, method, node) if types is not None else _receiver_type(owner, method, node, owner.source)
    if not type_name or type_name.startswith("static:"):
        return None
    return _declared_type(owner, type_name.split("<", 1)[0], classes)


def invocation_arguments(call: Node) -> list[Node]:
    args = call.child_by_field_name("arguments")
    return [node for node in args.named_children if not node.is_extra] if args else []


def _method_parameters(owner: JavaClass, method: JavaMethod, classes: dict) -> tuple[str | None, ...]:
    return tuple(_declared_type(owner, type_name, classes) for _, type_name, _ in method.params)


def binary_method_available(owner: JavaClass, method: JavaMethod, classes: dict) -> bool:
    """A dependency source method must also exist in the selected binary's class metadata."""
    if owner.dependency is None:
        return True
    primitive = {"boolean": "Z", "byte": "B", "char": "C", "short": "S", "int": "I",
                 "long": "J", "float": "F", "double": "D", "void": "V"}

    def descriptor(raw):
        raw = raw.split("<", 1)[0].strip().replace("...", "[]")
        dimensions = 0
        while raw.endswith("[]"):
            dimensions += 1
            raw = raw[:-2]
        resolved = raw if raw in primitive else _declared_type(owner, raw, classes)
        if resolved is None:
            return None
        return "[" * dimensions + primitive.get(resolved, "L" + resolved.replace(".", "/") + ";")

    args = [descriptor(raw) for _, raw, _ in method.params]
    returns = descriptor(method.returns)
    if None in args or returns is None:
        return False
    return (method.name, "(" + "".join(args) + ")" + returns) in owner.binary_methods


def overload_candidates(call: Node, owner: JavaClass, current: JavaMethod, target: JavaClass,
                        name: str, classes: dict, types=None) -> list[JavaMethod]:
    """The overloads of `name` the call can mean: same arity, then the one whose parameter types equal the argument
    types the source tells (expression_types when given), else those every known argument can be passed to. An
    argument or parameter whose type is not known fits any. More than one left: all of them (the caller follows each)."""
    arguments = invocation_arguments(call)
    matches = [method for method in target.methods.get(name, []) if len(method.params) == len(arguments)]
    if len(matches) <= 1:
        return matches
    typed_arguments = tuple(_argument_type(node, owner, current, classes, types) for node in arguments)
    signatures = [_method_parameters(target, method, classes) for method in matches]
    exact = [method for method, signature in zip(matches, signatures, strict=True)
             if all(a is None or p is None or a == p for a, p in zip(typed_arguments, signature, strict=True))]
    if len(exact) == 1 and None not in typed_arguments:
        return exact
    fitting = [method for method, signature in zip(matches, signatures, strict=True)
               if all(a is None or p is None or _assignable(a, p, owner, classes)
                      for a, p in zip(typed_arguments, signature, strict=True))]
    if len(fitting) == 1:
        return fitting
    return [method for method in exact if method in fitting] or fitting or matches


@dataclass(frozen=True)
class CompilerCall:
    owner: JavaClass
    method: JavaMethod
    signature: str
    parameters: tuple[str, ...]

    def overrides(self, target: JavaClass, classes: dict) -> list[JavaMethod]:
        return [method for method in target.methods.get(self.method.name, [])
                if _method_parameters(target, method, classes) == self.parameters]


def plugin_calls(snapshot: SourceSnapshot, classes: dict[tuple[str, str], JavaClass], build: dict | None,
                 ci_input: dict | None, attachments: dict[str, bytes]
                 ) -> tuple[dict[tuple[str, int, str], CompilerCall], list[dict]]:
    """Call targets the javac plugin (deploy/integrations/spring/compiler) recorded in the customer's own compile.
    Only calls verified against this commit, module and source manifest are kept (sade_common.ci_symbols), and only
    those whose declaration is source in the scan, so the trace can continue into it."""
    if ci_input is None:
        return {}, []
    from sade_common.ci_symbols import module_source_manifest, uses_module_source_manifest, verify_compiler_symbols
    from sade_common.code_evidence import SCHEMA_VERSION
    from sade_common.spring_path_resolution import canonical_sha256
    from sade_code_worker.scan.spring_boot.ci_enrichment import _callsite_index, _methods, _type_index
    from sade_code_worker.scan.spring_boot.code_declarations import pinned_identity, source_hashes

    identity, mismatch = pinned_identity(snapshot, build)
    if mismatch:
        return {}, []
    hashes = source_hashes(snapshot)
    artifact = {"schema_version": SCHEMA_VERSION, "kind": "code_artifact",
                "payload": {"build": identity, "source_manifest_sha256": canonical_sha256(hashes)}}
    module = identity["module"]
    anchors, _, offsets = _callsite_index(snapshot, _methods(classes), module,
                                          scoped=uses_module_source_manifest(ci_input, module))
    type_anchors = _type_index(snapshot, _methods(classes), module)
    verified = verify_compiler_symbols(artifact, ci_input, attachments, anchors,
                                       module_manifest=module_source_manifest(hashes, module),
                                       expected_types=type_anchors)
    issues = []
    if verified["status"] != "accepted":
        reasons = verified["reasons"]
        if reasons == ["incremental_build"] or reasons == ["callsite_uncovered", "incremental_build"]:
            code = "COMPILER_PLUGIN_EVIDENCE_INCREMENTAL"
        elif "lombok_project" in reasons:
            code = "COMPILER_PLUGIN_EVIDENCE_LOMBOK"
        else:
            code = "COMPILER_PLUGIN_EVIDENCE_PARTIAL"
        languages = {anchor["language"] for anchor in anchors.values()}
        label = ("Kotlin compiler" if languages == {"kotlin"} else
                 "javac plugin" if languages == {"java"} else "compiler")
        scope = "" if module == "." else f" for {module}"
        issues.append({"code": code, "at": "/edges",
                       "detail": label + " call evidence" + scope + ": " + ", ".join(reasons)})
    by_name = {}
    project_owners = {}
    for clazz in classes.values():
        name = ".".join(filter(None, (clazz.package, clazz.qualified_name)))
        dep = clazz.dependency
        if dep:
            by_name[(name, dep["gav"], dep["binary_sha256"])] = clazz
        else:
            project_owners.setdefault(name, []).append(clazz)
    sources = {clazz.file: clazz.source for clazz in classes.values() if clazz.file in snapshot.files}
    for inferred in verified["types"]:
        for clazz in classes.values():
            if clazz.file == inferred["file"] and clazz.language == "kotlin":
                clazz.compiler_types[(inferred["line"], inferred["name"])] = inferred["type"]
    calls: dict[tuple[str, int, str], CompilerCall] = {}
    for symbol in verified["symbols"]:
        declaration = symbol["declaration"]
        dep = declaration["dependency"]
        owner_name = declaration["owner"].replace("$", ".")
        if dep:
            target = by_name.get((owner_name, dep["gav"], dep["binary_sha256"]))
        else:
            owners = project_owners.get(owner_name, ())
            local = [clazz for clazz in owners if clazz.module == declaration["module"]]
            matches = local or (owners if declaration["module"] == "." else ())
            target = matches[0] if len(matches) == 1 else None
        name, _, rest = declaration["signature"].partition("(")
        parameters = tuple(part for part in rest.partition(")")[0].split(",") if part)
        candidates = target.methods.get(name, []) if target else []
        exact = [method for method in candidates if _method_parameters(target, method, classes) == parameters]
        same_arity = [method for method in candidates if len(method.params) == len(parameters)]
        chosen = exact if len(exact) == 1 else ([] if dep else same_arity)
        if dep:
            chosen = [method for method in chosen if binary_method_available(target, method, classes)] if target else []
        source = sources.get(symbol["file"])
        if len(chosen) != 1 or source is None:
            if dep:
                issues.append({"code": "LIBRARY_FLOW_UNVERIFIED", "at": "/edges",
                               "detail": f"Selected library source or method could not be verified at "
                                         f"{symbol['file']}:{symbol['line']}"})
            continue
        site = (symbol["file"], symbol["line"], symbol["column"])
        offset = offsets.get(site)
        if offset is None:
            continue
        calls[(symbol["file"], offset, name)] = CompilerCall(
            target, chosen[0], f"{declaration['owner']}#{declaration['signature'].partition(':')[0]}", parameters)
    return calls, issues
