"""The declared type of a Java expression, read from the source without a build (A5). Shared by the API traversal,
overload choice and the privacy trace.

  identifier       a local, parameter or field (inherited fields too), a lambda parameter (the element type of the
                   stream / collection / optional / map the lambda is given to), or "static:Name" for a class
  this.x / a.x     the field's declared type, in the class or a superclass
  call             the method's declared return type (inherited methods, static imports), the field a Lombok getter
                   or record accessor reads, or what a JDK method returns (jdk_models)
  new T(..) / (T) x / "text" / a + "text"

Types stay as the source writes them (List<Order>), generics included, so element types can be read. None when the
source does not say.
"""

import re
from collections.abc import Callable

from tree_sitter import Node

from sade_code_worker.scan.spring_boot import jdk_models as jdk
from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, _children, _receiver_type, _resolve_class, _text,
)

_MAX_DEPTH = 10
_ELEMENT_CALLS = jdk.STREAM_SAME | jdk.STREAM_MAP | jdk.STREAM_EACH | jdk.STREAM_TEST | {
    "forEach", "removeIf", "ifPresent", "ifPresentOrElse", "reduce", "collect", "toMap", "groupingBy"}


def lambda_parameters(function: Node, source: bytes) -> list[str]:
    params = function.child_by_field_name("parameters") or (function.named_children[0] if function.named_children else None)
    if params is None:
        return []
    if params.type == "identifier":
        return [_text(params, source)]
    names = []
    for item in params.named_children:
        target = item if item.type == "identifier" else item.child_by_field_name("name")
        if target is not None:
            names.append(_text(target, source))
    return names


def getter_field(target: JavaClass, name: str) -> str | None:
    """getEmail / isActive / email() named after a field or record component of the class: that field."""
    field_name = re.sub(r"^(?:get|is)(?=[A-Z])", "", name)
    field_name = field_name[:1].lower() + field_name[1:] if field_name != name else name
    if field_name in target.fields:
        return field_name
    return field_name if any(item == field_name for item, _ in target.record_fields) else None


def _first_expression(node: Node) -> Node | None:
    return next((child for child in node.named_children if not child.is_extra), None)


class ExpressionTypes:
    def __init__(self, classes: dict[tuple[str, str], JavaClass],
                 resolve: Callable[[JavaClass, str], JavaClass | None] | None = None):
        self.classes = classes
        self.resolve = resolve or (lambda owner, written: _resolve_class(classes, owner, written))

    # ----- classes -----
    def in_scan(self, owner: JavaClass, name: str) -> bool:
        return _resolve_class(self.classes, owner, name) is not None

    def library_type(self, owner: JavaClass, written: str | None) -> str | None:
        return jdk.qualified(owner, written, self.in_scan)

    def chain(self, target: JavaClass | None, interfaces: bool = False):
        """The class and its superclasses (and, when asked, the interfaces they implement), nearest first."""
        seen, queue = set(), [target] if target is not None else []
        while queue and len(seen) < 16:
            current = queue.pop(0)
            if current is None or (current.file, current.line) in seen:
                continue
            seen.add((current.file, current.line))
            yield current
            parents = [current.superclass] if current.superclass else []
            if interfaces or current.kind == "interface_declaration":
                parents += current.interfaces
            # JavaClass.interfaces contains implements clauses. Interface parents
            # also declare inherited methods, but are not concrete bean candidates.
            if current.kind == "interface_declaration" and current.language == "java" and current.node:
                parents.extend(_text(base, current.source) for clause in _children(current.node, "extends_interfaces")
                               for types in _children(clause, "type_list") for base in types.named_children
                               if not base.is_extra)
            queue.extend(_resolve_class(self.classes, current, parent) for parent in parents)

    def declaring(self, target: JavaClass | None, name: str) -> JavaClass | None:
        """The nearest class (or interface, for a default method) of the chain that declares `name`."""
        return next((current for current in self.chain(target, interfaces=True) if name in current.methods), None)

    def class_method(self, target: JavaClass | None, name: str, arity: int) -> tuple[JavaClass, JavaMethod] | None:
        """A method of a class of the scan, its superclasses or interfaces, with that many parameters."""
        for current in self.chain(target, interfaces=True):
            for item in current.methods.get(name, ()):
                if len(item.params) == arity:
                    return current, item
        return None

    def field_type(self, target: JavaClass | None, name: str) -> str | None:
        for current in self.chain(target):
            if name in current.fields:
                return current.fields[name]
        return None

    def static_import(self, owner: JavaClass, name: str) -> JavaClass | None:
        """The class a statically imported method comes from (import static a.b.Util.mask / a.b.Util.*)."""
        for declaration in owner.static_imports.get(name, []):
            found = self._qualified(owner, declaration.rsplit(".", 1)[0])
            if found is not None:
                return found
        for declaration in owner.static_imports.get("*", []):
            found = self._qualified(owner, declaration.removesuffix(".*"))
            if found is not None and name in found.methods:
                return found
        return None

    def _qualified(self, owner: JavaClass, qualified: str) -> JavaClass | None:
        found = _resolve_class(self.classes, owner, qualified)
        if found is not None:
            return found
        matches = [clazz for clazz in self.classes.values()
                   if ".".join(filter(None, (clazz.package, clazz.qualified_name or clazz.name))) == qualified]
        return matches[0] if len(matches) == 1 else None

    def member_type(self, owner: JavaClass, written: str | None, name: str, arity: int) -> str | None:
        """The return type of `name` called on a class of the scan: its method, or the field a getter reads."""
        target = self.resolve(owner, written) if written else None
        if target is None:
            return None
        found = self.class_method(target, name, arity)
        if found is not None:
            return self.qualify(found[0], found[1].returns) or None
        for current in self.chain(target):
            field_name = getter_field(current, name) if arity == 0 else None
            if field_name is not None:
                return self.qualify(current, current.fields.get(field_name) or next(
                    (t for item, t in current.record_fields if item == field_name), None))
        return None

    def qualify(self, declaring: JavaClass, written: str | None) -> str | None:
        """A type as `declaring` writes it, made readable from any class: a nested or same-package class of the
        scan by its full name (Outer.Builder returned to a caller in another package)."""
        if not written or "<" in written or written.endswith("[]"):
            return written
        found = _resolve_class(self.classes, declaring, written)
        if found is None or "." in written:
            return written
        return ".".join(filter(None, (found.package, found.qualified_name or found.name)))

    # ----- expressions -----
    def of(self, owner: JavaClass, method: JavaMethod, node: Node | None, overrides: dict | None = None,
           depth: int = 0, variables: frozenset | set | dict = frozenset()) -> str | None:
        """The declared type of an expression as the source writes it, or "static:Name" for a class reference."""
        if node is None or depth > _MAX_DEPTH:
            return None
        overrides = overrides or {}
        source = owner.source
        kind = node.type
        if kind == "parenthesized_expression":
            return self.of(owner, method, _first_expression(node), overrides, depth + 1, variables)
        if kind == "cast_expression":
            return _text(node.child_by_field_name("type"), source) or None
        if kind in {"string_literal", "text_block"}:
            return "String"
        if kind == "object_creation_expression":
            return _text(node.child_by_field_name("type"), source) or None
        if kind == "binary_expression" and _text(node.child_by_field_name("operator"), source) == "+":
            sides = [self.of(owner, method, node.child_by_field_name(side), overrides, depth + 1, variables)
                     for side in ("left", "right")]
            return "String" if any(jdk.kind_of(self.library_type(owner, t)) == jdk.STRING for t in sides if t) else None
        if kind == "this":
            return owner.name
        if kind == "identifier":
            name = _text(node, source)
            if name in overrides:
                return overrides[name]
            declared = _receiver_type(owner, method, node, source)
            if declared is not None:
                return declared
            parameter = self.lambda_parameter(owner, method, node, overrides, depth, variables)
            if parameter is not None:
                return parameter
            inherited = self.field_type(owner, name)
            if inherited is not None:
                return inherited
            if name[:1].isupper() and name not in variables:
                return "static:" + name
            return None
        if kind == "field_access":
            target = node.child_by_field_name("object")
            name = _text(node.child_by_field_name("field"), source)
            if target is not None and target.type in {"this", "super"}:
                return self.field_type(owner, name)
            written = _text(node, source)
            if written in jdk.STATICS:
                return "static:" + written                                    # org.springframework.util.Base64Utils
            held = self.of(owner, method, target, overrides, depth + 1, variables)
            if held and not held.startswith("static:"):
                return self.field_type(self.resolve(owner, held), name)
            if held and _resolve_class(self.classes, owner, held[7:] + "." + name) is not None:
                return "static:" + held[7:] + "." + name                      # Outer.Inner as a class reference
            return None
        if kind == "method_invocation":
            return self.returns(owner, method, node, overrides, depth, variables)
        return None

    def lambda_parameter(self, owner: JavaClass, method: JavaMethod, node: Node, overrides: dict, depth: int,
                         variables) -> str | None:
        """`p` in list.stream().filter(p -> p.getId()...) : the element type of what the lambda is given to."""
        name, source = _text(node, owner.source), owner.source
        current = node.parent
        while current is not None and current != method.node:
            if current.type == "lambda_expression":
                params = lambda_parameters(current, source)
                if name in params:
                    declared = current.child_by_field_name("parameters")
                    for item in (declared.named_children if declared is not None and declared.type == "formal_parameters" else []):
                        if _text(item.child_by_field_name("name"), source) == name and item.child_by_field_name("type"):
                            return _text(item.child_by_field_name("type"), source)
                    call = current.parent.parent if current.parent is not None and current.parent.type == "argument_list" else None
                    if call is None or call.type != "method_invocation":
                        return None
                    receiver = call.child_by_field_name("object")
                    held = self.of(owner, method, receiver, overrides, depth + 1, variables) if receiver is not None else None
                    if not held or held.startswith("static:"):
                        return None
                    kind = jdk.kind_of(self.library_type(owner, held))
                    if kind == jdk.MAP:
                        pair = jdk.type_arguments(held)
                        return pair[params.index(name)] if len(pair) == 2 and len(params) == 2 else None
                    if kind in {jdk.STREAM, jdk.COLLECTION, jdk.OPTIONAL, jdk.ITERATOR, jdk.REACTIVE}:
                        return jdk.element_type(held)
                    return None
            current = current.parent
        return None

    def function_returns(self, owner: JavaClass, method: JavaMethod, function: Node | None, element: str | None,
                         overrides: dict | None = None) -> str | None:
        """The type a lambda or method reference gives for one element (String::trim -> String, User::getEmail ->
        the field's type)."""
        if function is None:
            return None
        source = owner.source
        if function.type == "method_reference":
            left = function.named_children[0] if function.named_children else None
            name = _text(function, source).rsplit("::", 1)[-1].strip()
            written = _text(left, source) if left is not None else ""
            if jdk.kind_of(self.library_type(owner, written)) == jdk.STRING and name in jdk.STRING_KEEP:
                return "String"
            return self.member_type(owner, written, name, 0) or self.member_type(owner, written, name, 1)
        if function.type == "lambda_expression":
            body = function.child_by_field_name("body")
            if body is None or body.type == "block":
                return None
            inner = dict(overrides or {})
            for item in lambda_parameters(function, source):
                if element:
                    inner[item] = element
            return self.of(owner, method, body, inner)
        return None

    def returns(self, owner: JavaClass, method: JavaMethod, node: Node, overrides: dict, depth: int, variables) -> str | None:
        source = owner.source
        name = _text(node.child_by_field_name("name"), source)
        receiver = node.child_by_field_name("object")
        from sade_code_worker.scan.spring_boot.call_resolution import invocation_arguments
        arguments = invocation_arguments(node)
        if receiver is None or receiver.type in {"this", "super"}:
            start = owner if receiver is None or receiver.type == "this" else \
                _resolve_class(self.classes, owner, owner.superclass or "")
            found = self.class_method(start, name, len(arguments))
            if found is None and receiver is None and (imported := self.static_import(owner, name)) is not None:
                found = self.class_method(imported, name, len(arguments))
            library = next((declaration.rsplit(".", 1)[0] for declaration in owner.static_imports.get(name, [])
                            if declaration.rsplit(".", 1)[0] in jdk.STATICS), None) if receiver is None else None
            if found is not None or library is None:
                return found[1].returns if found else None
            written = "static:" + library                     # import static java.util.Optional.ofNullable
        else:
            written = self.of(owner, method, receiver, overrides, depth + 1, variables)
        if written is None:
            return None
        first = self.of(owner, method, arguments[0], overrides, depth + 1, variables) if arguments else None
        if written.startswith("static:"):
            full = self.library_type(owner, written[7:])
            if (full, name) in jdk.STATIC_CODERS:
                return "java.util.Base64." + ("Encoder" if "Encoder" in name else "Decoder")
            if (full, name) in {("java.util.List", "of"), ("java.util.Arrays", "asList"), ("java.util.Set", "of"),
                                ("java.util.Collections", "singletonList"), ("java.util.Collections", "singleton")}:
                return f"java.util.List<{first}>" if first else "java.util.List"
            if (full, name) in {("java.util.stream.Stream", "of"), ("java.util.Arrays", "stream")}:
                item = jdk.element_type(first) if first and first.endswith("[]") else first
                return f"java.util.stream.Stream<{item}>" if item else "java.util.stream.Stream"
            if (full, name) in {("java.util.Optional", "of"), ("java.util.Optional", "ofNullable")}:
                return f"java.util.Optional<{first}>" if first else "java.util.Optional"
            if (full, name) in {("java.util.Objects", "requireNonNull"), ("java.util.Objects", "requireNonNullElse")}:
                return first
            if (full, name) in {("java.util.Collections", "unmodifiableList"), ("java.util.Collections", "unmodifiableSet"),
                                ("java.util.Collections", "unmodifiableCollection"), ("java.util.List", "copyOf"),
                                ("java.util.Set", "copyOf"), ("java.util.Collections", "unmodifiableMap"),
                                ("java.util.Map", "copyOf")}:
                return first
            if full in {"org.springframework.util.Base64Utils", "org.apache.commons.codec.binary.Base64"}:
                return "String" if "String" in name else "byte[]"
            if (full, name) in jdk.MAP_OF:
                return "java.util.Map"
            if full is None:
                return self.member_type(owner, written[7:], name, len(arguments))
            return None
        full = self.library_type(owner, written)
        kind, element = jdk.kind_of(full), jdk.element_type(written)
        if (kind is None and name in {"bodyToMono", "bodyToFlux"} and jdk.base(written).rsplit(".", 1)[-1] == "ServerRequest"
                and len(arguments) == 1 and arguments[0].type == "class_literal"):
            body = _text(arguments[0], source).removesuffix(".class").strip()       # request.bodyToMono(Dto.class)
            return f"reactor.core.publisher.{'Mono' if name == 'bodyToMono' else 'Flux'}<{body}>"
        if kind is None:
            return self.member_type(owner, written, name, len(arguments))
        function = arguments[0] if arguments else None
        if kind == jdk.STRING and name in jdk.STRING_KEEP:
            return "String[]" if name == "split" else "char[]" if name == "toCharArray" else "String"
        if kind == jdk.BUILDER:
            return written if name in jdk.BUILDER_ADD or name == "reverse" else "String" if name in {"toString", "substring"} else None
        if kind == jdk.COLLECTION:
            if name in {"stream", "parallelStream"}:
                return f"java.util.stream.Stream<{element}>" if element else "java.util.stream.Stream"
            if name in {"iterator", "listIterator", "descendingIterator"}:
                return f"java.util.Iterator<{element}>" if element else "java.util.Iterator"
            if name in {"subList", "reversed", "headSet", "tailSet", "subSet"}:
                return written
            return element if name in jdk.COLLECTION_KEEP else None
        if kind == jdk.MAP:
            pair = jdk.type_arguments(written)
            key, value = (pair + [None, None])[:2] if len(pair) == 2 else (None, None)
            if name in {"get", "getOrDefault", "remove"}:
                return value
            if name == "values":
                return f"java.util.Collection<{value}>" if value else "java.util.Collection"
            if name == "keySet":
                return f"java.util.Set<{key}>" if key else "java.util.Set"
            if name == "entrySet":
                return f"java.util.Set<java.util.Map.Entry<{key}, {value}>>" if key and value else "java.util.Set"
            return None
        if kind == jdk.ENTRY:
            pair = jdk.type_arguments(written)
            return (pair[0] if name == "getKey" else pair[1]) if len(pair) == 2 and name in {"getKey", "getValue"} else None
        if kind == jdk.ITERATOR:
            return element if name in jdk.ITERATOR_KEEP else None
        if kind == jdk.STREAM:
            if name in jdk.STREAM_SAME:
                return written
            if name in {"map", "mapToObj"}:
                mapped = self.function_returns(owner, method, function, element, overrides)
                return f"java.util.stream.Stream<{mapped}>" if mapped else "java.util.stream.Stream"
            if name == "toList":
                return f"java.util.List<{element}>" if element else "java.util.List"
            if name in {"findFirst", "findAny", "min", "max"}:
                return f"java.util.Optional<{element}>" if element else "java.util.Optional"
            if name == "collect" and function is not None and re.search(r"\bjoining\s*\(", _text(function, source)):
                return "String"
            if name == "collect" and function is not None and re.search(
                    r"\bto(?:Unmodifiable)?(?:List|Set)\s*\(", _text(function, source)):
                return f"java.util.List<{element}>" if element else "java.util.List"
            return None
        if kind == jdk.OPTIONAL:
            if name in {"get", "orElse", "orElseThrow", "orElseGet"}:
                return element
            if name == "map":
                mapped = self.function_returns(owner, method, function, element, overrides)
                return f"java.util.Optional<{mapped}>" if mapped else "java.util.Optional"
            return written if name == "filter" else None
        if kind == jdk.B64_CODER:
            return "String" if name == "encodeToString" else written if name == "withoutPadding" else "byte[]"
        if kind == jdk.REACTIVE:
            box = jdk.base(written)
            if name in jdk.REACTIVE_SAME or name in jdk.REACTIVE_KEEP - jdk.REACTIVE_REPLACE - {
                    "block", "blockFirst", "blockLast", "blockOptional", "collectList", "collectSortedList", "next",
                    "last", "single", "flux", "mono", "asFlux", "toFuture", "toStream", "toIterable"}:
                return written
            if name in {"block", "blockFirst", "blockLast"}:
                return element
            if name in {"map", "mapNotNull"}:
                mapped = self.function_returns(owner, method, function, element, overrides)
                return f"{box}<{mapped}>" if mapped else box
            if name == "collectList":
                return f"reactor.core.publisher.Mono<java.util.List<{element}>>" if element else "reactor.core.publisher.Mono"
        return None
