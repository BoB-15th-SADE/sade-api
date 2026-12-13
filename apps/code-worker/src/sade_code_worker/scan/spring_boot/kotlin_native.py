"""Read Kotlin source declarations directly from the Kotlin syntax tree.

The common class/method records carry the original nodes and source bytes.  No
Java source is generated; Kotlin body visitors can inspect every expression.
"""

import re
import json
from pathlib import PurePosixPath
from urllib.parse import urlparse
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from tree_sitter import Language, Node, Parser
import tree_sitter_kotlin

from sade_code_worker.scan.spring_boot.java_mapping import JavaClass, JavaMethod, _module

_PARSER = Parser(Language(tree_sitter_kotlin.language()))
_TYPES = {
    "Int": "Integer", "Long": "Long", "Short": "Short", "Byte": "Byte",
    "Double": "Double", "Float": "Float", "Boolean": "Boolean", "Char": "Character",
    "String": "String", "Unit": "void", "Nothing": "void", "Any": "Object",
    "MutableList": "List", "MutableSet": "Set", "MutableMap": "Map",
    "MutableCollection": "Collection", "Sequence": "List", "Flow": "Flux",
    "Deferred": "Mono", "IntArray": "int[]", "LongArray": "long[]",
    "ByteArray": "byte[]", "DoubleArray": "double[]", "BooleanArray": "boolean[]",
    "CharSequence": "String",
}
_DECL_MODIFIERS = re.compile(
    rb"^((?:(?:abstract|open|sealed|data|enum|inner|annotation|value|inline|private|public|internal|protected|final|override|suspend)\s+)*)(?=(?:class|interface|object|fun)\b)")


def _error_count(root: Node) -> int:
    return sum(node.is_error or node.is_missing for node in walk(root))


_STRING_NODES = {"string_literal", "multiline_string_literal", "character_literal",
                 "line_comment", "multiline_comment", "block_comment"}
_MULTI_DOLLAR = re.compile(rb'(?<![\w$"])(\${2,})("""|")')
_CONTEXT_CLAUSE = re.compile(rb"(?<![\w.$])context\s*\(")
_CONTEXT_PREFIX = re.compile(rb"\s*(?:@[\w.:]+(?:\([^()\n]*\))?\s*)*")
_DECLARATION_START = re.compile(
    rb"\s*(?:@|(?:fun|val|var|class|interface|object|private|public|internal|protected|override|suspend|inline|"
    rb"operator|infix|open|abstract|final|data|tailrec|external|enum|sealed|value)\b)")


def _declarations(root: Node) -> int:
    """Declarations read outside any ERROR node: a rewrite that leaves fewer errors must not lose one of them."""
    count, stack = 0, [root]
    while stack:
        node = stack.pop()
        if node.is_error:
            continue
        count += node.type in {"class_declaration", "object_declaration", "function_declaration",
                               "property_declaration", "companion_object"}
        stack.extend(node.children)
    return count


def _protected(data: bytes, root: Node) -> bytearray:
    protected = bytearray(len(data))
    for node in walk(root):
        if node.type in _STRING_NODES:
            protected[node.start_byte:node.end_byte] = b"\x01" * (node.end_byte - node.start_byte)
    return protected


def _closing(data: bytes, start: int, opening: bytes, closing: bytes) -> int | None:
    """The index of the bracket closing the one at start; strings inside are skipped."""
    depth, index = 0, start
    while index < len(data):
        char = data[index:index + 1]
        if char == b'"':
            index += 1
            while index < len(data) and data[index:index + 1] not in (b'"', b"\n"):
                index += 2 if data[index:index + 1] == b"\\" else 1
        elif char == opening:
            depth += 1
        elif char == closing:
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return None


def _multi_dollar_strings(data: bytes, protected: bytearray) -> bytes:
    """Kotlin 2.x $$"..." / $$\"\"\"...\"\"\" strings as the plain strings they mean, which the grammar reads.

    In a string with N leading dollars, N dollars before a name or { interpolate and fewer are text. The same string
    is written without the prefix: an interpolation keeps one dollar, a text dollar before a name or { is escaped
    (\\$ in a one-line string, ${'$'} in a raw one), so the value read from it is the value Kotlin builds."""
    out, position = bytearray(), 0
    for match in _MULTI_DOLLAR.finditer(data):
        if match.start() < position or protected[match.start()]:
            continue
        dollars, quote = len(match.group(1)), match.group(2)
        raw = quote == b'"""'
        index, body, closed = match.end(), bytearray(), False
        while index < len(data):
            char = data[index:index + 1]
            if raw and data.startswith(b'"""', index):
                end = index
                while data[end:end + 1] == b'"':
                    end += 1
                body += data[index:end - 3]
                index, closed = end, True
                break
            if not raw and char in (b'"', b"\n"):
                index, closed = index + 1, char == b'"'
                break
            if not raw and char == b"\\":
                body += data[index:index + 2]
                index += 2
                continue
            if char != b"$":
                body += char
                index += 1
                continue
            end = index
            while data[end:end + 1] == b"$":
                end += 1
            run, follows = end - index, data[end:end + 1]
            starts = bool(re.fullmatch(rb"[A-Za-z_{]", follows))
            if starts and run >= dollars:
                body += b"$" * (run - dollars + 1)
                if follows == b"{":
                    closing = _closing(data, end, b"{", b"}")
                    if closing is None:
                        break
                    body += data[end:closing + 1]
                    end = closing + 1
            elif starts:
                body += b"$" * (run - 1) + (b"${'$'}" if raw else b"\\$")
            else:
                body += b"$" * run
            index = end
        if not closed:
            continue
        out += data[position:match.start()] + b" " * dollars + quote + bytes(body) + quote
        position = index
    return bytes(out + data[position:])


def _context_clauses(data: bytes, protected: bytearray) -> tuple[bytes, list[tuple[int, str]]]:
    """Kotlin context parameters `context(ctx: Foo) fun f()`, which the grammar does not read, blanked in place so the
    declaration they belong to is read; each blanked clause is returned with its line to be reported."""
    fixed, notes = bytearray(data), []
    for match in _CONTEXT_CLAUSE.finditer(data):
        if protected[match.start()]:
            continue
        line_start = data.rfind(b"\n", 0, match.start()) + 1
        closing = _closing(data, match.end() - 1, b"(", b")")
        if closing is None or not _CONTEXT_PREFIX.fullmatch(data[line_start:match.start()]) or \
                not _DECLARATION_START.match(data, closing + 1):
            continue
        clause = data[match.start():closing + 1]
        fixed[match.start():closing + 1] = re.sub(rb"[^\n]", b" ", clause)
        notes.append((data.count(b"\n", 0, match.start()) + 1, " ".join(clause.decode("utf-8", "replace").split())))
    return bytes(fixed), notes


def _repair(source: bytes, notes: list[tuple[int, str]] | None = None) -> bytes:
    """Work around tree-sitter-kotlin's annotated-declaration and one-line member ambiguities.
    Kotlin syntax the grammar does not read and that is blanked rather than rewritten is added to notes."""
    data = source
    root = _PARSER.parse(data).root_node
    if _error_count(root):
        # Keep offsets intact: the grammar rejects Kotlin's trailing type-argument
        # comma and multi-dollar Spring @Value placeholders in some controllers.
        protected = bytearray(len(data))
        for node in walk(root):
            if node.type in {"string_literal", "multiline_string_literal", "character_literal",
                             "line_comment", "multiline_comment", "block_comment"}:
                protected[node.start_byte:node.end_byte] = b"\x01" * (node.end_byte - node.start_byte)

        comma_edits = [match.start() for match in re.finditer(rb",(?=\s*>)", data)
                       if not protected[match.start()]]
        if comma_edits:
            fixed = bytearray(data)
            for pos in comma_edits:
                fixed[pos] = ord(" ")
            candidate = bytes(fixed)
            if _error_count(_PARSER.parse(candidate).root_node) < _error_count(root):
                data = candidate
                root = _PARSER.parse(data).root_node

        value_pattern = rb'@param:Value\(\$+"[^"\n]*"\)'
        value_edits = [match for match in re.finditer(value_pattern, data)
                       if not protected[match.start()]]
        if value_edits:
            fixed = data
            for match in reversed(value_edits):
                replacement = b'@param:Value("x"' + b' ' * (len(match.group()) - len(b'@param:Value("x")')) + b')'
                fixed = fixed[:match.start()] + replacement + fixed[match.end():]
            if _error_count(_PARSER.parse(fixed).root_node) < _error_count(root):
                data = fixed
    # Kotlin 2.x syntax the grammar predates: multi-dollar strings are rewritten to the strings they mean, context
    # parameters are blanked. Each is kept only when it leaves fewer parse errors and loses no declaration read.
    for rewrite in (lambda text, mask: (_multi_dollar_strings(text, mask), []), _context_clauses):
        root = _PARSER.parse(data).root_node
        before = _error_count(root)
        if not before:
            break
        fixed, found = rewrite(data, _protected(data, root))
        fixed_root = _PARSER.parse(fixed).root_node
        if fixed != data and _error_count(fixed_root) < before and _declarations(fixed_root) >= _declarations(root):
            data = fixed
            if notes is not None:
                notes.extend(found)
    # The grammar gives an empty annotation array a missing identifier and can swallow
    # the following class.  arrayOf() is only a parsing stand-in for the same empty value.
    empty_arrays = []
    for node in walk(_PARSER.parse(data).root_node):
        if node.type != "collection_literal" or not re.fullmatch(rb"\[\s*\]", data[node.start_byte:node.end_byte]):
            continue
        parent = node.parent
        while parent is not None and parent.type != "annotation":
            parent = parent.parent
        if parent is not None:
            empty_arrays.append((node.start_byte, node.end_byte))
    for start, end in reversed(empty_arrays):
        data = data[:start] + b"arrayOf()" + data[end:]
    for _ in range(8):
        root = _PARSER.parse(data).root_node
        edits = []
        for node in walk(root):
            if node.type != "annotated_expression" or (
                    node.parent and node.parent.type == "annotated_expression"):
                continue
            inner = node
            while inner and inner.type == "annotated_expression":
                rest = [item for item in inner.named_children if item.type != "annotation"]
                inner = rest[-1] if rest else None
            if inner:
                match = _DECL_MODIFIERS.match(data[inner.start_byte:inner.end_byte])
                if match:
                    edits.append((node.start_byte, inner.start_byte, match.group(1)))
        if not edits:
            break
        for start, end, modifiers in sorted(edits, reverse=True):
            moved = (re.sub(rb"\s+", b" ", modifiers).strip() or b"public") + b" "
            blank = re.sub(rb"[^\n]", b" ", modifiers)
            data = data[:start] + moved + data[start:end] + blank + data[end + len(modifiers):]
    for _ in range(4):
        root = _PARSER.parse(data).root_node
        before = _error_count(root)
        if not before:
            break
        edits = {}
        for node in walk(root):
            if not node.is_error:
                continue
            fragment = data[node.start_byte:node.end_byte]
            masked = bytearray(len(fragment))
            for nested in walk(node):
                if nested.type in {"string_literal", "multiline_string_literal", "character_literal",
                                   "line_comment", "multiline_comment", "block_comment"}:
                    masked[nested.start_byte - node.start_byte:nested.end_byte - node.start_byte] = \
                        b"\x01" * (nested.end_byte - nested.start_byte)
            for match in re.finditer(rb"[;}]", fragment):
                pos = node.start_byte + match.start()
                if masked[match.start()]:
                    continue
                previous = pos - 1
                while previous >= 0 and data[previous:previous + 1] in (b" ", b"\t"):
                    previous -= 1
                previous_byte = data[previous:previous + 1]
                if data[pos:pos + 1] == b";" and previous == pos - 1:
                    edits[pos] = b" "
                elif data[pos:pos + 1] == b"}" and previous_byte not in (b"{", b";", b"}", b"\n", b""):
                    edits[pos] = b"; "
        if not edits:
            break
        fixed = data
        for pos, inserted in sorted(edits.items(), reverse=True):
            fixed = fixed[:pos] + inserted + fixed[pos:]
        if _error_count(_PARSER.parse(fixed).root_node) >= before:
            break
        data = fixed
    return data


def text(node: Node | None, source: bytes) -> str:
    return source[node.start_byte:node.end_byte].decode("utf-8", "replace") if node else ""


def child(node: Node | None, *types: str) -> Node | None:
    return next((item for item in node.named_children if item.type in types), None) if node else None


def walk(node: Node) -> Iterator[Node]:
    yield node
    for item in node.named_children:
        yield from walk(item)


@dataclass(frozen=True)
class KotlinCall:
    node: Node
    name: str
    receiver: Node | None
    arguments: tuple[Node, ...]
    argument_names: tuple[str | None, ...]
    site_byte: int
    site_line: int


def calls(body: Node, source: bytes) -> Iterator[KotlinCall]:
    """Yield calls in source order, including calls inside trailing lambdas."""
    for node in walk(body):
        if node.type != "call_expression":
            continue
        callee = next(iter(node.named_children), None)
        if callee is None:
            continue
        receiver = None
        if callee.type == "navigation_expression":
            parts = callee.named_children
            if len(parts) < 2:
                continue
            receiver, name_node = parts[0], parts[-1]
        else:
            name_node = callee
        args = child(node, "value_arguments")
        values = [item for item in args.named_children
                  if item.type == "value_argument" and item.named_children] if args else []
        yield KotlinCall(
            node, text(name_node, source), receiver,
            tuple(item.named_children[-1] for item in values),
            tuple(text(item.named_children[0], source)
                  if len(item.named_children) > 1 and item.named_children[0].type == "identifier" else None
                  for item in values),
            name_node.start_byte, name_node.start_point.row + 1)


def expression_body(body: Node | None) -> Node | None:
    return next(iter(body.named_children), None) if body and body.child_count and body.children[0].type == "=" else None


def return_expressions(body: Node) -> Iterator[Node]:
    def branches(node: Node) -> Iterator[Node]:
        if node.type == "if_expression":
            condition = node.child_by_field_name("condition")
            for branch in node.named_children:
                if branch != condition:
                    yield from branches(branch)
        elif node.type == "when_expression":
            for entry in node.named_children:
                if entry.type == "when_entry" and entry.named_children:
                    yield from branches(entry.named_children[-1])
        elif node.type == "try_expression":
            for branch in node.named_children:
                value = branch if branch.type == "block" else None
                if branch.type == "catch_block":
                    value = child(branch, "block")
                if value:
                    yield from branches(value)
        elif node.type in {"block", "parenthesized_expression", "return_expression"}:
            if node.named_children:
                yield from branches(node.named_children[-1])
        else:
            yield node

    if expression := expression_body(body):
        yield from branches(expression)
        return
    pending = [body]
    while pending:
        node = pending.pop()
        if node.type == "return_expression":
            if node.children[0].type == "return":
                yield from branches(node)
        elif node.type not in {"function_declaration", "anonymous_function"}:
            pending.extend(reversed(node.named_children))


# scope functions whose lambda has the value they are given as `this`: with(x) { .. }, x.run { .. }, x.apply { .. }
SCOPE_RECEIVER_CALLS = {"with", "run", "apply"}


def _scope_receiver(literal: Node, source: bytes) -> Node | None:
    """The value a scope function hands this lambda as `this`; None for any other lambda (its `this` is the outer one)."""
    holder = literal.parent
    call = holder.parent if holder is not None and holder.type == "annotated_lambda" else None
    callee = next(iter(call.named_children), None) if call is not None and call.type == "call_expression" else None
    if callee is None:
        return None
    if callee.type == "call_expression":                        # with(x) { .. }
        inner = next(iter(callee.named_children), None)
        arguments = child(callee, "value_arguments")
        values = [item for item in arguments.named_children
                  if item.type == "value_argument" and item.named_children] if arguments else []
        if inner is not None and inner.type == "identifier" and text(inner, source) == "with" and len(values) == 1:
            return values[0].named_children[-1]
        return None
    if callee.type == "navigation_expression" and len(callee.named_children) >= 2 and \
            text(callee.named_children[-1], source) in SCOPE_RECEIVER_CALLS - {"with"}:
        return callee.named_children[0]                         # x.run { .. }, x.apply { .. }
    return None


def _has_member(classes: dict, owner: JavaClass, type_name: str, name: str) -> bool | None:
    """Whether a type of the scan has this member (or an extension of that name); None: not a type of the scan."""
    from sade_code_worker.scan.spring_boot.java_mapping import _resolve_class
    target = _resolve_class(classes, owner, type_name)
    if target is None:
        return None
    if name in target.methods or name in target.fields:
        return True
    short = type_name.rsplit(".", 1)[-1]
    return any(item.kind == "kotlin_file" and any(
        (candidate.extension_receiver or "").rsplit(".", 1)[-1] == short for candidate in item.methods.get(name, ()))
        for item in classes.values())


def this_scopes(body: Node | None, source: bytes) -> tuple[tuple[int, int, Node | None], ...]:
    """JavaMethod.this_scopes of a Kotlin function or lambda body: the scope-function lambdas in it with the value
    they hand as `this`, and the object expressions and local classes that have a `this` of their own. Outer first."""
    found = []
    for node in walk(body) if body is not None else ():
        if node.type == "lambda_literal" and (holder := _scope_receiver(node, source)) is not None:
            found.append((node.start_byte, node.end_byte, holder))
        elif node.type in {"class_body", "object_literal"}:
            found.append((node.start_byte, node.end_byte, None))
    return tuple(found)


def implicit_receiver(owner: JavaClass, method: JavaMethod, site: Node | None, classes: dict | None = None,
                      name: str | None = None) -> tuple[str | None, bool, bool]:
    """What `this` (and a call written without a receiver) stands for at site, whether it is the innermost one, and
    whether that is a guess, read from method.this_scopes.

    Inside with(x) { .. }, x.run { .. } or x.apply { .. } it is x, then the extension's receiver, then the class. A
    call named `name` goes to the innermost one that has that member. A type the scan does not hold (WebSession) may
    have it or not: when a receiver further out has the member, that one is taken as a guess (the caller marks it
    partial); otherwise the unknown type is taken as is. Inside an object expression the class is not followed
    further (as before)."""
    innermost = True
    unknown = None                                              # the innermost type whose members the scan cannot list
    at = site.start_byte if site is not None else -1
    for start, end, holder in reversed(method.this_scopes):     # outer first: reversed, the innermost comes first
        if not start <= at < end:
            continue
        if holder is None:
            break
        declared = receiver_type(owner, method, holder, classes)
        if name is None or classes is None:
            return declared, innermost, False
        has = _has_member(classes, owner, declared, name) if declared is not None else None
        if has:
            return declared, innermost, unknown is not None
        if has is None and unknown is None:
            unknown = (declared, innermost)
        innermost = False
    outer = method.extension_receiver or owner.name
    if unknown is None:
        return outer, innermost, False
    if _has_member(classes, owner, outer, name):
        return outer, innermost, True
    return unknown[0], unknown[1], False


def receiver_type(owner: JavaClass, method: JavaMethod, receiver: Node | None,
                  classes: dict | None = None, _seen: frozenset[tuple[str, int, int, int]] = frozenset(),
                  site: Node | None = None, name: str | None = None) -> str | None:
    """The declared type of a receiver. With no receiver, site (the call) and name tell what the implicit `this` is."""
    if receiver is None:
        return implicit_receiver(owner, method, site, classes, name)[0]
    key = (owner.file, method.node.start_byte, receiver.start_byte, receiver.end_byte)
    if key in _seen:
        return None
    _seen = _seen | {key}
    written = text(receiver, owner.source)
    if written == "this":
        return implicit_receiver(owner, method, receiver, classes)[0]
    if written == "super":
        return owner.name
    if receiver.type == "binary_expression" and len(receiver.named_children) == 2 and any(
            part.type == "?:" for part in receiver.children):
        # repository.findByEmail(e) ?: throw NotFound(): the left side's type when the right side leaves or agrees
        left, right = receiver.named_children
        found = receiver_type(owner, method, left, classes, _seen)
        if right.type in {"throw_expression", "return_expression"} or (
                found and receiver_type(owner, method, right, classes, _seen) == found):
            return found
        return None
    if receiver.type == "call_expression":
        call = next(calls(receiver, owner.source), None)
        if call is None or classes is None:
            return None
        from sade_code_worker.scan.spring_boot.java_mapping import _resolve_class
        if logger := factory_type(receiver, owner.source, owner.imports):
            return logger                               # val log = LoggerFactory.getLogger(..)
        if call.receiver is None and call.name[:1].isupper():
            constructed = _resolve_class(classes, owner, call.name)
            if constructed is None and owner.imports.get(call.name) in _CLIENTS_MADE_IN_PLACE:
                return call.name                        # RestTemplate().postForObject(..), as Java's new RestTemplate()
            return constructed.name if constructed else None
        target_name = receiver_type(owner, method, call.receiver, classes, _seen)
        target = _resolve_class(classes, owner, target_name) if target_name else None
        matches = method_candidates(target, call.name, len(call.arguments), call.argument_names) if target else []
        if target is None and target_name and (extension := extension_call(
                classes, owner, target_name, call.name, len(call.arguments), call.argument_names)):
            target, matches = extension[0], [extension[1]]  # r.email.normalized() with fun String.normalized()
        if len(matches) != 1:
            return None
        callee = matches[0]
        if callee.returns != "void":
            return callee.returns
        body = child(callee.node, "function_body")
        if target.language == "kotlin" and body and text(body, target.source).lstrip().startswith("="):
            expression = next(iter(body.named_children), None)
            if expression:
                return receiver_type(target, callee, expression, classes, _seen)
        return None
    this_member = False
    if receiver.type == "navigation_expression":
        parts = receiver.named_children
        if len(parts) == 2 and text(parts[0], owner.source) == "this":
            written = text(parts[1], owner.source)
            this_member = True
        elif len(parts) == 2 and classes:
            from sade_code_worker.scan.spring_boot.java_mapping import _resolve_class
            base_name = receiver_type(owner, method, parts[0], classes, _seen)
            base = _resolve_class(classes, owner, base_name) if base_name else None
            if base and (field_type := base.fields.get(text(parts[1], owner.source))):
                return field_type
    if not this_member and receiver.type == "identifier":
        # a local or a parameter hides a property of the same name
        scopes = []
        cursor = receiver.parent
        while cursor and cursor is not method.node:
            scopes.append(cursor)
            cursor = cursor.parent
        body = child(method.node, "function_body")
        declarations = []
        for declaration in walk(body) if body else ():
            if declaration.type != "property_declaration" or declaration.parent not in scopes or \
                    declaration.start_byte >= receiver.start_byte:
                continue
            var = child(declaration, "variable_declaration")
            if text(child(var, "identifier"), owner.source) == written:
                declarations.append(declaration)
        if declarations:
            declaration = max(declarations, key=lambda item: item.start_byte)
            var = child(declaration, "variable_declaration")
            declared = child(var, "user_type", "nullable_type")
            if declared:
                return type_name(declared, owner.source)[0]
            if inferred := owner.compiler_types.get((declaration.start_point.row + 1, written)):
                return inferred
            if any(item.type == "var" for item in declaration.children):
                return None
            value = next((part for part in declaration.named_children
                          if part is not var and part.type not in {"modifiers"}), None)
            return receiver_type(owner, method, value, classes, _seen) if value else None
        for name, typ, _ in method.params:
            if name == written:
                return typ
    if written in owner.fields:
        return owner.fields[written]
    if written in method.captured_types:
        return method.captured_types[written]
    if method.extension_receiver and classes:
        from sade_code_worker.scan.spring_boot.java_mapping import _resolve_class
        extension_owner = _resolve_class(classes, owner, method.extension_receiver)
        if extension_owner and written in extension_owner.fields:
            return extension_owner.fields[written]
    for name, typ, _ in method.params:
        if name == written:
            return typ
    return written if written[:1].isupper() else None


# what a logger factory gives: a property declared `= KotlinLogging.logger {}` is that library's logger
_LOGGER_FACTORIES = {
    "LoggerFactory.getLogger": "org.slf4j.Logger",
    "org.slf4j.LoggerFactory.getLogger": "org.slf4j.Logger",
    "LogManager.getLogger": "org.apache.logging.log4j.Logger",
}
# library clients a call may build in place (no bean): their calls are read as the injected client's are
_CLIENTS_MADE_IN_PLACE = {"org.springframework.web.client.RestTemplate"}
KOTLIN_LOG_TYPES = {"mu.KLogger", "io.github.oshai.kotlinlogging.KLogger"}
_LITERAL_TYPES = {"string_literal": "String", "multiline_string_literal": "String", "character_literal": "Character"}


def property_type(member: Node, source: bytes, imports: dict[str, str]) -> str:
    """The type a property declares, or the one its initializer shows (a literal, a logger factory)."""
    var = child(member, "variable_declaration")
    declared = child(var, "user_type", "nullable_type")
    if declared is not None:
        return type_name(declared, source)[0]
    value = next((item for item in member.named_children
                  if item is not var and item.type not in {"modifiers", "getter", "setter"}), None)
    if value is None:
        return "Object"
    if value.type in _LITERAL_TYPES:
        return _LITERAL_TYPES[value.type]
    written = text(value, source)
    if value.type == "number_literal":
        return "Long" if written.endswith(("L", "l")) else "Integer"
    if value.type == "float_literal":
        return "Float" if written.endswith(("f", "F")) else "Double"
    if value.type == "identifier" and written in {"true", "false"}:
        return "Boolean"
    return factory_type(value, source, imports) or "Object"


def factory_type(value: Node | None, source: bytes, imports: dict[str, str]) -> str | None:
    """The logger a logger factory call gives (LoggerFactory.getLogger(..), KotlinLogging.logger {}), else None."""
    if value is None or value.type != "call_expression":
        return None
    factory = text(next(iter(value.named_children), None), source)
    if factory == "KotlinLogging.logger" or factory.endswith(".KotlinLogging.logger"):
        qualified = imports.get("KotlinLogging", factory.rsplit(".", 1)[0])
        return qualified.rsplit(".", 1)[0] + ".KLogger" if "." in qualified else None
    return _LOGGER_FACTORIES.get(factory)


def declared_property(owner: JavaClass, name: str) -> str | None:
    """The type of a property `name` declared in owner's companion object or at the top of its file."""
    scopes = []
    body = child(owner.node, "class_body") if owner.kind != "kotlin_file" else None
    for member in body.named_children if body else ():
        if member.type == "companion_object":
            scopes.append(child(member, "class_body"))
    root = owner.node
    while root is not None and root.parent is not None:
        root = root.parent
    scopes.append(root)
    for scope in scopes:
        for member in scope.named_children if scope else ():
            if member.type == "property_declaration" and \
                    text(child(child(member, "variable_declaration"), "identifier"), owner.source) == name:
                return property_type(member, owner.source, owner.imports)
    return None


def annotation_arguments(raw: str, evaluate: Callable[[Node, bytes], str | None] | None = None
                         ) -> tuple[dict[str, list[str | None]], list[str | None]]:
    """Read Kotlin annotation arguments, including [] and Kotlin collection literals."""
    source = ("public " + raw + "\nclass AnnotationTarget {}").encode()
    root = _PARSER.parse(source).root_node
    annotation = next((item for item in walk(root) if item.type == "annotation"), None)
    invocation = child(annotation, "constructor_invocation")
    args = child(invocation, "value_arguments")
    named: dict[str, list[str | None]] = {}
    positional = []
    for item in args.named_children if args else ():
        if item.type != "value_argument":
            continue
        pieces = item.named_children
        if not pieces:
            continue
        key = text(pieces[0], source) if len(pieces) >= 2 and pieces[0].type == "identifier" else None
        value = pieces[-1]
        if value.type == "collection_literal":
            values = value.named_children
        elif value.type == "call_expression" and text(child(value, "identifier"), source) == "arrayOf":
            array_args = child(value, "value_arguments")
            values = [part.named_children[-1] for part in array_args.named_children
                      if part.type == "value_argument" and part.named_children] if array_args else []
        else:
            values = [value]
        extracted = []
        for member in values:
            if evaluate:
                extracted.append(evaluate(member, source))
                continue
            written = text(member, source)
            if member.type == "string_literal":
                try:
                    extracted.append(json.loads(written))
                except (ValueError, json.JSONDecodeError):
                    extracted.append(None)
            elif member.type in {"identifier", "navigation_expression"}:
                extracted.append(written)
            else:
                extracted.append(None)
        if key:
            named[key] = extracted
        else:
            positional.extend(extracted)
    return named, positional


def bind_arguments(method: JavaMethod, names: tuple[str | None, ...], values: list) -> dict[str, object] | None:
    """Bind Kotlin positional and named call values to declared parameters."""
    parameters = [param[0] for param in method.params]
    bound = {}
    positional = 0
    for name, value in zip(names, values):
        if name is None:
            if positional >= len(parameters):
                return None
            name = parameters[positional]
            positional += 1
        if name not in parameters or name in bound:
            return None
        bound[name] = value
    return bound


def method_candidates(owner: JavaClass, name: str, arity: int,
                      argument_names: tuple[str | None, ...] | None = None) -> list[JavaMethod]:
    methods = owner.methods.get(name, ())
    if argument_names and any(argument_names):
        return [method for method in methods if
                (bound := bind_arguments(method, argument_names, [None] * arity)) is not None
                and all(param[0] in bound or any(kind == "KotlinDefault" for kind, _, _ in param[2])
                        for param in method.params)]
    exact = [method for method in methods if len(method.params) == arity]
    if exact:
        return exact
    if owner.language != "kotlin":
        return []
    return [method for method in methods if len(method.params) > arity
            and all(any(kind == "KotlinDefault" for kind, _, _ in annotations)
                    for _, _, annotations in method.params[arity:])]


def _inherited_member(classes: dict, owner: JavaClass, type_name: str, name: str,
                      seen: frozenset[str] = frozenset()) -> bool | None:
    """Whether a type has a member (or an extension) of that name, its supertypes included; None when the type or
    one of its supertypes is not in the scan, so it may have one."""
    from sade_code_worker.scan.spring_boot.java_mapping import _resolve_class
    target = _resolve_class(classes, owner, type_name)
    if target is None:
        return None
    key = f"{target.file}:{target.qualified_name}"
    if key in seen:
        return False
    if _has_member(classes, owner, type_name, name):
        return True
    unknown = False
    for parent in (target.superclass, *target.interfaces):
        if parent:
            found = _inherited_member(classes, target, parent, name, seen | {key})
            if found:
                return True
            unknown = unknown or found is None
    return None if unknown else False


def _simple_type(name: str | None) -> str:
    return (name or "").split("<", 1)[0].rstrip("?").rsplit(".", 1)[-1]


def top_level_functions(classes: dict, owner: JavaClass, name: str, arity: int,
                        argument_names: tuple[str | None, ...] | None = None,
                        modules: set[str] | None = None, receiver: str | None = None
                        ) -> list[tuple[JavaClass, JavaMethod]]:
    """The top-level functions of the scan a call `name(..)` can mean, in Kotlin's order: an explicit import of the
    name, then the caller's own package, then its star imports. A private one is seen only from its own file. With no
    receiver, functions that are not extensions (a call written without one); with a receiver type, the extensions of
    that type (`fun String.normalized()` for `email.normalized()`)."""
    imported = owner.imports.get(name)
    real_name = imported.rsplit(".", 1)[-1] if imported else name            # import a.b.f as g
    wanted = _simple_type(receiver) if receiver else None

    def declared_in(package: str) -> list[tuple[JavaClass, JavaMethod]]:
        return [(holder, function) for holder in classes.values()
                if holder.kind == "kotlin_file" and holder.package == package
                and (modules is None or holder.module in modules)
                for function in method_candidates(holder, real_name, arity, argument_names)
                if (_simple_type(function.extension_receiver) == wanted if wanted
                    else function.extension_receiver is None)
                and (holder.file == owner.file or "private" not in _modifiers(function.node, holder.source))]

    if imported:
        return declared_in(imported.rpartition(".")[0])
    return declared_in(owner.package) or [pair for package in dict.fromkeys(owner.wildcard_imports)
                                          for pair in declared_in(package)]


def extension_call(classes: dict, owner: JavaClass, receiver: str, name: str, arity: int,
                   argument_names: tuple[str | None, ...] | None = None, modules: set[str] | None = None
                   ) -> tuple[JavaClass, JavaMethod] | None:
    """The one extension function of the scan a call on a value of a type outside the scan goes to
    (`r.email.normalized()` with `fun String.normalized()`), seen as Kotlin sees it: imported, same package or star
    imported. The scan does not list that type's members; a member of the same name would come first."""
    found = top_level_functions(classes, owner, name, arity, argument_names, modules, receiver)
    return found[0] if len(found) == 1 else None


def shadowed_by_import(classes: dict, owner: JavaClass, method: JavaMethod, site: Node | None, name: str) -> bool:
    """A call without a receiver in a top-level function, to a name its file imports from elsewhere: Kotlin looks at
    explicit imports before the file's own package, so the file's own function of that name is not the one meant
    (`import ...ServerResponse.seeOther` in a file that declares a `seeOther` of its own)."""
    imported = owner.imports.get(name)
    if owner.kind != "kotlin_file" or not imported or imported.rpartition(".")[0] == owner.package:
        return False
    return implicit_receiver(owner, method, site, classes, name)[0] == owner.name


def top_level_call(classes: dict, owner: JavaClass, method: JavaMethod, site: Node | None, name: str, arity: int,
                   argument_names: tuple[str | None, ...] | None = None, modules: set[str] | None = None
                   ) -> tuple[JavaClass, JavaMethod, bool] | None:
    """The one top-level function a call written without a receiver goes to when no implicit receiver has a member of
    that name: (its file class, the function, whether that is a guess). A guess: the implicit receiver, or one of its
    supertypes, is not in the scan and may have that member (the caller marks the result partial)."""
    declared = implicit_receiver(owner, method, site, classes, name)[0]
    if owner.kind == "kotlin_file" and declared == owner.name:
        member = False                                  # a file class is no receiver: its functions are top-level
    else:
        member = _inherited_member(classes, owner, declared, name) if declared else None
    if member:
        return None
    found = top_level_functions(classes, owner, name, arity, argument_names, modules)
    if len(found) != 1:
        return None
    return (*found[0], member is None)


_HTTP_VERBS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_HTTP_CLIENTS = {"WebClient", "RestClient"}
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b"}


@dataclass(frozen=True)
class FluentHttp:
    """A Kotlin WebClient/RestClient call: its verb, client and URI (None: not known from the source, the call is kept
    with an unknown path), the base URL its client was built with, and where the source shows them."""
    verb: str
    library: str
    address: str | None
    base_url: str | None
    evidence: tuple[dict, ...] = ()
    base_property_key: str | None = None        # .baseUrl(url) with @Value("${key}") on the @Bean parameter url


def uri_template(node: Node | None, source: bytes) -> str | None:
    """A Kotlin string literal as a URI template: "/users/$id" and "/users/${r.id}" give /users/{id}. None when a
    template part stands for the scheme or the host (the address is not known)."""
    if node is None or node.type != "string_literal":
        return None
    parts, plain = [], []

    def flush():                                                # "$id": the grammar splits it into "$" and "id"
        parts.append(re.sub(r"\$([A-Za-z_]\w*)", r"{\1}", "".join(plain)))
        plain.clear()

    for part in node.named_children:
        if part.type == "string_content":
            plain.append(text(part, source))
            continue
        flush()
        if part.type == "interpolation":
            value = next(iter(part.named_children), None)
            name = value.named_children[-1] if value is not None and value.type == "navigation_expression" and \
                value.named_children else value
            if name is None or name.type != "identifier":
                return None                                     # "${f(x)}": not one named value
            parts.append("{" + text(name, source) + "}")
        else:
            escape = text(part, source)                         # \$, \", \\, \n
            parts.append(_ESCAPES.get(escape[1:], escape[1:]) if len(escape) == 2 else escape)
    flush()
    address = "".join(parts)
    try:
        parsed = urlparse(address)
    except ValueError:
        return None
    if address.startswith("{") or (parsed.scheme and (parsed.scheme not in {"http", "https"} or "{" in parsed.netloc)):
        return None
    return address


def _uri_argument(call: KotlinCall, owner: JavaClass, method: JavaMethod) -> tuple[str | None, tuple[dict, ...]]:
    """The URI a .uri(..) call is given: a literal (a template with its arguments after it), or a local val holding
    one. .uri { builder -> .. }, .uri(variable) and the like give None: the path is not known."""
    first = call.arguments[0] if call.arguments else None
    if first is not None and first.type == "identifier":
        body = child(method.node, "function_body")
        declarations = [node for node in walk(body) if node.type == "property_declaration"
                        and node.start_byte < call.node.start_byte
                        and text(child(child(node, "variable_declaration"), "identifier"), owner.source) ==
                        text(first, owner.source)] if body else []
        if len(declarations) == 1 and not any(item.type == "var" for item in declarations[0].children):
            value = declarations[0].named_children[-1]
            address = uri_template(value, owner.source)
            return address, (owner.source_ref(declarations[0].start_point.row + 1),) if address else ()
        return None, ()
    return uri_template(first, owner.source), ()


def _built_base(node: Node | None, source: bytes) -> tuple[str, int] | None:
    """The one base URL an expression builds a client with: .baseUrl("https://..") or WebClient.create("https://..")."""
    found = []
    for item in calls(node, source) if node is not None else ():
        if item.name == "baseUrl" or item.name == "create" and text(item.receiver, source) in _HTTP_CLIENTS:
            base = uri_template(item.arguments[0], source) if len(item.arguments) == 1 else None
            if base and urlparse(base).scheme in {"http", "https"} and "{" not in base:
                found.append((base, item.site_line))
    return found[0] if len(found) == 1 else None


def _value_key(annotations: list[tuple[str, str, int]]) -> str | None:
    """The property key of @Value("${key}") or @Value("${key:default}") (Kotlin escapes the $ in the string)."""
    for name, raw, _ in annotations:
        values = re.findall(r'"((?:\\.|[^"\\])*)"', raw) if name == "Value" else []
        match = re.fullmatch(r"\$\{([A-Za-z0-9_.-]+)(?::[^}]*)?\}", values[0].replace("\\$", "$")) \
            if len(values) == 1 else None
        if match:
            return match.group(1)
    return None


def _built_base_property(declaration: JavaMethod, source: bytes) -> tuple[str, int] | None:
    """(property key, line) of a @Bean function that builds its client with .baseUrl(url), url being a parameter
    with @Value("${key}"), as the Java scan reads it."""
    found = [item for item in calls(child(declaration.node, "function_body"), source) if item.name == "baseUrl"] \
        if child(declaration.node, "function_body") is not None else []
    if len(found) != 1 or len(found[0].arguments) != 1 or found[0].arguments[0].type != "identifier":
        return None
    written = text(found[0].arguments[0], source)
    key = next((_value_key(annotations) for name, _, annotations in declaration.params if name == written), None)
    return (key, found[0].site_line) if key else None


def _client_property(owner: JavaClass, client: Node | None) -> Node | None:
    """The property declaration of the class that a client receiver (`client`, `this.client`) names."""
    written = text(client, owner.source).removeprefix("this.") if client is not None else ""
    if not re.fullmatch(r"[A-Za-z_]\w*", written) or written not in owner.fields:
        return None
    body = child(owner.node, "class_body") if owner.node is not None else None
    return next((member for member in (body.named_children if body else ())
                 if member.type == "property_declaration" and
                 text(child(child(member, "variable_declaration"), "identifier"), owner.source) == written), None)


def _built_client(declaration: Node | None, source: bytes) -> str | None:
    """WebClient / RestClient for a property initialized as WebClient.builder()..build() or RestClient.create(..)."""
    value = declaration.named_children[-1] if declaration is not None and declaration.named_children else None
    while value is not None and value.type == "call_expression":
        step = next(calls(value, source), None)
        if step is None or step.receiver is None:
            return None
        if text(step.receiver, source) in _HTTP_CLIENTS:
            return text(step.receiver, source)
        value = step.receiver
        while value is not None and value.type == "navigation_expression" and value.named_children:
            value = value.named_children[0]
    return None


def _client_base(owner: JavaClass, client: Node | None, library: str,
                 classes: dict) -> tuple[str | None, int, JavaClass, str | None] | None:
    """(base URL, line, class, property key) of the client a property holds: its own initializer, else the @Bean
    function of the module that Spring injects (the one of the property's name or @Qualifier, else the only one of
    that type). The bean may give the base URL as a @Value("${key}") parameter: then the key, not the URL."""
    written = text(client, owner.source).removeprefix("this.") if client is not None else ""
    if not re.fullmatch(r"[A-Za-z_]\w*", written) or written not in owner.fields:
        return None
    if (member := _client_property(owner, client)) is not None:
        built = _built_base(member, owner.source)
        return (*built, owner, None) if built else None
    if owner.fields[written].rsplit(".", 1)[-1] != library:
        return None
    qualifier = next((values[0] for name, raw, _ in owner.field_annotations.get(written, [])
                      if name == "Qualifier" and (values := re.findall(r'"((?:\\.|[^"\\])*)"', raw))), None)
    beans = [(declaration, clazz) for clazz in classes.values() if clazz.module == owner.module
             and clazz.language == "kotlin"
             for declarations in clazz.methods.values() for declaration in declarations
             if declaration.returns.rsplit(".", 1)[-1] == library
             and any(name == "Bean" for name, _, _ in declaration.annotations)]
    named = [bean for bean in beans if bean[0].name == (qualifier or written)]
    chosen = named if named else beans if qualifier is None and len(beans) == 1 else []
    if len(chosen) != 1:
        return None
    declaration, clazz = chosen[0]
    built = _built_base(child(declaration.node, "function_body"), clazz.source)
    if built:
        return (*built, clazz, None)
    keyed = _built_base_property(declaration, clazz.source)
    return (None, keyed[1], clazz, keyed[0]) if keyed else None


def fluent_http(call: KotlinCall, owner: JavaClass, method: JavaMethod, classes: dict) -> FluentHttp | None:
    """A Kotlin WebClient/RestClient .uri call. A URI the source does not give (.uri(variable), .uri { .. }) keeps
    the call with an unknown path, as the Java scan does."""
    if call.name != "uri":
        return None
    cursor = call.receiver
    for _ in range(8):
        if cursor is None or cursor.type != "call_expression":
            return None
        step = next(calls(cursor, owner.source), None)
        if step is None:
            return None
        verb = step.name.upper()
        if verb in _HTTP_VERBS and step.name == step.name.lower():
            declared = (receiver_type(owner, method, step.receiver, classes) or "").rsplit(".", 1)[-1]
            library = declared if declared in _HTTP_CLIENTS else \
                _built_client(_client_property(owner, step.receiver), owner.source)
            built = None
            if step.receiver is not None and step.receiver.type == "call_expression":
                creator = next(calls(step.receiver, owner.source), None)
                if creator and creator.name == "create" and text(creator.receiver, owner.source) in _HTTP_CLIENTS:
                    library = text(creator.receiver, owner.source)
                    built = _built_base(step.receiver, owner.source)
            if not library:
                return None
            address, evidence = _uri_argument(call, owner, method)
            key = None
            if built is None and address is not None and not urlparse(address).scheme:
                found = _client_base(owner, step.receiver, library, classes)
                if found:
                    built, key = found[:2], found[3]
                    evidence += (found[2].source_ref(found[1]),)
            return FluentHttp(verb, library, address, built[0] if built else None, evidence, key)
        cursor = step.receiver
    return None


def type_name(node: Node | None, source: bytes) -> tuple[str, bool]:
    if node is None:
        return "Object", False
    if node.type == "nullable_type":
        inner = next(iter(node.named_children), None)
        return type_name(inner, source)[0], True
    if node.type == "parenthesized_type":
        return type_name(next(iter(node.named_children), None), source)
    if node.type == "function_type":
        return "Object", False
    if node.type != "user_type":
        return text(node, source), False
    pieces = []
    for part in node.named_children:
        if part.type == "identifier":
            pieces.append(text(part, source))
    base = ".".join(pieces)
    arguments = child(node, "type_arguments")
    if arguments:
        params = []
        for projection in arguments.named_children:
            if projection.type != "type_projection":
                continue
            target = next((item for item in projection.named_children
                           if item.type in {"user_type", "nullable_type", "function_type"}), None)
            params.append(type_name(target, source)[0] if target else "Object")
        if base == "Array" and len(params) == 1:
            return params[0] + "[]", False
        base += "<" + ", ".join(params) + ">"
    head, separator, tail = base.partition("<")
    return _TYPES.get(head, head) + (separator + tail if separator else ""), False


def annotations(node: Node | None, source: bytes) -> list[tuple[str, str, int]]:
    modifiers = child(node, "modifiers")
    result = []
    for item in modifiers.named_children if modifiers else ():
        if item.type != "annotation":
            continue
        raw = text(item, source)
        name_node = next((part for part in walk(item) if part.type == "user_type"), None)
        name = text(name_node, source).rsplit(".", 1)[-1] if name_node else raw.lstrip("@").split("(", 1)[0]
        result.append((name, raw, item.start_point.row + 1))
    return result


def _detached_annotations(node: Node, source: bytes) -> list[tuple[str, str, int]]:
    """Read annotations parsed as a standalone expression before a class."""
    result = []
    while node.type == "annotated_expression":
        parts = node.named_children
        if not parts or parts[0].type != "annotation":
            return []
        annotation = parts[0]
        remaining = parts[1:]
        end = annotation.end_byte
        if remaining and remaining[0].type == "parenthesized_expression" and remaining[0].start_byte == end:
            end = remaining.pop(0).end_byte
        if remaining and (len(remaining) != 1 or remaining[0].type != "annotated_expression"):
            return []
        name_node = next((part for part in walk(annotation) if part.type == "user_type"), None)
        raw = source[annotation.start_byte:end].decode("utf-8", "replace")
        name = text(name_node, source).rsplit(".", 1)[-1] if name_node else raw.lstrip("@").split("(", 1)[0]
        result.append((name, raw, annotation.start_point.row + 1))
        if not remaining:
            return result
        node = remaining[0]
    return []


def _modifiers(node: Node, source: bytes) -> set[str]:
    modifiers = child(node, "modifiers")
    return {text(part, source) for part in modifiers.children
            if not part.is_named or part.type.endswith("_modifier")} if modifiers else set()


def _default(node: Node) -> bool:
    return any(part.type == "=" for part in node.children)


def _parameter(node: Node, source: bytes,
               extra: list[tuple[str, str, int]] = ()) -> tuple[str, str, list[tuple[str, str, int]]]:
    name = text(child(node, "identifier"), source)
    typ, nullable = type_name(child(node, "user_type", "nullable_type", "function_type"), source)
    anns = [*extra, *annotations(node, source)]
    if nullable:
        anns.append(("KotlinNullable", "@KotlinNullable", node.start_point.row + 1))
    following = source[node.end_byte:node.parent.end_byte] if node.parent else b""
    if _default(node) or (node.parent and node.parent.type == "function_value_parameters"
                          and re.match(rb"\s*=", following)):
        anns.append(("KotlinDefault", "@KotlinDefault", node.start_point.row + 1))
    return name, typ, anns


def file_class_name(path: str, root: Node | None = None, source: bytes = b"") -> str:
    """The JVM class that holds a Kotlin file's top-level declarations: @file:JvmName("X") gives X; otherwise the
    file name with its first ASCII letter capitalized (the rest kept), anything but letters and digits as "_", and
    "Kt" after it, as the compiler names it (EmailClient.kt -> EmailClientKt, email-client.kt -> Email_clientKt)."""
    for annotation in root.named_children if root is not None else ():
        if annotation.type != "file_annotation":
            continue
        for invocation in annotation.named_children:
            if invocation.type != "constructor_invocation" or \
                    type_name(child(invocation, "user_type"), source)[0].rsplit(".", 1)[-1] != "JvmName":
                continue
            arguments = child(invocation, "value_arguments")
            values = [item.named_children[-1] for item in arguments.named_children
                      if item.type == "value_argument" and item.named_children] if arguments else []
            if len(values) == 1 and values[0].type == "string_literal" and \
                    re.fullmatch(r'"[A-Za-z_$][\w$]*"', written := text(values[0], source)):
                return written[1:-1]
    stem = PurePosixPath(path).name.rsplit(".", 1)[0]
    prefix = re.sub(r"\W", "_", stem) or "_"
    if "a" <= prefix[0] <= "z":
        prefix = prefix[0].upper() + prefix[1:]
    return prefix + "Kt"


def parse_file(path: str, content: str) -> tuple[list[JavaClass], list[dict]]:
    original = content.encode("utf-8")
    unread: list[tuple[int, str]] = []
    parse_source = _repair(original, unread)
    root = _PARSER.parse(parse_source).root_node
    source = (original if len(original) == len(parse_source) and
              [i for i, byte in enumerate(original) if byte == 10] ==
              [i for i, byte in enumerate(parse_source) if byte == 10] else parse_source)
    issues = ([{"code": "KOTLIN_PARSE", "at": "/apis", "detail": f"Kotlin parse error in {path}"}]
              if _error_count(root) else [])
    if unread:                        # one issue per file: the lines of the context clauses that were blanked
        issues.append({"code": "KOTLIN_SYNTAX_UNREAD", "at": "/apis",
                       "detail": f"Kotlin context parameters in {path} are not read (lines "
                                 f"{', '.join(str(line) for line, _ in unread)}): {unread[0][1]}"
                                 + (f" and {len(unread) - 1} more" if len(unread) > 1 else "")})
    package = text(child(child(root, "package_header"), "qualified_identifier"), source)
    imports = {}
    wildcards = []
    for item in walk(root):
        if item.type != "import":
            continue
        declaration = text(item, source).strip().removeprefix("import ").strip()
        declaration = declaration.split(" as ", 1)[0]
        if declaration.endswith(".*"):
            wildcards.append(declaration[:-2])
        else:
            alias = re.search(r"\bas\s+([A-Za-z_]\w*)\s*$", text(item, source))
            imports[alias[1] if alias else declaration.rsplit(".", 1)[-1]] = declaration
    classes = []

    def function(member: Node) -> JavaMethod | None:
        name_node = member.child_by_field_name("name") or child(member, "identifier")
        fname = text(name_node, source)
        if not fname:
            return None
        params_node = child(member, "function_value_parameters")
        params = []
        pending = []
        for param in params_node.named_children if params_node else ():
            if param.type == "parameter_modifiers":
                pending = annotations(param, source) if child(param, "modifiers") else [
                    (text(ann, source).lstrip("@").split("(", 1)[0].rsplit(".", 1)[-1],
                     text(ann, source), ann.start_point.row + 1)
                    for ann in param.named_children if ann.type == "annotation"]
            elif param.type == "parameter":
                params.append(_parameter(param, source, pending))
                pending = []
        receiver_node = next((item for item in member.named_children
                              if item.type in {"user_type", "nullable_type"} and name_node
                              and item.end_byte <= name_node.start_byte), None)
        return_node = next((item for item in member.named_children
                            if item.type in {"user_type", "nullable_type", "function_type"}
                            and params_node and item.start_byte >= params_node.end_byte), None)
        returns = type_name(return_node, source)[0] if return_node else "void"
        extension_receiver = type_name(receiver_node, source)[0] if receiver_node else None
        return JavaMethod(fname, returns, member, annotations(member, source), params, extension_receiver,
                          this_scopes=this_scopes(child(member, "function_body"), source))

    def declaration(node: Node, parents: list[str], extra_annotations: list[tuple[str, str, int]] | None = None) -> None:
        name = text(node.child_by_field_name("name") or child(node, "identifier"), source)
        if not name:
            return
        mods = _modifiers(node, source)
        keywords = {part.type for part in node.children if not part.is_named}
        kind = ("interface_declaration" if "interface" in keywords else
                "enum_declaration" if "enum" in mods else "class_declaration")
        if re.search(r"\bannotation\b", text(child(node, "modifiers"), source)):
            kind = "annotation_type_declaration"
        clazz = JavaClass(_module(path), name, path, node.start_point.row + 1, source,
                          [*(extra_annotations or ()), *annotations(node, source)])
        clazz.node = node
        clazz.language = "kotlin"
        clazz.package = package
        clazz.qualified_name = ".".join([*parents, name])
        clazz.imports = imports.copy()
        clazz.wildcard_imports = wildcards.copy()
        clazz.kind = kind
        generics = child(node, "type_parameters")
        if generics:
            clazz.type_parameters = [text(child(param, "identifier"), source)
                                     for param in generics.named_children if param.type == "type_parameter"]
        delegation = child(node, "delegation_specifiers")
        if delegation:
            clazz.extends = text(delegation, source).lstrip(": ")
            for spec in delegation.named_children:
                target = child(spec, "constructor_invocation", "user_type")
                if target and target.type == "constructor_invocation":
                    clazz.superclass = type_name(child(target, "user_type"), source)[0]
                elif target:
                    clazz.interfaces.append(type_name(target, source)[0])
        ctor = child(node, "primary_constructor")
        parameters = child(ctor, "class_parameters")
        for param in parameters.named_children if parameters else ():
            if param.type != "class_parameter":
                continue
            pname, ptype, pans = _parameter(param, source)
            if not pname or not ({"val", "var"} & {part.type for part in param.children}):
                continue
            if not any(kind == "KotlinNullable" for kind, _, _ in pans) and not _default(param):
                pans.append(("KotlinRequired", "@KotlinRequired", param.start_point.row + 1))
            clazz.fields[pname] = ptype
            clazz.constructor_fields.add(pname)
            clazz.field_annotations[pname] = pans
            clazz.field_modifiers[pname] = {"private"} if "private" in _modifiers(param, source) else {"public"}
            if "data" in mods:
                clazz.record_fields.append((pname, ptype))
        body = child(node, "class_body", "enum_class_body")
        for member in body.named_children if body else ():
            if member.type == "function_declaration":
                parsed = function(member)
                if parsed:
                    clazz.methods.setdefault(parsed.name, []).append(parsed)
            elif member.type == "property_declaration":
                var = child(member, "variable_declaration")
                if var:
                    pname = text(child(var, "identifier"), source)
                    ptype = property_type(member, source, imports)
                    if pname:
                        clazz.fields[pname] = ptype
                        clazz.field_annotations[pname] = annotations(member, source)
                        clazz.field_modifiers[pname] = {"private"} if "private" in _modifiers(member, source) else {"public"}
            elif member.type in {"class_declaration", "object_declaration"}:
                declaration(member, [*parents, name])
            elif member.type == "companion_object":
                companion_body = child(member, "class_body")
                for companion_member in companion_body.named_children if companion_body else ():
                    if companion_member.type == "function_declaration" and (parsed := function(companion_member)):
                        clazz.methods.setdefault(parsed.name, []).append(parsed)
        classes.append(clazz)

    for index, item in enumerate(root.named_children):
        if item.type in {"class_declaration", "object_declaration"}:
            previous = root.named_children[index - 1] if index else None
            detached = (_detached_annotations(previous, source)
                        if previous and previous.type == "annotated_expression"
                        and not source[previous.end_byte:item.start_byte].strip() else [])
            declaration(item, [], detached)
    # The file class (FileKt) holds top-level functions and properties. It is made for a file with a top-level
    # function, a const, or a router { } / coRouter { } property, whose routes are read on that class.
    top_level = [item for item in root.named_children
                 if item.type == "function_declaration" or
                 item.type == "property_declaration" and re.search(r"\bconst\s+val\b|\b(?:router|coRouter)\s*\{",
                                                                   text(item, source))]
    if top_level:
        holder_name = file_class_name(path, root, source)
        holder = JavaClass(_module(path), holder_name, path, 1, source, [])
        holder.node = root
        holder.language = "kotlin"
        holder.kind = "kotlin_file"
        holder.package = package
        holder.qualified_name = holder_name
        holder.imports = imports.copy()
        holder.wildcard_imports = wildcards.copy()
        for item in top_level:
            if item.type == "function_declaration" and (parsed := function(item)):
                holder.methods.setdefault(parsed.name, []).append(parsed)
        classes.append(holder)
    return classes, issues
