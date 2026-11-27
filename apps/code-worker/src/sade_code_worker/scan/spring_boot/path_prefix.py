"""Global path prefixes: addPathPrefix(prefix, predicate) in WebMvcConfigurer.configurePathMatch or
WebFluxConfigurer.configurePathMatching. Spring prefixes an annotated controller with the first rule whose
handler-type predicate matches it."""

import re
from dataclasses import dataclass

from .java_mapping import JavaClass, JavaSymbols, _resolve_class, _text, _walk


@dataclass
class PrefixRule:
    owner: JavaClass
    line: int
    text: str
    prefix: str | None                                    # None: not a constant
    predicate: tuple[str, list[str]] | None               # (any | annotation | package | assignable, names); None: unknown


def _class_names(code: str) -> list[str]:
    return [name.rsplit(".", 1)[-1] for name in re.findall(r"([\w.]+?)\.class\b", code)]


def _predicate(code: str, owner: JavaClass, classes: dict) -> tuple[str, list[str]] | None:
    compact = re.sub(r"\s+", "", code)
    if re.search(r"\.(and|or|negate)\(|!", compact):
        return None
    match = re.fullmatch(r"(?:HandlerTypePredicate\.)?(forAnnotation|forBasePackage|forBasePackageClass|forAssignableType)\((.*)\)",
                         compact)
    if match:
        kind, inner = match.groups()
        parts = inner.split(",")
        if kind == "forBasePackage":
            names = re.findall(r'"([^"]*)"', inner)
            return ("package", names) if names and len(names) == len(parts) else None
        names = _class_names(inner)
        if not names or len(names) != len(parts):
            return None
        if kind == "forBasePackageClass":
            found = [_resolve_class(classes, owner, name) for name in names]
            return ("package", [clazz.package for clazz in found]) if all(found) else None
        return ("annotation" if kind == "forAnnotation" else "assignable"), names
    match = re.fullmatch(r"\(?(\w+)(?::[\w<>?.,]+)?\)?->(.*)", compact)
    if match:
        variable, body = match.groups()
        if body == "true":
            return "any", []
        annotation = re.fullmatch(re.escape(variable) + r"\.isAnnotationPresent\(([\w.]+?)\.class\)", body)
        if annotation:
            return "annotation", [annotation.group(1).rsplit(".", 1)[-1]]
    return None


def path_prefix_rules(classes: dict, constants: JavaSymbols) -> list[PrefixRule]:
    rules = []
    for clazz in sorted(classes.values(), key=lambda item: (item.file, item.line)):
        for name in ("configurePathMatch", "configurePathMatching"):
            for method in clazz.methods.get(name, []):
                body = method.node.child_by_field_name("body")
                for call in _walk(body) if body else []:
                    if call.type != "method_invocation" or _text(call.child_by_field_name("name"), clazz.source) != "addPathPrefix":
                        continue
                    args = call.child_by_field_name("arguments")
                    values = [item for item in args.named_children if "comment" not in item.type] if args else []
                    if len(values) != 2:
                        continue
                    rules.append(PrefixRule(clazz, call.start_point.row + 1, _text(call, clazz.source),
                                            constants.value(values[0], clazz.source, clazz),
                                            _predicate(_text(values[1], clazz.source), clazz, classes)))
    return rules


def _lineage(clazz: JavaClass, classes: dict) -> list[JavaClass]:
    found, todo = [], [clazz]
    while todo and len(found) < 20:
        current = todo.pop()
        if current in found:
            continue
        found.append(current)
        todo.extend(parent for name in [current.superclass, *current.interfaces] if name
                    for parent in [_resolve_class(classes, current, name)] if parent)
    return found


def _matches(predicate: tuple[str, list[str]], clazz: JavaClass, classes: dict, composed: dict) -> bool:
    kind, names = predicate
    if kind == "any":
        return True
    if kind == "package":
        return any(clazz.package == name.rstrip(".") or clazz.package.startswith(name.rstrip(".") + ".") for name in names)
    lineage = _lineage(clazz, classes)
    if kind == "assignable":
        return any(item.name in names for item in lineage)
    present = set()
    for item in lineage:
        for name, _, _ in item.annotations:
            present.add(name)
            present.update(meta for meta, _, _ in composed.get(name, ([], ""))[0])
    if "RestController" in present:
        present |= {"Controller", "ResponseBody"}
    return bool(present & set(names))


def prefix_for(clazz: JavaClass, rules: list[PrefixRule], in_scope, classes: dict,
               composed: dict) -> tuple[PrefixRule | None, bool]:
    """(rule, resolved): the first rule whose predicate matches. A rule that cannot be read stops the search
    (Spring might apply it), so the caller lists the path without a prefix and reports it."""
    for rule in rules:
        if not in_scope(rule.owner):
            continue
        if rule.prefix is None or rule.predicate is None:
            return rule, False
        if _matches(rule.predicate, clazz, classes, composed):
            return rule, True
    return None, True
