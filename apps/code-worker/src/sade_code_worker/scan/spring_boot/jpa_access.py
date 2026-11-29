"""Source-backed EntityManager and Hibernate Session execution facts."""

import re
from dataclasses import dataclass

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, JavaSymbols, _annotation_attribute, _receiver_type,
    _resolve_class, _text,
)
from sade_code_worker.scan.spring_boot.jdbc_access import (
    _declaration, _qualified_type, _sql_details,
)


_MANAGERS = {"jakarta.persistence.EntityManager": "jpa",
             "javax.persistence.EntityManager": "jpa", "org.hibernate.Session": "hibernate"}
_DIRECT = {"persist": "write", "merge": "write", "remove": "write",
           "find": "read", "refresh": "read", "get": "read",
           "save": "write", "update": "write", "delete": "write"}
_QUERY_CREATION = {"createQuery": "jpql", "createMutationQuery": "jpql",
                   "createSelectionQuery": "jpql", "createNativeQuery": "sql",
                   "createNativeMutationQuery": "sql", "createSQLQuery": "sql",
                   "createNamedQuery": None, "createNamedNativeQuery": None,
                   "getNamedQuery": None, "getNamedNativeQuery": None}
_QUERY_EXECUTION = {"getResultList": "read", "getSingleResult": "read",
                    "getSingleResultOrNull": "read", "list": "read", "uniqueResult": "read",
                    "getResultStream": "read", "stream": "read", "scroll": "read",
                    "executeUpdate": "write"}
_QUERY_TYPES = {"jakarta.persistence.Query", "jakarta.persistence.TypedQuery",
                "javax.persistence.Query", "javax.persistence.TypedQuery",
                "org.hibernate.query.Query", "org.hibernate.query.NativeQuery"}


@dataclass(frozen=True)
class JpaCallFact:
    technology: str
    operation: str | None
    tables: list[dict] | None
    query: dict | None
    execution: dict[str, str]
    entity: JavaClass | None
    sources: list[dict]


def _qualified(owner: JavaClass, type_name: str | None) -> str | None:
    qualified = _qualified_type(owner, type_name)
    if qualified and "." not in qualified:
        matches = [prefix + "." + qualified for prefix in owner.wildcard_imports
                   if prefix + "." + qualified in _MANAGERS.keys() | _QUERY_TYPES]
        return matches[0] if len(matches) == 1 else qualified
    return qualified


def _entity(classes: dict[tuple[str, str], JavaClass], owner: JavaClass,
            type_name: str | None) -> JavaClass | None:
    candidate = _resolve_class(classes, owner, type_name) if type_name else None
    return candidate if candidate and any(name == "Entity" for name, _, _ in candidate.annotations) else None


def _jpql_entity(classes: dict[tuple[str, str], JavaClass], owner: JavaClass,
                 statement: str) -> JavaClass | None:
    if re.search(r"\bJOIN\b|,", statement, re.I):
        return None
    match = re.search(r"\b(?:FROM|UPDATE)\s+([A-Za-z_][\w.]*)\b", statement, re.I)
    if match is None:
        return None
    name = match.group(1)
    candidates = []
    for clazz in classes.values():
        if clazz.module != owner.module or not any(a == "Entity" for a, _, _ in clazz.annotations):
            continue
        raw = next(raw for a, raw, _ in clazz.annotations if a == "Entity")
        alias = next(iter(_annotation_attribute(raw, "name")), None) or clazz.name
        if name in {alias, clazz.qualified_name, ".".join(filter(None, (clazz.package, clazz.qualified_name)))}:
            candidates.append(clazz)
    return candidates[0] if len(candidates) == 1 else None


class JpaIndex:
    def __init__(self, classes: dict[tuple[str, str], JavaClass]):
        self.classes = classes

    def call(self, call: Node, owner: JavaClass, method: JavaMethod,
             constants: JavaSymbols) -> JpaCallFact | None:
        name = _text(call.child_by_field_name("name"), owner.source)
        receiver = call.child_by_field_name("object")
        if receiver is None:
            return None
        receiver_type = _qualified(owner, _receiver_type(owner, method, receiver, owner.source))
        if name in _DIRECT and receiver_type in _MANAGERS:
            if name in {"get", "save", "update", "delete"} and receiver_type != "org.hibernate.Session":
                return None
            args = call.child_by_field_name("arguments")
            first = args.named_children[0] if args and args.named_children else None
            type_name = None
            if first:
                class_literal = re.fullmatch(r"([A-Za-z_][\w.]*)\.class", _text(first, owner.source))
                type_name = class_literal.group(1) if class_literal else _receiver_type(owner, method, first, owner.source)
            entity = _entity(self.classes, owner, type_name)
            return JpaCallFact(_MANAGERS[receiver_type], _DIRECT[name], None, None,
                               {"type_name": receiver_type, "method_name": name}, entity, [])
        if name not in _QUERY_EXECUTION:
            return None
        creation = receiver if receiver.type == "method_invocation" else None
        query_type = None
        if receiver.type == "identifier":
            declared = _declaration(_text(receiver, owner.source), call, owner, method)
            if declared:
                query_type = _qualified(owner, declared[0])
                creation = declared[1]
        if creation is None or creation.type != "method_invocation":
            return None
        creation_name = _text(creation.child_by_field_name("name"), owner.source)
        if creation_name not in _QUERY_CREATION:
            return None
        manager = creation.child_by_field_name("object")
        manager_type = _qualified(owner, _receiver_type(owner, method, manager, owner.source)) if manager else None
        if manager_type not in _MANAGERS:
            return None
        if query_type is not None and query_type not in _QUERY_TYPES:
            return None
        technology = _MANAGERS[manager_type]
        if query_type is None:
            query_type = ("org.hibernate.query.Query" if technology == "hibernate"
                          else manager_type.rsplit(".", 1)[0] + ".Query")
        args = creation.child_by_field_name("arguments")
        first = args.named_children[0] if args and args.named_children else None
        language = _QUERY_CREATION[creation_name]
        sql = constants.value(first, owner.source, owner) if first and language else None
        parsed_operation, tables, query = _sql_details(sql)
        entity = None
        if query:
            query["language"] = language
            if language == "jpql":
                entity = _jpql_entity(self.classes, owner, query["statement"])
                tables = None
        operation = parsed_operation if parsed_operation == _QUERY_EXECUTION[name] else _QUERY_EXECUTION[name]
        sources = [owner.source_ref(creation.start_point.row + 1)]
        return JpaCallFact(technology, operation, tables, query,
                           {"type_name": query_type, "method_name": name}, entity, sources)
