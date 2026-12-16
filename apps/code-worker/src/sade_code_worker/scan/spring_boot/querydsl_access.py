"""Source-backed Querydsl JPA executions. Never synthesize SQL from Java expressions."""

import re

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, _receiver_type, _resolve_class, _text,
)
from sade_code_worker.scan.spring_boot.jdbc_access import _declaration, _qualified_type, _values
from sade_code_worker.scan.spring_boot.jpa_access import JpaCallFact, _entity


_FACTORY = "com.querydsl.jpa.impl.JPAQueryFactory"
_QUERY = "com.querydsl.jpa.impl.JPAQuery"
_PATH_BASE = "com.querydsl.core.types.dsl.EntityPathBase"
_SELECT = {"select", "selectDistinct", "selectFrom", "selectOne", "selectZero", "from", "query"}
_MODIFIERS = {"where", "groupBy", "having", "orderBy", "distinct", "limit", "offset", "restrict",
              "setHint", "setLockMode", "setFlushMode"}


def _qualified(owner: JavaClass, declared: str | None) -> str | None:
    name = _qualified_type(owner, declared)
    if name and "." not in name:
        for package in owner.wildcard_imports:
            if (candidate := f"{package}.{name}") in {_QUERY, _FACTORY, _PATH_BASE}:
                return candidate
    return name


def _path_type(path: Node, owner: JavaClass, method: JavaMethod) -> str | None:
    declared = _receiver_type(owner, method, path, owner.source)
    if declared:
        return declared
    if path.type == "identifier":
        imports = owner.static_imports.get(_text(path, owner.source), [])
        if len(imports) == 1:
            return imports[0].rsplit(".", 1)[0]
    if path.type == "field_access":
        # QUser.user (including the fully qualified form)
        return _text(path.child_by_field_name("object"), owner.source)
    return None


def _path_entity(classes: dict[tuple[str, str], JavaClass], owner: JavaClass,
                 path_type: str | None) -> JavaClass | None:
    if not path_type:
        return None
    path_type = _qualified_type(owner, path_type)
    generated = _resolve_class(classes, owner, path_type)
    if generated:
        if _qualified(generated, generated.superclass) != _PATH_BASE:
            return None
        match = re.search(r"<\s*([\w.]+)\s*>", generated.extends)
        return _entity(classes, generated, match[1]) if match else None
    # Generated sources are commonly absent. Only accept a matching @Entity in the Q type's package.
    package, _, name = path_type.rpartition(".")
    if not re.fullmatch(r"Q[A-Z]\w*", name):
        return None
    entity_name = ".".join(filter(None, (package or owner.package, name[1:])))
    return _entity(classes, owner, entity_name)


def querydsl_call(call: Node, owner: JavaClass, method: JavaMethod,
                  classes: dict[tuple[str, str], JavaClass]) -> JpaCallFact | None:
    terminal = _text(call.child_by_field_name("name"), owner.source)
    if terminal not in {"fetch", "fetchOne", "fetchFirst"} or _values(call.child_by_field_name("arguments")):
        return None
    receiver = call.child_by_field_name("object")
    chain = []
    while receiver:
        if receiver.type == "method_invocation":
            name = _text(receiver.child_by_field_name("name"), owner.source)
            if name not in _SELECT and name not in _MODIFIERS:
                return None
            chain.append((name, receiver))
            receiver = receiver.child_by_field_name("object")
            continue
        root = _qualified(owner, _receiver_type(owner, method, receiver, owner.source))
        if receiver.type == "identifier" and root in {None, _QUERY}:
            local = _declaration(_text(receiver, owner.source), receiver, owner, method)
            # A self-assignment (query = query.where(...)) cannot be its own origin.
            if (local and local[1] and local[1].end_byte <= receiver.start_byte
                    and _qualified(owner, local[0]) in {"var", _QUERY}):
                receiver = local[1]
                continue
        if root not in {_FACTORY, _QUERY} or (root == _FACTORY and (not chain or chain[-1][0] not in _SELECT)):
            return None
        break
    if receiver is None:
        return None
    refs = []
    complete = True
    for name, step in reversed(chain):
        if name not in {"selectFrom", "from"}:
            continue
        for path in _values(step.child_by_field_name("arguments")):
            entity = _path_entity(classes, owner, _path_type(path, owner, method))
            if entity is None:
                complete = False
            elif not any(ref is entity for ref, _ in refs):
                refs.append((entity, "read"))
    return JpaCallFact("jpa", "read", None, None,
                       {"type_name": _QUERY, "method_name": terminal},
                       refs[0][0] if len(refs) == 1 and complete else None,
                       [owner.source_ref(receiver.start_point.row + 1)],
                       jpql_refs=tuple(refs), jpql_complete=bool(refs) and complete, command="SELECT")
