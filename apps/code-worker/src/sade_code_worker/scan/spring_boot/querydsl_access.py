"""Source-backed Querydsl JPA executions. Never synthesize SQL from Java expressions."""

import re
from dataclasses import replace

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.expression_types import ExpressionTypes
from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, _receiver_binding, _receiver_type, _resolve_class, _text, _walk,
)
from sade_code_worker.scan.spring_boot.jdbc_access import _declaration, _expression_nodes, _qualified_type, _values
from sade_code_worker.scan.spring_boot.jpa_access import JpaCallFact, _association_target, _entity


_FACTORY = "com.querydsl.jpa.impl.JPAQueryFactory"
_QUERY = "com.querydsl.jpa.impl.JPAQuery"
_DML = {"update": "com.querydsl.jpa.impl.JPAUpdateClause", "delete": "com.querydsl.jpa.impl.JPADeleteClause"}
_BUILDERS = {_QUERY, *_DML.values()}
_JOINS = {"join", "innerJoin", "leftJoin", "rightJoin", "fullJoin"}
_PATH_BASE = "com.querydsl.core.types.dsl.EntityPathBase"
_SELECT = {"select", "selectDistinct", "selectFrom", "selectOne", "selectZero", "from", "query"}
_MODIFIERS = {"where", "groupBy", "having", "orderBy", "distinct", "limit", "offset", "restrict",
              "setHint", "setLockMode", "setFlushMode", "fetchJoin", "fetchAll", "on"}
_READ_STEPS = _SELECT | _MODIFIERS | _JOINS
_WRITE_STEPS = {"set", "setNull", "where", *_DML}


def _qualified(owner: JavaClass, declared: str | None) -> str | None:
    name = _qualified_type(owner, declared)
    if name and "." not in name:
        for package in owner.wildcard_imports:
            if (candidate := f"{package}.{name}") in {*_BUILDERS, _FACTORY, _PATH_BASE}:
                return candidate
    return name


def _receiver(receiver: Node, owner: JavaClass, method: JavaMethod,
              classes: dict[tuple[str, str], JavaClass]) -> tuple[JavaClass, str | None]:
    """Inherited fields use the declaring class's imports, unless shadowed locally."""
    declared = _receiver_type(owner, method, receiver, owner.source)
    if declared or not owner.superclass:
        return owner, declared
    if receiver.type == "identifier":
        name = _text(receiver, owner.source)
    elif receiver.type == "field_access" and _text(receiver.child_by_field_name("object"), owner.source) == "this":
        name = _text(receiver.child_by_field_name("field"), owner.source)
    else:
        return owner, None
    for base in ExpressionTypes(classes).chain(owner):
        if name in base.fields:
            modifiers = base.field_modifiers.get(name, set())
            if "private" in modifiers or (base.package != owner.package and not modifiers & {"public", "protected"}):
                break
            # Reuse lexical binding for var locals, lambda parameters and nested blocks.
            scope = replace(owner, fields=base.fields)
            _, bound_field = _receiver_binding(scope, method, receiver, owner.source)
            if bound_field == name:
                return base, base.fields[name]
            break
    return owner, None


def _path_type(path: Node, owner: JavaClass, method: JavaMethod, declared: str | None) -> str | None:
    if declared:
        return declared
    if path.type == "identifier":
        name = _text(path, owner.source)
        local = _declaration(name, path, owner, method)
        if local and local[0] == "var" and local[1] and local[1].type == "field_access":
            return _text(local[1].child_by_field_name("object"), owner.source)
        imports = owner.static_imports.get(name, [])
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


def _chain(call: Node, owner: JavaClass, method: JavaMethod, write: bool,
           classes: dict[tuple[str, str], JavaClass]) -> tuple[Node, str, list[tuple[str, Node]], bool] | None:
    """Follow only Querydsl fluent steps and local declarations back to their typed origin."""
    receiver = call.child_by_field_name("object")
    steps = []
    complete = True
    while receiver:
        if receiver.type == "method_invocation":
            name = _text(receiver.child_by_field_name("name"), owner.source)
            if name not in (_WRITE_STEPS if write else _READ_STEPS):
                return None
            steps.append((name, receiver))
            receiver = receiver.child_by_field_name("object")
            continue
        context, written = _receiver(receiver, owner, method, classes)
        declared = _qualified_type(context, written)
        root = _qualified(context, declared)
        if root != declared and _resolve_class(classes, context, declared):
            return None  # A source type shadows the Querydsl wildcard import.
        if receiver.type == "identifier" and (root is None or root in _BUILDERS):
            variable = _text(receiver, owner.source)
            local = _declaration(variable, receiver, owner, method)
            # A self-assignment (query = query.where(...)) cannot be its own origin.
            if (local and local[1] and local[1].end_byte <= receiver.start_byte
                    and _qualified(owner, local[0]) in {"var", *_BUILDERS}):
                # A mutable builder used between creation and execution may have acquired more sources.
                if any(node.type == "identifier" and local[1].end_byte <= node.start_byte < receiver.start_byte
                       and _text(node, owner.source) == variable for node in _walk(method.node)):
                    complete = False
                receiver = local[1]
                continue
        steps.reverse()
        if root == _FACTORY and steps:
            first = steps[0][0]
            root = _QUERY if first in _SELECT else _DML.get(first)
        if root not in (_DML.values() if write else {_QUERY}):
            return None
        return receiver, root, steps, complete
    return None


def _expression_sources(args: list[Node], aliases: dict[str, JavaClass], owner: JavaClass,
                        method: JavaMethod, classes: dict[tuple[str, str], JavaClass]) -> tuple[list[JavaClass], bool]:
    """Follow to-one projections such as post.category.name, including local expressions."""
    result = []
    for node in _expression_nodes(args, owner, method):
        if node.type == "method_invocation" and _text(
                node.child_by_field_name("name"), owner.source) in {"from", "selectFrom"}:
            return [], False
        if node.type != "field_access":
            continue
        base = _text(node.child_by_field_name("object"), owner.source)
        field = _text(node.child_by_field_name("field"), owner.source)
        if base not in aliases:
            continue
        annotations = {name for name, _, _ in aliases[base].field_annotations.get(field, [])}
        if not annotations & {"ManyToOne", "OneToOne", "OneToMany", "ManyToMany"}:
            continue
        entity, join, resolved = _association_target(classes, aliases[base], field)
        parent = node.parent
        if not resolved or join or not entity or not parent or parent.type != "field_access":
            return [], False
        # Access to an identifier may read just the FK. Do not infer a join in that case.
        attribute = _text(parent.child_by_field_name("field"), owner.source)
        if (attribute not in entity.fields or attribute == "id"
                or any(name in {"Id", "EmbeddedId", "ManyToOne", "OneToOne", "OneToMany", "ManyToMany"}
                       for name, _, _ in entity.field_annotations.get(attribute, []))):
            return [], False
        result.append(entity)
    return result, True


def querydsl_call(call: Node, owner: JavaClass, method: JavaMethod,
                  classes: dict[tuple[str, str], JavaClass]) -> JpaCallFact | None:
    terminal = _text(call.child_by_field_name("name"), owner.source)
    if terminal not in {"fetch", "fetchOne", "fetchFirst", "execute"} or _values(call.child_by_field_name("arguments")):
        return None
    chain = _chain(call, owner, method, terminal == "execute", classes)
    if not chain:
        return None
    receiver, builder, steps, complete = chain
    command = next((action.upper() for action, clause in _DML.items() if clause == builder), "SELECT")
    operation = "read" if command == "SELECT" else "write"
    refs = []
    aliases = {}
    join_tables = []
    expressions = []
    for name, step in steps:
        args = _values(step.child_by_field_name("arguments"))
        if name not in {"selectFrom", "from", *_JOINS, *_DML}:
            expressions.extend(args)
            continue
        # An association join's optional second argument binds a name, never another table.
        paths = args[:1] if name in _JOINS else args
        for path in paths:
            base = _text(path.child_by_field_name("object"), owner.source)
            if name in _JOINS and base in aliases:
                field = _text(path.child_by_field_name("field"), owner.source)
                entity, join_table, resolved = _association_target(classes, aliases[base], field)
                complete &= resolved
                if join_table and join_table not in join_tables:
                    join_tables.append(join_table)
            else:
                context, declared = _receiver(path, owner, method, classes)
                entity = _path_entity(classes, context, _path_type(path, owner, method, declared))
            if entity is None:
                complete = False
                continue
            if not any(ref is entity for ref, _ in refs):
                refs.append((entity, operation))
            aliases[_text(path, owner.source)] = entity
            if name in _JOINS and len(args) == 2:
                aliases[_text(args[1], owner.source)] = entity
    additional, resolved = _expression_sources(expressions, aliases, owner, method, classes)
    complete = bool(refs) and complete and resolved and (not additional or operation == "read")
    if operation == "read":
        for entity in additional:
            if not any(ref is entity for ref, _ in refs):
                refs.append((entity, "read"))
    return JpaCallFact("jpa", operation, None, None,
                       {"type_name": builder, "method_name": terminal},
                       refs[0][0] if len(refs) == 1 and complete else None,
                       [owner.source_ref(receiver.start_point.row + 1)],
                       jpql_refs=tuple(refs), jpql_join_tables=tuple(join_tables),
                       jpql_complete=complete, command=command)
