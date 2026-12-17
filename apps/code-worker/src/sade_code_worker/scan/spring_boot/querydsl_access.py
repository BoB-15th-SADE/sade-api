"""Source-backed Querydsl JPA executions. Never synthesize SQL from Java expressions."""

import re
from dataclasses import replace

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.expression_types import ExpressionTypes
from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, _receiver_binding, _receiver_type, _resolve_class, _text, _walk,
)
from sade_code_worker.scan.spring_boot.jdbc_access import (
    _declaration, _expression_nodes, _local_values, _qualified_type, _values,
)
from sade_code_worker.scan.spring_boot.jpa_access import JpaCallFact, _association_target, _entity


_FACTORY = "com.querydsl.jpa.impl.JPAQueryFactory"
_QUERY = "com.querydsl.jpa.impl.JPAQuery"
_EXPRESSIONS = "com.querydsl.jpa.JPAExpressions"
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
            if (candidate := f"{package}.{name}") in {*_BUILDERS, _FACTORY, _PATH_BASE, _EXPRESSIONS}:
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
    local = _entity(classes, owner, entity_name)
    if package or local:
        return local
    # Wildcard imports can supply absent generated Q types only when unambiguous.
    candidates = [entity for prefix in owner.wildcard_imports
                  if (entity := _entity(classes, owner, f"{prefix}.{name[1:]}"))]
    return candidates[0] if len(candidates) == 1 else None


def _chain(receiver: Node | None, owner: JavaClass, method: JavaMethod, write: bool,
           classes: dict[tuple[str, str], JavaClass]) -> tuple[Node, str, list[tuple[str, Node]], bool] | None:
    """Follow only Querydsl fluent steps and local declarations back to their typed origin."""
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


def _subquery_steps(node: Node, owner: JavaClass, method: JavaMethod,
                    classes: dict[tuple[str, str], JavaClass]) -> list[tuple[str, Node]]:
    """Recognize a detached JPAExpressions chain, never a similarly named application method."""
    steps = []
    while node and node.type == "method_invocation":
        name = _text(node.child_by_field_name("name"), owner.source)
        if name not in _READ_STEPS:
            return []
        steps.append((name, node))
        node = node.child_by_field_name("object")
    if not node or not steps or steps[-1][0] not in _SELECT:
        return []
    written = _text(node, owner.source)
    if (_qualified(owner, written) != _EXPRESSIONS or _receiver_type(owner, method, node, owner.source)
            or (written == "JPAExpressions" and _resolve_class(classes, owner, written))):
        return []
    steps.reverse()
    return steps


def _expression_sources(args: list[Node], aliases: dict[str, JavaClass], owner: JavaClass,
                        method: JavaMethod, classes: dict[tuple[str, str], JavaClass],
                        join_tables: list[dict], depth: int) -> tuple[list[JavaClass], bool]:
    """Follow to-one projections such as post.category.name, including local expressions."""
    result = []
    subqueries = []

    def boundary(node: Node) -> bool:
        if node.type != "method_invocation":
            return False
        name = _text(node.child_by_field_name("name"), owner.source)
        if (name in {"fetch", "fetchOne", "fetchFirst"} and not _values(node.child_by_field_name("arguments"))
                and _chain(node.child_by_field_name("object"), owner, method, False, classes)):
            return True  # Values from a previous execution are inputs, not another FROM clause.
        # A local detached query could have been mutated since its declaration.
        if (name in _READ_STEPS and any(arg.start_byte <= node.start_byte < arg.end_byte for arg in args)
                and (steps := _subquery_steps(node, owner, method, classes))):
            subqueries.append(steps)
            return True
        return False

    for node in _expression_nodes(args, owner, method, stop_at=boundary):
        if node.type == "method_invocation" and _text(
                node.child_by_field_name("name"), owner.source) in {"from", "selectFrom"}:
            return [], False
        if node.type != "field_access":
            continue
        base = _text(node.child_by_field_name("object"), owner.source)
        field = _text(node.child_by_field_name("field"), owner.source)
        if base not in aliases:
            continue
        mapping = aliases[base].field_annotations.get(field, [])
        annotations = {name for name, _, _ in mapping}
        if not annotations & {"ManyToOne", "OneToOne", "OneToMany", "ManyToMany"}:
            continue
        entity, join, resolved = _association_target(classes, aliases[base], field)
        parent = node.parent
        if not resolved or join or not entity or not parent:
            return [], False
        # The owning side can read the primary key and test nullability using its own FK.
        owns_fk = (annotations & {"ManyToOne", "OneToOne"} and "JoinColumn" in annotations
                   and not any(re.search(r"\b(?:mappedBy|referencedColumnName)\s*=", raw) for _, raw, _ in mapping))
        if (owns_fk and parent.type == "method_invocation"
                and _text(parent.child_by_field_name("name"), owner.source) in {"isNull", "isNotNull"}):
            continue
        if parent.type != "field_access":
            return [], False
        attribute = _text(parent.child_by_field_name("field"), owner.source)
        if owns_fk and any(name == "Id" for name, _, _ in entity.field_annotations.get(attribute, [])):
            continue
        if (attribute not in entity.fields or attribute == "id"
                or any(name in {"Id", "EmbeddedId", "ManyToOne", "OneToOne", "OneToMany", "ManyToMany"}
                       for name, _, _ in entity.field_annotations.get(attribute, []))):
            return [], False
        result.append(entity)
    for steps in subqueries:
        if depth >= 8:
            return [], False
        nested, complete = _query_sources(steps, owner, method, classes, aliases.copy(), join_tables, depth + 1)
        if not complete:
            return [], False
        result.extend(nested)
    return result, True


def _query_sources(steps: list[tuple[str, Node]], owner: JavaClass, method: JavaMethod,
                   classes: dict[tuple[str, str], JavaClass], aliases: dict[str, JavaClass],
                   join_tables: list[dict], depth: int = 0) -> tuple[list[JavaClass], bool]:
    complete = True
    refs = []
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
            if not any(ref is entity for ref in refs):
                refs.append(entity)
            aliases[_text(path, owner.source)] = entity
            if name in _JOINS and len(args) == 2:
                aliases[_text(args[1], owner.source)] = entity
    additional, resolved = _expression_sources(expressions, aliases, owner, method, classes, join_tables, depth)
    write = any(name in _DML for name, _ in steps)
    complete = bool(refs) and complete and resolved and (not additional or not write)
    if not write:
        for entity in additional:
            if not any(ref is entity for ref in refs):
                refs.append(entity)
    return refs, complete


def _read_origins(receiver: Node, owner: JavaClass, method: JavaMethod) -> list[Node]:
    """Accept only direct assignments in both arms of one dominating if/else, with no later mutation."""
    if receiver.type != "identifier" or _qualified(owner, _receiver_type(owner, method, receiver, owner.source)) != _QUERY:
        return [receiver]
    values = _local_values(receiver, owner, method)
    if len(values) < 2:
        return [receiver]
    if len(values) != 2:
        return []
    blocks = []
    for value in values:
        assignment = value.parent
        if assignment.type != "assignment_expression" or assignment.parent.type != "expression_statement":
            return []
        block = assignment.parent.parent
        if block.type != "block" or block.parent.type != "if_statement":
            return []
        blocks.append(block)
    branch = blocks[0].parent
    if blocks != [branch.child_by_field_name("consequence"), branch.child_by_field_name("alternative")]:
        return []
    scope = receiver.parent
    while scope and scope.type != "block":
        scope = scope.parent
    if branch.parent != scope:
        return []
    variable = _text(receiver, owner.source)
    second_write = values[1].parent.child_by_field_name("left")
    if any(node.type == "identifier" and values[0].end_byte <= node.start_byte < receiver.start_byte
           and node != second_write and _text(node, owner.source) == variable
           and node not in (node.parent.child_by_field_name("name"), node.parent.child_by_field_name("field"))
           for node in _walk(method.node)):
        return []
    return values


def querydsl_call(call: Node, owner: JavaClass, method: JavaMethod,
                  classes: dict[tuple[str, str], JavaClass]) -> JpaCallFact | None:
    terminal = _text(call.child_by_field_name("name"), owner.source)
    if terminal not in {"fetch", "fetchOne", "fetchFirst", "execute"} or _values(call.child_by_field_name("arguments")):
        return None
    receiver = call.child_by_field_name("object")
    if receiver is None:
        return None
    write = terminal == "execute"
    origins = [receiver] if write else _read_origins(receiver, owner, method)
    refs = []
    join_tables = []
    sources = []
    complete = bool(origins)
    builder = _QUERY
    for origin in origins or [receiver]:
        chain = _chain(origin, owner, method, write, classes)
        if not chain:
            if len(origins) == 1:
                return None
            complete = False
            continue
        root, builder, steps, known = chain
        source = owner.source_ref(root.start_point.row + 1)
        if source not in sources:
            sources.append(source)
        entities, resolved = _query_sources(steps, owner, method, classes, {}, join_tables)
        complete &= known and resolved
        for entity in entities:
            if not any(ref is entity for ref in refs):
                refs.append(entity)
    command = next((action.upper() for action, clause in _DML.items() if clause == builder), "SELECT")
    operation = "read" if command == "SELECT" else "write"
    return JpaCallFact("jpa", operation, None, None,
                       {"type_name": builder, "method_name": terminal},
                       refs[0] if len(refs) == 1 and complete else None,
                       sources or [owner.source_ref(receiver.start_point.row + 1)],
                       jpql_refs=tuple((entity, operation) for entity in refs), jpql_join_tables=tuple(join_tables),
                       jpql_complete=complete, command=command)
