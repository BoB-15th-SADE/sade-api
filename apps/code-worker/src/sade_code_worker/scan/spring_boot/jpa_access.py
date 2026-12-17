"""Source-backed EntityManager and Hibernate Session execution facts."""

import re
from dataclasses import dataclass

from sqlglot import exp, parse
from sqlglot.errors import ErrorLevel, ParseError, TokenError
from tree_sitter import Node

from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, JavaSymbols, _annotation_attribute, _receiver_type,
    _resolve_class, _text,
)
from sade_code_worker.scan.spring_boot.jdbc_access import (
    _declaration, _qualified_type, _sql_details,
)
from sade_code_worker.scan.spring_boot.sql_statements import analyze_sql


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
    jpql_refs: tuple[tuple[JavaClass, str], ...] = ()
    jpql_join_tables: tuple[dict, ...] = ()
    jpql_complete: bool = False
    command: str | None = None  # Querydsl constructs a JPQL command without a literal query.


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


def _association_target(classes: dict[tuple[str, str], JavaClass], source: JavaClass | None,
                        field: str) -> tuple[JavaClass | None, dict | None, bool]:
    """Resolve a JPA relation and any intermediary table shared by JPQL and Querydsl joins."""
    if not source or field not in source.fields:
        return None, None, False
    field_annotations = source.field_annotations.get(field, [])
    annotations = {name for name, _, _ in field_annotations}
    if not annotations & {"ManyToOne", "OneToOne", "OneToMany", "ManyToMany"}:
        return None, None, False
    field_type = source.fields[field]
    collection = bool(annotations & {"OneToMany", "ManyToMany"})
    if collection:
        match = re.search(r"<\s*([A-Za-z_][\w.]*)\s*>", field_type)
        field_type = match.group(1) if match else None
    candidate = _entity(classes, source, field_type)
    join_annotation = next((raw for name, raw, _ in field_annotations if name == "JoinTable"), None)
    join_table = None
    if join_annotation:
        join_name = next(iter(_annotation_attribute(join_annotation, "name")), None)
        join_schema = next(iter(_annotation_attribute(join_annotation, "schema")), None)
        if join_name:
            join_table = {"name": join_name, "access": "read"}
            if join_schema:
                join_table["schema"] = join_schema
    # A collection may involve an implicit join table whose physical name is unknown.
    complete = join_table is not None or not (collection or join_annotation)
    if candidate and "OneToMany" in annotations and not join_annotation:
        # The foreign key may be on the child instead of in an intermediary table.
        complete = bool(annotations & {"JoinColumn", "JoinColumns"})
        inverse = next((value for name, raw, _ in field_annotations if name == "OneToMany"
                        for value in _annotation_attribute(raw, "mappedBy")), None)
        if inverse:
            owning = {name for name, _, _ in candidate.field_annotations.get(inverse, [])}
            complete = ("ManyToOne" in owning and "JoinTable" not in owning
                        and _entity(classes, candidate, candidate.fields.get(inverse)) is source)
    return candidate, join_table, candidate is not None and complete


def _jpql_refs(classes: dict[tuple[str, str], JavaClass], owner: JavaClass,
               statement: str) -> tuple[tuple[tuple[JavaClass, str], ...], tuple[dict, ...], bool]:
    normalized = re.sub(r"\bNEW\s+[A-Za-z_][\w.]*(?=\s*\()", "", statement, flags=re.I)
    normalized = re.sub(r"\bJOIN\s+FETCH\b", "JOIN", normalized, flags=re.I)
    parsed = analyze_sql(normalized)
    if len(parsed) != 1 or not parsed[0]["tables_complete"]:
        return (), (), False
    try:
        tree = parse(normalized, error_level=ErrorLevel.RAISE)[0]
    except (ParseError, TokenError, ValueError, RecursionError):
        return (), (), False
    refs = []
    join_tables = []
    complete = True
    aliases: dict[str, JavaClass] = {}
    access_by_name = {(table.get("schema"), table["name"]): table["access"]
                      for table in parsed[0]["tables"] or []}
    for table in tree.find_all(exp.Table):
        if not table.name:
            complete = False
            continue
        if table.db:
            source = aliases.get(table.db)
            candidate, join_table, resolved = _association_target(classes, source, table.name)
            complete &= resolved
            if join_table:
                join_tables.append(join_table)
            if candidate:
                refs.append((candidate, access_by_name.get((table.db, table.name), "read")))
                aliases[table.alias_or_name] = candidate
            else:
                complete = False
            continue
        name = table.name
        candidates = []
        for clazz in classes.values():
            if clazz.module != owner.module or not any(a == "Entity" for a, _, _ in clazz.annotations):
                continue
            raw = next(raw for a, raw, _ in clazz.annotations if a == "Entity")
            alias = next(iter(_annotation_attribute(raw, "name")), None) or clazz.name
            if name in {alias, clazz.qualified_name, ".".join(filter(None, (clazz.package, clazz.qualified_name)))}:
                candidates.append(clazz)
        if len(candidates) == 1:
            refs.append((candidates[0], access_by_name.get((None, name), "read")))
            aliases[table.alias_or_name] = candidates[0]
        else:
            complete = False
    # Path expressions (u.team.name) join the associated entity's table without a JOIN clause.
    if any(True for _ in tree.find_all(exp.Dot)):
        complete = False                     # a path longer than sqlglot's four column parts
    for column in tree.find_all(exp.Column):
        parts = [part.name for part in column.parts]
        if (len(parts) == 2 and isinstance(column.parent, exp.Select) and parts[0] in aliases
                and {name for name, _, _ in aliases[parts[0]].field_annotations.get(parts[1], [])}
                & {"ManyToOne", "OneToOne"}):
            parts = [*parts, ""]             # SELECT u.team: the associated entity itself is loaded
        current = aliases.get(parts[0]) if len(parts) >= 3 else None
        if current is None:
            continue
        for hop, field_name in enumerate(parts[1:-1]):
            field_annotations = current.field_annotations.get(field_name, [])
            annotations = {name for name, _, _ in field_annotations}
            field_type = current.fields.get(field_name)
            embedded = _entity(classes, current, field_type) is None and (
                annotations & {"Embedded", "EmbeddedId"} or _embeddable(classes, current, field_type))
            if embedded:
                break                        # an embedded value's columns are in the same table
            if not annotations & {"ManyToOne", "OneToOne"} or not field_type:
                complete = False             # a collection, an element collection or a field not read
                break
            target = _entity(classes, current, field_type)
            if target is None:
                complete = False
                break
            last = parts[-1]
            if hop == len(parts) - 3 and any(name in {"Id", "EmbeddedId"}
                                             for name, _, _ in target.field_annotations.get(last, [])):
                break                        # u.team.id reads the foreign key column, no join
            join_annotation = next((raw for name, raw, _ in field_annotations if name == "JoinTable"), None)
            if join_annotation:
                join_name = next(iter(_annotation_attribute(join_annotation, "name")), None)
                if not join_name:
                    complete = False
                elif {"name": join_name, "access": "read"} not in join_tables:
                    join_tables.append({"name": join_name, "access": "read"})
            if not any(entity is target for entity, _ in refs):
                refs.append((target, "read"))
            current = target
    return tuple(refs), tuple(join_tables), complete


def _embeddable(classes: dict[tuple[str, str], JavaClass], owner: JavaClass, type_name: str | None) -> bool:
    candidate = _resolve_class(classes, owner, type_name) if type_name else None
    return bool(candidate and any(name == "Embeddable" for name, _, _ in candidate.annotations))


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
        jpql_refs = ()
        jpql_join_tables = ()
        jpql_complete = False
        if query:
            query["language"] = language
            if language == "jpql":
                jpql_refs, jpql_join_tables, jpql_complete = _jpql_refs(
                    self.classes, owner, query["statement"])
                entity = jpql_refs[0][0] if jpql_complete and len(jpql_refs) == 1 else None
                tables = None
        operation = parsed_operation or _QUERY_EXECUTION[name]
        sources = [owner.source_ref(creation.start_point.row + 1)]
        return JpaCallFact(technology, operation, tables, query,
                           {"type_name": query_type, "method_name": name}, entity, sources,
                           jpql_refs, jpql_join_tables, jpql_complete)
