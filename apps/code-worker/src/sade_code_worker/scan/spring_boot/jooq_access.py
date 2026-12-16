"""Source-backed execution of Java jOOQ DSLContext query chains."""

import re
from dataclasses import dataclass, field

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, JavaSymbols, _children, _receiver_binding, _receiver_type, _resolve_class, _text, _walk,
)
from sade_code_worker.scan.spring_boot.jdbc_access import (
    JdbcCallFact, _datasource_name, _expression_nodes, _qualified_type, _values,
)
from sade_code_worker.scan.spring_boot.sql_statements import operation_for, physical_tables


_CONTEXT = "org.jooq.DSLContext"
_DSL = "org.jooq.impl.DSL"
_COMMANDS = {
    "select": "SELECT", "selectDistinct": "SELECT", "selectFrom": "SELECT",
    "selectOne": "SELECT", "selectCount": "SELECT", "selectZero": "SELECT",
    "insertInto": "INSERT", "update": "UPDATE", "deleteFrom": "DELETE", "delete": "DELETE",
}
_TERMINALS = {
    "execute", "executeAsync", "fetch", "fetchOne", "fetchSingle", "fetchAny", "fetchOptional",
    "fetchInto", "fetchOneInto", "fetchSingleInto", "fetchAnyInto", "fetchOptionalInto",
    "fetchMap", "fetchGroups", "fetchArray", "fetchSet", "fetchLazy", "fetchStream", "fetchAsync",
    "fetchResultSet", "stream", "collect",
}
_STEPS = {
    "where", "and", "or", "orderBy", "limit", "offset", "groupBy", "having", "forUpdate",
    "values", "valuesOfRows", "set", "setNull", "columns", "defaultValues", "returning",
    "returningResult", "onDuplicateKeyUpdate", "onDuplicateKeyIgnore", "onConflict", "doNothing",
    "doUpdate", "setExcluded", "on", "using", "onKey",
}
_SOURCES = {
    "from", "join", "innerJoin", "leftJoin", "leftOuterJoin", "rightJoin", "rightOuterJoin",
    "fullJoin", "fullOuterJoin", "crossJoin", "naturalJoin", "leftSemiJoin", "leftAntiJoin",
}


def _name(node: Node, owner: JavaClass) -> str:
    return _text(node.child_by_field_name("name"), owner.source)


def _dsl_call(node: Node, owner: JavaClass, name: str) -> bool:
    if node.type != "method_invocation" or _name(node, owner) != name:
        return False
    receiver = node.child_by_field_name("object")
    if receiver:
        qualified = _qualified_type(owner, _text(receiver, owner.source))
        return qualified == _DSL or (qualified == "DSL" and "org.jooq.impl" in owner.wildcard_imports)
    if name in owner.methods:
        return False
    explicit = owner.static_imports.get(name)
    return explicit == [_DSL + "." + name] if explicit else _DSL + ".*" in owner.static_imports.get("*", [])


def _identifier(node: Node, owner: JavaClass, constants: JavaSymbols) -> dict | None:
    if _dsl_call(node, owner, "name"):
        parts = [constants.value(arg, owner.source, owner)
                 for arg in _values(node.child_by_field_name("arguments"))]
    else:
        raw = constants.value(node, owner.source, owner)
        parts = raw.split(".") if raw else []
    if len(parts) not in (1, 2) or not all(re.fullmatch(r"[A-Za-z_][\w$]*", part or "") for part in parts):
        return None
    return {"name": parts[-1], "schema": parts[0]} if len(parts) == 2 else {"name": parts[0]}


def _local_value(node: Node, owner: JavaClass, method: JavaMethod) -> Node | None:
    """Return the initializer, the name itself for an uncertain local, or None for a non-local."""
    name = _text(node, owner.source)
    child = node
    while (scope := child.parent) and scope != method.node:
        if scope.type == "block":
            for decl in _children(scope, "local_variable_declaration"):
                if decl.end_byte > node.start_byte:
                    break
                for var in _children(decl, "variable_declarator"):
                    if _name(var, owner) != name:
                        continue
                    if any(part.type == "assignment_expression" and decl.end_byte <= part.start_byte < node.start_byte
                           and _text(part.child_by_field_name("left"), owner.source) == name for part in _walk(scope)):
                        return node
                    return var.child_by_field_name("value") or node
        child = scope
    return None


def _schema_reference(clazz: JavaClass) -> Node | None:
    # Generated getSchema() typically returns "aliased() ? null : Sales.SALES".
    methods = clazz.methods.get("getSchema", [])
    if len(methods) != 1:
        return None
    body = methods[0].node.child_by_field_name("body")
    statements = _values(body)
    if len(statements) != 1 or statements[0].type != "return_statement" or not _values(statements[0]):
        return None
    value = _values(statements[0])[0]
    if value.type == "ternary_expression":
        null = value.child_by_field_name("consequence")
        condition = _text(value.child_by_field_name("condition"), clazz.source)
        if null and null.type == "null_literal" and condition in {"aliased()", "this.aliased()"}:
            return value.child_by_field_name("alternative")
        return None
    return value


@dataclass
class _Tables:
    classes: dict[tuple[str, str], JavaClass]
    constants: JavaSymbols
    sources: list[dict] = field(default_factory=list)

    def _field(self, node: Node, owner: JavaClass) -> tuple[Node, JavaClass] | None:
        prefix, _, name = _text(node, owner.source).rpartition(".")
        if prefix:
            candidates = [owner.imports.get(prefix, prefix)]
        elif name in owner.fields:
            candidates = [owner.qualified_name]
        else:
            imports = owner.static_imports.get(name) or owner.static_imports.get("*", [])
            candidates = [item.rsplit(".", 1)[0] for item in imports]
        matches = []
        for candidate in candidates:
            clazz = _resolve_class(self.classes, owner, candidate)
            if not clazz or not clazz.node or not {"static", "final"} <= clazz.field_modifiers.get(name, set()):
                continue
            body = clazz.node.child_by_field_name("body")
            for decl in _children(body, "field_declaration") if body else []:
                for var in _children(decl, "variable_declarator"):
                    if _name(var, clazz) == name and (value := var.child_by_field_name("value")):
                        matches.append((value, clazz))
        return matches[0] if len(matches) == 1 else None

    def _constructor(self, node: Node, owner: JavaClass, base: str) -> tuple[JavaClass, list[Node]] | None:
        if node.type != "object_creation_expression" or _values(node.child_by_field_name("arguments")):
            return None
        clazz = _resolve_class(self.classes, owner, _text(node.child_by_field_name("type"), owner.source))
        if not clazz or not clazz.node or _qualified_type(clazz, clazz.superclass) != "org.jooq.impl." + base:
            return None
        body = clazz.node.child_by_field_name("body")
        for ctor in _children(body, "constructor_declaration") if body else []:
            if _values(ctor.child_by_field_name("parameters")):
                continue
            block = ctor.child_by_field_name("body")
            for invocation in _children(block, "explicit_constructor_invocation") if block else []:
                args = _values(invocation.child_by_field_name("arguments"))
                if args:
                    self.sources.append(clazz.source_ref(invocation.start_point.row + 1))
                    return clazz, args
        return None

    def _schema(self, node: Node, owner: JavaClass) -> str | None:
        if _dsl_call(node, owner, "schema"):
            args = _values(node.child_by_field_name("arguments"))
            if len(args) != 1:
                return None
        else:
            ref = self._field(node, owner)
            generated = self._constructor(*ref, "SchemaImpl") if ref else None
            if not generated:
                return None
            owner, args = generated
        schema = _identifier(args[0], owner, self.constants)
        return schema["name"] if schema and "schema" not in schema else None

    def resolve(self, node: Node, owner: JavaClass, method: JavaMethod | None) -> dict | None:
        # Trace aliases and generated forwarding fields (Tables.ORDERS -> Orders.ORDERS).
        # A repeated reference may be cyclic in incomplete source snapshots.
        seen = set()
        while node not in seen:
            seen.add(node)
            if node.type == "method_invocation" and _name(node, owner) == "as":
                if not (receiver := node.child_by_field_name("object")):
                    return None
                node = receiver
            elif node.type in {"identifier", "field_access"}:
                if method and node.type == "identifier":
                    local = _local_value(node, owner, method)
                    if local == node:
                        return None
                    if local is not None:
                        node = local
                        continue
                    declared, field_name = _receiver_binding(owner, method, node, owner.source)
                    if declared and not field_name:
                        return None
                ref = self._field(node, owner)
                if not ref:
                    return None
                node, owner = ref
                method = None
                self.sources.append(owner.source_ref(node.start_point.row + 1))
            elif _dsl_call(node, owner, "table"):
                args = _values(node.child_by_field_name("arguments"))
                return _identifier(args[0], owner, self.constants) if len(args) == 1 else None
            else:
                generated = self._constructor(node, owner, "TableImpl")
                if not generated:
                    return None
                clazz, args = generated
                table = _identifier(args[0], clazz, self.constants)
                if not table:
                    return None
                if "getSchema" in clazz.methods:
                    schema = _schema_reference(clazz)
                    if schema is None:
                        return None
                else:
                    schema = args[1] if len(args) >= 2 else None
                if schema and schema.type != "null_literal":
                    name = self._schema(schema, clazz)
                    if not name or table.get("schema", name) != name:
                        return None
                    table["schema"] = name
                return table
        return None


def _statement(chain: list[Node], command: str, owner: JavaClass, method: JavaMethod, tables: _Tables) -> dict:
    known = {}
    reason = None
    for i, step in enumerate(chain):
        name = _name(step, owner)
        args = _values(step.child_by_field_name("arguments"))
        # Unsupported clauses and nested queries can add tables beyond the explicit sources.
        if name in {"where", "having", "on", "and", "or"} and args and args[0].type in {
                "string_literal", "binary_expression"}:
            reason = "unresolved_query"  # Plain SQL may contain its own FROM.
        if any(nested.type == "method_invocation" and (
                _name(nested, owner) in _COMMANDS or _dsl_call(nested, owner, "condition")
                or _dsl_call(nested, owner, "sql")) for nested in _expression_nodes(args, owner, method)):
            reason = "unresolved_query"
        target = not i and (command != "SELECT" or name == "selectFrom")
        if not target and name not in _SOURCES and not (command == "DELETE" and name == "using"):
            if i and name not in _STEPS:
                reason = "unresolved_query"
            continue
        if not args:
            reason = "unresolved_query"
        for arg in args[:1] if name == "insertInto" else args:
            table = tables.resolve(arg, owner, method)
            if not table:
                reason = reason or ("unresolved_mapping" if arg.type in {"field_access", "identifier"}
                                    else "unresolved_query")
                continue
            access = operation_for(command) if target else "read"
            key = (table.get("schema"), table["name"])
            if key in known and known[key]["access"] != access:
                access = "read_write"
            known[key] = {**table, "access": access}
    statement = {"command": command, "tables_complete": bool(known and not reason),
                 "tables": list(known.values()) or None}
    if reason:
        statement["tables_incomplete_reason"] = reason
    return statement


def jooq_call(call: Node, owner: JavaClass, method: JavaMethod, constants: JavaSymbols,
              classes: dict[tuple[str, str], JavaClass]) -> JdbcCallFact | None:
    terminal = _name(call, owner)
    if terminal not in _TERMINALS:
        return None
    receiver = call.child_by_field_name("object")
    chain = []
    while receiver and receiver.type == "method_invocation":
        if _name(receiver, owner) in _TERMINALS:
            return None  # A second call on a fetched result is not another query.
        chain.append(receiver)
        receiver = receiver.child_by_field_name("object")
    if not receiver or not chain:
        return None
    context = _qualified_type(owner, _receiver_type(owner, method, receiver, owner.source))
    if context != _CONTEXT and not (context == "DSLContext" and "org.jooq" in owner.wildcard_imports):
        return None
    chain.reverse()
    command = _COMMANDS.get(_name(chain[0], owner))
    if not command:
        return None
    tables = _Tables(classes, constants)
    statements = [_statement(chain, command, owner, method, tables)]
    line = call.child_by_field_name("name").start_point.row + 1
    return JdbcCallFact(operation_for(command), physical_tables(statements), None,
                        owner.source_ref(line, f"DSLContext.{terminal}"),
                        "jooq", {"type_name": _CONTEXT, "method_name": terminal},
                        datasource_name=_datasource_name(owner, method, receiver), statements=statements,
                        table_sources=tables.sources)
