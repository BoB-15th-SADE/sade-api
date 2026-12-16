"""Source-backed execution of Java jOOQ DSLContext query chains."""

import re

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, JavaSymbols, _receiver_type, _text, _walk,
)
from sade_code_worker.scan.spring_boot.jdbc_access import (
    JdbcCallFact, _datasource_name, _qualified_type, _values,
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
    "doUpdate", "setExcluded", "from",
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


def _table(node: Node, owner: JavaClass, constants: JavaSymbols) -> dict | None:
    if not _dsl_call(node, owner, "table"):
        return None
    args = _values(node.child_by_field_name("arguments"))
    if len(args) != 1:
        return None
    if _dsl_call(args[0], owner, "name"):
        parts = [constants.value(arg, owner.source, owner)
                 for arg in _values(args[0].child_by_field_name("arguments"))]
    else:
        raw = constants.value(args[0], owner.source, owner)
        parts = raw.split(".") if raw else []
    if len(parts) not in (1, 2) or not all(re.fullmatch(r"[A-Za-z_][\w$]*", part or "") for part in parts):
        return None
    return {"name": parts[-1], "schema": parts[0]} if len(parts) == 2 else {"name": parts[0]}


def _statement(chain: list[Node], command: str, owner: JavaClass, constants: JavaSymbols) -> dict:
    statement = {"command": command, "tables_complete": False, "tables": None}
    target = None
    for i, step in enumerate(chain):
        name = _name(step, owner)
        args = _values(step.child_by_field_name("arguments"))
        # An unsupported clause or embedded query can introduce further tables.
        if i and name not in _STEPS or any(
                nested.type == "method_invocation" and _name(nested, owner) in _COMMANDS
                for arg in args for nested in _walk(arg)):
            return statement
        if name == "from" or (not i and (command != "SELECT" or name == "selectFrom")):
            if target or not args or (name != "insertInto" and len(args) != 1):
                return statement
            target = args[0]
    if target is not None and (table := _table(target, owner, constants)):
        statement.update(tables_complete=True, tables=[{**table, "access": operation_for(command)}])
    return statement


def jooq_call(call: Node, owner: JavaClass, method: JavaMethod, constants: JavaSymbols) -> JdbcCallFact | None:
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
    statements = [_statement(chain, command, owner, constants)]
    line = call.child_by_field_name("name").start_point.row + 1
    return JdbcCallFact(operation_for(command), physical_tables(statements), None,
                        owner.source_ref(line, f"DSLContext.{terminal}"),
                        "jooq", {"type_name": _CONTEXT, "method_name": terminal},
                        datasource_name=_datasource_name(owner, method, receiver), statements=statements)
