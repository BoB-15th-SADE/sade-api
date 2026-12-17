"""Statically confirmed Spring JDBC execution sites."""

import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, JavaSymbols, _children, _receiver_type, _text, _walk,
)
from sade_code_worker.scan.spring_boot.sql_statements import (
    analyze_sql, command_prefix, operation_for, operation_of_statements, physical_tables, placeholder_targets,
)


_TEMPLATES = {
    "org.springframework.jdbc.core.JdbcTemplate",
    "org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate",
    "org.springframework.jdbc.core.JdbcOperations",
    "org.springframework.jdbc.core.namedparam.NamedParameterJdbcOperations",
}
_EXECUTIONS = {
    "query", "queryForList", "queryForObject", "queryForMap", "queryForRowSet",
    "update", "batchUpdate", "execute", "call", "stream",
}
_STATEMENTS = {"java.sql.Statement", "java.sql.PreparedStatement", "java.sql.CallableStatement"}
_JDBC_EXECUTIONS = {"execute", "executeQuery", "executeUpdate", "executeLargeUpdate",
                    "executeBatch", "executeLargeBatch"}
_DATA_SOURCES = {"javax.sql.DataSource", "com.zaxxer.hikari.HikariDataSource",
                 "org.apache.commons.dbcp2.BasicDataSource"}


@dataclass(frozen=True)
class JdbcCallFact:
    operation: str | None
    tables: list[dict] | None
    query: dict | None
    evidence: dict
    technology: str
    execution: dict[str, str]
    address: str | None = None
    connection_evidence: dict | None = None
    direct_connection: bool = False
    datasource_name: str | None = None
    statements: list[dict] | None = None
    table_sources: list[dict] | None = None


def _qualified_type(owner: JavaClass, type_name: str | None) -> str | None:
    if not type_name:
        return None
    base = type_name.split("<", 1)[0].strip()
    return owner.imports.get(base, base)


def _template_type(receiver: Node, owner: JavaClass, method: JavaMethod) -> str | None:
    if receiver.type == "method_invocation":
        name = _text(receiver.child_by_field_name("name"), owner.source)
        parent = receiver.child_by_field_name("object")
        if name == "getJdbcOperations" and parent and _template_type(parent, owner, method):
            return "org.springframework.jdbc.core.JdbcOperations"
        return None
    qualified = _qualified_type(owner, _receiver_type(owner, method, receiver, owner.source))
    return qualified if qualified in _TEMPLATES else None


def _sql_expression(call: Node, owner: JavaClass, constants: JavaSymbols,
                    method: JavaMethod | None = None) -> str | None:
    arguments = call.child_by_field_name("arguments")
    if not arguments or not arguments.named_children:
        return None
    first = arguments.named_children[0]
    if first.type == "string_literal":
        raw = _text(first, owner.source)
        if raw.startswith('"""') and raw.endswith('"""'):
            return raw[3:-3].strip()
        try:
            return json.loads(raw)
        except ValueError:
            return None
    value = constants.value(first, owner.source, owner)
    if value is not None or method is None or first.type != "identifier":
        return value
    declaration = _declaration(_text(first, owner.source), call, owner, method)
    if declaration and _qualified_type(owner, declaration[0]) in {"String", "java.lang.String"}:
        initializer = declaration[1]
        return constants.value(initializer, owner.source, owner) if initializer else None
    return None


def _sql_command(call: Node, owner: JavaClass, method: JavaMethod,
                 constants: JavaSymbols, expression: Node | None = None) -> str | None:
    args = call.child_by_field_name("arguments")
    node = expression or (args.named_children[0] if args and args.named_children else None)
    if node is None:
        return None

    def prefix(value: Node, seen: frozenset[str] = frozenset()) -> tuple[str, bool]:
        resolved = constants.value(value, owner.source, owner)
        if resolved is not None:
            return resolved, True
        if value.type == "binary_expression" and _text(value.child_by_field_name("operator"), owner.source) == "+":
            left = value.child_by_field_name("left")
            right = value.child_by_field_name("right")
            known, complete = prefix(left, seen) if left else ("", False)
            if not complete:
                return known, False
            rest, complete = prefix(right, seen) if right else ("", False)
            return known + rest, complete
        if value.type == "identifier":
            name = _text(value, owner.source)
            if name not in seen:
                declaration = _declaration(name, call, owner, method)
                if declaration and _qualified_type(owner, declaration[0]) in {"String", "java.lang.String"}:
                    return prefix(declaration[1], seen | {name}) if declaration[1] else ("", False)
        return "", False

    return command_prefix(prefix(node)[0])


def _declaration(name: str, before: Node, owner: JavaClass, method: JavaMethod) -> tuple[str, Node | None] | None:
    body = method.node.child_by_field_name("body")
    if body is None:
        return None
    declared_type = None
    value = None
    for node in _walk(body):
        if node.start_byte >= before.start_byte:
            continue
        if node.type in {"local_variable_declaration", "resource"}:
            variables = _children(node, "variable_declarator") if node.type == "local_variable_declaration" else [node]
            for variable in variables:
                if _text(variable.child_by_field_name("name"), owner.source) == name:
                    declared_type = _text(node.child_by_field_name("type"), owner.source)
                    value = variable.child_by_field_name("value")
        elif node.type == "assignment_expression" and declared_type:
            if (_text(node.child_by_field_name("left"), owner.source) == name
                    and _text(node.child_by_field_name("operator"), owner.source) == "="):
                value = node.child_by_field_name("right")
    return (declared_type, value) if declared_type else None


def _connection_source(connection: Node, before: Node, owner: JavaClass,
                       method: JavaMethod, constants: JavaSymbols) -> tuple[bool, str | None, dict | None, bool, str | None]:
    value = connection
    if connection.type == "identifier":
        declaration = _declaration(_text(connection, owner.source), before, owner, method)
        if not declaration or _qualified_type(owner, declaration[0]) != "java.sql.Connection":
            return False, None, None, False, None
        value = declaration[1]
    if value is None or value.type != "method_invocation":
        return False, None, None, False, None
    if _text(value.child_by_field_name("name"), owner.source) != "getConnection":
        return False, None, None, False, None
    receiver = value.child_by_field_name("object")
    if receiver is None:
        return False, None, None, False, None
    reference = owner.source_ref(value.start_point.row + 1, "getConnection")
    if _qualified_type(owner, _text(receiver, owner.source)) == "java.sql.DriverManager":
        return True, _sql_expression(value, owner, constants, method), reference, True, None
    if _qualified_type(owner, _receiver_type(owner, method, receiver, owner.source)) in _DATA_SOURCES:
        return True, None, reference, False, _datasource_name(owner, method, receiver)
    if _qualified_type(owner, _text(receiver, owner.source)) == "org.springframework.jdbc.datasource.DataSourceUtils":
        args = value.child_by_field_name("arguments")
        source = args.named_children[0] if args and len(args.named_children) == 1 else None
        if source and _qualified_type(owner, _receiver_type(owner, method, source, owner.source)) in _DATA_SOURCES:
            return True, None, reference, False, _datasource_name(owner, method, source)
    return False, None, None, False, None


def raw_jdbc_call(call: Node, owner: JavaClass, method: JavaMethod,
                  constants: JavaSymbols) -> JdbcCallFact | None:
    name = _text(call.child_by_field_name("name"), owner.source)
    receiver = call.child_by_field_name("object")
    if name not in _JDBC_EXECUTIONS or receiver is None:
        return None
    if receiver.type == "identifier":
        declaration = _declaration(_text(receiver, owner.source), call, owner, method)
        if not declaration or _qualified_type(owner, declaration[0]) not in _STATEMENTS:
            return None
        statement_type, value = _qualified_type(owner, declaration[0]), declaration[1]
    else:
        value = receiver
        statement_type = None
    if value is None or value.type != "method_invocation":
        return None
    constructor = _text(value.child_by_field_name("name"), owner.source)
    if constructor not in {"createStatement", "prepareStatement", "prepareCall"}:
        return None
    expected_type = {"createStatement": "java.sql.Statement", "prepareStatement": "java.sql.PreparedStatement",
                     "prepareCall": "java.sql.CallableStatement"}[constructor]
    if statement_type is not None and statement_type not in _STATEMENTS:
        return None
    statement_type = statement_type or expected_type
    connection = value.child_by_field_name("object")
    if connection is None:
        return None
    proven, address, connection_evidence, driver_manager, datasource_name = _connection_source(
        connection, value, owner, method, constants)
    if not proven:
        return None
    sql_call = value if constructor in {"prepareStatement", "prepareCall"} else call
    sql = _sql_expression(sql_call, owner, constants, method)
    operation, tables, query = _sql_details(sql)
    statements = analyze_sql(sql) if sql is not None else [{
        "command": _sql_command(sql_call, owner, method, constants),
        "tables_complete": False, "tables": None}]
    operation = operation or operation_for(statements[0]["command"])
    return JdbcCallFact(operation, tables, query,
                        owner.source_ref(call.start_point.row + 1, f"{statement_type.rsplit('.', 1)[-1]}.{name}"),
                        "jdbc", {"type_name": statement_type, "method_name": name},
                        address, connection_evidence, driver_manager, datasource_name, statements)


def _sql_details(sql: str | None) -> tuple[str | None, list[dict] | None, dict | None]:
    if sql is None:
        return None, None, None
    without_comments = re.sub(r"/\*.*?\*/", " ", sql, flags=re.S)
    without_comments = re.sub(r"--[^\n]*", " ", without_comments)
    sanitized = re.sub(r"'(?:''|[^'])*'", "?", without_comments)
    sanitized = re.sub(r"\b\d+(?:\.\d+)?\b", "?", sanitized)
    statement = re.sub(r"\s+", " ", sanitized).strip()
    statements = analyze_sql(sql)
    return operation_of_statements(statements), physical_tables(statements), {
        "language": "sql", "statement": statement}


def _datasource_name(owner: JavaClass, method: JavaMethod,
                     receiver: Node | None = None) -> str | None:
    if owner.imports.get("DS") == "com.baomidou.dynamic.datasource.annotation.DS":
        for annotations in (method.annotations, owner.annotations):
            declared = [raw for name, raw, _ in annotations if name == "DS"]
            if declared:
                match = re.fullmatch(r'@DS\s*\(\s*"([A-Za-z_][\w-]*)"\s*\)', declared[0])
                return match.group(1) if match else ""
    if receiver is not None and owner.imports.get("Qualifier") == "org.springframework.beans.factory.annotation.Qualifier":
        field_name = _text(receiver, owner.source).removeprefix("this.")
        if any(name == "Qualifier" for name, _, _ in owner.field_annotations.get(field_name, [])):
            return "*"  # A bean name alone does not identify a configured JDBC URL.
    return None


_CLIENT = "org.springframework.jdbc.core.simple.JdbcClient"
_CLIENT_READS = {"single", "optional", "list", "set", "stream", "singleRow", "singleValue",
                 "listOfRows", "singleColumn", "optionalValue"}


def _matches_import(owner: JavaClass, written: str | None, expected: str) -> bool:
    actual = _qualified_type(owner, written)
    package, _, name = expected.rpartition(".")
    return actual == expected or (actual == name and package in owner.wildcard_imports)


def _local_writes(ref: Node, owner: JavaClass, method: JavaMethod) -> Iterator[tuple[str, Node, bool]]:
    """Yield the operator, RHS and whether the write dominates this local use."""
    name = _text(ref, owner.source)
    scopes = set()
    parent = ref.parent
    while parent and parent != method.node:
        scopes.add(parent)
        parent = parent.parent
    declared = False
    for node in _walk(method.node):
        if node.end_byte > ref.start_byte:
            continue
        if node.type == "variable_declarator" and node.parent.parent in scopes:
            if _text(node.child_by_field_name("name"), owner.source) == name:
                declared = True
                value = node.child_by_field_name("value")
                if value:
                    yield "=", value, True
        elif declared and node.type == "assignment_expression":
            if _text(node.child_by_field_name("left"), owner.source) != name:
                continue
            value = node.child_by_field_name("right")
            if not value:
                continue
            unconditional = (node.parent.type == "expression_statement" and node.parent.parent in scopes
                             and node.parent.parent.type == "block")
            yield _text(node.child_by_field_name("operator"), owner.source), value, unconditional


def _local_values(ref: Node, owner: JavaClass, method: JavaMethod) -> list[Node]:
    """Possible initializers at a use. Only unconditional assignments replace earlier values."""
    values = []
    for operator, value, unconditional in _local_writes(ref, owner, method):
        if operator == "=" and unconditional:
            values.clear()
        values.append(value)
    return values


def _expression_nodes(args: list[Node], owner: JavaClass, method: JavaMethod, *,
                      stop_at: Callable[[Node], bool] | None = None) -> Iterator[Node]:
    """Include local expressions behind query arguments, never unrelated builders in the method."""
    pending = list(args)
    seen = set()
    while pending:
        node = pending.pop()
        if node in seen:
            continue
        seen.add(node)
        if stop_at and stop_at(node):
            continue
        yield node
        if node.type == "identifier":
            parent = node.parent
            if parent and node not in (parent.child_by_field_name("name"), parent.child_by_field_name("field")):
                pending.extend(_local_values(node, owner, method))
        else:
            pending.extend(node.named_children)


def _client_sql(receiver: Node, name: str, owner: JavaClass, method: JavaMethod) -> tuple[list[Node], bool]:
    if name not in _CLIENT_READS and name != "update":
        return [], False
    pending = [(receiver, name in _CLIENT_READS)]
    seen = set()
    calls = []
    complete = True
    while pending:
        step, needs_query = pending.pop()
        if (step, needs_query) in seen:
            continue
        seen.add((step, needs_query))
        if step.type == "identifier":
            values = _local_values(step, owner, method)
            if not values:
                complete = False
            pending.extend((value, needs_query) for value in values)
        elif step.type == "ternary_expression":
            pending.extend((step.child_by_field_name(key), needs_query)
                           for key in ("consequence", "alternative") if step.child_by_field_name(key))
        elif step.type == "parenthesized_expression" and len(step.named_children) == 1:
            pending.append((step.named_children[0], needs_query))
        elif step.type == "method_invocation" and (parent := step.child_by_field_name("object")):
            action = _text(step.child_by_field_name("name"), owner.source)
            if needs_query and action == "query":
                pending.append((parent, False))
            elif not needs_query and action in {"param", "params", "paramSource"}:
                pending.append((parent, False))
            elif (not needs_query and action == "sql"
                  and _matches_import(owner, _receiver_type(owner, method, parent, owner.source), _CLIENT)):
                calls.append(step)
            else:
                complete = False
        else:
            complete = False
    return calls, complete


def _sql_choices(value: Node) -> Iterator[Node]:
    pending = [value]
    while pending:
        node = pending.pop()
        if node.type == "ternary_expression":
            pending.extend(branch for key in ("consequence", "alternative")
                           if (branch := node.child_by_field_name(key)))
        elif node.type == "parenthesized_expression" and len(node.named_children) == 1:
            pending.append(node.named_children[0])
        else:
            yield node


_MAX_SQL_VARIANTS = 16


def _spring_variants(calls: list[Node], complete: bool, owner: JavaClass, method: JavaMethod,
                     constants: JavaSymbols) -> set[tuple[str | None, str | None]]:
    """Keep both paths of optional appends. Bound combinations for long filter chains."""
    variants = set()
    for site in calls:
        args = _values(site.child_by_field_name("arguments"))
        writes = _local_writes(args[0], owner, method) if args and args[0].type == "identifier" else ()
        if args and args[0].type in {"ternary_expression", "parenthesized_expression"}:
            writes = [("=", args[0], True)]
        local = set()
        for operator, value, unconditional in writes:
            if operator == "+=":
                text = constants.value(value, owner.source, owner)
                appended = {(sql + text, command_prefix(sql + text))
                            if sql is not None and text is not None else (None, command)
                            for sql, command in local}
                local = appended if unconditional else local | appended
            else:
                if unconditional:
                    local.clear()
                for choice in _sql_choices(value):
                    text = constants.value(choice, owner.source, owner)
                    command = command_prefix(text) if text else _sql_command(site, owner, method, constants, choice)
                    local.add((text, command))
            if len(local) > _MAX_SQL_VARIANTS:
                local = {(None, command) for _, command in local}
        if local:
            variants.update(local)
        else:
            sql = _sql_expression(site, owner, constants, method)
            variants.add((sql, command_prefix(sql) if sql else _sql_command(site, owner, method, constants)))
    if not complete or not variants:
        variants.add((None, None))
    return variants


def _spring_statement(calls: list[Node], complete: bool, owner: JavaClass, method: JavaMethod,
                      constants: JavaSymbols) -> tuple[str | None, list[dict] | None, dict | None, list[dict]]:
    """Report a concrete query only for one SQL, otherwise require agreement on table roles."""
    variants = _spring_variants(calls, complete, owner, method, constants)
    if len(variants) == 1:
        sql, command = next(iter(variants))
        if sql is not None:
            return (*_sql_details(sql), analyze_sql(sql))
    commands = {command for _, command in variants}
    command = next(iter(commands)) if len(commands) == 1 else None
    if len(variants) <= _MAX_SQL_VARIANTS and all(sql is not None for sql, _ in variants):
        parsed = [analyze_sql(sql) for sql, _ in sorted(variants)]
        first = parsed[0][0]
        if (first["tables_complete"] and first["tables"]
                and all(len(items) == 1 and items[0]["tables_complete"]
                        and items[0]["tables"] == first["tables"]
                        and operation_for(items[0]["command"]) == operation_for(first["command"])
                        for items in parsed)):
            return (operation_of_statements(parsed[0]), physical_tables(parsed[0]), None,
                    [{**first, "command": command}])
    return operation_for(command), None, None, [{"command": command, "tables_complete": False, "tables": None}]


def spring_jdbc_call(call: Node, owner: JavaClass, method: JavaMethod,
                     constants: JavaSymbols) -> JdbcCallFact | None:
    receiver = call.child_by_field_name("object")
    name = _text(call.child_by_field_name("name"), owner.source)
    if receiver is None:
        return None
    calls, complete = _client_sql(receiver, name, owner, method)
    if calls:
        template_type, technology = _CLIENT, "jdbc_client"
        receiver = calls[0].child_by_field_name("object")
    elif name in _EXECUTIONS and (template_type := _template_type(receiver, owner, method)):
        technology = "jdbc_template"
        calls, complete = [call], True
    else:
        return None
    operation, tables, query, statements = _spring_statement(calls, complete, owner, method, constants)
    return JdbcCallFact(operation, tables, query,
                        owner.source_ref(call.start_point.row + 1, f"{template_type.rsplit('.', 1)[-1]}.{name}"),
                        technology, {"type_name": template_type, "method_name": name},
                        datasource_name=_datasource_name(owner, method, receiver), statements=statements)


_POSITIONAL_TEMPLATES = {"org.springframework.jdbc.core.JdbcTemplate", "org.springframework.jdbc.core.JdbcOperations"}
_NOT_ONE_VALUE = {"array_creation_expression", "array_initializer", "lambda_expression", "method_reference"}


def placeholder_bindings(call: Node, owner: JavaClass, method: JavaMethod, constants: JavaSymbols,
                         fact: JdbcCallFact) -> tuple[tuple[int, int | None, str | None, bool], ...] | None:
    """The placeholder each value of a JdbcTemplate.update call is bound to, by argument index (and element index in
    `new Object[]{..}`): (argument, element or None, column, stored) with column and stored as placeholder_targets
    gives them. Read for update(sql, a, b) and update(sql, new Object[]{a, b}[, new int[]{..}]) with a SQL the scan
    reads; None when the values do not line up with the placeholders one by one (a count that differs, an array or
    a value whose type is not known passed as one argument, a PreparedStatementSetter, named parameters)."""
    if (fact.technology != "jdbc_template" or fact.execution.get("method_name") != "update"
            or fact.execution.get("type_name") not in _POSITIONAL_TEMPLATES):
        return None
    targets = placeholder_targets(_sql_expression(call, owner, constants, method))
    values = _values(call.child_by_field_name("arguments"))
    if not targets or len(values) < 2:
        return None
    if values[1].type == "array_creation_expression" and len(values) in (2, 3):
        elements = values[1].child_by_field_name("value")
        if elements is None or len(_values(elements)) != len(targets) or (
                len(values) == 3 and not _int_array(values[2], owner, method)):
            return None
        return tuple((1, index, column, stored) for index, (column, stored) in enumerate(targets))
    rest = values[1:]
    if len(rest) != len(targets):
        return None
    for item in rest:
        if item.type in _NOT_ONE_VALUE or (item.type == "object_creation_expression"
                                           and any(child.type == "class_body" for child in item.named_children)):
            return None                 # an Object[] given whole, a PreparedStatementSetter: not one value per `?`
        if item.type in {"identifier", "field_access"}:
            declared = _receiver_type(owner, method, item, owner.source)
            simple = (declared or "").split("<", 1)[0].strip().rsplit(".", 1)[-1]
            if not declared or declared.strip().endswith("]") or simple in {"Object", "var"} or simple.endswith("Setter"):
                return None             # a local that may hold the whole argument array
    return tuple((index + 1, None, column, stored) for index, (column, stored) in enumerate(targets))


def _values(node: Node | None) -> list[Node]:
    """The argument expressions of an argument list or the elements of an array initializer, comments left out."""
    return [item for item in node.named_children if not item.is_extra] if node is not None else []


def _int_array(node: Node, owner: JavaClass, method: JavaMethod) -> bool:
    """update(sql, args, argTypes): the int[] of SQL types (new int[]{Types.VARCHAR} or an int[] local)."""
    if node.type == "array_creation_expression":
        return _text(node.child_by_field_name("type"), owner.source) == "int"
    declared = _receiver_type(owner, method, node, owner.source) if node.type in {"identifier", "field_access"} else None
    return bool(declared) and declared.replace(" ", "") == "int[]"
