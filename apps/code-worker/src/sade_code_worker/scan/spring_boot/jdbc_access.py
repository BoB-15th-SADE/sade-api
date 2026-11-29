"""Statically confirmed Spring JDBC execution sites."""

import json
import re
from dataclasses import dataclass

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, JavaSymbols, _children, _receiver_type, _text, _walk,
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
    driver_manager: bool = False
    datasource_name: str | None = None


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
    sql = (_sql_expression(value, owner, constants, method)
           if constructor in {"prepareStatement", "prepareCall"} else
           _sql_expression(call, owner, constants, method))
    operation, tables, query = _sql_details(sql)
    return JdbcCallFact(operation, tables, query,
                        owner.source_ref(call.start_point.row + 1, f"{statement_type.rsplit('.', 1)[-1]}.{name}"),
                        "jdbc", {"type_name": statement_type, "method_name": name},
                        address, connection_evidence, driver_manager, datasource_name)


def _sql_details(sql: str | None) -> tuple[str | None, list[dict] | None, dict | None]:
    if sql is None:
        return None, None, None
    without_comments = re.sub(r"/\*.*?\*/", " ", sql, flags=re.S)
    without_comments = re.sub(r"--[^\n]*", " ", without_comments)
    sanitized = re.sub(r"'(?:''|[^'])*'", "?", without_comments)
    sanitized = re.sub(r"\b\d+(?:\.\d+)?\b", "?", sanitized)
    statement = re.sub(r"\s+", " ", sanitized).strip()
    leading = without_comments.lstrip()
    verb = re.match(r"[A-Za-z]+", leading)
    keyword = verb.group().upper() if verb else ""
    operation = ("read" if keyword == "SELECT" else "write" if keyword in {
        "INSERT", "UPDATE", "DELETE", "MERGE", "CREATE", "ALTER", "DROP", "TRUNCATE",
    } else None)
    table = None
    if keyword == "SELECT":
        candidate = re.search(r"\bFROM\s+([A-Za-z_][\w.]*)\b", leading, re.I)
        if candidate and "(" not in leading[:candidate.start()] and not re.search(r"\bJOIN\b", leading, re.I):
            table = candidate
    elif keyword in {"INSERT", "MERGE"}:
        table = re.search(r"\bINTO\s+([A-Za-z_][\w.]*)\b", leading, re.I)
    elif keyword == "UPDATE":
        table = re.search(r"\bUPDATE\s+([A-Za-z_][\w.]*)\b", leading, re.I)
    elif keyword == "DELETE":
        table = re.search(r"\bFROM\s+([A-Za-z_][\w.]*)\b", leading, re.I)
    tables = [{"name": table.group(1)}] if table else None
    return operation, tables, {"language": "sql", "statement": statement}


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


def spring_jdbc_call(call: Node, owner: JavaClass, method: JavaMethod,
                     constants: JavaSymbols) -> JdbcCallFact | None:
    receiver = call.child_by_field_name("object")
    name = _text(call.child_by_field_name("name"), owner.source)
    template_type = _template_type(receiver, owner, method) if receiver else None
    if name not in _EXECUTIONS or not template_type:
        return None
    operation, tables, query = _sql_details(_sql_expression(call, owner, constants, method))
    return JdbcCallFact(operation, tables, query,
                        owner.source_ref(call.start_point.row + 1, f"{template_type.rsplit('.', 1)[-1]}.{name}"),
                        "jdbc_template", {"type_name": template_type, "method_name": name},
                        datasource_name=_datasource_name(owner, method, receiver))
