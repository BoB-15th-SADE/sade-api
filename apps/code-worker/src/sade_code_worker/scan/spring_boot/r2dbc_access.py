"""Java R2DBC publishers and database targets, kept separate from JDBC configuration."""

import re
from dataclasses import replace
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from tree_sitter import Node

from sade_code_worker.scan.compose_config import ComposeIndex
from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, JavaSymbols, _receiver_type, _text, _walk,
)
from sade_code_worker.scan.spring_boot.jdbc_access import (
    JdbcCallFact, _declaration, _qualified_type, _sql_command, _sql_details, _sql_expression,
)
from sade_code_worker.scan.spring_boot.spring_config import (
    ConfigFact, ConfigIndex, _compose_for_module, resolve_config_text,
)
from sade_code_worker.scan.spring_boot.sql_statements import analyze_sql, operation_for

if TYPE_CHECKING:
    from sade_code_worker.scan.spring_boot.analyzer import ProfileContext


_FACTORY = "io.r2dbc.spi.ConnectionFactory"
_FACTORIES = "io.r2dbc.spi.ConnectionFactories"


def r2dbc_database(url: str) -> dict | None:
    """Keep only database identity. A URL can also contain userinfo and driver options."""
    if "${" in url:
        return None
    memory = re.fullmatch(r"r2dbc:(?:pool:)?h2:mem:///([^;/?#]+)(?:[;?].*)?", url)
    if memory:
        return {"kind": "database", "system": "h2", "host": None, "port": None, "name": memory[1]}
    match = re.fullmatch(r"r2dbcs?:(?:pool:)?([\w.-]+)://(\S+)", url)
    if not match:
        return None
    try:
        parsed = urlsplit("//" + match[2])
        host, port = parsed.hostname, parsed.port
    except ValueError:
        return None
    name = parsed.path.removeprefix("/")
    if not host or not name or "/" in name or parsed.fragment:
        return None
    return {"kind": "database", "system": match[1], "host": host, "port": port, "name": name}


def r2dbc_databases(module: str, config: ConfigIndex, compose: ComposeIndex,
                    reachable: set[str], profiles: "ProfileContext") -> tuple[list[dict], list[dict], bool]:
    service = _compose_for_module(module, compose)
    key = "SPRING_R2DBC_URL"
    override = service is not None and key in service.environment
    if override:
        file, line = service.env_sources.get(key, (service.file, service.line))
        facts = [ConfigFact(module, "spring.r2dbc.url", service.environment[key], file, line, None)]
    else:
        facts = [fact for source in sorted(reachable) for fact in config.values(source, "spring.r2dbc.url")]
        facts = profiles.winners(facts)
    sources = [] if override else list(profiles.sources)
    known = override or not profiles.unknown
    nodes = {}
    for fact in facts:
        url, origins = resolve_config_text(str(fact.value), config, compose, module, profiles)
        evidence = [{"file": fact.file, "line": fact.line}, *([] if override else profiles.sources)]
        evidence.extend(source for source in origins if source not in evidence)
        sources.extend(source for source in evidence if source not in sources)
        node = r2dbc_database(url) if url else None
        if node is None:
            known = False
            continue
        if service and node["host"]:
            matches = compose.host_candidates(service.key, node["host"])
            if len(matches) > 1:
                known = False
                continue
            if matches:
                target = compose.services[next(iter(matches))]
                evidence.append({"file": target.file, "line": target.line})
        identity = tuple(node[k] for k in ("system", "host", "port", "name"))
        references = nodes.setdefault(identity, {**node, "evidence": []})["evidence"]
        references.extend(source for source in evidence if source not in references)
    return list(nodes.values()), sources, known and len(nodes) == 1


def _matches(owner: JavaClass, name: str | None, expected: str) -> bool:
    actual = _qualified_type(owner, name)
    package, _, short = expected.rpartition(".")
    return actual == expected or (actual == short and package in owner.wildcard_imports)


def _factory(receiver: Node, owner: JavaClass, method: JavaMethod,
             constants: JavaSymbols) -> tuple[str | None, dict | None] | None:
    value = _initializer(receiver, owner, method)
    if value.type == "method_invocation" and _text(value.child_by_field_name("name"), owner.source) == "get":
        if _matches(owner, _text(value.child_by_field_name("object"), owner.source), _FACTORIES):
            return (_sql_expression(value, owner, constants, method),
                    owner.source_ref(value.start_point.row + 1, "ConnectionFactories.get"))
    if _matches(owner, _receiver_type(owner, method, receiver, owner.source), _FACTORY):
        return None, None
    return None


_SUBSCRIPTIONS = {"subscribe", "subscribeWith", "block", "blockFirst", "blockLast", "blockOptional", "toFuture"}
_COMPOSE = {"from", "fromDirect", "when", "whenDelayError", "zip", "zipWith", "merge", "mergeWith", "concat",
            "concatWith", "then", "thenMany", "switchIfEmpty", "and", "firstWithSignal", "firstWithValue"}
_DEFERRED = {"defer", "deferContextual", "flatMap", "flatMapMany", "flatMapSequential", "concatMap",
             "switchMap", "onErrorResume", "delayUntil", "usingWhen"}


def _used(call: Node, owner: JavaClass) -> bool:
    """Follow a publisher to a return or subscription, including local aliases and composition."""
    pending = [call]
    seen = set()
    while pending:
        node = pending.pop()
        while node not in seen and (parent := node.parent) is not None:
            seen.add(node)
            if parent.type == "return_statement":
                # Returning a publisher from a callback only runs it for composing operators.
                scope = parent.parent
                while scope and scope.type not in {"lambda_expression", "method_declaration"}:
                    scope = scope.parent
                if not scope or scope.type != "lambda_expression":
                    return True
                node = scope
                continue
            if parent.type == "method_invocation" and parent.child_by_field_name("object") == node:
                if _text(parent.child_by_field_name("name"), owner.source) in _SUBSCRIPTIONS:
                    return True
            elif parent.type == "argument_list" and parent.parent and parent.parent.type == "method_invocation":
                operator = _text(parent.parent.child_by_field_name("name"), owner.source)
                if operator not in (_DEFERRED if node.type == "lambda_expression" else _COMPOSE):
                    break
                parent = parent.parent
            elif parent.type in {"variable_declarator", "assignment_expression"}:
                local = parent.child_by_field_name("name" if parent.type == "variable_declarator" else "left")
                block = parent.parent.parent
                if not local or local.type != "identifier" or not block or block.type != "block":
                    break
                name = _text(local, owner.source)
                for ref in _walk(block):
                    if ref.start_byte < parent.end_byte or ref.type != "identifier" or _text(ref, owner.source) != name:
                        continue
                    if ref.parent.type == "assignment_expression" and ref.parent.child_by_field_name("left") == ref:
                        break
                    if ref.parent.child_by_field_name("name") != ref:
                        pending.append(ref)
                break
            elif parent.type not in {"parenthesized_expression", "cast_expression", "ternary_expression",
                                    "lambda_expression"}:
                break
            node = parent
    return False


_CLIENT = "org.springframework.r2dbc.core.DatabaseClient"
_TERMINALS = {"all", "one", "first", "rowsUpdated", "then", "flatMap"}
_BINDINGS = {"bind", "bindNull", "bindValues", "bindProperties", "filter"}
_MAPPING = {"fetch", "map", "mapValue", "mapProperties"}


def _initializer(node: Node, owner: JavaClass, method: JavaMethod) -> Node:
    while node.type == "identifier":
        declaration = _declaration(_text(node, owner.source), node, owner, method)
        if not declaration or not declaration[1] or declaration[1].start_byte >= node.start_byte:
            break
        node = declaration[1]
    return node


def _client_sql(receiver: Node, terminal: str, owner: JavaClass, method: JavaMethod,
                constants: JavaSymbols) -> tuple[Node, str | None, dict | None] | None:
    """Trace the execute spec backwards. Reactor operators after one()/all() are not extra executions."""
    step = _initializer(receiver, owner, method)
    if terminal in {"all", "one", "first", "rowsUpdated"}:
        mapping = _text(step.child_by_field_name("name"), owner.source)
        if mapping not in _MAPPING or (terminal == "rowsUpdated" and mapping != "fetch"):
            return None
        base = step.child_by_field_name("object")
        if not base:
            return None
        step = _initializer(base, owner, method)
    while step.type == "method_invocation":
        name = _text(step.child_by_field_name("name"), owner.source)
        base = step.child_by_field_name("object")
        if base is None:
            break
        value = _initializer(base, owner, method)
        if name == "sql":
            if (value.type == "method_invocation" and _text(value.child_by_field_name("name"), owner.source) == "create"
                    and _matches(owner, _text(value.child_by_field_name("object"), owner.source), _CLIENT)):
                arguments = value.child_by_field_name("arguments")
                if arguments and arguments.named_children:
                    factory = _factory(arguments.named_children[0], owner, method, constants)
                    if factory is not None:
                        return step, *factory
                return step, None, owner.source_ref(value.start_point.row + 1, "DatabaseClient.create")
            if _matches(owner, _receiver_type(owner, method, base, owner.source), _CLIENT):
                return step, None, None
            break
        if name not in _BINDINGS:
            break
        step = value
    return None


def _client_call(call: Node, owner: JavaClass, method: JavaMethod,
               constants: JavaSymbols) -> JdbcCallFact | None:
    name = _text(call.child_by_field_name("name"), owner.source)
    receiver = call.child_by_field_name("object")
    if receiver is None:
        return None
    if name == "create":
        factory = _factory(receiver, owner, method, constants)
        if factory is None or not _used(call, owner):
            return None
        address, source = factory
        return JdbcCallFact(None, None, None, owner.source_ref(call.start_point.row + 1, "ConnectionFactory.create"),
                            "r2dbc", {"type_name": _FACTORY, "method_name": name},
                            address=address, connection_evidence=source, direct_connection=source is not None)
    if name not in _TERMINALS:
        return None
    client = _client_sql(receiver, name, owner, method, constants)
    if not client or not _used(call, owner):
        return None
    sql_call, address, source = client
    sql = _sql_expression(sql_call, owner, constants, method)
    operation, tables, query = _sql_details(sql)
    statements = analyze_sql(sql)
    if sql is None:
        command = _sql_command(sql_call, owner, method, constants)
        statements[0]["command"] = command
        operation = operation_for(command)
    return JdbcCallFact(operation, tables, query, owner.source_ref(sql_call.start_point.row + 1, "DatabaseClient.sql"),
                        "r2dbc", {"type_name": _CLIENT, "method_name": name}, address=address,
                        connection_evidence=source, direct_connection=source is not None, statements=statements)


class R2dbcIndex:
    def __init__(self, classes: dict[tuple[str, str], JavaClass], constants: JavaSymbols):
        self.constants = constants
        self.factories: dict[str, list[tuple[str | None, dict]]] = {}
        for owner in classes.values():
            if owner.language != "java" or not any(
                    name in {"Configuration", "SpringBootApplication"} for name, _, _ in owner.annotations):
                continue
            for methods in owner.methods.values():
                for method in methods:
                    if not _matches(owner, method.returns, _FACTORY) or not any(
                            name == "Bean" for name, _, _ in method.annotations):
                        continue
                    # A custom factory supersedes the Boot default. Never guess its address
                    # from spring.r2dbc.url when the bean is conditional or built dynamically.
                    ref = owner.source_ref(method.node.start_point.row + 1, method.name)
                    address = None
                    returns = [node for node in _walk(method.node) if node.type == "return_statement"]
                    if (len(returns) == 1 and returns[0].named_children
                            and not any(name == "Profile" or name.startswith("Conditional")
                                        for name, _, _ in owner.annotations + method.annotations)):
                        factory = _factory(returns[0].named_children[0], owner, method, constants)
                        if factory and factory[1]:
                            address, ref = factory
                    self.factories.setdefault(owner.module, []).append((address, ref))

    def call(self, call: Node, owner: JavaClass, method: JavaMethod, module: str) -> JdbcCallFact | None:
        fact = _client_call(call, owner, method, self.constants)
        factories = self.factories.get(module, [])
        if not fact or fact.direct_connection or not factories:
            return fact
        address, source = factories[0] if len(factories) == 1 else (None, None)
        return replace(fact, direct_connection=True, address=address, connection_evidence=source)
