"""Java R2DBC publishers and database targets, kept separate from JDBC configuration."""

import re
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from tree_sitter import Node

from sade_code_worker.scan.compose_config import ComposeIndex
from sade_code_worker.scan.spring_boot import jdk_models
from sade_code_worker.scan.spring_boot.call_resolution import forwarded_field_type, overload_candidates
from sade_code_worker.scan.spring_boot.code_declarations import _annotations, _attributes
from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, JavaSymbols, _children, _receiver_binding, _receiver_type, _resolve_class, _text, _walk,
)
from sade_code_worker.scan.spring_boot.data_jdbc_access import custom_naming_modules, relational_type_name
from sade_code_worker.scan.spring_boot.jdbc_access import (
    JdbcCallFact, _spring_statement, _local_values, _matches_import, _sql_details, _sql_expression,
)
from sade_code_worker.scan.spring_boot.mongo_access import document_collection
from sade_code_worker.scan.spring_boot.spring_config import (
    ConfigFact, ConfigIndex, _compose_for_module, resolve_config_text,
)
from sade_code_worker.scan.spring_boot.sql_statements import analyze_sql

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


def _factory(receiver: Node, owner: JavaClass, method: JavaMethod,
             constants: JavaSymbols) -> tuple[str | None, dict | None] | None:
    candidates = _origins(receiver, owner, method)
    if len(candidates) != 1:
        if _matches_import(owner, _receiver_type(owner, method, receiver, owner.source), _FACTORY):
            return None, owner.source_ref(receiver.start_point.row + 1, "ConnectionFactory")
        return None
    value = candidates[0]
    if value.type == "method_invocation" and _text(value.child_by_field_name("name"), owner.source) == "get":
        if _matches_import(owner, _text(value.child_by_field_name("object"), owner.source), _FACTORIES):
            return (_sql_expression(value, owner, constants, method),
                    owner.source_ref(value.start_point.row + 1, "ConnectionFactories.get"))
    if _matches_import(owner, _receiver_type(owner, method, receiver, owner.source), _FACTORY):
        return None, None
    return None


_SUBSCRIPTIONS = {"subscribe", "subscribeWith", "block", "blockFirst", "blockLast", "blockOptional", "toFuture"}
_COMPOSE = {"from", "fromDirect", "when", "whenDelayError", "zip", "zipWith", "merge", "mergeWith", "concat",
            "concatWith", "then", "thenMany", "switchIfEmpty", "and", "firstWithSignal", "firstWithValue"}
_OPERATORS = (jdk_models.REACTIVE_MAP | jdk_models.REACTIVE_SAME | jdk_models.REACTIVE_KEEP
              | jdk_models.REACTIVE_TEST | {"as", "transform", "transformDeferred", "flatMapDelayError"})
_DEFERRED = {"defer", "deferContextual", "flatMap", "flatMapMany", "flatMapSequential", "concatMap",
             "switchMap", "onErrorResume", "delayUntil", "usingWhen"}


def is_publisher(owner: JavaClass, written: str) -> bool:
    return (_matches_import(owner, written, "reactor.core.publisher.Mono")
            or _matches_import(owner, written, "reactor.core.publisher.Flux"))


def publisher_used(call: Node, owner: JavaClass, *, returned: bool = True) -> bool:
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
                    if returned:
                        return True
                    break
                node = scope
                continue
            if parent.type == "method_invocation" and parent.child_by_field_name("object") == node:
                operator = _text(parent.child_by_field_name("name"), owner.source)
                if operator in _SUBSCRIPTIONS:
                    return True
                if operator not in _OPERATORS:
                    break
            elif parent.type == "argument_list" and parent.parent and parent.parent.type == "method_invocation":
                operator = _text(parent.parent.child_by_field_name("name"), owner.source)
                if operator not in (_DEFERRED if node.type in {"lambda_expression", "method_reference"} else _COMPOSE):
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


def _field_value(node: Node, owner: JavaClass, method: JavaMethod) -> Node:
    if node.type in {"identifier", "field_access"} and owner.node:
        written, field = _receiver_binding(owner, method, node, owner.source)
        body = owner.node.child_by_field_name("body")
        if field and body and (_matches_import(owner, written, _CLIENT) or _matches_import(owner, written, _FACTORY)):
            for declaration in _children(body, "field_declaration"):
                for item in _children(declaration, "variable_declarator"):
                    if _text(item.child_by_field_name("name"), owner.source) == field:
                        return item.child_by_field_name("value") or node
    return node


def _origins(node: Node, owner: JavaClass, method: JavaMethod) -> list[Node]:
    """Follow local aliases and conditional expressions without selecting a branch by file order."""
    pending = [node]
    seen = set()
    origins = []
    while pending:
        value = pending.pop()
        if value in seen:
            continue
        seen.add(value)
        if value.type == "identifier" and (local := _local_values(value, owner, method)):
            pending.extend(local)
        elif value.type == "ternary_expression":
            pending.extend(branch for key in ("consequence", "alternative")
                           if (branch := value.child_by_field_name(key)))
        elif value.type == "parenthesized_expression" and len(value.named_children) == 1:
            pending.append(value.named_children[0])
        else:
            origins.append(_field_value(value, owner, method))
    return origins


def _client_source(base: Node, owner: JavaClass, method: JavaMethod,
                   constants: JavaSymbols) -> tuple[str | None, dict | None] | None:
    if (base.type == "method_invocation" and _text(base.child_by_field_name("name"), owner.source) == "create"
            and _matches_import(owner, _text(base.child_by_field_name("object"), owner.source), _CLIENT)):
        arguments = base.child_by_field_name("arguments")
        if arguments and arguments.named_children:
            factory = _factory(arguments.named_children[0], owner, method, constants)
            if factory is not None:
                return factory
        return None, owner.source_ref(base.start_point.row + 1, "DatabaseClient.create")
    if _matches_import(owner, _receiver_type(owner, method, base, owner.source), _CLIENT):
        return None, None
    return None


def _client_sql(receiver: Node, terminal: str, owner: JavaClass, method: JavaMethod,
                constants: JavaSymbols) -> tuple[list[Node], bool, str | None, dict | None] | None:
    """Follow each possible execute spec to its SQL and compare their connection identities."""
    pending = [(receiver, terminal in {"all", "one", "first", "rowsUpdated"})]
    seen = set()
    calls = []
    sources = []
    complete = True
    while pending:
        ref, needs_mapping = pending.pop()
        for step in _origins(ref, owner, method):
            if (step, needs_mapping) in seen:
                continue
            seen.add((step, needs_mapping))
            base = step.child_by_field_name("object")
            name = _text(step.child_by_field_name("name"), owner.source)
            if not base or step.type != "method_invocation":
                complete = False
            elif needs_mapping:
                if name in _MAPPING and (terminal != "rowsUpdated" or name == "fetch"):
                    pending.append((base, False))
                else:
                    complete = False
            elif name in _BINDINGS:
                pending.append((base, False))
            elif name == "sql":
                origins = _origins(base, owner, method)
                found = [_client_source(value, owner, method, constants) for value in origins]
                if None in found and _matches_import(owner, _receiver_type(owner, method, base, owner.source), _CLIENT):
                    # A typed client can be produced by an opaque helper. Its SQL is known,
                    # but there is no proof it uses the default connection factory.
                    found = [(None, owner.source_ref(base.start_point.row + 1, "DatabaseClient"))]
                if any(source is not None for source in found):
                    calls.append(step)
                    sources.extend(source for source in found if source is not None)
                if None in found:
                    complete = False
            else:
                complete = False
    if not calls:
        return None
    if not complete or len({(address, source is not None) for address, source in sources}) != 1:
        return calls, complete, None, owner.source_ref(receiver.start_point.row + 1, "DatabaseClient")
    return calls, complete, *sources[0]


def _client_call(call: Node, owner: JavaClass, method: JavaMethod,
               constants: JavaSymbols) -> JdbcCallFact | None:
    name = _text(call.child_by_field_name("name"), owner.source)
    receiver = call.child_by_field_name("object")
    if receiver is None:
        return None
    if name == "create":
        factory = _factory(receiver, owner, method, constants)
        if factory is None or not publisher_used(call, owner):
            return None
        address, source = factory
        return JdbcCallFact(None, None, None, owner.source_ref(call.start_point.row + 1, "ConnectionFactory.create"),
                            "r2dbc", {"type_name": _FACTORY, "method_name": name},
                            address=address, connection_evidence=source, direct_connection=source is not None)
    if name not in _TERMINALS:
        return None
    client = _client_sql(receiver, name, owner, method, constants)
    if not client or not publisher_used(call, owner):
        return None
    calls, complete, address, source = client
    operation, tables, query, statements = _spring_statement(calls, complete, owner, method, constants)
    if query and not query["statement"]:
        query = None
    return JdbcCallFact(operation, tables, query, owner.source_ref(calls[0].start_point.row + 1, "DatabaseClient.sql"),
                        "r2dbc", {"type_name": _CLIENT, "method_name": name}, address=address,
                        connection_evidence=source, direct_connection=source is not None, statements=statements)


_REPOSITORIES = {
    "R2dbcRepository": "org.springframework.data.r2dbc.repository.R2dbcRepository",
    "ReactiveCrudRepository": "org.springframework.data.repository.reactive.ReactiveCrudRepository",
    "ReactiveSortingRepository": "org.springframework.data.repository.reactive.ReactiveSortingRepository",
}
_QUERY = "org.springframework.data.r2dbc.repository.Query"
_TABLE = "org.springframework.data.relational.core.mapping.Table"
REACTIVE_BASE = re.compile(r"\b(?:" + "|".join(_REPOSITORIES) + r")\s*<")
_BASE = re.compile(r"\b((?:[\w.]+\.)?(" + "|".join(_REPOSITORIES) + r"))\s*<\s*([\w.]+)\s*,")


@dataclass(frozen=True)
class ReactiveRepositoryFact(JdbcCallFact):
    entity_name: str = ""


def _annotation(owner: JavaClass, declaration: Node, name: str) -> Node | None:
    for _, annotation in _annotations(declaration, owner, {name.rsplit(".", 1)[1]}):
        if _matches_import(owner, _text(annotation.child_by_field_name("name"), owner.source), name):
            return annotation
    return None


def _has_spring_id(entity: JavaClass) -> bool:
    for entries in entity.field_annotations.values():
        for name, raw, _ in entries:
            written = raw.partition("(")[0].lstrip("@").strip()
            if name == "Id" and _matches_import(entity, written, "org.springframework.data.annotation.Id"):
                return True
    return False


def _table(entity: JavaClass, annotation: Node | None, constants: JavaSymbols, *,
           allow_default: bool) -> list[dict] | None:
    attributes = _attributes(annotation, entity) if annotation else {}
    name = attributes.get("value") or attributes.get("name")
    if name:
        table = constants.value(name, entity.source, entity)
    elif allow_default:
        if not annotation:
            if not _has_spring_id(entity):
                return None
            for key, raw, _ in entity.annotations:
                if key in {"Document", "Entity"}:
                    return None
                if key == "Table":
                    # An empty JPA marker supplies no mapping to Spring Data Relational.
                    written = raw.partition("(")[0].lstrip("@").strip()
                    if not (re.fullmatch(r"@[^()]+(?:\(\s*\))?", raw) and any(
                            _matches_import(entity, written, package + ".Table")
                            for package in ("javax.persistence", "jakarta.persistence"))):
                        return None
        table = relational_type_name(entity)
    else:
        return None
    if not table or "#{" in table or "${" in table:
        return None
    result = {"name": table}
    if "schema" in attributes:
        schema = constants.value(attributes["schema"], entity.source, entity)
        if not schema or "#{" in schema or "${" in schema:
            return None
        result["schema"] = schema
    return [result]


def _query_sql(annotation: Node, repository: JavaClass, constants: JavaSymbols) -> str | None:
    value = _attributes(annotation, repository).get("value")
    if not value:
        return None
    raw = _text(value, repository.source)
    sql = raw[3:-3].strip() if raw.startswith('"""') else constants.value(value, repository.source, repository)
    return sql if sql and sql.strip() and "#{" not in sql and "${" not in sql else None


class R2dbcIndex:
    def __init__(self, classes: dict[tuple[str, str], JavaClass], constants: JavaSymbols,
                 config: ConfigIndex, compose: ComposeIndex, operation: Callable[[str], str | None]):
        self.custom_naming = custom_naming_modules(classes)
        self.constants = constants
        self.classes = classes
        self.operation = operation
        self.modules = {fact.module for fact in config.facts if fact.key == "spring.r2dbc.url"}
        self.modules.update(module for module in {owner.module for owner in classes.values()}
                            if (service := _compose_for_module(module, compose))
                            and "SPRING_R2DBC_URL" in service.environment)
        self.repositories = {}
        self.factories: dict[str, list[tuple[str | None, dict]]] = {}
        for owner in classes.values():
            if owner.language != "java":
                continue
            if owner.kind == "interface_declaration" and (base := _BASE.search(owner.extends)):
                if _matches_import(owner, base[1], _REPOSITORIES[base[2]]):
                    self.repositories[id(owner)] = (base[2], base[3])
            if not any(name in {"Configuration", "SpringBootApplication"} for name, _, _ in owner.annotations):
                continue
            for methods in owner.methods.values():
                for method in methods:
                    if not _matches_import(owner, method.returns, _FACTORY) or not any(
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

    def _receiver(self, receiver: Node, owner: JavaClass, method: JavaMethod,
                  subclass: JavaClass | None) -> JavaClass | None:
        written, field = _receiver_binding(owner, method, receiver, owner.source)
        if subclass and field and (target := forwarded_field_type(owner, field, subclass, self.classes)):
            return target
        return _resolve_class(self.classes, owner, written) if written else None

    def inherited_receiver(self, owner: JavaClass, method: JavaMethod, receiver: Node | None,
                           subclass: JavaClass | None, declaring: JavaClass, name: str) -> JavaClass | None:
        """Keep the concrete receiver while following a method declared in a generic superclass."""
        if not self.repositories:
            return None
        if receiver is None or receiver.type == "this":
            return subclass if declaring is owner else None
        target = self._receiver(receiver, owner, method, subclass)
        if (target and target.superclass and name not in target.methods
                and _resolve_class(self.classes, target, target.superclass) is declaring):
            return target
        return None

    def call(self, call: Node, owner: JavaClass, method: JavaMethod, module: str,
             subclass: JavaClass | None = None) -> JdbcCallFact | None:
        fact = _client_call(call, owner, method, self.constants)
        if not fact and self.repositories:
            fact = self._repository_call(call, owner, method, module, subclass)
        factories = self.factories.get(module, [])
        if not fact or fact.technology != "r2dbc" or fact.direct_connection or not factories:
            return fact
        address, source = factories[0] if len(factories) == 1 else (None, None)
        return replace(fact, direct_connection=True, address=address, connection_evidence=source)

    def _repository_call(self, call: Node, owner: JavaClass, method: JavaMethod,
                         module: str, subclass: JavaClass | None) -> ReactiveRepositoryFact | None:
        if call.type == "method_reference" and len(call.named_children) == 2:
            receiver, name_node = call.named_children
        else:
            receiver, name_node = call.child_by_field_name("object"), call.child_by_field_name("name")
        if not receiver or not name_node:
            return None
        repository = self._receiver(receiver, owner, method, subclass)
        if not repository or id(repository) not in self.repositories or not publisher_used(call, owner):
            return None
        base, entity_name = self.repositories[id(repository)]
        entity = _resolve_class(self.classes, repository, entity_name)
        mapping = _annotation(entity, entity.node, _TABLE) if entity and entity.node else None
        name = _text(name_node, owner.source)
        matches = (repository.methods.get(name, []) if call.type == "method_reference" else
                   overload_candidates(call, owner, method, repository, name, self.classes))
        if len(matches) > 1 or (matches and matches[0].node.child_by_field_name("body")):
            return None
        annotation = _annotation(repository, matches[0].node, _QUERY) if matches else None
        technology = "r2dbc"
        if base != "R2dbcRepository" and not annotation:
            # A document repository must not inherit a relational address, even in a mixed module.
            if entity and entity.node and _annotation(
                    entity, entity.node, "org.springframework.data.mongodb.core.mapping.Document"):
                technology = "mongodb"
            elif not mapping and module not in self.modules and module not in self.factories:
                return None
        if annotation:
            sql = _query_sql(annotation, repository, self.constants)
            operation, tables, query = _sql_details(sql)
            statements = analyze_sql(sql)
            source = repository.source_ref(annotation.start_point.row + 1, "@Query")
        else:
            operation = self.operation(name)
            if name == "findAllBy" and matches and len(matches[0].params) == 1:
                # No predicate follows By when the only argument controls the result window.
                parameter = matches[0].params[0][1]
                if any(_matches_import(repository, parameter, "org.springframework.data.domain." + option)
                       for option in ("Pageable", "Sort")):
                    operation = "read"
            if not operation:
                return None
            query = None
            if technology == "mongodb":
                collection, sources = document_collection(entity)
                tables = [{"name": collection}] if collection else None
                source = sources[0] if sources else entity.source_ref()
            elif entity:
                allow_default = not self.custom_naming.intersection({module, repository.module, entity.module})
                tables = _table(entity, mapping, self.constants, allow_default=allow_default)
                source = entity.source_ref(mapping.start_point.row + 1, "@Table") if mapping else entity.source_ref()
            else:
                tables = None
                source = repository.source_ref()
            statements = [{"command": None, "tables_complete": False, "tables": None}]
            if tables:
                statements[0].update(tables=[{**table, "access": operation} for table in tables],
                                     tables_incomplete_reason="unresolved_query")
        execution = {"type_name": repository.name, "method_name": name}
        return ReactiveRepositoryFact(operation, tables, query,
                                   owner.source_ref(call.start_point.row + 1, f"{repository.name}.{name}"),
                                   technology, execution, statements=statements, entity_name=entity_name,
                                   table_sources=[source] if source else [])
