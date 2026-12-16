"""Java R2DBC publishers and database targets, kept separate from JDBC configuration."""

import re
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from tree_sitter import Node

from sade_code_worker.scan.compose_config import ComposeIndex
from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, JavaSymbols, _receiver_type, _text,
)
from sade_code_worker.scan.spring_boot.jdbc_access import (
    JdbcCallFact, _declaration, _qualified_type, _sql_expression,
)
from sade_code_worker.scan.spring_boot.spring_config import (
    ConfigFact, ConfigIndex, _compose_for_module, resolve_config_text,
)

if TYPE_CHECKING:
    from sade_code_worker.scan.spring_boot.analyzer import ProfileContext


_FACTORY = "io.r2dbc.spi.ConnectionFactory"
_FACTORIES = "io.r2dbc.spi.ConnectionFactories"


def r2dbc_database(url: str) -> dict | None:
    """Keep only database identity. A URL can also contain userinfo and driver options."""
    memory = re.fullmatch(r"r2dbc:(?:pool:)?h2:mem:///([^;/?#]+)(?:[;?].*)?", url)
    if memory:
        return {"kind": "database", "system": "h2", "host": None, "port": None, "name": memory[1]}
    match = re.fullmatch(r"r2dbcs?:(?:pool:)?([\w.-]+)://(\S+)", url)
    if not match or "${" in url:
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
    value = receiver
    if receiver.type == "identifier":
        declared = _declaration(_text(receiver, owner.source), receiver, owner, method)
        if declared and declared[1] is not None:
            value = declared[1]
    if value.type == "method_invocation" and _text(value.child_by_field_name("name"), owner.source) == "get":
        if _matches(owner, _text(value.child_by_field_name("object"), owner.source), _FACTORIES):
            return (_sql_expression(value, owner, constants, method),
                    owner.source_ref(value.start_point.row + 1, "ConnectionFactories.get"))
    if _matches(owner, _receiver_type(owner, method, receiver, owner.source), _FACTORY):
        return None, None
    return None


def _used(call: Node, owner: JavaClass) -> bool:
    while (parent := call.parent) is not None:
        if parent.type == "return_statement":
            return True
        if parent.type == "method_invocation" and parent.child_by_field_name("object") == call:
            if _text(parent.child_by_field_name("name"), owner.source) in {"subscribe", "block", "blockLast"}:
                return True
        elif parent.type not in {"parenthesized_expression", "cast_expression"}:
            return False
        call = parent
    return False


def r2dbc_call(call: Node, owner: JavaClass, method: JavaMethod,
               constants: JavaSymbols) -> JdbcCallFact | None:
    name = _text(call.child_by_field_name("name"), owner.source)
    receiver = call.child_by_field_name("object")
    if name != "create" or receiver is None:
        return None
    factory = _factory(receiver, owner, method, constants)
    if factory is None or not _used(call, owner):
        return None
    address, source = factory
    return JdbcCallFact(None, None, None, owner.source_ref(call.start_point.row + 1, "ConnectionFactory.create"),
                        "r2dbc", {"type_name": _FACTORY, "method_name": name},
                        address=address, connection_evidence=source, direct_connection=source is not None)
