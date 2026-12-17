"""Imperative Spring Data MongoDB execution sites."""

import re
from urllib.parse import urlparse

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, JavaSymbols, _receiver_type, _resolve_class, _text,
)
from sade_code_worker.scan.spring_boot.jdbc_access import JdbcCallFact, _matches_import, _values


_CLIENTS = {"org.springframework.data.mongodb.core.MongoTemplate",
            "org.springframework.data.mongodb.core.MongoOperations"}
_READ = {"find", "findOne", "findById", "findAll", "count", "exactCount", "estimatedCount", "exists",
         "aggregate"}
_WRITE = {"insert", "save", "updateFirst", "updateMulti", "upsert", "remove"}
_BOTH = {"findAndModify", "findAndRemove", "findAllAndRemove", "findAndReplace"}


_DOCUMENT = "org.springframework.data.mongodb.core.mapping.Document"


def _collection(args: list[Node], name: str, owner: JavaClass, method: JavaMethod,
                constants: JavaSymbols, classes: dict[tuple[str, str], JavaClass]) -> tuple[str | None, list[dict]]:
    # aggregate(pipeline, inputClassOrCollection, outputClass). The two-argument
    # form carries its input inside a TypedAggregation, never in outputClass.
    if name == "aggregate":
        if len(args) != 3:
            return None, []
        args = [args[1]]
    if not args:
        return None, []
    # In overloads taking a class and a collection, the collection wins even when dynamic.
    literal = next((arg for arg in args if arg.type == "class_literal"), None)
    if literal and literal == args[-1]:
        entity_type = _text(literal, owner.source).removesuffix(".class")
    elif len(args) == 1 and name in {"save", "insert", "remove"}:
        entity_type = _receiver_type(owner, method, args[0], owner.source)
    else:
        return constants.value(args[-1], owner.source, owner), []
    entity = _resolve_class(classes, owner, entity_type) if entity_type else None
    return document_collection(entity)


def document_collection(entity: JavaClass | None) -> tuple[str | None, list[dict]]:
    if not entity:
        return None, []
    for annotation, raw, line in entity.annotations:
        if annotation != "Document":
            continue
        written = raw.partition("(")[0].lstrip("@").strip()
        if not _matches_import(entity, written, _DOCUMENT):
            return None, []
        match = re.search(r'(?:\(\s*|\b(?:collection|value)\s*=\s*)"([^"$#\\]+)"\s*[,)]', raw)
        if match:
            return match.group(1), [entity.source_ref(line, "Document")]
        # An explicit expression or constant can override the default at runtime.
        if "(" in raw and not re.search(r"\(\s*\)$", raw):
            return None, []
    if entity.superclass or entity.kind not in {"class_declaration", "record_declaration"}:
        return None, []
    return entity.name[:1].lower() + entity.name[1:], [entity.source_ref()]


def mongo_call(call: Node, owner: JavaClass, method: JavaMethod, constants: JavaSymbols,
               classes: dict[tuple[str, str], JavaClass]) -> JdbcCallFact | None:
    name = _text(call.child_by_field_name("name"), owner.source)
    receiver = call.child_by_field_name("object")
    if not receiver or name not in _READ | _WRITE | _BOTH:
        return None
    collection_count = (name == "count" and receiver.type == "method_invocation"
                        and _text(receiver.child_by_field_name("name"), owner.source) == "getCollection")
    if collection_count:
        args = _values(receiver.child_by_field_name("arguments"))
        receiver = receiver.child_by_field_name("object")
        if not receiver or len(args) != 1:
            return None
    written = _receiver_type(owner, method, receiver, owner.source)
    client = next((kind for kind in _CLIENTS if _matches_import(owner, written, kind)), None)
    if not client:
        return None
    operation = "read" if name in _READ else "write" if name in _WRITE else "read_write"
    if collection_count:
        client = "com.mongodb.client.MongoCollection"
        collection, sources = constants.value(args[0], owner.source, owner), []
    else:
        collection, sources = _collection(_values(call.child_by_field_name("arguments")), name, owner, method,
                                          constants, classes)
    tables = [{"name": collection}] if collection else None
    # Uninspected pipelines may also reference other collections ($lookup, $out, ...).
    statements = [{"command": None, "tables_complete": bool(tables) and name != "aggregate",
                   "tables": [{"name": collection, "access": operation}] if tables else None}]
    return JdbcCallFact(operation, tables, None, owner.source_ref(call.start_point.row + 1, name),
                        "mongodb", {"type_name": client, "method_name": name},
                        statements=statements, table_sources=sources)


def _constructor_args(owner: JavaClass, expr: Node, expected: str) -> list[Node]:
    if (expr.type == "object_creation_expression"
            and _matches_import(owner, _text(expr.child_by_field_name("type"), owner.source), expected)):
        return _values(expr.child_by_field_name("arguments"))
    return []


def _bean_body(method: JavaMethod) -> list[Node]:
    steps = _values(method.node.child_by_field_name("body"))
    if not steps or steps[-1].type != "return_statement" or not steps[-1].named_children:
        return []
    if any(n.type != "local_variable_declaration" for n in steps[:-1]):
        return []
    return steps


def _bean_endpoint(owner: JavaClass, template: JavaMethod, constants: JavaSymbols) -> dict | None:
    """Follow a direct MongoTemplate(clientBean(), name) to its literal MongoClientURI."""
    steps = _bean_body(template)
    if len(steps) != 1 or template.params:
        return None
    args = _constructor_args(owner, steps[-1].named_children[0], "org.springframework.data.mongodb.core.MongoTemplate")
    if len(args) != 2 or args[0].type != "method_invocation" or args[0].child_by_field_name("object"):
        return None
    database = constants.value(args[1], owner.source, owner)
    clients = owner.methods.get(_text(args[0].child_by_field_name("name"), owner.source), [])
    if not database or not re.fullmatch(r"[\w-]+", database) or len(clients) != 1:
        return None
    client, = clients
    if client.params or not _matches_import(owner, client.returns, "com.mongodb.MongoClient"):
        return None
    if any(name == "Profile" or name.startswith("Conditional") for name, _, _ in (
            *owner.annotations, *template.annotations, *client.annotations)):
        return None
    steps = _bean_body(client)
    if not steps or len(steps) > 2:
        return None
    args = _constructor_args(owner, steps[-1].named_children[0], "com.mongodb.MongoClient")
    if len(args) != 1:
        return None
    args = _constructor_args(owner, args[0], "com.mongodb.MongoClientURI")
    if len(args) != 1:
        return None
    value = args[0]
    if len(steps) == 2:
        variables = [n for n in steps[0].named_children if n.type == "variable_declarator"]
        if len(variables) != 1 or _text(variables[0].child_by_field_name("name"), owner.source) != _text(value, owner.source):
            return None
        value = variables[0].child_by_field_name("value")
    uri = constants.value(value, owner.source, owner) if value else None
    if not uri or "$" in uri:
        return None
    try:
        parsed = urlparse(uri)
        port = parsed.port
    except ValueError:
        return None
    if (parsed.scheme not in {"mongodb", "mongodb+srv"} or not parsed.hostname
            or "," in parsed.netloc or not re.fullmatch(r"[\w.-]+", parsed.hostname)):
        return None
    return {"kind": "database", "system": "mongodb", "name": database,
            "host": parsed.hostname, "port": port,
            "evidence": [owner.source_ref(n.start_point.row + 1) for n in (value, template.node)]}


def template_endpoints(classes: dict, constants: JavaSymbols) -> dict[str, dict | None]:
    """A custom template can bypass Boot connection properties. Do not guess between beans."""
    result = {}
    for owner in classes.values():
        if owner.language != "java" or not any(name == "Configuration" for name, _, _ in owner.annotations):
            continue
        for methods in owner.methods.values():
            for method in methods:
                if not any(name == "Bean" for name, _, _ in method.annotations):
                    continue
                if any(_matches_import(owner, method.returns, kind) for kind in _CLIENTS):
                    result[owner.module] = (None if owner.module in result
                                            else _bean_endpoint(owner, method, constants))
    return result
