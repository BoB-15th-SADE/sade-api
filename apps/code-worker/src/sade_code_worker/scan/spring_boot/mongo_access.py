"""Imperative Spring Data MongoDB execution sites."""

import re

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
