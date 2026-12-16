"""Imperative Spring Data MongoDB execution sites."""

import re

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, JavaSymbols, _receiver_type, _resolve_class, _text,
)
from sade_code_worker.scan.spring_boot.jdbc_access import JdbcCallFact, _matches_import, _values


_CLIENTS = {"org.springframework.data.mongodb.core.MongoTemplate",
            "org.springframework.data.mongodb.core.MongoOperations"}
_READ = {"find", "findOne", "findById", "findAll", "count", "exactCount", "estimatedCount", "exists"}
_WRITE = {"insert", "save", "updateFirst", "updateMulti", "upsert", "remove"}
_BOTH = {"findAndModify", "findAndRemove", "findAllAndRemove", "findAndReplace"}


_DOCUMENT = "org.springframework.data.mongodb.core.mapping.Document"


def _collection(args: list[Node], name: str, owner: JavaClass, method: JavaMethod,
                constants: JavaSymbols, classes: dict[tuple[str, str], JavaClass]) -> tuple[str | None, list[dict]]:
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
    if entity:
        for annotation, raw, line in entity.annotations:
            if annotation != "Document" or not (
                    _matches_import(entity, annotation, _DOCUMENT) or raw.startswith("@" + _DOCUMENT)):
                continue
            match = re.search(r'(?:\(\s*|(?:collection|value)\s*=\s*)"([^"$#\\]+)"\s*[,)]', raw)
            if match:
                return match.group(1), [entity.source_ref(line, "Document")]
    return None, []


def mongo_call(call: Node, owner: JavaClass, method: JavaMethod, constants: JavaSymbols,
               classes: dict[tuple[str, str], JavaClass]) -> JdbcCallFact | None:
    name = _text(call.child_by_field_name("name"), owner.source)
    receiver = call.child_by_field_name("object")
    if not receiver or name not in _READ | _WRITE | _BOTH:
        return None
    written = _receiver_type(owner, method, receiver, owner.source)
    client = next((kind for kind in _CLIENTS if _matches_import(owner, written, kind)), None)
    if not client:
        return None
    operation = "read" if name in _READ else "write" if name in _WRITE else "read_write"
    collection, sources = _collection(_values(call.child_by_field_name("arguments")), name, owner, method,
                                      constants, classes)
    tables = [{"name": collection}] if collection else None
    statements = [{"command": None, "tables_complete": bool(tables),
                   "tables": [{"name": collection, "access": operation}] if tables else None}]
    return JdbcCallFact(operation, tables, None, owner.source_ref(call.start_point.row + 1, name),
                        "mongodb", {"type_name": client, "method_name": name},
                        statements=statements, table_sources=sources)
