"""Imperative Spring Data MongoDB execution sites."""

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.java_mapping import JavaClass, JavaMethod, _receiver_type, _text
from sade_code_worker.scan.spring_boot.jdbc_access import JdbcCallFact, _qualified_type


_CLIENTS = {"org.springframework.data.mongodb.core.MongoTemplate",
            "org.springframework.data.mongodb.core.MongoOperations"}
_READ = {"find", "findOne", "findById", "findAll", "count", "exactCount", "estimatedCount", "exists"}
_WRITE = {"insert", "save", "updateFirst", "updateMulti", "upsert", "remove"}
_BOTH = {"findAndModify", "findAndRemove", "findAllAndRemove", "findAndReplace"}


def mongo_call(call: Node, owner: JavaClass, method: JavaMethod) -> JdbcCallFact | None:
    name = _text(call.child_by_field_name("name"), owner.source)
    receiver = call.child_by_field_name("object")
    if not receiver or name not in _READ | _WRITE | _BOTH:
        return None
    client = _qualified_type(owner, _receiver_type(owner, method, receiver, owner.source))
    if client not in _CLIENTS:
        return None
    operation = "read" if name in _READ else "write" if name in _WRITE else "read_write"
    return JdbcCallFact(operation, None, None, owner.source_ref(call.start_point.row + 1, name),
                        "mongodb", {"type_name": client, "method_name": name})
