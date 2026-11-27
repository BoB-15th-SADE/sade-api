"""Canonical hashing and Spring mapping-path joining for the CodeScan evidence contract."""
import hashlib
import json


def canonical_sha256(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=True, sort_keys=True,
                                     separators=(",", ":")).encode("ascii")).hexdigest()


def join_mapping_path(parent, child):
    """Join Spring type and method paths without modifying their inner segments."""
    if not parent:
        return child if child.startswith("/") else "/" + child
    if not child:
        return parent if parent.startswith("/") else "/" + parent
    return join_mapping_path("", parent.rstrip("/") + "/" + child.lstrip("/"))
