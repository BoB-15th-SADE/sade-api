"""Language-neutral result model and deterministic schema merging."""
from dataclasses import dataclass, field
from typing import Any, Protocol
import json


@dataclass
class Value:
    type: str = "?"
    fields: dict[str, "Value"] = field(default_factory=dict)
    literal: Any = None
    known: bool = False
    origin: bool = False
    complete: bool = False
    evidence: list[dict] = field(default_factory=list)
    target: str = ""
    choices: list["Value"] = field(default_factory=list)
    request_sources: set[str] = field(default_factory=set)
    json_keys: bool = False


def union(values):
    values = [v for v in values if isinstance(v, Value)]
    if not values:
        return Value()
    if len(values) == 1:
        return values[0]
    keys, result = set(), []
    def signature(v, depth=0):
        if depth > 12:
            return (v.type, 'depth-limit')
        return (v.type, repr(v.literal) if v.known else '', v.origin, v.complete, v.target, tuple(sorted(v.request_sources)), v.json_keys,
                tuple((k, signature(x, depth+1)) for k, x in sorted(v.fields.items())),
                tuple(signature(x, depth+1) for x in v.choices))
    for v in values:
        key = signature(v)
        if key not in keys:
            result.append(v); keys.add(key)
    return result[0] if len(result) == 1 else Value(choices=result)


def schema_union(schemas):
    found = {}
    for schema in schemas:
        if schema is None:
            continue
        # A bare {"anyOf": [...]} (an earlier union) contributes its members: repeated merging stays flat instead of
        # nesting one level per merge (deep nesting broke validation and JSON output).
        members = schema['anyOf'] if isinstance(schema, dict) and list(schema) == ['anyOf'] and isinstance(schema['anyOf'], list) else [schema]
        for member in members:
            key = json.dumps(member, sort_keys=True)
            found[key] = member
    values = list(found.values())
    return values[0] if len(values) == 1 else ({"anyOf": values} if values else {})


class LanguageAdapter(Protocol):
    language: str

    def scan(self) -> dict:
        """Return operations, source manifests, and explicit diagnostics."""
