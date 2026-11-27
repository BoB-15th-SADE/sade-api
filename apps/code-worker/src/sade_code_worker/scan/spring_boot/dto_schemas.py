"""Apply JSON access rules before publishing request and response field schemas."""

from collections import defaultdict, deque
from copy import deepcopy
from typing import Iterator


def _references(value: object) -> Iterator[tuple[dict, str]]:
    pending = [value]
    while pending:
        node = pending.pop()
        if isinstance(node, list):
            pending.extend(reversed(node))
        elif isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str) and ref.startswith("#/$defs/"):
                yield node, ref.removeprefix("#/$defs/")
            else:
                pending.extend(reversed(tuple(node.values())))


def project_dto_schemas(apis: list[dict], definitions: dict[str, dict],
                        constraints: dict[str, dict], sources: dict[str, dict]) -> None:
    affected = {name for name, definition in definitions.items()
                if any("_dto_access" in prop for prop in definition.get("properties", {}).values())}
    if not affected:
        return

    # A container must also vary by direction when it references a DTO with directional fields.
    parents: dict[str, set[str]] = defaultdict(set)
    for name, definition in definitions.items():
        for _, ref in _references(definition):
            parents[ref].add(name)
    pending = list(affected)
    while pending:
        ancestors = parents[pending.pop()] - affected
        affected.update(ancestors)
        pending.extend(ancestors)

    old_definitions = {name: definitions.pop(name) for name in affected}
    old_constraints = {name: constraints.pop(name, None) for name in affected}
    old_sources = {name: sources.pop(name, None) for name in affected}
    pending_variants: deque[tuple[str, str | None]] = deque()
    variants: dict[tuple[str, str | None], str] = {}

    def redirect(value: object, direction: str | None) -> None:
        for node, name in _references(value):
            if name not in affected:
                continue
            key = (name, direction)
            if key not in variants:
                variants[key] = f"{name}.{direction}" if direction else name
                pending_variants.append(key)
            node["$ref"] = f"#/$defs/{variants[key]}"

    for api in apis:
        request = api["fields"]["request"]
        # Model-attribute parameters use Spring data binding and keep the original shape.
        redirect(request["parameters"], None)
        redirect(request["body"], "request")
        redirect(api["fields"]["responses"], "response")

    # Build only referenced variants. Reserve a name before traversing recursive DTOs.
    while pending_variants:
        name, direction = pending_variants.popleft()
        variant = variants[(name, direction)]
        definition = deepcopy(old_definitions[name])
        properties = definition.get("properties", {})
        excluded_access = {"request": "readOnly", "response": "writeOnly"}.get(direction)
        for prop_name, prop in list(properties.items()):
            access = prop.pop("_dto_access", None)
            if access is not None and access == excluded_access:
                del properties[prop_name]
        redirect(definition, direction)
        definitions[variant] = definition
        if old_sources[name] is not None:
            sources[variant] = old_sources[name]
        if metadata := old_constraints[name]:
            constraints[variant] = {
                "required": [key for key in metadata["required"] if key in properties],
                "properties": {key: value for key, value in metadata["properties"].items() if key in properties},
            }
