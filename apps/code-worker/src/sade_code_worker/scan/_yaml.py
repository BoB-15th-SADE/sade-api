"""Small YAML reader that keeps source lines for configuration evidence."""

from typing import Any

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode


def documents(text: str) -> list[tuple[Any, dict[str, int]]]:
    result = []
    for root in yaml.compose_all(text):
        if root is None:
            continue
        lines: dict[str, int] = {}

        def visit(node: yaml.Node, path: str, active: set[int]) -> Any:
            if id(node) in active:
                raise ValueError("recursive YAML alias")
            lines[path] = node.start_mark.line + 1
            active.add(id(node))
            try:
                if isinstance(node, MappingNode):
                    data = {}
                    for key, value in node.value:
                        if not isinstance(key, ScalarNode):
                            raise ValueError("non-scalar YAML key")
                        child = f"{path}.{key.value}" if path else key.value
                        data[key.value] = visit(value, child, active)
                    return data
                if isinstance(node, SequenceNode):
                    return [visit(value, f"{path}.{index}" if path else str(index), active)
                            for index, value in enumerate(node.value)]
                if node.tag.endswith(":null"):
                    return None
                if node.tag.endswith(":bool"):
                    return node.value.lower() in {"true", "yes", "on"}
                if node.tag.endswith(":int"):
                    return int(node.value.replace("_", ""), 0) if node.value.startswith(("0x", "0o", "0b")) else int(node.value.replace("_", ""))
                if node.tag.endswith(":float"):
                    return float(node.value.replace("_", ""))
                return node.value
            finally:
                active.remove(id(node))

        result.append((visit(root, "", set()), lines))
    return result
