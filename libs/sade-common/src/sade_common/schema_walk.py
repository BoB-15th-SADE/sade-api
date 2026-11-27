"""Finite, iterative traversal of local schema definitions and their use sites.

Only structural work is cached. API/path-specific classification is never cached.
Cycles are reference boundaries, not a request to unroll the same type again.
"""
from dataclasses import dataclass
from urllib.parse import unquote, urldefrag


def escape(value):
    return str(value).replace("~", "~0").replace("/", "~1")


@dataclass(frozen=True)
class SchemaOccurrence:
    node: object
    at: str
    path: tuple
    tokens: tuple
    peers: tuple
    via: tuple
    overlays: tuple = ()
    recursive_ref: str | None = None


class SchemaGraph:
    def __init__(self, document):
        self.document = document
        self.pointers, self.ids, self.anchors = {}, {}, {}
        self.resolved, self.structures, self.siblings, self.reference_locations = {}, {}, {}, {}
        stack = [(document, "")]
        while stack:
            node, at = stack.pop()
            if not isinstance(node, (dict, list)):
                continue
            self.pointers.setdefault(id(node), at)
            if isinstance(node, dict):
                if "$id" in node:
                    self.ids.setdefault(node["$id"], []).append(node)
                if "$anchor" in node:
                    self.anchors.setdefault(node["$anchor"], []).append(node)
                children = node.items()
            else:
                children = enumerate(node)
            stack.extend((child, at + "/" + escape(key)) for key, child in children)

    def pointer(self, node):
        return self.pointers[id(node)]

    def resolve(self, ref):
        if ref in self.resolved:
            return self.resolved[ref]
        base, fragment = urldefrag(ref)
        root = self.document
        if base:
            candidates = self.ids.get(base, [])
            if len(candidates) != 1:
                raise ValueError("Referenced schema must have one local definition")
            root = candidates[0]
        fragment = unquote(fragment)
        node = root
        location = self.pointer(root)
        if fragment.startswith("/"):
            for part in fragment[1:].split("/"):
                part = part.replace("~1", "/").replace("~0", "~")
                node = node[int(part)] if isinstance(node, list) else node[part]
            location += fragment
        elif fragment:
            candidates = self.anchors.get(fragment, [])
            prefix = self.pointer(root)
            candidates = [n for n in candidates if self.pointer(n) == prefix or self.pointer(n).startswith(prefix + "/")]
            if len(candidates) != 1:
                raise ValueError("Schema anchor must have one local definition")
            node = candidates[0]
            location = self.pointer(node)
        self.resolved[ref] = node
        self.reference_locations[ref] = location
        return node

    def children(self, node):
        key = id(node)
        if key not in self.structures:
            children = []
            props = node.get("properties", {})
            peers = tuple(sorted(props))
            for name, child in sorted(props.items()):
                children.append((child, "/properties/" + escape(name), {"property": name}, name, peers))
            if "items" in node:
                children.append((node["items"], "/items", {"items": True}, 0, ()))
            if isinstance(node.get("additionalProperties"), dict):
                children.append((node["additionalProperties"], "/additionalProperties", {"additional_properties": True}, 0, ()))
            for kind in ("allOf", "anyOf", "oneOf"):
                for i, child in enumerate(node.get(kind, [])):
                    children.append((child, f"/{kind}/{i}", None, None, None))
            self.structures[key] = tuple(children)
        return self.structures[key]

    def walk(self, node, at, *, path=(), tokens=(), peers=(), via=()):
        # Explicit stack avoids the Python call-stack/depth cutoff. Active
        # definitions belong to this path, not to the whole document or API.
        stack = [(node, at, path, tokens, peers, (), via, ())]
        while stack:
            node, at, path, tokens, peers, active, via, overlays = stack.pop()
            if node is False:
                continue
            if isinstance(node, dict) and "$ref" in node:
                ref = node["$ref"]
                target = self.resolve(ref)
                # Reference siblings remain separate evidence at the same use
                # site. A sibling format only annotates the resolved root.
                structural = {"properties", "items", "additionalProperties", "allOf", "anyOf", "oneOf"}
                if structural & node.keys():
                    if id(node) not in self.siblings:
                        self.siblings[id(node)] = {k: v for k, v in node.items() if k != "$ref"}
                    sibling = self.siblings[id(node)]
                    stack.append((sibling, at, path, tokens, peers, active, via, ()))
                if id(target) in active:
                    yield SchemaOccurrence(node, at, path, tokens, peers, via, overlays, ref)
                    continue
                formats = (*overlays, (node["format"], at)) if "format" in node else overlays
                stack.append((target, self.reference_locations[ref], path, tokens, peers,
                              (*active, id(target)), (*via, at), formats))
                continue
            yield SchemaOccurrence(node, at, path, tokens, peers, via, overlays)
            if not isinstance(node, dict):
                continue
            for child, suffix, segment, token, child_peers in reversed(self.children(node)):
                stack.append((child, at + suffix, (*path, segment) if segment is not None else path,
                              (*tokens, token) if segment is not None else tokens,
                              child_peers if child_peers is not None else peers, active, via, ()))
