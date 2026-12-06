"""Route identity of a Java / Kotlin handler, for API history (api_provenance): which method it is, a fingerprint of its
source, and the mapping annotations of its class and itself. Returns (identity, fingerprint, routes), or None when the
file does not parse or the handler is not one mapped method."""

from sade_code_worker.scan.spring_boot.java_mapping import _PARSER, _annotations, _text, _walk


def method_identity(source: str, *, line: int | None = None, handler: str | None = None,
                    identity: tuple | None = None) -> tuple[tuple, str, tuple] | None:
    data = source.encode("utf-8")
    root = _PARSER.parse(data).root_node
    if root.has_error:
        return None
    matches = []
    for node in _walk(root):
        if node.type != "method_declaration":
            continue
        if line is not None and node.start_point.row + 1 != line:
            continue
        ancestors = []
        parent = node.parent
        while parent:
            if parent.type in {"class_declaration", "interface_declaration", "record_declaration"}:
                ancestors.append(parent)
            parent = parent.parent
        if not ancestors:
            continue
        classes = tuple(_text(item.child_by_field_name("name"), data) for item in reversed(ancestors))
        name = _text(node.child_by_field_name("name"), data)
        if handler is not None and name != handler:
            continue
        method_routes = tuple((kind, raw) for kind, raw, _ in _annotations(node, data)
                              if kind.endswith("Mapping"))
        if not method_routes:
            continue
        key = (classes, name)
        if identity is not None and key != identity:
            continue
        class_routes = tuple((kind, raw) for item in ancestors
                             for kind, raw, _ in _annotations(item, data) if kind.endswith("Mapping"))
        routes = (class_routes, method_routes)
        matches.append((key, repr(class_routes) + _text(node, data), routes))
    return matches[0] if len(matches) == 1 else None


def kotlin_identity(path: str):
    from sade_code_worker.scan.spring_boot.kotlin_native import parse_file, text

    def identify(source: str, *, line: int | None = None, handler: str | None = None,
                 identity: tuple | None = None):
        try:
            classes, issues = parse_file(path, source)
        except Exception:                # a file the parser fails on gives no identity, as a parse issue does
            return None
        if issues:
            return None
        matches = []
        for clazz in classes:
            class_routes = tuple((kind, raw) for kind, raw, _ in clazz.annotations
                                 if kind.endswith("Mapping"))
            for methods in clazz.methods.values():
                for method in methods:
                    if ((line is not None and method.node.start_point.row + 1 != line)
                            or (handler is not None and method.name != handler)):
                        continue
                    method_routes = tuple((kind, raw) for kind, raw, _ in method.annotations
                                          if kind.endswith("Mapping"))
                    if not method_routes:
                        continue
                    key = (tuple(clazz.qualified_name.split(".")), method.name)
                    if identity is not None and identity != key:
                        continue
                    matches.append((key, repr(class_routes) + text(method.node, clazz.source),
                                    (class_routes, method_routes)))
        return matches[0] if len(matches) == 1 else None

    return identify
