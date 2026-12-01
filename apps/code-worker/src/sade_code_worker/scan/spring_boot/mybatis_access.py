"""Source-backed MyBatis mapper and SqlSession execution facts."""

import re
from dataclasses import dataclass
from xml.etree import ElementTree

from tree_sitter import Node

from sade_code_worker.scan.spring_boot.call_resolution import overload_candidates
from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, JavaSymbols, _annotation_attribute, _literal_strings,
    _receiver_type, _resolve_class, _text,
)
from sade_code_worker.scan.spring_boot.jdbc_access import _sql_details


_SQL_ANNOTATIONS = {"Select": "read", "Insert": "write", "Update": "write", "Delete": "write"}
_PROVIDERS = {name + "Provider": operation for name, operation in _SQL_ANNOTATIONS.items()}
_SESSION_METHODS = {"selectOne": "read", "selectList": "read", "selectMap": "read",
                    "selectCursor": "read", "select": "read", "insert": "write",
                    "update": "write", "delete": "write"}
_SESSION_TYPES = {"org.apache.ibatis.session.SqlSession", "org.mybatis.spring.SqlSessionTemplate"}
_ANNOTATION_NAMES = {"Mapper", *_SQL_ANNOTATIONS, *_PROVIDERS}


@dataclass(frozen=True)
class MyBatisCallFact:
    operation: str | None
    tables: list[dict] | None
    query: dict | None
    execution: dict[str, str]
    sources: list[dict]


def _qualified(owner: JavaClass, name: str) -> str:
    if name in owner.imports:
        return owner.imports[name]
    if name in _ANNOTATION_NAMES and "org.apache.ibatis.annotations" in owner.wildcard_imports:
        return "org.apache.ibatis.annotations." + name
    if name == "SqlSession" and "org.apache.ibatis.session" in owner.wildcard_imports:
        return "org.apache.ibatis.session.SqlSession"
    if name == "SqlSessionTemplate" and "org.mybatis.spring" in owner.wildcard_imports:
        return "org.mybatis.spring.SqlSessionTemplate"
    return name


def _sql_statement(sql: str, operation: str) -> tuple[str, list[dict] | None, dict | None]:
    if (not sql.strip() or "${" in sql or
            re.search(r"<\s*(?:script|if|choose|when|otherwise|foreach|trim|where|set|bind|include|selectKey)\b",
                      sql, re.I)):
        return operation, None, None
    parsed_operation, tables, query = _sql_details(re.sub(r"#\{[^}]+\}", "?", sql))
    return parsed_operation or operation, tables, query


_DYNAMIC = " __sade_dynamic__ "


def _skeleton(element, fragments: dict, seen: frozenset = frozenset()) -> str:
    """The fixed SQL of a mapper statement: <include> of a local <sql> fragment is inlined, <selectKey> (its own
    statement) is dropped, and every conditional tag (<if>, <where>, <trim>, <set>, <choose>, <foreach>, <bind> ...)
    becomes one opaque marker, because which of its text runs is not known."""
    parts = [element.text or ""]
    for child in element:
        if child.tag == "selectKey":
            pass
        elif child.tag == "include" and (refid := child.get("refid")) in fragments and refid not in seen:
            parts.append(" " + _skeleton(fragments[refid], fragments, seen | {refid}) + " ")
        else:
            parts.append(_DYNAMIC)
        parts.append(child.tail or "")
    return "".join(parts)


def _dynamic_statement(element, fragments: dict, operation: str) -> tuple[str, list[dict] | None, None]:
    """Tables named in the fixed text around dynamic tags. No query: the text is not the statement that runs."""
    sql = _skeleton(element, fragments)
    if "${" in sql:
        return operation, None, None
    _, tables, _ = _sql_details(re.sub(r"#\{[^}]+\}", "?", sql))
    if tables and any(_DYNAMIC.strip() in table["name"] for table in tables):
        tables = None
    return operation, tables, None


def _annotation_statement(owner: JavaClass, method: JavaMethod
                          ) -> tuple[str | None, list[dict] | None, dict | None, dict] | None:
    for name, raw, line in method.annotations:
        if (_qualified(owner, name) != "org.apache.ibatis.annotations." + name
                and not raw.lstrip().startswith("@org.apache.ibatis.annotations." + name)):
            continue
        operation = _SQL_ANNOTATIONS.get(name) or _PROVIDERS.get(name)
        if operation is None:
            continue
        source = owner.source_ref(line)
        if name in _PROVIDERS:
            return operation, None, None, source
        values = (_annotation_attribute(raw, "value") if re.search(r"\bvalue\s*=", raw)
                  else _literal_strings(raw))
        if not values:
            return operation, None, None, source
        return (*_sql_statement(" ".join(values), operation), source)
    return None


def _statement_line(content: str, tag: str, statement_id: str) -> int:
    for match in re.finditer(r"<(select|insert|update|delete)\b[^>]*>", content, re.I | re.S):
        if match.group(1).lower() != tag:
            continue
        declared = re.search(r"\bid\s*=\s*(['\"])(.*?)\1", match.group(), re.S)
        if declared and declared.group(2) == statement_id:
            return content.count("\n", 0, match.start()) + 1
    return 1


class MyBatisIndex:
    def __init__(self, files: dict[str, str], classes: dict[tuple[str, str], JavaClass]):
        self.classes = classes
        self.xml: dict[tuple[str, str, str], list[tuple[str, list[dict] | None, dict | None, dict]]] = {}
        for path, content in files.items():
            if not path.endswith(".xml") or "/src/main/" not in "/" + path:
                continue
            if len(content) > 1_000_000 or re.search(r"<!ENTITY\b", content, re.I):
                continue
            try:
                root = ElementTree.fromstring(content)
            except ElementTree.ParseError:
                continue
            if root.tag != "mapper" or not (namespace := root.get("namespace")):
                continue
            module = ("/" + path).split("/src/main/", 1)[0].lstrip("/") or "."
            fragments = {child.get("id"): child for child in root if child.tag == "sql" and child.get("id")}
            for child in root:
                tag = child.tag
                statement_id = child.get("id")
                if tag not in {"select", "insert", "update", "delete"} or not statement_id:
                    continue
                operation = "read" if tag == "select" else "write"
                dynamic = len(child) > 0
                sql = " ".join(child.itertext())
                parsed = (_dynamic_statement(child, fragments, operation) if dynamic
                          else _sql_statement(sql, operation))
                source = {"file": path, "line": _statement_line(content, tag, statement_id)}
                self.xml.setdefault((module, namespace, statement_id), []).append((*parsed, source))

    def statement(self, module: str, namespace: str, statement_id: str
                  ) -> tuple[str, list[dict] | None, dict | None, dict] | None:
        local = self.xml.get((module, namespace, statement_id), [])
        matches = local or [item for (owner, name, key), values in self.xml.items()
                            if name == namespace and key == statement_id for item in values]
        return matches[0] if len(matches) == 1 else None

    def mapper_call(self, target: JavaClass, method_name: str, matches: list[JavaMethod]
                    ) -> MyBatisCallFact | None:
        if target.kind != "interface_declaration" or len(matches) != 1:
            return None
        method = matches[0]
        if method.node.child_by_field_name("body") is not None:
            return None
        namespace = ".".join(filter(None, (target.package, target.qualified_name)))
        annotation = _annotation_statement(target, method)
        xml = self.statement(target.module, namespace, method_name)
        is_mapper = any(name == "Mapper" and (_qualified(target, name) == "org.apache.ibatis.annotations.Mapper"
                        or raw.lstrip().startswith("@org.apache.ibatis.annotations.Mapper"))
                        for name, raw, _ in target.annotations)
        if not (annotation or xml or is_mapper):
            return None
        selected = annotation or xml
        operation, tables, query = selected[:3] if selected else (None, None, None)
        if annotation and xml:
            operation = annotation[0] if annotation[0] == xml[0] else None
            tables, query = None, None
        sources = [target.source_ref(method.node.start_point.row + 1, method_name)]
        for statement in (annotation, xml):
            if statement and statement[3] not in sources:
                sources.append(statement[3])
        return MyBatisCallFact(operation, tables, query,
                               {"type_name": target.name, "method_name": method_name}, sources)

    def chained_mapper_call(self, call: Node, owner: JavaClass, method: JavaMethod
                            ) -> tuple[MyBatisCallFact, JavaClass, JavaMethod] | None:
        receiver = call.child_by_field_name("object")
        if receiver is None or receiver.type != "method_invocation":
            return None
        if _text(receiver.child_by_field_name("name"), owner.source) != "getMapper":
            return None
        session = receiver.child_by_field_name("object")
        type_name = _receiver_type(owner, method, session, owner.source) if session else None
        if not type_name or _qualified(owner, type_name) not in _SESSION_TYPES:
            return None
        args = receiver.child_by_field_name("arguments")
        first = args.named_children[0] if args and len(args.named_children) == 1 else None
        declared = re.fullmatch(r"([A-Za-z_][\w.]*)\.class", _text(first, owner.source))
        target = _resolve_class(self.classes, owner, declared.group(1)) if declared else None
        if target is None:
            return None
        name = _text(call.child_by_field_name("name"), owner.source)
        matches = overload_candidates(call, owner, method, target, name, self.classes)
        fact = self.mapper_call(target, name, matches)
        return (fact, target, matches[0]) if fact else None

    def session_call(self, call: Node, owner: JavaClass, method: JavaMethod,
                     constants: JavaSymbols) -> MyBatisCallFact | None:
        name = _text(call.child_by_field_name("name"), owner.source)
        receiver = call.child_by_field_name("object")
        if name not in _SESSION_METHODS or receiver is None:
            return None
        type_name = _receiver_type(owner, method, receiver, owner.source)
        qualified = _qualified(owner, type_name) if type_name else ""
        if qualified not in _SESSION_TYPES:
            return None
        args = call.child_by_field_name("arguments")
        first = args.named_children[0] if args and args.named_children else None
        statement_id = constants.value(first, owner.source, owner) if first else None
        xml = None
        annotation = None
        if statement_id and "." in statement_id:
            namespace, key = statement_id.rsplit(".", 1)
            xml = self.statement(owner.module, namespace, key)
            candidates = [clazz for (_, full_name), clazz in self.classes.items()
                          if full_name == namespace]
            if len(candidates) == 1 and len(candidates[0].methods.get(key, [])) == 1:
                annotation = _annotation_statement(candidates[0], candidates[0].methods[key][0])
        selected = xml or annotation
        operation, tables, query = selected[:3] if selected else (_SESSION_METHODS[name], None, None)
        if xml and annotation:
            operation = xml[0] if xml[0] == annotation[0] else None
            tables, query = None, None
        sources = [statement[3] for statement in (xml, annotation) if statement]
        return MyBatisCallFact(operation, tables, query,
                               {"type_name": qualified, "method_name": name}, sources)
