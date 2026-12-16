"""Evidence that distinguishes imperative Spring Data JDBC from other repositories."""

import re
from pathlib import PurePosixPath

from sade_code_worker.scan.spring_boot.java_mapping import JavaClass, _PRIMITIVES, _resolve_class
from sade_code_worker.scan.spring_boot.jdbc_access import _matches_import


_RELATIONAL = "org.springframework.data.relational.core.mapping.Table"
_JDBC_QUERY = "org.springframework.data.jdbc.repository.query.Query"


def data_stores(files: dict[str, str]) -> dict[str, set[str]]:
    stores: dict[str, set[str]] = {}
    for path, text in files.items():
        build = PurePosixPath(path)
        if build.name not in {"pom.xml", "build.gradle", "build.gradle.kts"}:
            continue
        text = re.sub(r"<!--.*?-->|/\*.*?\*/|//[^\n]*", "", text, flags=re.S)
        artifacts = re.findall(
            r"(?:<artifactId>\s*|org\.springframework(?:\.boot|\.data):)"
            r"spring-(?:boot-starter-)?data-(jdbc|jpa|r2dbc|mongodb|redis|cassandra|elasticsearch)\b", text)
        stores.setdefault(str(build.parent), set()).update(artifacts)
    return stores


def relational_table(entity: JavaClass | None) -> str | None:
    if entity:
        for name, raw, _ in entity.annotations:
            if name == "Table" and (_matches_import(entity, name, _RELATIONAL) or raw.startswith("@" + _RELATIONAL)):
                return raw
    return None


def is_data_jdbc(repo: JavaClass, entity: JavaClass | None, stores: set[str]) -> bool:
    if not re.search(r"\b(?:ListCrudRepository|CrudRepository|Repository)\s*<", repo.extends):
        return False
    if entity and any(name in {"Entity", "Document"} for name, _, _ in entity.annotations):
        return False
    queries = [raw for methods in repo.methods.values() for method in methods
               for name, raw, _ in method.annotations if name == "Query"]
    if queries and (repo.imports.get("Query") or any(jdbc_query(repo, raw) for raw in queries)):
        return any(jdbc_query(repo, raw) for raw in queries)
    return bool(relational_table(entity)) or stores == {"jdbc"}


def jdbc_query(repo: JavaClass, annotation: str) -> bool:
    return _matches_import(repo, "Query", _JDBC_QUERY) or annotation.startswith("@" + _JDBC_QUERY)


_SIMPLE_FIELDS = set(_PRIMITIVES) | {
    "BigInteger", "Date", "Time", "Timestamp", "Instant", "LocalDate", "LocalTime", "LocalDateTime",
    "OffsetDateTime", "OffsetTime", "ZonedDateTime", "Duration", "AggregateReference",
}
_COLLECTION = re.compile(r"(?:java\.util\.)?(?:List|Set|Collection|Map)\s*<\s*(?:[^<>,]+,\s*)?([\w.]+)\s*>")


def aggregate_members(root: JavaClass, classes: dict[tuple[str, str], JavaClass]) -> tuple[list[JavaClass], bool]:
    """Follow single and collection-valued children, excluding references stored in the parent row."""
    members = []
    pending = [root]
    seen = set()
    complete = True
    while pending:
        entity = pending.pop()
        key = (entity.module, entity.qualified_name)
        if key in seen:
            continue
        seen.add(key)
        for field, field_type in {**entity.fields, **dict(entity.record_fields)}.items():
            annotations = entity.field_annotations.get(field, [])
            names = {name for name, _, _ in annotations}
            if (names & {"Transient", "ReadOnlyProperty", "Id"}
                    or "static" in entity.field_modifiers.get(field, set())):
                continue
            embedded = "Embedded" in names or any(
                re.search(r"\bEmbedded\.(?:Nullable|Empty)\b", raw) for _, raw, _ in annotations)
            match = _COLLECTION.fullmatch(field_type)
            target = match.group(1) if match else field_type
            simple = target.partition("<")[0].removesuffix("[]").rsplit(".", 1)[-1]
            if simple in _SIMPLE_FIELDS and "MappedCollection" not in names:
                continue
            child = _resolve_class(classes, entity, target)
            if not child:
                complete = False
                continue
            if child.kind == "enum_declaration":
                continue
            pending.append(child)
            if embedded:
                continue
            if not relational_table(child):
                complete = False
                continue
            members.append(child)
    return members, complete
