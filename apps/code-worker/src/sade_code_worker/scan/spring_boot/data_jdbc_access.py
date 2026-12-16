"""Evidence that distinguishes imperative Spring Data JDBC from other repositories."""

import re
from pathlib import PurePosixPath

from sade_code_worker.scan.spring_boot.java_mapping import JavaClass, _resolve_class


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
            if name == "Table" and (entity.imports.get(name) == _RELATIONAL or raw.startswith("@" + _RELATIONAL)):
                return raw
    return None


def is_data_jdbc(repo: JavaClass, entity: JavaClass | None, stores: set[str]) -> bool:
    if not re.search(r"\b(?:ListCrudRepository|CrudRepository|Repository)\s*<", repo.extends):
        return False
    if entity and any(name in {"Entity", "Document"} for name, _, _ in entity.annotations):
        return False
    query = repo.imports.get("Query")
    if query and any(name == "Query" for methods in repo.methods.values()
                     for method in methods for name, _, _ in method.annotations):
        return query == _JDBC_QUERY
    return bool(relational_table(entity)) or stores == {"jdbc"}


def jdbc_query(repo: JavaClass, annotation: str) -> bool:
    return repo.imports.get("Query") == _JDBC_QUERY or annotation.startswith("@" + _JDBC_QUERY)


def aggregate_members(root: JavaClass, classes: dict[tuple[str, str], JavaClass]) -> tuple[list[JavaClass], bool]:
    """Resolve explicitly mapped collection values, including nested aggregates."""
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
            if not any(name == "MappedCollection" for name, _, _ in annotations):
                continue
            match = re.fullmatch(r"(?:java\.util\.)?(?:List|Set|Collection|Map)<(?:[^<>,]+,)?\s*([\w.]+)\s*>", field_type)
            child = _resolve_class(classes, entity, match.group(1)) if match else None
            if child is None or not relational_table(child):
                complete = False
            else:
                pending.append(child)
                members.append(child)
    return members, complete
