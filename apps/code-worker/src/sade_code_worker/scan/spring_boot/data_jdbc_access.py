"""Evidence that distinguishes imperative Spring Data JDBC from other repositories."""

import re
from pathlib import PurePosixPath

from sade_code_worker.scan.spring_boot.java_mapping import JavaClass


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
