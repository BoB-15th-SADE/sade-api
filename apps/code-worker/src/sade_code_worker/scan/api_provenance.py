"""Attach CODEOWNERS candidates and verified API handler history."""

from fnmatch import fnmatchcase
from typing import Protocol

import httpx

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan.spring_boot.java_mapping import _PARSER, _annotations, _text, _walk


class HistoryReader(Protocol):
    def list_file_commits(self, repo: str, commit: str, path: str) -> tuple[list[dict], bool]: ...
    def read_file_at_commit(self, repo: str, path: str, commit: str) -> str | None: ...
    def file_status_at_commit(self, repo: str, path: str, commit: str) -> str | None: ...


def _segments_match(pattern: list[str], path: list[str]) -> bool:
    if not pattern:
        return not path
    if pattern[0] == "**":
        return _segments_match(pattern[1:], path) or bool(path) and _segments_match(pattern, path[1:])
    return bool(path) and fnmatchcase(path[0], pattern[0]) and _segments_match(pattern[1:], path[1:])


def _matches(pattern: str, path: str) -> bool:
    if pattern.startswith("!") or "[" in pattern or "]" in pattern or "\\" in pattern:
        return False
    directory = pattern.endswith("/")
    anchored = pattern.startswith("/")
    parts = pattern.strip("/").split("/")
    target = path.split("/")
    if parts == [""]:
        return False
    if len(parts) == 1:
        candidates = target[:1] if anchored else target
        if directory:
            candidates = candidates if anchored else target[:-1]
        return any(fnmatchcase(part, parts[0]) for part in candidates)
    if directory:
        return any(_segments_match(parts, target[:end]) for end in range(1, len(target)))
    return _segments_match(parts, target)


def _owners(files: dict[str, str], path: str) -> list[dict]:
    source_file = next((name for name in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")
                        if name in files), None)
    if source_file is None:
        return []
    result: list[dict] = []
    for line, raw in enumerate(files[source_file].splitlines(), 1):
        tokens = raw.split("#", 1)[0].split()
        if len(tokens) < 2 or not _matches(tokens[0], path):
            continue
        owners = [owner for owner in tokens[1:] if owner.startswith("@") or "@" in owner]
        if owners:
            result = [{"handle": owner, "source_file": source_file,
                       "pattern": tokens[0], "line": line} for owner in owners]
    return result


def _method_identity(source: str, *, line: int | None = None, handler: str | None = None,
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


def _identity_for(path: str):
    """Java sources keep the original method identity; JavaScript / TypeScript sources use the Node.js one."""
    if path.endswith(".kt"):
        from sade_code_worker.scan.spring_boot.kotlin_native import parse_file, text

        def kotlin_identity(source: str, *, line: int | None = None, handler: str | None = None,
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

        return kotlin_identity
    if path.endswith((".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx")):
        from sade_code_worker.scan.node.history import route_identity
        return route_identity
    return _method_identity


def _change(commit: dict) -> dict | None:
    sha = commit.get("sha")
    date = (commit.get("commit") or {}).get("author") or {}
    date = date.get("date")
    if not isinstance(sha, str) or len(sha) != 40 or not isinstance(date, str):
        return None
    author = commit.get("author") or {}
    return {"author_login": author.get("login"), "commit": sha, "at": date}


def _last_change(snapshot: SourceSnapshot, path: str, line: int, handler: str,
                 reader: HistoryReader, caches: dict) -> dict | None:
    """The newest commit that changed this API while it had its current routes.

    Commits are read newest first and the walk stops at the first such change, so a file's history is fetched only
    as deep as its most recently changed API needs. A merge commit or a rename met before that change leaves the
    answer unknown, as the change behind it cannot be attributed to one parent."""
    identify = _identity_for(path)
    current = identify(snapshot.files[path], line=line, handler=handler)
    if current is None:
        return None
    key = current[0]
    current_routes = current[2]
    commits_cache, source_cache, status_cache = caches["commits"], caches["sources"], caches["statuses"]
    if path not in commits_cache:
        commits_cache[path] = reader.list_file_commits(snapshot.repo, snapshot.commit, path)
    commits, _complete = commits_cache[path]
    source_cache[(path, snapshot.commit)] = snapshot.files[path]

    def source_at(sha: str) -> str | None:
        key = (path, sha)
        if key not in source_cache:
            source_cache[key] = reader.read_file_at_commit(snapshot.repo, path, sha)
        return source_cache[key]

    def fingerprint(sha: str) -> tuple[str, tuple] | None:
        source = source_at(sha)
        found = identify(source, identity=key) if source is not None else None
        return (found[1], found[2]) if found else None

    def status_at(sha: str) -> str | None:
        if (path, sha) not in status_cache:
            status_cache[(path, sha)] = reader.file_status_at_commit(snapshot.repo, path, sha)
        return status_cache[(path, sha)]

    for commit in commits:
        parents = commit.get("parents") or []
        if len(parents) > 1:
            return None
        sha = commit["sha"]
        parent_sha = parents[0].get("sha") if parents else None
        after = fingerprint(sha)
        if after is None:
            continue
        before = fingerprint(parent_sha) if parent_sha else None
        if after == before:
            continue
        if parent_sha and source_at(parent_sha) is None and status_at(sha) != "added":
            return None
        if after[1] != current_routes:
            continue
        event = _change(commit)
        if event is not None:
            return event
    return None


def enrich_api_provenance(snapshot: SourceSnapshot, analysis, reader: HistoryReader | None) -> None:
    """Fill owner_candidates and last_change. first_change stays null: finding it needs a file's whole history,
    which made this the slowest step of a scan, and nothing reads it."""
    histories: dict[tuple[str, int, str], dict | None] = {}
    caches: dict[str, dict] = {"commits": {}, "sources": {}, "statuses": {}}
    for index, api in enumerate(analysis.apis):
        code = api["code"]
        path, line = code.get("file"), code.get("line")
        code["owner_candidates"] = _owners(snapshot.files, path) if path else []
        code["first_change"] = code["last_change"] = None
        if (reader is None or not path or not line or not code.get("handler") or path not in snapshot.files
                or index >= len(analysis.api_history_eligible) or not analysis.api_history_eligible[index]):
            continue
        key = (path, line, code["handler"])
        if key not in histories:
            try:
                histories[key] = _last_change(snapshot, path, line, code["handler"], reader, caches)
            except (httpx.HTTPError, ValueError) as exc:
                # history is optional: a rate limit or a server error must not fail the scan
                analysis.inventory_issues.append({
                    "code": "API_HISTORY_UNAVAILABLE", "at": "/apis",
                    "detail": f"Commit history could not be read ({type(exc).__name__}); "
                              "last_change stays empty for the remaining APIs."})
                reader = None
                continue
        code["last_change"] = histories[key]
