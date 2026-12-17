"""Read source blobs from one immutable GitHub commit."""

import base64
import fnmatch
import hashlib
import os
import posixpath
import re
import tarfile
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import PurePosixPath
from urllib.parse import quote, urlparse

import httpx
import yaml

from sade_common import routing_declaration
from sade_common.spring_project import EXTERNAL_CONFIG_PREFIX

from sade_code_worker import node_sources, php_sources, pyrs_sources
from sade_code_worker.languages_enabled import python_enabled, rust_enabled

BUILD_EVIDENCE_FILE = "sade-build-evidence.json"
CI_INPUT_FILE = "sade-ci-input.json"      # deploy/integrations/spring/ci_scan.py package output
BUILD_INDEX_DECLARATION = ".github/sade-build-index.yml"
# Read limits, set in .env. A repository over them is read up to the limit; what was not read is reported.
DEFAULT_MAX_FILES = 20_000
DEFAULT_MAX_BYTES = 100_000_000
DEFAULT_MAX_ARCHIVE_BYTES = 1_000_000_000
UNREAD_EXAMPLES = 20


def _env_int(name: str, default: int) -> int:
    value = os.environ.get(name, "").strip()
    return int(value) if value.isdigit() and int(value) > 0 else default


def _fetch_report(method: str, wanted: list[str], files: dict[str, str]) -> dict:
    """How the source came in: files chosen to read, files read, and the chosen ones that could not be read
    (over a limit, Git LFS, not UTF-8, an unsupported entry)."""
    unread = [path for path in wanted if path not in files and not path.startswith(EXTERNAL_CONFIG_PREFIX)]
    # files read besides the first selection (named by settings, a routing declaration, the Node.js phase) count too
    return {"method": method, "identified": len(set(wanted) | set(files)), "read": len(files), "unread": len(unread),
            "unread_examples": unread[:UNREAD_EXAMPLES]}


def _read_order(path: str) -> tuple[int, str]:
    """Settings and build files first, then Java, then the rest (specs, gateway files): a size limit cuts the least needed."""
    name = PurePosixPath(path).name
    if name in {"pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"} or (
            name.startswith(("application", "bootstrap")) and name.endswith((".yml", ".yaml", ".properties"))):
        return 0, path
    if "/src/generated/java/" in f"/{path}":
        return 3, path
    return (1 if name.endswith((".java", ".kt")) else 2), path


def _skipped_issue(skipped: list[str]) -> list[dict[str, str]]:
    if not skipped:
        return []
    return [{"code": "SOURCE_LIMIT", "at": "/repo",
             "detail": f"{len(skipped)} file(s) over the remaining size limit were skipped, first {skipped[0]}"}]


@dataclass(frozen=True)
class SourceSnapshot:
    repo: str
    url: str
    commit: str
    scan_root: str | None
    files: dict[str, str]
    issues: list[dict[str, str]] = field(default_factory=list)
    blob_shas: dict[str, str] = field(default_factory=dict)
    # files only the Node.js phase read (node_sources.plan) and that phase's own read issues: a scan without a
    # Node.js backend leaves both out, so its input is exactly what the Spring file selection reads
    node_paths: frozenset[str] = frozenset()
    node_issues: list[dict[str, str]] = field(default_factory=list)
    node_dependency_data: dict = field(default_factory=dict)
    # the external configuration repository read with it (config_repository.py): {repo, ref, path?, commit, readable}
    config_source: dict | None = None
    # Virtual files whose module build inputs matched the scanned commit's Git objects.
    verified_build_modules: dict[str, str] = field(default_factory=dict)
    # how the source came in (_fetch_report): read method and counts, for the scan's progress and result screens
    fetch: dict = field(default_factory=dict)
    # files only the PHP phase read (php_sources.plan, after the Node.js phase) and its own read issues: left out of
    # the Spring and Node.js paths, so their input stays what it was
    php_paths: frozenset[str] = frozenset()
    php_issues: list[dict[str, str]] = field(default_factory=list)
    # files only the Python / Rust phase read (pyrs_sources.plan, after the PHP phase, only for a language switched on)
    # and its own read issues: left out of the Spring, Node.js and PHP paths
    pyrs_paths: frozenset[str] = frozenset()
    pyrs_issues: list[dict[str, str]] = field(default_factory=list)
    workflow_evidence_files: frozenset[str] = frozenset()


class GitHubSourceReader:
    def __init__(
        self,
        api_base_url: str,
        token: str,
        *,
        client: httpx.Client | None = None,
        max_files: int | None = None,
        max_bytes: int | None = None,
        max_tree_requests: int = 1000,
        dependency_transport: httpx.BaseTransport | None = None,
        archive: bool | None = None,
        max_archive_bytes: int | None = None,
    ) -> None:
        """archive: read github.com through one commit archive, with or without a token (SADE_SCAN_ARCHIVE=0 turns
        it off); any other host, or an archive that cannot be used, is read file by file through the API."""
        parsed = urlparse(api_base_url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("GitHub API base URL must be HTTPS with a host")
        self.base = api_base_url.rstrip("/")
        self.token = token
        self._owns_client = client is None
        self.client = client or httpx.Client(timeout=20, follow_redirects=False)
        self.max_files = max_files or _env_int("SADE_SCAN_MAX_FILES", DEFAULT_MAX_FILES)
        self.max_bytes = max_bytes or _env_int("SADE_SCAN_MAX_BYTES", DEFAULT_MAX_BYTES)
        self.max_archive_bytes = max_archive_bytes or _env_int("SADE_SCAN_MAX_ARCHIVE_BYTES", DEFAULT_MAX_ARCHIVE_BYTES)
        self.archive = archive if archive is not None else os.environ.get("SADE_SCAN_ARCHIVE", "1").strip() != "0"
        self.max_tree_requests = max_tree_requests
        self.dependency_transport = dependency_transport

    def _node_dependencies(self, snapshot: SourceSnapshot) -> SourceSnapshot:
        if self.base != "https://api.github.com" or not snapshot.node_paths:
            return snapshot
        from sade_code_worker.node_dependency_sources import collect
        records = collect(snapshot.files, snapshot.blob_shas, self.dependency_transport)
        return replace(snapshot, node_dependency_data=records) if records else snapshot

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    def _get(self, path: str) -> dict:
        response = self.client.get(
            self.base + path,
            headers={**({"Authorization": f"Bearer {self.token}"} if self.token else {}),
                     "Accept": "application/vnd.github+json"},
        )
        response.raise_for_status()
        if response.is_redirect:
            raise ValueError("GitHub API redirect refused")
        return response.json()

    @staticmethod
    def _repo_path(repo: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            raise ValueError("repository must be owner/name")
        owner, name = repo.split("/")
        return f"/repos/{quote(owner)}/{quote(name)}"

    def resolve_branch(self, repo: str, branch: str) -> str:
        if not branch or branch.startswith("/") or ".." in branch:
            raise ValueError("invalid branch")
        result = self._get(f"{self._repo_path(repo)}/commits/{quote(branch, safe='')}")
        sha = result.get("sha", "")
        if not re.fullmatch(r"[a-fA-F0-9]{40}", sha):
            raise ValueError("GitHub returned an invalid commit SHA")
        return sha.lower()

    def commit_info(self, repo: str, commit: str) -> dict:
        """The scanned commit as recorded with the scan: its SHA, when it was committed and by whom."""
        if not re.fullmatch(r"[a-fA-F0-9]{40}", commit):
            raise ValueError("invalid commit SHA")
        result = self._get(f"{self._repo_path(repo)}/commits/{commit.lower()}")
        detail = result.get("commit") or {}
        committer, author = detail.get("committer") or {}, detail.get("author") or {}
        login = (result.get("author") or {}).get("login") if isinstance(result.get("author"), dict) else None
        return {"sha": commit.lower(), "committed_at": committer.get("date") or author.get("date"),
                "author": login or author.get("name"), "message": (detail.get("message") or "").split("\n", 1)[0][:200]}

    def list_file_commits(self, repo: str, commit: str, path: str) -> tuple[list[dict], bool]:
        if not re.fullmatch(r"[a-fA-F0-9]{40}", commit):
            raise ValueError("invalid commit SHA")
        if path.startswith("/") or ".." in PurePosixPath(path).parts:
            raise ValueError("invalid source path")
        result = self._get(f"{self._repo_path(repo)}/commits?sha={commit}&path={quote(path, safe='')}&per_page=100")
        if not isinstance(result, list):
            raise ValueError("GitHub returned invalid commit history")
        return result, len(result) < 100

    def read_file_at_commit(self, repo: str, path: str, commit: str) -> str | None:
        if not re.fullmatch(r"[a-fA-F0-9]{40}", commit):
            raise ValueError("invalid commit SHA")
        if path.startswith("/") or ".." in PurePosixPath(path).parts:
            raise ValueError("invalid source path")
        try:
            result = self._get(f"{self._repo_path(repo)}/contents/{quote(path, safe='/')}?ref={commit}")
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return None
            raise
        if not isinstance(result, dict) or result.get("encoding") != "base64":
            return None
        try:
            raw = base64.b64decode(result["content"], validate=False)
            return raw.decode("utf-8") if len(raw) <= self.max_bytes else None
        except (KeyError, ValueError, UnicodeDecodeError):
            return None

    def file_status_at_commit(self, repo: str, path: str, commit: str) -> str | None:
        if not re.fullmatch(r"[a-fA-F0-9]{40}", commit):
            raise ValueError("invalid commit SHA")
        result = self._get(f"{self._repo_path(repo)}/commits/{commit}")
        return next((item.get("status") for item in result.get("files", [])
                     if item.get("filename") == path), None)

    @staticmethod
    def _wanted(path: str, scan_root: str | None) -> bool:
        if path in {".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS", BUILD_INDEX_DECLARATION,
                    *routing_declaration.NAMES}:
            return True
        name = PurePosixPath(path).name
        components = PurePosixPath(path).parts
        if any(part in {"target", "build", ".gradle", ".git", "node_modules", "src/test"} for part in components):
            return False
        if "/src/test/" in f"/{path}/":
            return False
        within_root = not scan_root or path == scan_root or path.startswith(scan_root.rstrip("/") + "/")
        if name in {"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml",
                    "compose.override.yaml", "compose.override.yml", "docker-compose.override.yaml",
                    "docker-compose.override.yml", ".env"}:
            return True
        if name == "Dockerfile" or name.endswith(".Dockerfile"):
            return True
        if not within_root:
            return False
        if name in {BUILD_EVIDENCE_FILE, CI_INPUT_FILE}:
            return True
        if path.endswith(".java") and "/src/main/java/" in f"/{path}":
            return True
        if path.endswith(".java") and "/src/generated/java/" in f"/{path}":
            # Checked-in jOOQ table and schema declarations. Model classes are not needed.
            return not any(part in {"records", "pojos", "daos"} for part in components)
        if path.endswith(".kt") and any(root in f"/{path}" for root in ("/src/main/kotlin/", "/src/main/java/")):
            return True
        if path.endswith(".xml") and any(f"/src/main/{directory}/" in f"/{path}"
                                         for directory in ("java", "resources")):
            return True
        if name.endswith(".json") and re.search(r"openapi|swagger|api", name, re.IGNORECASE):
            return True      # OpenAPI specs a code generator turns into controller interfaces at build time
        if name in {"pom.xml", "settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts"}:
            return True
        if name.startswith("application") and name.endswith((".yml", ".yaml", ".properties")):
            return True
        if "/META-INF/" in f"/{path}" and (name == "spring.factories" or name.endswith(".imports")):
            return True      # auto-configurations that turn on controllers outside the component scan
        if name.endswith((".conf", ".conf.template", ".nginx")):
            return True      # nginx gateway routes (location + proxy_pass)
        return name.endswith((".env", ".properties", ".yml", ".yaml"))

    @staticmethod
    def _declared_patterns(files: dict[str, str], declaration: str | None) -> list[str]:
        """Gateway file globs of the scan request's declaration, else of the repository's sade-routing.yml: read
        whatever their names, since the declaration exists for files the usual name search misses."""
        if declaration is None:
            declaration = next((files[name] for name in routing_declaration.NAMES if name in files), None)
        if declaration is None:
            return []
        doc, _ = routing_declaration.parse(declaration)
        return routing_declaration.patterns(routing_declaration.validate(doc)[1]) if doc is not None else []

    @staticmethod
    def _referenced_files(files: dict[str, str]) -> set[str]:
        referenced: set[str] = set()
        for path, content in files.items():
            if PurePosixPath(path).name not in {
                "compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml",
                "compose.override.yml", "compose.override.yaml",
                "docker-compose.override.yml", "docker-compose.override.yaml",
            }:
                continue
            try:
                spec = yaml.safe_load(content) or {}
            except yaml.YAMLError:
                continue
            if not isinstance(spec, dict) or not isinstance(spec.get("services"), dict):
                continue
            for service in spec["services"].values():
                if not isinstance(service, dict):
                    continue
                env_files = service.get("env_file") or []
                if not isinstance(env_files, list):
                    env_files = [env_files]
                build = service.get("build")
                refs = [ref.get("path") if isinstance(ref, dict) else ref for ref in env_files]
                if isinstance(build, dict) and build.get("dockerfile"):
                    refs.append(posixpath.join(str(build.get("context") or "."), str(build["dockerfile"])))
                for ref in refs:
                    if isinstance(ref, str) and not ref.startswith("/"):
                        candidate = posixpath.normpath(posixpath.join(posixpath.dirname(path), ref))
                        if not candidate.startswith("../"):
                            referenced.add(candidate)
        return referenced

    @staticmethod
    def _node_phase(paths: list[str], scan_root: str | None, files: dict[str, str],
                    fetch: Callable[[str, list, list], bool],
                    planner: Callable = node_sources.plan) -> tuple[frozenset[str], list[dict[str, str]]]:
        """Node.js (or, with php_sources.plan, PHP) files after the Spring selection: their limit and read issues
        are kept apart."""
        added: set[str] = set()
        issues: list[dict[str, str]] = []
        skipped: list[str] = []

        def read(path: str) -> str | bool | None:
            if path in files:
                return files[path]
            if not fetch(path, issues, skipped):
                return None
            if path not in files:
                return False
            added.add(path)
            return files[path]

        issues.extend(planner(paths, scan_root, read) or [])
        return frozenset(added), [*issues, *_skipped_issue(skipped)]

    def _archive(self, repo: str, commit: str, scan_root: str | None,
                 on_progress: Callable[[float], None] | None = None,
                 declaration: str | None = None,
                 only: Callable[[str], bool] | None = None,
                 on_count: Callable[[int, int], None] | None = None) -> SourceSnapshot | None:
        """The commit's archive in one download, kept in a temporary file deleted on return. A token is sent only to
        the API; GitHub answers with a short-lived codeload address. None: read file by file instead."""
        try:
            response = self.client.get(self.base + f"{self._repo_path(repo)}/tarball/{commit}",
                                       headers={"Authorization": f"Bearer {self.token}"} if self.token else {})
        except httpx.HTTPError:
            return None
        if response.status_code != 302:
            return None
        location = response.headers.get("location", "")
        parsed = urlparse(location)
        if (parsed.scheme != "https" or parsed.hostname != "codeload.github.com"
                or parsed.username or parsed.password or not parsed.path.lower().startswith("/" + repo.lower() + "/")):
            return None
        with tempfile.TemporaryFile(prefix="sade-source-") as stored:
            try:
                with self.client.stream("GET", location) as download:
                    if download.status_code != 200:
                        return None
                    length_header = download.headers.get("content-length", "")
                    expected_bytes = int(length_header) if length_header.isdigit() else 0
                    received = 0
                    for chunk in download.iter_bytes():
                        received += len(chunk)
                        if received > self.max_archive_bytes:
                            return None
                        stored.write(chunk)
                        if on_progress and expected_bytes:
                            on_progress(min(0.2, 0.2 * received / expected_bytes))
            except httpx.HTTPError:
                return None
            stored.seek(0)
            if on_progress:
                on_progress(0.2)
            return self._read_archive(stored, repo, commit, scan_root, on_progress, declaration, only, on_count)

    def _read_archive(self, stored, repo: str, commit: str, scan_root: str | None,
                      on_progress: Callable[[float], None] | None, declaration: str | None,
                      only: Callable[[str], bool] | None,
                      on_count: Callable[[int, int], None] | None) -> SourceSnapshot | None:
        files: dict[str, str] = {}
        blob_shas: dict[str, str] = {}
        issues: list[dict[str, str]] = []
        total = 0
        try:
            with tarfile.open(fileobj=stored, mode="r:gz") as archive:
                members = {}
                for member in archive:
                    _, _, path = member.name.partition("/")
                    if (not path or path.startswith("/") or ".." in PurePosixPath(path).parts
                            or not member.isfile()):
                        continue
                    members[path] = member
                    if len(members) > self.max_files * 20:
                        return None

                def fetch(path: str, issues: list = issues, skipped: list | None = None) -> bool:
                    nonlocal total
                    skipped = legacy_skipped if skipped is None else skipped
                    member = members[path]
                    if path.startswith(EXTERNAL_CONFIG_PREFIX):
                        return True
                    if len(files) >= self.max_files:
                        issues.append({"code": "SOURCE_LIMIT", "at": "/repo", "detail": f"Source limit reached at {path}"})
                        return False
                    if member.size > self.max_bytes - total:
                        skipped.append(path)
                        return True
                    source = archive.extractfile(member)
                    if source is None:
                        return True
                    raw = source.read(self.max_bytes - total + 1)
                    if len(raw) > self.max_bytes - total:
                        skipped.append(path)
                        return True
                    if raw.startswith(b"version https://git-lfs.github.com/spec/v1"):
                        issues.append({"code": "GIT_LFS_POINTER", "at": "/repo",
                                       "detail": f"Git LFS object is unavailable: {path}"})
                        return True
                    try:
                        files[path] = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        issues.append({"code": "SOURCE_ENCODING", "at": "/repo",
                                       "detail": f"Cannot decode UTF-8: {path}"})
                        return True
                    total += len(raw)
                    blob_shas[path] = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()
                    if on_count:
                        on_count(max(len(wanted), len(files)), len(files))
                    return True

                skipped: list[str] = []
                legacy_skipped = skipped
                wanted = sorted((path for path in members if (only(path) if only else self._wanted(path, scan_root))),
                                key=_read_order)
                for index, path in enumerate(wanted, 1):
                    if not fetch(path):
                        break
                    if on_progress:
                        on_progress(0.2 + 0.75 * index / len(wanted))
                for path in sorted(self._referenced_files(files) if not only else ()):
                    if path in members and path not in files and not fetch(path):
                        break
                patterns = self._declared_patterns(files, declaration) if not only else []
                for path in sorted(members):
                    if (path not in files and any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns)
                            and not fetch(path)):
                        break
                issues.extend(_skipped_issue(skipped))
                node_paths, node_issues = self._node_phase(sorted(members), scan_root, files, fetch) if not only \
                    else (frozenset(), [])
                php_paths, php_issues = self._node_phase(sorted(members), scan_root, files, fetch,
                                                         php_sources.plan) if not only else (frozenset(), [])
                pyrs_paths, pyrs_issues = self._node_phase(sorted(members), scan_root, files, fetch,
                                                           pyrs_sources.plan) \
                    if not only and (python_enabled() or rust_enabled()) else (frozenset(), [])
                if on_progress:
                    on_progress(1.0)
                return SourceSnapshot(repo, f"https://github.com/{repo}", commit.lower(), scan_root,
                                      files, issues, blob_shas, node_paths, node_issues,
                                      php_paths=php_paths, php_issues=php_issues,
                                      pyrs_paths=pyrs_paths, pyrs_issues=pyrs_issues,
                                      fetch=_fetch_report("archive", wanted, files))
        except (tarfile.TarError, EOFError, OSError):
            return None

    def read(self, repo: str, commit: str, scan_root: str | None = None,
             *, on_progress: Callable[[float], None] | None = None,
             declaration: str | None = None, only: Callable[[str], bool] | None = None,
             on_count: Callable[[int, int], None] | None = None) -> SourceSnapshot:
        """declaration: routing YAML entered with the scan; the files it names are read too.
        only: read just the paths it accepts (a configuration repository), under the same size limit.
        on_count(identified, read): the files chosen to read and those read so far, as reading goes on."""
        if not re.fullmatch(r"[a-fA-F0-9]{40}", commit):
            raise ValueError("invalid commit SHA")
        if scan_root in {"", ".", "./"}:
            scan_root = None
        if scan_root and (scan_root.startswith("/") or ".." in PurePosixPath(scan_root).parts):
            raise ValueError("scan_root must be a repository-relative path")
        if self.archive and self.base == "https://api.github.com":
            archived = self._archive(repo, commit, scan_root, on_progress, declaration, only, on_count)
            if archived is not None:
                return self._node_dependencies(archived)
        prefix = self._repo_path(repo)
        tree_sha = self._get(f"{prefix}/git/commits/{commit}")["tree"]["sha"]
        tree = self._get(f"{prefix}/git/trees/{tree_sha}?recursive=1")
        issues: list[dict[str, str]] = []
        tree_entries = tree.get("tree", [])
        if tree.get("truncated"):
            # GitHub can truncate a recursive response. Walk each subtree to avoid
            # silently treating that partial response as the whole repository.
            tree_entries = []
            pending = [("", tree_sha)]
            requests = 0
            while pending and requests < self.max_tree_requests:
                parent, sha = pending.pop()
                subtree = self._get(f"{prefix}/git/trees/{sha}")
                requests += 1
                if subtree.get("truncated"):
                    issues.append({"code": "GITHUB_TREE_TRUNCATED", "at": "/repo",
                                   "detail": f"GitHub tree response was truncated at {parent or '/'}"})
                    continue
                for entry in subtree.get("tree", []):
                    path = posixpath.join(parent, entry["path"])
                    if entry.get("type") == "tree":
                        pending.append((path, entry["sha"]))
                    else:
                        tree_entries.append({**entry, "path": path})
            if pending:
                issues.append({"code": "GITHUB_TREE_LIMIT", "at": "/repo",
                               "detail": "GitHub tree traversal request limit reached"})
        if on_progress:
            on_progress(0.1)
        files: dict[str, str] = {}
        blob_shas: dict[str, str] = {}
        total = 0
        entries = {entry.get("path", ""): entry for entry in tree_entries if entry.get("type") == "blob"}
        for entry in tree_entries:
            path = str(entry.get("path", ""))
            if entry.get("type") == "commit" and (not scan_root or path == scan_root or
                                                    path.startswith(scan_root.rstrip("/") + "/")):
                issues.append({"code": "SUBMODULE_UNREADABLE", "at": "/repo",
                               "detail": f"Git submodule is not scanned: {path}"})

        def fetch(entry: dict, issues: list = issues, skipped: list | None = None) -> bool:
            nonlocal total
            skipped = legacy_skipped if skipped is None else skipped
            path = entry.get("path", "")
            if path.startswith(EXTERNAL_CONFIG_PREFIX):
                return True
            if entry.get("mode") in {"120000", "160000"}:
                issues.append({"code": "UNREADABLE_SOURCE", "at": "/repo", "detail": f"Unsupported Git entry: {path}"})
                return True
            size = entry.get("size") or 0
            if len(files) >= self.max_files:
                issues.append({"code": "SOURCE_LIMIT", "at": "/repo", "detail": f"Source limit reached at {path}"})
                return False
            if total + size > self.max_bytes:
                skipped.append(path)
                return True
            blob = self._get(f"{prefix}/git/blobs/{entry['sha']}")
            if blob.get("encoding") != "base64":
                issues.append({"code": "UNREADABLE_SOURCE", "at": "/repo", "detail": f"Unsupported blob encoding: {path}"})
                return True
            raw = base64.b64decode(blob["content"], validate=False)
            if raw.startswith(b"version https://git-lfs.github.com/spec/v1"):
                issues.append({"code": "GIT_LFS_POINTER", "at": "/repo",
                               "detail": f"Git LFS object is unavailable: {path}"})
                return True
            if total + len(raw) > self.max_bytes:
                skipped.append(path)
                return True
            try:
                files[path] = raw.decode("utf-8")
            except UnicodeDecodeError:
                issues.append({"code": "SOURCE_ENCODING", "at": "/repo", "detail": f"Cannot decode UTF-8: {path}"})
                return True
            total += len(raw)
            blob_shas[path] = entry["sha"]
            if on_count:
                on_count(max(len(wanted), len(files)), len(files))
            return True

        skipped: list[str] = []
        legacy_skipped = skipped
        wanted = sorted((entry for entry in entries.values()
                         if (only(entry["path"]) if only else self._wanted(entry["path"], scan_root))),
                        key=lambda entry: _read_order(entry["path"]))
        for index, entry in enumerate(wanted, 1):
            if not fetch(entry):
                break
            if on_progress:
                on_progress(0.1 + 0.85 * index / len(wanted))
        for path in sorted(self._referenced_files(files) if not only else ()):
            if path in entries and path not in files and not fetch(entries[path]):
                break
        patterns = self._declared_patterns(files, declaration) if not only else []
        for path in sorted(entries):
            if path not in files and any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns) and not fetch(entries[path]):
                break
        issues.extend(_skipped_issue(skipped))
        node_paths, node_issues = self._node_phase(
            sorted(entries), scan_root, files,
            lambda path, issues, skipped: fetch(entries[path], issues, skipped)) if not only else (frozenset(), [])
        php_paths, php_issues = self._node_phase(
            sorted(entries), scan_root, files,
            lambda path, issues, skipped: fetch(entries[path], issues, skipped),
            php_sources.plan) if not only else (frozenset(), [])
        pyrs_paths, pyrs_issues = self._node_phase(
            sorted(entries), scan_root, files,
            lambda path, issues, skipped: fetch(entries[path], issues, skipped),
            pyrs_sources.plan) if not only and (python_enabled() or rust_enabled()) else (frozenset(), [])
        if on_progress:
            on_progress(1.0)
        parsed = urlparse(self.base)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        repo_url = f"{origin}/{repo}"
        if parsed.hostname == "api.github.com":
            repo_url = f"https://github.com/{repo}"
        elif parsed.hostname and parsed.hostname.startswith("api.") and parsed.hostname.endswith(".ghe.com"):
            repo_url = f"https://{parsed.hostname[4:]}/{repo}"
        return self._node_dependencies(SourceSnapshot(repo, repo_url, commit.lower(), scan_root, files, issues, blob_shas,
                                                      node_paths, node_issues,
                                                      php_paths=php_paths, php_issues=php_issues,
                                                      pyrs_paths=pyrs_paths, pyrs_issues=pyrs_issues,
                                                      fetch=_fetch_report("api", [e["path"] for e in wanted], files)))
