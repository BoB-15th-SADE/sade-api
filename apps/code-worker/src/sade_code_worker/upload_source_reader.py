"""Read code uploaded as a zip (a zip file, or a folder the backend packed into one): the same file selection and
read limits as a GitHub repository, with no commit history.

The zip is untrusted. Entries with an absolute path, a drive, '..' or a symbolic link are skipped, the number of
entries is capped, and each file is read only up to the remaining byte limit, so a highly compressed entry cannot
make the reader use more than the limit. A single top folder shared by every entry (project.zip with project/...)
is dropped, as GitHub's archive drops its own.
"""

import fnmatch
import hashlib
import stat
import zipfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from sade_code_worker import php_sources, pyrs_sources
from sade_code_worker.languages_enabled import python_enabled, rust_enabled
from sade_code_worker.github_source_reader import (EXTERNAL_CONFIG_PREFIX, GitHubSourceReader, SourceSnapshot,
                                                   _fetch_report, _read_order, _skipped_issue)


_SOURCE_ROOTS = {"src", "app", "apps", "lib", "libs", "main", "java", "kotlin", "services", "modules", "packages",
                 "config", "deploy"}


def _safe(name: str) -> str | None:
    path = name.replace("\\", "/")
    if not path or path.startswith("/") or ":" in path.split("/", 1)[0]:
        return None
    parts = path.split("/")
    if any(part in {".", ".."} for part in parts):
        return None
    return "/".join(part for part in parts if part)


def _is_link(info: zipfile.ZipInfo) -> bool:
    return info.create_system == 3 and stat.S_ISLNK(info.external_attr >> 16)


class UploadSourceReader:
    """read() takes the same arguments as GitHubSourceReader.read(); repo is the upload's label and commit is ignored."""

    def __init__(self, path: Path, *, max_files: int | None = None, max_bytes: int | None = None) -> None:
        self.path = Path(path)
        # Selection helpers and limits shared with the GitHub reader; it never makes a request here.
        self._rules = GitHubSourceReader("https://api.github.com", "", archive=False, max_files=max_files, max_bytes=max_bytes)
        self.max_files, self.max_bytes = self._rules.max_files, self._rules.max_bytes

    def close(self) -> None:
        self._rules.close()

    def read(self, repo: str, commit: str | None = None, scan_root: str | None = None,
             *, on_progress: Callable[[float], None] | None = None, declaration: str | None = None,
             only: Callable[[str], bool] | None = None,
             on_count: Callable[[int, int], None] | None = None) -> SourceSnapshot:
        if scan_root in {"", ".", "./"}:
            scan_root = None
        files: dict[str, str] = {}
        blob_shas: dict[str, str] = {}
        # The inventory's repo.commit stays null, and every null needs an issue that says why.
        issues: list[dict[str, str]] = [{"code": "COMMIT_UNKNOWN", "at": "/repo/commit",
                                         "detail": "Uploaded code has no commit history"}]
        skipped: list[str] = []
        total = 0
        with zipfile.ZipFile(self.path) as archive:
            raw_members: dict[str, zipfile.ZipInfo] = {}
            for info in archive.infolist():
                if info.is_dir():
                    continue
                path = _safe(info.filename)
                if path is None or _is_link(info):
                    issues.append({"code": "UNREADABLE_SOURCE", "at": "/repo",
                                   "detail": f"Unsafe or linked zip entry skipped: {info.filename[:200]}"})
                    continue
                raw_members[path] = info
                if len(raw_members) > self.max_files * 20:
                    raise ValueError("The upload has too many entries")
            # A wrapping folder (shop/...) is dropped; a source folder at the root (src/...) is the code's own layout.
            tops = {path.split("/", 1)[0] for path in raw_members}
            strip = (len(tops) == 1 and all("/" in path for path in raw_members)
                     and next(iter(tops)).lower() not in _SOURCE_ROOTS)
            members = {(path.split("/", 1)[1] if strip else path): info for path, info in raw_members.items()}
            wanted: list[str] = []

            def fetch(path: str, issues: list = issues, skipped_list: list | None = None) -> bool:
                nonlocal total
                skipped_list = skipped if skipped_list is None else skipped_list
                info = members[path]
                if path.startswith(EXTERNAL_CONFIG_PREFIX):
                    return True
                if len(files) >= self.max_files:
                    issues.append({"code": "SOURCE_LIMIT", "at": "/repo", "detail": f"Source limit reached at {path}"})
                    return False
                if info.file_size > self.max_bytes - total:
                    skipped_list.append(path)
                    return True
                with archive.open(info) as source:
                    raw = source.read(self.max_bytes - total + 1)
                if len(raw) > self.max_bytes - total:
                    skipped_list.append(path)
                    return True
                try:
                    files[path] = raw.decode("utf-8")
                except UnicodeDecodeError:
                    issues.append({"code": "SOURCE_ENCODING", "at": "/repo", "detail": f"Cannot decode UTF-8: {path}"})
                    return True
                total += len(raw)
                blob_shas[path] = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()
                if on_count:
                    on_count(max(len(wanted), len(files)), len(files))
                return True

            wanted.extend(sorted((path for path in members
                                  if (only(path) if only else self._rules._wanted(path, scan_root))), key=_read_order))
            for index, path in enumerate(wanted, 1):
                if not fetch(path):
                    break
                if on_progress:
                    on_progress(0.95 * index / len(wanted))
            for path in sorted(self._rules._referenced_files(files) if not only else ()):
                if path in members and path not in files and not fetch(path):
                    break
            patterns = self._rules._declared_patterns(files, declaration) if not only else []
            for path in sorted(members):
                if path not in files and any(fnmatch.fnmatch(path, pattern) for pattern in patterns) and not fetch(path):
                    break
            issues.extend(_skipped_issue(skipped))
            node_paths, node_issues = self._rules._node_phase(sorted(members), scan_root, files, fetch) if not only \
                else (frozenset(), [])
            php_paths, php_issues = self._rules._node_phase(sorted(members), scan_root, files, fetch,
                                                            php_sources.plan) if not only else (frozenset(), [])
            pyrs_paths, pyrs_issues = self._rules._node_phase(sorted(members), scan_root, files, fetch,
                                                              pyrs_sources.plan) \
                if not only and (python_enabled() or rust_enabled()) else (frozenset(), [])
        if on_progress:
            on_progress(1.0)
        return SourceSnapshot(repo, f"upload://{repo}", None, scan_root, files, issues, blob_shas, node_paths, node_issues,
                              php_paths=php_paths, php_issues=php_issues,
                              pyrs_paths=pyrs_paths, pyrs_issues=pyrs_issues,
                              fetch=_fetch_report("upload", wanted, files))
