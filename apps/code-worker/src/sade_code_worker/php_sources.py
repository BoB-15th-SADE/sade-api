"""Which files of a commit a PHP backend scan reads, chosen after the Spring and Node.js files are read.

Like node_sources, a phase of its own so the Spring and Node.js selections stay exactly as they were:
  1. composer.json files inside the scan root (not under vendor/);
  2. the *.php files of those projects, without dependencies, tests, caches, templates and migrations.
Settings (.env, *.yaml) are already read by the Spring selection. PHP files without a composer.json are not read;
the plan says so (an issue), so such a repository is reported instead of looking like one without APIs.
"""

import posixpath
from collections.abc import Callable
from pathlib import PurePosixPath

EXCLUDED_DIRS = {"vendor", "node_modules", "tests", "test", "Tests", "storage", "var", "cache", ".git",
                 "migrations", "seeders", "factories", "views", "lang"}


def _excluded(path: str) -> bool:
    return any(part in EXCLUDED_DIRS for part in PurePosixPath(path).parts[:-1])


def _within(path: str, scan_root: str | None) -> bool:
    return not scan_root or path == scan_root or path.startswith(scan_root.rstrip("/") + "/")


def plan(paths: list[str], scan_root: str | None, read: Callable[[str], str | bool | None]) -> list[dict]:
    """Read the PHP files of `paths` through `read` (same protocol as node_sources.plan); returns read issues."""
    projects = []
    for path in sorted(paths):
        if PurePosixPath(path).name == "composer.json" and _within(path, scan_root) and not _excluded(path):
            text = read(path)
            if text is None:
                return []
            projects.append(posixpath.dirname(path) or ".")
    if not projects:
        loose = [path for path in sorted(paths) if path.endswith(".php") and _within(path, scan_root)
                 and not _excluded(path)]
        return [{"code": "FRAMEWORK_UNSUPPORTED", "at": "/apis",
                 "detail": f"{len(loose)} PHP file(s) without a composer.json are not read (first {loose[0]}); "
                           f"their APIs are not listed"}] if loose else []
    for path in sorted(paths):
        if (path.endswith(".php") and not path.endswith(".blade.php") and _within(path, scan_root)
                and not _excluded(path)
                and any(project == "." or path.startswith(project + "/") for project in projects)
                and read(path) is None):
            return []
    return []
