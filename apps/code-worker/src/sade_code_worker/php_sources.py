"""Which files of a commit a PHP backend scan reads, chosen after the Spring and Node.js files are read.

Like node_sources, a phase of its own so the Spring and Node.js selections stay exactly as they were:
  1. composer.json files inside the scan root (not under vendor/);
  2. the *.php files of those projects, without dependencies, tests, caches, templates and migrations.
Settings (.env, *.yaml) are already read by the Spring selection. Without any composer.json that requires a framework
(none, or only libraries / tooling), all PHP files are read, as PHP served file by file (scan/php/plain.py).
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
    projects, manifests = [], {}
    for path in sorted(paths):
        if PurePosixPath(path).name == "composer.json" and _within(path, scan_root) and not _excluded(path):
            text = read(path)
            if text is None:
                return []
            projects.append(posixpath.dirname(path) or ".")
            if isinstance(text, str):
                manifests[path] = text
    from sade_code_worker.scan.php import php_projects
    if not any(project.frameworks or project.unsupported for project in php_projects(manifests, scan_root)):
        projects = []       # Composer only for libraries or tooling: the analysis reads the PHP as served file by file
    if not projects:
        # PHP served file by file without a framework (scan/php/plain.py): read its files the same way
        for path in sorted(paths):
            if path.endswith(".php") and _within(path, scan_root) and not _excluded(path) and read(path) is None:
                return []
        return []
    for path in sorted(paths):
        if (path.endswith(".php") and not path.endswith(".blade.php") and _within(path, scan_root)
                and not _excluded(path)
                and any(project == "." or path.startswith(project + "/") for project in projects)
                and read(path) is None):
            return []
    return []
