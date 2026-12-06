"""Which files of a commit the Python (FastAPI) and Rust (reqwest) scans read: a phase after the PHP one, run only for
a language switched on (languages_enabled), so the Spring, Node.js and PHP selections stay exactly as they were.

  Python  manifests inside the scan root (pyproject.toml, requirements*.txt, Pipfile, setup.cfg, setup.py); the *.py
          files of each folder whose manifest names fastapi, without virtual environments, tests and migrations.
  Rust    Cargo.toml files inside the scan root; the *.rs files of each crate whose manifest names reqwest, without
          build output, tests, benches and examples.
Settings (.env, *.yaml, Compose, Dockerfile) are already read by the Spring selection.
"""

import posixpath
import re
from collections.abc import Callable
from pathlib import PurePosixPath

from sade_code_worker.languages_enabled import python_enabled, rust_enabled

PYTHON_MANIFESTS = ("pyproject.toml", "Pipfile", "setup.cfg", "setup.py")
PYTHON_EXCLUDED = {"venv", ".venv", "env", ".env", "site-packages", "__pycache__", "tests", "test", "migrations",
                   "alembic", "node_modules", ".git", "build", "dist", ".tox", ".mypy_cache", "docs"}
RUST_EXCLUDED = {"target", "tests", "benches", "examples", ".git", "node_modules", "fuzz"}
FASTAPI = re.compile(r"(?im)^[^#\n]*\bfastapi\b")
REQWEST = re.compile(r"(?m)^\s*reqwest\b|\[(?:[\w.-]*\.)?dependencies\.reqwest\]")


def _within(path: str, scan_root: str | None) -> bool:
    return not scan_root or path == scan_root or path.startswith(scan_root.rstrip("/") + "/")


def _excluded(path: str, names: set[str]) -> bool:
    return any(part in names for part in PurePosixPath(path).parts[:-1])


def python_manifest(path: str) -> bool:
    name = PurePosixPath(path).name
    return name in PYTHON_MANIFESTS or (name.startswith("requirements") and name.endswith(".txt"))


def _under(path: str, folders: list[str]) -> bool:
    return any(folder == "." or path.startswith(folder + "/") for folder in folders)


def plan(paths: list[str], scan_root: str | None, read: Callable[[str], str | bool | None]) -> list[dict]:
    """Read the files of `paths` through `read` (same protocol as node_sources.plan); returns read issues."""
    for enabled, is_manifest, wanted, suffix, excluded in (
            (python_enabled(), python_manifest, FASTAPI, ".py", PYTHON_EXCLUDED),
            (rust_enabled(), lambda path: PurePosixPath(path).name == "Cargo.toml", REQWEST, ".rs", RUST_EXCLUDED)):
        if not enabled:
            continue
        folders = []
        for path in sorted(paths):
            if is_manifest(path) and _within(path, scan_root) and not _excluded(path, excluded):
                text = read(path)
                if text is None:
                    return []
                if isinstance(text, str) and wanted.search(text):
                    folders.append(posixpath.dirname(path) or ".")
        for path in sorted(paths):
            if (path.endswith(suffix) and _within(path, scan_root) and not _excluded(path, excluded)
                    and _under(path, folders) and read(path) is None):
                return []
    return []
