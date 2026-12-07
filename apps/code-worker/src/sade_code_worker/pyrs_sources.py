"""Which files of a commit the Python (FastAPI) and Rust (reqwest) scans read: a phase after the PHP one, run only for
a language switched on (languages_enabled), so the Spring, Node.js and PHP selections stay exactly as they were.

  Python  manifests inside the scan root (pyproject.toml, requirements*.txt, Pipfile, setup.cfg, setup.py); the *.py
          files of each folder whose manifest names fastapi, without virtual environments, tests and migrations.
  Rust    Cargo.toml and Cargo.lock files inside the scan root; the *.rs files of each crate whose manifest names reqwest
          (by name or as a renamed package) or hyper, without build output, tests, benches and examples.
Settings (.env, *.yaml, Compose, Dockerfile) are already read by the Spring selection.
"""

import posixpath
import re
import tomllib
from collections.abc import Callable
from pathlib import PurePosixPath

from sade_code_worker.languages_enabled import python_enabled, rust_enabled

PYTHON_MANIFESTS = ("pyproject.toml", "Pipfile", "setup.cfg", "setup.py")
PYTHON_EXCLUDED = {"venv", ".venv", "env", ".env", "site-packages", "__pycache__", "tests", "test", "migrations",
                   "alembic", "node_modules", ".git", "build", "dist", ".tox", ".mypy_cache", "docs"}
RUST_EXCLUDED = {"target", "tests", "benches", "examples", ".git", "node_modules", "fuzz"}
FASTAPI = re.compile(r"(?im)^[^#\n]*\bfastapi\b")
REQWEST = re.compile(r"(?m)^\s*reqwest\b|\[(?:[\w.-]*\.)?dependencies\.reqwest\]|\bpackage\s*=\s*[\"']reqwest[\"']")
# the crates whose code the Rust phase reads: reqwest ones, and hyper ones (is hyper used as a client? R-RQ-50); this
# line filter only for a Cargo.toml that is not TOML, the others by _rust_wanted
RUST_READ = re.compile(REQWEST.pattern + r"|^\s*hyper(?:-util)?\b|\[(?:[\w.-]*\.)?dependencies\.hyper(?:-util)?\]",
                       re.MULTILINE)


def _within(path: str, scan_root: str | None) -> bool:
    return not scan_root or path == scan_root or path.startswith(scan_root.rstrip("/") + "/")


def _excluded(path: str, names: set[str]) -> bool:
    return any(part in names for part in PurePosixPath(path).parts[:-1])


def python_manifest(path: str) -> bool:
    name = PurePosixPath(path).name
    return name in PYTHON_MANIFESTS or (name.startswith("requirements") and name.endswith(".txt"))


def _under(path: str, folders: list[str]) -> bool:
    return any(folder == "." or path.startswith(folder + "/") for folder in folders)


def _toml(text: str | None) -> dict | None:
    try:
        return tomllib.loads(text) if isinstance(text, str) else None
    except tomllib.TOMLDecodeError:
        return None


def _workspace_dependencies(manifests: dict[str, str], path: str) -> dict:
    """[workspace.dependencies] of the nearest manifest at or above `path`'s folder that declares a [workspace]."""
    folder = posixpath.dirname(path) or "."
    while True:
        data = _toml(manifests.get("Cargo.toml" if folder == "." else f"{folder}/Cargo.toml")) or {}
        if isinstance(data.get("workspace"), dict):
            dependencies = data["workspace"].get("dependencies")
            return dependencies if isinstance(dependencies, dict) else {}
        if folder == ".":
            return {}
        folder = posixpath.dirname(folder) or "."


def _rust_dependencies(data: dict, workspace: dict):
    """(key, package) of the run-time dependencies of a parsed Cargo.toml: [dependencies] and
    [target.'cfg(..)'.dependencies], a `package = ".."` rename and a `workspace = true` entry's rename followed."""
    targets = data.get("target") if isinstance(data.get("target"), dict) else {}
    for table in [data.get("dependencies")] + [spec.get("dependencies") for spec in targets.values()
                                               if isinstance(spec, dict)]:
        for key, spec in (table.items() if isinstance(table, dict) else ()):
            inherited = workspace.get(key) if isinstance(spec, dict) and spec.get("workspace") is True else None
            package = (spec.get("package") if isinstance(spec, dict) else None) or \
                (inherited.get("package") if isinstance(inherited, dict) else None) or key
            yield key, package if isinstance(package, str) else key


def _rust_wanted(manifests: dict[str, str], path: str) -> bool:
    """A crate ([package]) depending on reqwest or hyper at run time, by name, renamed or through a renamed workspace
    entry (`http = { workspace = true }`)."""
    data = _toml(manifests[path])
    if data is None:
        return bool(RUST_READ.search(manifests[path]))
    return isinstance(data.get("package"), dict) and any(
        package in ("reqwest", "hyper", "hyper-util")
        for _, package in _rust_dependencies(data, _workspace_dependencies(manifests, path)))


def plan(paths: list[str], scan_root: str | None, read: Callable[[str], str | bool | None]) -> list[dict]:
    """Read the files of `paths` through `read` (same protocol as node_sources.plan); returns read issues."""
    for enabled, is_manifest, wanted, suffix, excluded, extra in (
            (python_enabled(), python_manifest, lambda manifests, path: FASTAPI.search(manifests[path]), ".py",
             PYTHON_EXCLUDED, ()),
            (rust_enabled(), lambda path: PurePosixPath(path).name == "Cargo.toml", _rust_wanted, ".rs", RUST_EXCLUDED,
             ("Cargo.lock",))):
        if not enabled:
            continue
        manifests = {}
        for path in sorted(paths):
            if (is_manifest(path) or PurePosixPath(path).name in extra) and _within(path, scan_root) \
                    and not _excluded(path, excluded):
                text = read(path)
                if text is None:
                    return []
                if is_manifest(path) and isinstance(text, str):
                    manifests[path] = text
        folders = [posixpath.dirname(path) or "." for path in manifests if wanted(manifests, path)]
        for path in sorted(paths):
            if (path.endswith(suffix) and _within(path, scan_root) and not _excluded(path, excluded)
                    and _under(path, folders) and read(path) is None):
                return []
    return []


# Direct dependencies CodeScan does not read: reported as FRAMEWORK_UNSUPPORTED, so "no APIs" or "no calls" is not taken
# for a fact (as the Node.js detection does). aiohttp is left out: in a FastAPI app it is mostly the HTTP client.
PYTHON_UNSUPPORTED = {"flask": "Flask", "django": "Django", "djangorestframework": "Django REST framework",
                      "tornado": "Tornado", "sanic": "Sanic", "falcon": "Falcon", "bottle": "Bottle", "quart": "Quart",
                      "pyramid": "Pyramid", "litestar": "Litestar"}
# Python HTTP clients CodeScan does not read (clients_db.md H-PY-90): reported on the flow side, as the Rust ones. Keys
# are PEP 503 names; PYTHON_HTTP_IMPORTS: the module a source file imports each as (http.client is the standard one).
PYTHON_HTTP_UNSUPPORTED = {"urllib3": "urllib3", "pycurl": "pycurl", "httplib2": "httplib2", "treq": "treq",
                           "grequests": "grequests", "requests-futures": "requests-futures", "niquests": "niquests",
                           "curl-cffi": "curl_cffi", "httpcore": "httpcore", "aiohttp-retry": "aiohttp-retry",
                           "requests-toolbelt": "requests-toolbelt", "uplink": "uplink", "zeep": "zeep", "gql": "gql"}
PYTHON_HTTP_IMPORTS = {"urllib3": "urllib3", "pycurl": "pycurl", "httplib2": "httplib2", "treq": "treq",
                       "grequests": "grequests", "requests_futures": "requests-futures", "niquests": "niquests",
                       "curl_cffi": "curl_cffi", "httpcore": "httpcore", "aiohttp_retry": "aiohttp-retry",
                       "requests_toolbelt": "requests-toolbelt", "uplink": "uplink", "zeep": "zeep", "gql": "gql",
                       "http.client": "http.client", "tornado.httpclient": "tornado.httpclient"}
RUST_UNSUPPORTED = {"awc": "awc", "ureq": "ureq", "surf": "surf", "isahc": "isahc", "attohttpc": "attohttpc",
                    "curl": "curl (libcurl)", "minreq": "minreq", "ehttp": "ehttp", "http-client": "http-client",
                    "reqwest-middleware": "reqwest-middleware", "reqwest-eventsource": "reqwest-eventsource",
                    "reqwest-retry": "reqwest-retry", "hyper": "hyper (client)", "hyper-util": "hyper-util (client)"}
# reqwest itself depends on hyper: a direct hyper dependency counts only where the crate's code uses its client API
RUST_CLIENT_API = {"hyper": re.compile(r"\bhyper::(?:client\b|Client\b|\{[^}]*\b(?:client|Client)\b)"),
                   "hyper-util": re.compile(r"\bhyper_util::(?:client\b|\{[^}]*\bclient\b)")}
_SECTION = re.compile(r"^\s*\[+\s*([^\]]+?)\s*\]+")
_NOT_RUNTIME = re.compile(r"(?i)\b(dev|test|tests|docs|lint|build)\b|dev-|build-|-dev\b")


def unsupported_dependencies(files: dict[str, str], scan_root: str | None, language: str) -> list[dict]:
    """[{name, manifest, line}] of the unsupported frameworks (python), HTTP clients (python-http) or HTTP clients
    (rust) a manifest declares as a runtime dependency. A Cargo.toml is read as TOML (line by line only when it is
    not valid TOML); Python manifests line by line, a list on one line included."""
    names, is_manifest, excluded = (
        (PYTHON_UNSUPPORTED, python_manifest, PYTHON_EXCLUDED) if language == "python" else
        (PYTHON_HTTP_UNSUPPORTED, python_manifest, PYTHON_EXCLUDED) if language == "python-http" else
        (RUST_UNSUPPORTED, lambda path: PurePosixPath(path).name == "Cargo.toml", RUST_EXCLUDED))
    # PEP 503: case, "-", "_" and "." spell one name
    pattern = re.compile(r"(?i)^\s*[\"']?(" + "|".join(re.escape(name).replace(r"\-", "[-_.]") for name in names)
                         + r")(?![\w.-])")
    # a whole quoted requirement ("django>=4", 'flask[async]'), not a name inside other text
    quoted = re.compile(r"(?i)[\"']\s*(" + "|".join(re.escape(name).replace(r"\-", "[-_.]") for name in names)
                        + r")\s*(?:\[[^\]\"']*\])?\s*(?:[<>=!~;@][^\"']*)?[\"']")
    language = "python" if language == "python-http" else language
    found = []
    for path, text in sorted(files.items()):
        if not is_manifest(path) or not _within(path, scan_root) or _excluded(path, excluded):
            continue
        if _NOT_RUNTIME.search(PurePosixPath(path).name.removesuffix(".txt").removeprefix("requirements")):
            continue                                       # requirements-dev.txt, requirements-test.txt
        data = _toml(text) if language == "rust" else None
        if data is not None:
            found += [item for item in _rust_unsupported(files, path, text, data) if item not in found]
            continue
        toml = path.endswith((".toml", "Pipfile"))
        section = ""
        for number, line in enumerate(text.splitlines(), 1):
            header = _SECTION.match(line) if toml or path.endswith(".cfg") else None
            if header:
                section = header[1]
                tail = section.rsplit(".", 1)[-1].lower()   # [dependencies.awc]
                if language == "rust" and tail in names and not _NOT_RUNTIME.search(section.rsplit(".", 1)[0]):
                    found.append({"name": names[tail], "manifest": path, "line": number})
                continue
            if language == "rust" and not section.endswith("dependencies"):
                continue
            if _NOT_RUNTIME.search(section):
                continue
            renamed = re.search(r"\bpackage\s*=\s*[\"']([^\"']+)[\"']", line) if language == "rust" else None
            if renamed:                                    # http_client = { package = "reqwest" } is reqwest (R-RQ-03)
                if renamed[1].lower() in names:
                    found.append({"name": names[renamed[1].lower()], "manifest": path, "line": number})
                continue
            match = pattern.match(line)
            if match:
                found.append({"name": names[re.sub(r"[-_.]+", "-", match[1]).lower()], "manifest": path,
                              "line": number})
            elif language == "python" and not _NOT_RUNTIME.search(line.split("[", 1)[0]):
                # a list on one line: install_requires=["django", ...] (not extras_require={"dev": [...]})
                found += [{"name": names[re.sub(r"[-_.]+", "-", item[1]).lower()], "manifest": path, "line": number}
                          for item in quoted.finditer(line)]
    return [item for item in found if _client_api_used(files, item)] if language == "rust" else found


def _rust_unsupported(files: dict[str, str], path: str, text: str, data: dict) -> list[dict]:
    found = []
    for key, package in _rust_dependencies(data, _workspace_dependencies(files, path)):
        item = {"name": RUST_UNSUPPORTED.get(package.lower()), "manifest": path, "line": _key_line(text, key)}
        if item["name"] and item not in found:
            found.append(item)
    return found


def _key_line(text: str, key: str) -> int:
    """Line of a run-time dependency's key: `key = ..`, `key.version = ..` or a [dependencies.key] header."""
    section, name = "", r"[\"']?" + re.escape(key) + r"[\"']?"
    for number, line in enumerate(text.splitlines(), 1):
        header = _SECTION.match(line)
        if header:
            section = header[1]
            match = re.fullmatch(r"(.*)\." + name, section)
            if match and match[1].endswith("dependencies") and not _NOT_RUNTIME.search(match[1]):
                return number
        elif section.endswith("dependencies") and not _NOT_RUNTIME.search(section) \
                and re.match(r"\s*" + name + r"\s*[=.]", line):
            return number
    return 1


def _client_api_used(files: dict[str, str], item: dict) -> bool:
    """hyper / hyper-util count where a source file of the crate names their client API; any other crate always."""
    key = next((key for key, name in RUST_UNSUPPORTED.items() if name == item["name"]), None)
    if key not in RUST_CLIENT_API:
        return True
    folder = posixpath.dirname(item["manifest"]) or "."
    return any(path.endswith(".rs") and _under(path, [folder]) and not _excluded(path, RUST_EXCLUDED)
               and RUST_CLIENT_API[key].search(text) for path, text in files.items())
