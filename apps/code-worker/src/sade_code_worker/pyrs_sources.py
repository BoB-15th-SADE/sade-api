"""Which files of a commit the Python (FastAPI) and Rust (reqwest) scans read: a phase after the PHP one, run only for
a language switched on (languages_enabled), so the Spring, Node.js and PHP selections stay exactly as they were.

  Python  manifests inside the scan root (pyproject.toml, requirements*.txt, Pipfile, setup.cfg, setup.py); the *.py
          files of each folder whose manifest names fastapi, without virtual environments, tests and migrations.
  Rust    Cargo.toml and Cargo.lock files inside the scan root; the *.rs files of each crate whose manifest names reqwest
          (by name or as a renamed package) or hyper, without build output, tests, benches and examples.
Settings (.env, *.yaml, Compose, Dockerfile) are already read by the Spring selection.
"""

import fnmatch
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
DOCKER_INSTALL = re.compile(r"(?im)^\s*RUN\b[^\n]*\b(?:pip3?|uv|pipx|poetry|pdm)\b[^\n]*\bfastapi\b")
DOCKER_SERVER = re.compile(r"(?i)\s*(?:CMD|ENTRYPOINT)\b.*\b(?:uvicorn|fastapi[\"',\s]+(?:run|dev)|hypercorn)\b")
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
    """pyproject.toml, Pipfile, setup.cfg, setup.py, requirements*.txt and requirements/*.txt."""
    path = PurePosixPath(path)
    return path.name in PYTHON_MANIFESTS or path.name.endswith(".txt") and (
        path.name.startswith("requirements") or path.parent.name == "requirements")


def python_folder(path: str) -> str:
    """The project folder of a manifest: the folder holding requirements/ for requirements/base.txt."""
    folder = PurePosixPath(path).parent
    folder = folder.parent if folder.name == "requirements" else folder
    return str(folder) if str(folder) not in ("", ".") else "."


def dockerfile(path: str) -> bool:
    return bool(re.fullmatch(r"(?i)Dockerfile(?:\..+)?|.+\.Dockerfile", PurePosixPath(path).name))


def development_manifest(path: str) -> bool:
    """requirements-dev.txt, requirements/test.txt: what a development or test run installs, not the service."""
    name = PurePosixPath(path).name
    return name.endswith(".txt") and bool(_NOT_RUNTIME.search(name.removesuffix(".txt").removeprefix("requirements")))


def _joined(text: str) -> str:
    return re.sub(r"\\\r?\n", " ", text)                  # a Dockerfile instruction continued with \


def names_fastapi(path: str, text: str) -> bool:
    """A run-time manifest naming fastapi, or a Dockerfile installing it (RUN pip install fastapi ...)."""
    if dockerfile(path):
        return bool(DOCKER_INSTALL.search(_joined(text)))
    return python_manifest(path) and not development_manifest(path) and bool(FASTAPI.search(text))


def fastapi_sources(files: dict[str, str], scan_root: str | None) -> list[str]:
    """The manifests / Dockerfiles inside the scan root that make a FastAPI project (names_fastapi)."""
    return [path for path, text in sorted(files.items())
            if _within(path, scan_root) and not _excluded(path, PYTHON_EXCLUDED) and names_fastapi(path, text)]


def fastapi_servers(files: dict[str, str], scan_root: str | None) -> list[dict]:
    """[{file, line, folder}] of the Dockerfile CMD / ENTRYPOINT lines starting a FastAPI server."""
    found = []
    for path, text in sorted(files.items()):
        if not dockerfile(path) or not _within(path, scan_root) or _excluded(path, PYTHON_EXCLUDED):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if DOCKER_SERVER.match(line):
                found.append({"file": path, "line": number, "folder": posixpath.dirname(path) or "."})
    return found


def _under(path: str, folders: list[str]) -> bool:
    return any(folder == "." or path.startswith(folder + "/") for folder in folders)


DOCKER_COPY = re.compile(r"(?im)^\s*(?:COPY|ADD)\s+(.+)$")
DOCKER_ARG = re.compile(r"\$\{[^}]*\}|\$\w+")


def _fastapi_copies(manifests: dict[str, str]) -> list[str]:
    """The sources (glob patterns, an ARG as *) of the COPY / ADD lines of each Dockerfile that installs fastapi or
    COPYs a manifest naming it, from the build context: the repository root or the Dockerfile's folder, whichever has
    that manifest. Compose build args (`args: {APP: fleet-api}`) fill the ARG when the scan reads the image."""
    patterns = []
    for path, text in sorted(manifests.items()):
        if not dockerfile(path):
            continue
        sources = []
        for line in _joined(text).splitlines():
            found = DOCKER_COPY.match(line)
            words = [word.strip("[],\"'") for word in found.group(1).split()] if found else []
            if not words or any(word.startswith("--from") for word in words):
                continue
            sources += [DOCKER_ARG.sub("*", word) for word in words[:-1] if word and not word.startswith("--")]
        installs = bool(DOCKER_INSTALL.search(_joined(text)))
        for context in dict.fromkeys((".", posixpath.dirname(path) or ".")):
            located = [posixpath.normpath(posixpath.join(context, source)) for source in sources]
            if installs:                       # no manifest tells the context: both are read
                patterns += located
            elif any(names_fastapi(manifest, manifests[manifest]) and _copied(manifest, located)
                     for manifest in manifests if not dockerfile(manifest)):
                patterns += located
                break
    return patterns


def _copied(path: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(path, pattern) or fnmatch.fnmatchcase(path, pattern + "/*") for pattern in patterns)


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


def rust_path_dependencies(manifests: dict[str, str], path: str) -> set[str]:
    """The folders of the crates the Cargo.toml at `path` depends on at run time by path (`{ path = ".." }`, also
    through a `{ workspace = true }` entry, whose path is the workspace root's)."""
    data = _toml(manifests.get(path)) or {}
    folder = posixpath.dirname(path) or "."
    root = folder
    while not isinstance((_toml(manifests.get("Cargo.toml" if root == "." else f"{root}/Cargo.toml")) or {})
                         .get("workspace"), dict) and root != ".":
        root = posixpath.dirname(root) or "."
    workspace = _workspace_dependencies(manifests, path)
    targets = data.get("target") if isinstance(data.get("target"), dict) else {}
    found = set()
    for table in [data.get("dependencies")] + [spec.get("dependencies") for spec in targets.values()
                                               if isinstance(spec, dict)]:
        for key, spec in (table.items() if isinstance(table, dict) else ()):
            base, spec = (root, workspace.get(key)) if isinstance(spec, dict) and spec.get("workspace") is True \
                else (folder, spec)
            if isinstance(spec, dict) and isinstance(spec.get("path"), str):
                found.add(posixpath.normpath(posixpath.join(base, spec["path"])))
    return found


def rust_users(manifests: dict[str, str], folders: set[str]) -> dict[str, set[str]]:
    """{crate folder: the folders of `folders` it reaches} for each crate ([package]) depending by path on one of
    `folders`, directly or through other crates."""
    depends = {posixpath.dirname(path) or ".": rust_path_dependencies(manifests, path) for path in sorted(manifests)
               if PurePosixPath(path).name == "Cargo.toml" and isinstance((_toml(manifests[path]) or {}).get("package"),
                                                                          dict)}
    users: dict[str, set[str]] = {}
    changed = True
    while changed:
        changed = False
        for crate, used in depends.items():
            reached = (used & folders) | set().union(*(users.get(other, set()) for other in used))
            if reached - users.get(crate, set()):
                users[crate] = users.get(crate, set()) | reached
                changed = True
    return users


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


def _target_root(path: str, crates: set[str]) -> bool:
    folder, _, name = ("", "", path.removeprefix("src/")) if path.startswith("src/") else path.rpartition("/src/")
    folder = folder or ("." if path.startswith("src/") else None)
    return folder in crates and (name in ("main.rs", "lib.rs") or name.startswith("bin/") and name.count("/") == 1)


def plan(paths: list[str], scan_root: str | None, read: Callable[[str], str | bool | None]) -> list[dict]:
    """Read the files of `paths` through `read` (same protocol as node_sources.plan); returns read issues. For Rust
    also the target roots (src/main.rs, src/lib.rs, src/bin/*.rs) of the crates using a read crate by path: whether a
    crate is a library the services using it run, or a binary, is told by them (rust/cargo.py library_crate)."""
    for enabled, is_manifest, wanted, suffix, excluded, extra, folder in (
            (python_enabled(), lambda path: python_manifest(path) or dockerfile(path),
             lambda manifests, path: names_fastapi(path, manifests[path]), ".py", PYTHON_EXCLUDED, (), python_folder),
            (rust_enabled(), lambda path: PurePosixPath(path).name == "Cargo.toml", _rust_wanted, ".rs", RUST_EXCLUDED,
             ("Cargo.lock",), lambda path: posixpath.dirname(path) or ".")):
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
        folders = [folder(path) for path in manifests if wanted(manifests, path)]
        # what a Dockerfile building a FastAPI service COPYs in (COPY services/${APP}/app ./app): read as the image has it
        copied = _fastapi_copies(manifests) if suffix == ".py" else []
        # the crates using a wanted one by path: their target roots tell a library from a binary (rust/cargo.py)
        roots = set(rust_users(manifests, set(folders))) if suffix == ".rs" else set()
        for path in sorted(paths):
            if (path.endswith(suffix) and _within(path, scan_root) and not _excluded(path, excluded)
                    and (_under(path, folders) or _target_root(path, roots) or _copied(path, copied))
                    and read(path) is None):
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
# Python database libraries CodeScan does not read (review of #165), by the module the code imports: by import only,
# since several are also SQLAlchemy drivers (mysql+pymysql://) whose statements are read through SQLAlchemy
PYTHON_DB_IMPORTS = {"pymongo": "pymongo", "motor": "motor", "beanie": "Beanie", "odmantic": "ODMantic",
                     "mongoengine": "MongoEngine", "pymysql": "PyMySQL", "aiomysql": "aiomysql",
                     "MySQLdb": "mysqlclient", "mysql.connector": "mysql-connector-python", "asyncmy": "asyncmy",
                     "sqlite3": "sqlite3", "aiosqlite": "aiosqlite", "databases": "databases",
                     "tortoise": "Tortoise ORM", "peewee": "peewee", "pony": "Pony ORM", "piccolo": "Piccolo",
                     "ormar": "ormar", "cassandra": "cassandra-driver", "elasticsearch": "elasticsearch",
                     "aioredis": "aioredis", "aiopg": "aiopg", "oracledb": "oracledb", "cx_Oracle": "cx_Oracle",
                     "pyodbc": "pyodbc", "pymssql": "pymssql", "neo4j": "neo4j", "prisma": "Prisma Client Python",
                     "supabase": "supabase", "fastapi_sqlalchemy": "fastapi-sqlalchemy",
                     "google.cloud.firestore": "google-cloud-firestore",
                     "google.cloud import firestore": "google-cloud-firestore",   # the documented import form
                     "clickhouse_connect": "clickhouse-connect", "clickhouse_driver": "clickhouse-driver",
                     "aiochclient": "aiochclient"}
# Rust database crates: the Rust scan reads no database access at all
RUST_DB = {"sqlx": "sqlx", "diesel": "Diesel", "diesel-async": "diesel-async", "sea-orm": "SeaORM",
           "tokio-postgres": "tokio-postgres", "postgres": "postgres", "deadpool-postgres": "deadpool-postgres",
           "bb8-postgres": "bb8-postgres", "mysql": "mysql", "mysql_async": "mysql_async", "rusqlite": "rusqlite",
           "mongodb": "mongodb", "redis": "redis", "deadpool-redis": "deadpool-redis", "bb8-redis": "bb8-redis",
           "fred": "fred", "scylla": "scylla", "tiberius": "tiberius", "rbatis": "rbatis"}
RUST_UNSUPPORTED = {"awc": "awc", "ureq": "ureq", "surf": "surf", "isahc": "isahc", "attohttpc": "attohttpc",
                    "curl": "curl (libcurl)", "minreq": "minreq", "ehttp": "ehttp", "http-client": "http-client",
                    "reqwest-middleware": "reqwest-middleware", "reqwest-eventsource": "reqwest-eventsource",
                    "reqwest-retry": "reqwest-retry", "hyper": "hyper (client)", "hyper-util": "hyper-util (client)"}
# Rust web servers CodeScan does not read: their APIs are not listed (review of #165; Flask's way for Python)
RUST_SERVERS = {"axum": "axum", "actix-web": "actix-web", "rocket": "Rocket", "warp": "warp", "poem": "poem",
                "tide": "tide", "salvo": "salvo", "gotham": "gotham", "tower-web": "tower-web", "loco-rs": "Loco"}
# reqwest itself depends on hyper: a direct hyper dependency counts only where the crate's code uses its client API
RUST_CLIENT_API = {"hyper": re.compile(r"\bhyper::(?:client\b|Client\b|\{[^}]*\b(?:client|Client)\b)"),
                   "hyper-util": re.compile(r"\bhyper_util::(?:client\b|\{[^}]*\bclient\b)")}
_SECTION = re.compile(r"^\s*\[+\s*([^\]]+?)\s*\]+")
_GROUP_OPENER = re.compile(r"""\s*["']?([\w.-]+)["']?\s*[:=]\s*[\[{(]?\s*$""")
_KEYED = re.compile(r"""\s*["']?[\w.-]+["']?\s*[:=]""")
# development groups / files; setup.cfg extras_require `testing =` and `typing =` too (review of #165)
_NOT_RUNTIME = re.compile(r"(?i)\b(dev|develop|development|test|tests|testing|docs?|lint|linting|typing|build)\b|"
                          r"dev-|build-|-dev\b")


def unsupported_dependencies(files: dict[str, str], scan_root: str | None, language: str) -> list[dict]:
    """[{name, manifest, line}] of the unsupported frameworks (python), HTTP clients (python-http), HTTP clients
    (rust), web servers (rust-server) or database crates (rust-db) a manifest declares as a runtime dependency. A Cargo.toml is read as TOML (line by line only when it is
    not valid TOML); Python manifests line by line, a list on one line included."""
    names, is_manifest, excluded = (
        (PYTHON_UNSUPPORTED, python_manifest, PYTHON_EXCLUDED) if language == "python" else
        (PYTHON_HTTP_UNSUPPORTED, python_manifest, PYTHON_EXCLUDED) if language == "python-http" else
        ({"rust-server": RUST_SERVERS, "rust-db": RUST_DB}.get(language, RUST_UNSUPPORTED),
         lambda path: PurePosixPath(path).name == "Cargo.toml", RUST_EXCLUDED))
    clients = language == "rust"
    # PEP 503: case, "-", "_" and "." spell one name
    pattern = re.compile(r"(?i)^\s*[\"']?(" + "|".join(re.escape(name).replace(r"\-", "[-_.]") for name in names)
                         + r")(?![\w.-])")
    # a whole quoted requirement ("django>=4", 'flask[async]'), not a name inside other text
    quoted = re.compile(r"(?i)[\"']\s*(" + "|".join(re.escape(name).replace(r"\-", "[-_.]") for name in names)
                        + r")\s*(?:\[[^\]\"']*\])?\s*(?:[<>=!~;@][^\"']*)?[\"']")
    language = {"python-http": "python", "rust-server": "rust", "rust-db": "rust"}.get(language, language)
    found = []
    for path, text in sorted(files.items()):
        if not is_manifest(path) or not _within(path, scan_root) or _excluded(path, excluded):
            continue
        if _NOT_RUNTIME.search(PurePosixPath(path).name.removesuffix(".txt").removeprefix("requirements")):
            continue                                       # requirements-dev.txt, requirements-test.txt
        data = _toml(text) if language == "rust" else None
        if data is not None:
            found += [item for item in _rust_unsupported(files, path, text, data, names) if item not in found]
            continue
        toml = path.endswith((".toml", "Pipfile"))
        section, group = "", None
        for number, line in enumerate(text.splitlines(), 1):
            header = _SECTION.match(line) if toml or path.endswith(".cfg") else None
            if header:
                section, group = header[1], None
                tail = section.rsplit(".", 1)[-1].lower()   # [dependencies.awc]
                if language == "rust" and tail in names and not _NOT_RUNTIME.search(section.rsplit(".", 1)[0]):
                    found.append({"name": names[tail], "manifest": path, "line": number})
                continue
            if language == "rust" and not section.endswith("dependencies"):
                continue
            if _NOT_RUNTIME.search(section):
                continue
            if language == "python":
                # a list continued on the next lines: `dev = [` (optional-dependencies), `"dev": [` (extras_require),
                # `dev =` (setup.cfg); its items are that group's, a development one's are not run-time
                opener = _GROUP_OPENER.match(line)
                if opener:
                    group = opener[1]
                    continue
                if _KEYED.match(line):
                    group = None
                if group and _NOT_RUNTIME.search(group):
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
    return [item for item in found if _client_api_used(files, item)] if clients else found


def _rust_unsupported(files: dict[str, str], path: str, text: str, data: dict, names: dict[str, str]) -> list[dict]:
    found = []
    for key, package in _rust_dependencies(data, _workspace_dependencies(files, path)):
        item = {"name": names.get(package.lower()), "manifest": path, "line": _key_line(text, key)}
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
