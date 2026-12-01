"""PHP without a framework: the web server maps a URL to a file under its document root.

A PHP file is an API at its path below the document root, the way Apache or nginx with PHP-FPM serve it.
- Document root: a Compose volume or Dockerfile COPY into a web server root (/var/www/html, …); else the nearest
  www / public / public_html / htdocs / html / web folder; else the file's top folder.
- Entries: files the server would run for a request. Files only included by other files (and that read no request
  input), and files in include, config, library, template, upload and cache folders, are not entries.
- Methods: GET, and POST when the file reads $_POST / $_FILES or checks REQUEST_METHOD against POST.
- Fields: $_GET / $_POST / $_REQUEST / $_FILES / $_COOKIE keys and filter_input(INPUT_GET|INPUT_POST|INPUT_COOKIE).
- Database: mysqli / PDO / mysql_* calls with their SQL (a literal, or a variable assigned a literal in the file);
  the connection from mysqli / PDO constructor literals, DB_* constants, or a database service linked in Compose.
- HTTP: curl_init and file_get_contents of a literal http(s) URL.
Nothing is executed; what a literal does not say stays unknown.
"""

import posixpath
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from types import SimpleNamespace

import yaml

from sade_code_worker.scan.compose_config import ComposeIndex
from sade_code_worker.scan.node.settings import ServiceSettings
from sade_code_worker.scan.php.routes import Route
from sade_code_worker.scan.spring_boot.jdbc_access import _sql_details

DOCROOTS = ("/var/www/html", "/var/www", "/usr/share/nginx/html", "/srv/www", "/app/public", "/var/www/public")
ROOT_NAMES = {"www", "public", "public_html", "htdocs", "html", "web"}
NOT_ENTRY_DIRS = {"includes", "include", "inc", "lib", "libs", "config", "configs", "classes", "class", "vendor",
                  "templates", "template", "partials", "layouts", "uploads", "upload", "cache", "tmp", "temp", "logs",
                  "backups", "backup", "node_modules", "tests", "test"}
COMPOSE_NAMES = {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
DB_IMAGES = {"mysql": "mysql", "mariadb": "mariadb", "postgres": "postgresql", "postgis": "postgresql"}

FIELD = re.compile(r"\$_(GET|POST|REQUEST|FILES|COOKIE)\s*\[\s*(['\"])([^'\"]{1,100})\2\s*\]")
FILTER = re.compile(r"filter_input\s*\(\s*INPUT_(GET|POST|COOKIE)\s*,\s*(['\"])([^'\"]{1,100})\2")
POST_CHECK = re.compile(r"REQUEST_METHOD['\"]\s*\]\s*(?:===?|!==?)\s*['\"]POST['\"]", re.I)
INCLUDE = re.compile(r"\b(?:include|require)(?:_once)?\b\s*\(?([^;]{1,300});")
QUOTED = re.compile(r"(['\"])([^'\"]*?\.php)\1")
ASSIGN = re.compile(r"(\$\w+)\s*(\.?=)\s*(\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*')\s*;", re.S)
QUERY = re.compile(r"\b(mysqli_query|mysqli_prepare|mysqli_real_query|mysqli_multi_query|mysql_query|pg_query)\s*\("
                   r"\s*(?:\$\w+\s*,\s*)?(\$\w+|\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*')", re.S)
METHOD_QUERY = re.compile(r"->\s*(query|prepare|exec|real_query|multi_query)\s*\(\s*(\$\w+|\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*')",
                          re.S)
HTTP = re.compile(r"\b(curl_init|file_get_contents)\s*\(\s*(['\"])(https?://[^'\"]+)\2")
MYSQLI = re.compile(r"(?:new\s+mysqli|mysqli_connect)\s*\(\s*(['\"])([^'\"]+)\1\s*,[^,)]*,[^,)]*,\s*(['\"])([^'\"]+)\3")
PDO = re.compile(r"new\s+PDO\s*\(\s*(['\"])(mysql|pgsql|sqlite):([^'\"]*)\1")
DEFINE = re.compile(r"define\s*\(\s*['\"](DB_HOST|DB_SERVER|DB_NAME|DB_DATABASE)['\"]\s*,\s*['\"]([^'\"]+)['\"]")
ENV_DEFAULT = re.compile(r"getenv\s*\(\s*['\"](DB_HOST|DB_NAME|DB_DATABASE|MYSQL_HOST|MYSQL_DATABASE)['\"]\s*\)\s*"
                         r"(?:\?:|\?\?)\s*['\"]([^'\"]+)['\"]")


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _literal(raw: str) -> str:
    """A PHP string literal's text; interpolated variables become a placeholder."""
    body = raw[1:-1]
    if raw[0] == '"':
        body = re.sub(r"\{\$[^}]*\}|\$\w+(?:\[[^\]]*\]|->\w+)*", "?", body)
    return body


@dataclass
class Site:
    directory: str                               # document root
    name: str
    name_source: dict | None
    compose: object | None = None
    env: dict = field(default_factory=dict)


def _compose_roots(files: dict[str, str], compose: ComposeIndex) -> list[Site]:
    """Document roots that Compose mounts or a Dockerfile copies into a web server root."""
    sites: list[tuple[int, Site]] = []
    for path, text in sorted(files.items()):
        if PurePosixPath(path).name not in COMPOSE_NAMES and not re.fullmatch(r"(?:.*/)?docker-compose\.[\w.-]+\.ya?ml", path):
            continue
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError:
            continue
        services = data.get("services") if isinstance(data, dict) else None
        if not isinstance(services, dict):
            continue
        base = posixpath.dirname(path)
        for key, spec in services.items():
            if not isinstance(spec, dict):
                continue
            hosts = []
            for volume in spec.get("volumes") or []:
                if isinstance(volume, str) and ":" in volume:
                    host, _, rest = volume.partition(":")
                    target = rest.split(":")[0].rstrip("/")
                    if target in DOCROOTS and host.startswith("."):
                        hosts.append(host)
            build = spec.get("build")
            context = build if isinstance(build, str) else build.get("context") if isinstance(build, dict) else None
            dockerfile = build.get("dockerfile") if isinstance(build, dict) else None
            if context is not None:
                ctx = posixpath.normpath(posixpath.join(base, context))
                docker_path = posixpath.normpath(posixpath.join(ctx, dockerfile or "Dockerfile"))
                for match in re.finditer(r"^\s*(?:COPY|ADD)\s+(?:--\S+\s+)*(\S+)\s+(\S+)\s*$",
                                         files.get(docker_path, ""), re.M | re.I):
                    if match.group(2).rstrip("/") in DOCROOTS and match.group(1) not in {".", "./"}:
                        hosts.append(posixpath.join(posixpath.relpath(ctx, base) if base else ctx, match.group(1)))
            line = next((n for n, row in enumerate(text.splitlines(), 1) if re.match(rf"\s+{re.escape(str(key))}\s*:", row)), 1)
            service = compose.services.get(str(key))
            env = {name: (value, {"file": path, "line": line}) for name, value in
                   ((service.environment.items()) if service is not None else []) if value is not None}
            for host in hosts:
                root = posixpath.normpath(posixpath.join(base, host))
                sites.append((path.count("/"), Site(root, str(key), {"file": path, "line": line}, service, env)))
    chosen: dict[str, Site] = {}
    for _, site in sorted(sites, key=lambda item: (item[0], item[1].directory)):
        chosen.setdefault(site.directory, site)                # the shallowest Compose file names a root first
    return list(chosen.values())


def _fallback_root(path: str) -> str:
    parts = PurePosixPath(path).parts[:-1]
    for index in range(len(parts) - 1, -1, -1):
        if parts[index].lower() in ROOT_NAMES:
            return "/".join(parts[:index + 1])
    return parts[0] if parts else "."


def _included(files: dict[str, str]) -> set[str]:
    """PHP files another PHP file includes or requires by a literal path."""
    found = set()
    for path, text in files.items():
        directory = posixpath.dirname(path)
        for match in INCLUDE.finditer(text):
            for quoted in QUOTED.finditer(match.group(1)):
                name = quoted.group(2)
                for candidate in (posixpath.normpath(posixpath.join(directory, name.lstrip("/"))),
                                  posixpath.normpath(name.lstrip("/"))):
                    if candidate in files:
                        found.add(candidate)
    return found


def _database(sites_files: dict[str, str], site: Site, compose: ComposeIndex) -> dict | None:
    """The connection the code names by literals, else a database service Compose links to the web service."""
    host = name = system = None
    evidence = None
    for path, text in sorted(sites_files.items()):
        for pattern in (MYSQLI, PDO):
            match = pattern.search(text)
            if match and evidence is None:
                evidence = {"file": path, "line": _line(text, match.start())}
                if pattern is MYSQLI:
                    system, host, name = "mysql", match.group(2), match.group(4)
                else:
                    system = {"mysql": "mysql", "pgsql": "postgresql", "sqlite": "sqlite"}[match.group(2)]
                    dsn = dict(part.split("=", 1) for part in match.group(3).split(";") if "=" in part)
                    host, name = dsn.get("host"), dsn.get("dbname")
        for match in [*DEFINE.finditer(text), *ENV_DEFAULT.finditer(text)]:
            key, value = match.group(1), match.group(2)
            if key in {"DB_HOST", "DB_SERVER", "MYSQL_HOST"} and host in {None, ""}:
                host, evidence = value, evidence or {"file": path, "line": _line(text, match.start())}
            elif key in {"DB_NAME", "DB_DATABASE", "MYSQL_DATABASE"} and name in {None, ""}:
                name, evidence = value, evidence or {"file": path, "line": _line(text, match.start())}
    if site.compose is not None:
        for dependency in sorted(site.compose.depends_on):
            other = compose.services.get(dependency)
            image = (other.image or "") if other is not None else ""
            kind = next((v for k, v in DB_IMAGES.items() if image.split(":")[0].endswith(k)), None)
            if kind:
                system = system or kind
                host = host or dependency
                name = name or other.environment.get("MYSQL_DATABASE") or other.environment.get("POSTGRES_DB") \
                    or other.environment.get("MARIADB_DATABASE")
                evidence = evidence or {"file": other.file, "line": other.line}
                break
    if not (host or name) or evidence is None:
        return None
    if host and ("$" in host or host.startswith("p:")):
        host = host[2:] if host.startswith("p:") else None
    return {"kind": "database", "system": system or "mysql", "name": name, "host": host, "port": None,
            "evidence": [evidence]}


def _sinks(path: str, text: str) -> list[SimpleNamespace]:
    assigned: dict[str, str] = {}
    for match in ASSIGN.finditer(text):
        value = _literal(match.group(3))
        variable, operator = match.group(1), match.group(2)
        assigned[variable] = assigned.get(variable, "") + value if operator == ".=" else assigned.get(variable, value)
    sinks = []
    for pattern, kind in ((QUERY, "function"), (METHOD_QUERY, "method")):
        for match in pattern.finditer(text):
            name, argument = match.group(1), match.group(2)
            sql = assigned.get(argument) if argument.startswith("$") else _literal(argument)
            if kind == "method" and sql is not None and not re.match(r"\s*(select|insert|update|delete|replace|with|create|alter|drop|truncate|call|show)\b", sql, re.I):
                continue                                   # ->query() of something that is not SQL (a builder, an HTTP client)
            if kind == "method" and sql is None:
                continue                                   # a method named query on an unknown receiver: not claimed
            operation, tables, query = _sql_details(sql)
            sinks.append(SimpleNamespace(
                kind="database", site={"file": path, "line": _line(text, match.start())}, via=[],
                operation=operation, table=(tables or [{}])[0].get("name") if tables else None,
                query=(query or {}).get("statement"), type_name="mysqli" if name.startswith("mysqli") or kind == "method" and name in {"real_query", "multi_query"} else
                ("PDO" if kind == "method" else name.split("_")[0]), method_name=name, connection=None))
    for match in HTTP.finditer(text):
        sinks.append(SimpleNamespace(kind="http", site={"file": path, "line": _line(text, match.start())}, via=[],
                                     url=match.group(3), method="GET", library=match.group(1)))
    return sinks


def _fields(text: str, methods: list[str]) -> dict[str, tuple]:
    """Per method: (parameters, required, body)."""
    reads: dict[str, dict[str, dict]] = {"query": {}, "body": {}, "file": {}, "cookie": {}}
    for match in [*FIELD.finditer(text), *FILTER.finditer(text)]:
        where, name = match.group(1).upper(), match.group(3)
        target = {"GET": ["query"], "POST": ["body"], "REQUEST": ["query", "body"], "FILES": ["file"],
                  "COOKIE": ["cookie"]}[where]
        for place in target:
            reads[place].setdefault(name, {"type": "string", "format": "binary"} if place == "file"
                                    else {"state": "unresolved"})
    result = {}
    for method in methods:
        parameters = [{"in": "query", "name": name, "schema": schema} for name, schema in sorted(reads["query"].items())]
        parameters += [{"in": "cookie", "name": name, "schema": schema} for name, schema in sorted(reads["cookie"].items())]
        required = [False] * len(parameters)
        if method == "GET":
            body = {"state": "absent"}
        else:
            properties = {**reads["body"], **reads["file"]}
            if properties:
                media = "multipart/form-data" if reads["file"] else "application/x-www-form-urlencoded"
                body = {"content": [{"media_type": media, "schema": {"type": "object", "properties": dict(sorted(properties.items()))}}]}
            else:
                body = {"state": "unresolved"}
        result[method] = (parameters, required, body)
    return result


def plain_routes(files: dict[str, str], compose: ComposeIndex, scan_root: str | None):
    """(services by document root, [(document root, Route)], issues) for PHP files outside any Composer project."""
    php = {path: text for path, text in files.items() if path.endswith(".php")
           and (not scan_root or path.startswith(scan_root.rstrip("/") + "/"))}
    if not php:
        return {}, [], []
    sites = {site.directory: site for site in _compose_roots(files, compose)}
    roots: dict[str, Site] = {}
    for path in php:
        root = next((directory for directory in sorted(sites, key=len, reverse=True)
                     if path.startswith(directory.rstrip("/") + "/") or directory == "."), None)
        if root is None:
            root = _fallback_root(path)
            if root not in sites:
                sites[root] = Site(root, PurePosixPath(root).name if root != "." else "php-app", None)
        roots[path] = sites[root]
    included = _included(php)
    services: dict[str, ServiceSettings] = {}
    found: list[tuple[str, Route]] = []
    issues: list[dict] = []
    databases: dict[str, dict | None] = {}
    for path in sorted(php):
        site = roots[path]
        relative = posixpath.relpath(path, site.directory) if site.directory != "." else path
        folders = {part.lower() for part in PurePosixPath(relative).parts[:-1]}
        text = php[path]
        reads_input = bool(FIELD.search(text) or FILTER.search(text))
        if folders & NOT_ENTRY_DIRS or (path in included and not reads_input
                                        and PurePosixPath(path).name != "index.php"):
            continue
        if site.directory not in services:
            used = {settings.name for settings in services.values()}
            name = site.name if site.name not in used else f"{site.name}-{PurePosixPath(site.directory).name}"
            services[site.directory] = ServiceSettings(site.directory, name, site.name_source, site.compose,
                                                       dict(site.env))
            if site.directory not in databases:
                databases[site.directory] = _database({p: t for p, t in php.items() if roots[p] is site}, site, compose)
        methods = ["GET"]
        if re.search(r"\$_(POST|FILES)\b", text) or POST_CHECK.search(text):
            methods.append("POST")
        fields = _fields(text, methods)
        sinks = _sinks(path, text)
        url = "/" + relative
        for method in methods:
            route = Route("php", [method], url, {"file": path, "line": 1})
            route.plain = SimpleNamespace(fields=fields[method], sinks=sinks if method == methods[-1] else [],
                                          database=databases[site.directory])
            found.append((site.directory, route))
    if found:
        issues.append({"code": "PLAIN_PHP_MAPPING", "at": "/apis",
                       "detail": f"PHP without a framework: {len(found)} API row(s) mapped from file paths under the "
                                 f"document root; rewrite rules (.htaccess, nginx) are not applied"})
    return services, found, issues
