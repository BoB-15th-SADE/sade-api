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
- Login: a session check that ends the request when the session value is missing or wrong
  (`if (!isset($_SESSION['user'])) { header('Location: …'); exit; }`), in the file's own top-level code, in a file it
  includes, or in a function it calls that does that check. Not found is unknown, never "anonymous".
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
# if (<condition on $_SESSION['k']>) <body>: the body is a block or one statement
GUARD = re.compile(r"\bif\s*\((?P<cond>[^{};]{0,300}?\$_SESSION\s*\[\s*['\"](?P<key>[^'\"]{1,60})['\"]"
                   r"\s*\][^{};]{0,300}?)\)\s*(?P<body>\{[^{}]{0,800}\}|[^;{}]{0,300};)", re.S)
# the condition is true when the session value is missing or not the expected one
MISSING = re.compile(r"!\s*isset|!\s*\$_SESSION|empty\s*\(|!\s*array_key_exists|!==?|===?\s*(?:null|false|''|\"\"|0)\b",
                     re.I)
# the body ends the request: exit / die, a redirect, or a 401 / 403 status
ENDS = re.compile(r"\b(?:exit|die)\b|header\s*\(\s*['\"]\s*Location\s*:|http_response_code\s*\(\s*(40[13])\s*\)"
                  r"|header\s*\([^)]*\b(40[13])\b", re.I)
FUNCTION_SPANS = {"function_definition", "class_declaration", "interface_declaration", "trait_declaration"}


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


def _dockerfile_roots(files: dict[str, str]) -> set[str]:
    """Folders any Dockerfile copies into a web server root (its own folder for `COPY . /var/www/html`), with or
    without a Compose file that builds it."""
    roots = set()
    for path, text in files.items():
        if not re.fullmatch(r"(?:.*/)?Dockerfile(?:\.[\w.-]+)?", path):
            continue
        for match in re.finditer(r"^\s*(?:COPY|ADD)\s+(?:--\S+\s+)*(\S+)\s+(\S+)\s*$", text, re.M | re.I):
            if match.group(2).rstrip("/") in DOCROOTS:
                roots.add(posixpath.normpath(posixpath.join(posixpath.dirname(path), match.group(1))))
    return roots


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
    written: dict[str, str] = {}                        # the literal as written, variables and all (for value flow)
    for match in ASSIGN.finditer(text):
        value = _literal(match.group(3))
        variable, operator = match.group(1), match.group(2)
        assigned[variable] = assigned.get(variable, "") + value if operator == ".=" else assigned.get(variable, value)
        written[variable] = written.get(variable, "") + match.group(3) if operator == ".=" \
            else written.get(variable, match.group(3))
    sinks = []
    for pattern, kind in ((QUERY, "function"), (METHOD_QUERY, "method")):
        for match in pattern.finditer(text):
            name, argument = match.group(1), match.group(2)
            sql = assigned.get(argument) if argument.startswith("$") else _literal(argument)
            raw = written.get(argument, "") if argument.startswith("$") else argument
            if name in {"prepare", "mysqli_prepare"}:
                # the values a prepared statement receives: bind_param(...) / execute([...]) after it
                rest = text[match.end():]
                following = re.search(r"\bprepare\s*\(", rest)
                rest = rest[:following.start()] if following else rest
                raw += " " + " ".join(m.group(1) for m in re.finditer(
                    r"(?:bind_param|bindValue|bindParam|execute|mysqli_stmt_bind_param)\s*\(([^;]{0,600})\)\s*;", rest))
            if kind == "method" and sql is not None and not re.match(r"\s*(select|insert|update|delete|replace|with|create|alter|drop|truncate|call|show)\b", sql, re.I):
                continue                                   # ->query() of something that is not SQL (a builder, an HTTP client)
            if kind == "method" and sql is None:
                continue                                   # a method named query on an unknown receiver: not claimed
            operation, tables, query = _sql_details(sql)
            sinks.append(SimpleNamespace(
                kind="database", site={"file": path, "line": _line(text, match.start())}, via=[],
                operation=operation, table=(tables or [{}])[0].get("name") if tables else None,
                query=(query or {}).get("statement"), type_name="mysqli" if name.startswith("mysqli") or kind == "method" and name in {"real_query", "multi_query"} else
                ("PDO" if kind == "method" else name.split("_")[0]), method_name=name, connection=None, raw=raw))
    for match in HTTP.finditer(text):
        sinks.append(SimpleNamespace(kind="http", site={"file": path, "line": _line(text, match.start())}, via=[],
                                     url=match.group(3), method="GET", library=match.group(1)))
    return sinks


SOURCE = re.compile(r"\$_(GET|POST|REQUEST|COOKIE)\s*\[\s*(['\"])([^'\"]{1,100})\2\s*\]")
STATEMENT = re.compile(r"(\$\w+)\s*(\.?=)(?!=)\s*([^;]{1,2000});")
# functions whose result does not carry the value back: hashes, MACs, encryption
ONE_WAY = re.compile(r"\b(?:password_hash|md5|sha1|hash|hash_hmac|crypt|openssl_encrypt|sodium_crypto_\w+)\s*\(", re.I)
LOG = re.compile(r"\b(error_log|syslog)\s*\(([^;]{0,600})\)\s*;")


def value_flows(path: str, text: str, sinks: list, types_of) -> tuple[list[dict], bool]:
    """Personal request values of one file followed to its SQL statements and logs: (findings, any source).

    A value is carried by a variable assigned from it (directly, by concatenation, in an array), through the file's
    top-level code and functions alike; a hash or encryption ends it. A statement carries it when the SQL text, the
    variable holding it, or the values bound to a prepared statement name it."""
    sources: dict[tuple, tuple] = {}                    # (superglobal or "BODY", key) -> (line, types)
    for match in SOURCE.finditer(text):
        key = (match.group(1), match.group(3))
        if key not in sources and (types := types_of(match.group(3))):
            sources[key] = (_line(text, match.start()), tuple(sorted(types)))
    body_variables, body_keys = json_body(text)
    for name, offset in body_keys.items():
        if types := types_of(name):
            sources[("BODY", name)] = (_line(text, offset), tuple(sorted(types)))
    if not sources:
        return [], False
    body_read = re.compile(rf"(?:{'|'.join(map(re.escape, body_variables))})\s*\[\s*(['\"])([^'\"]{{1,100}})\1\s*\]") \
        if body_variables else None

    def direct(expression: str) -> set:
        found = {(m.group(1), m.group(3)) for m in SOURCE.finditer(expression) if (m.group(1), m.group(3)) in sources}
        if body_read is not None:
            found |= {("BODY", m.group(2)) for m in body_read.finditer(expression) if ("BODY", m.group(2)) in sources}
        return found

    carries: dict[str, set] = {}
    for _ in range(4):                                  # assignments in any order, until nothing changes
        changed = False
        for match in STATEMENT.finditer(text):
            variable, expression = match.group(1), match.group(3)
            if ONE_WAY.search(expression):
                continue
            found = direct(expression)
            for name in re.findall(r"\$\w+", expression):
                if name != variable:
                    found |= carries.get(name, set())
            if found - carries.get(variable, set()):
                carries.setdefault(variable, set()).update(found)
                changed = True
        if not changed:
            break

    def carried(expression: str) -> set:
        found = direct(expression)
        for name in re.findall(r"\$\w+", expression):
            found |= carries.get(name, set())
        return found

    findings = []

    def add(found: set, sink: dict) -> None:
        for key in sorted(found):
            line, types = sources[key]
            item = {"source": {"field": key[1], "file": path, "line": line, "types": list(types)}, "sink": sink,
                    "via": []}
            if item not in findings:
                findings.append(item)

    for sink in sinks:
        if sink.kind == "database" and getattr(sink, "raw", None) and not ONE_WAY.search(sink.raw):
            add(carried(sink.raw), {"kind": "database", "operation": sink.operation, "repository": sink.type_name,
                                    "table": sink.table, **sink.site})
    for match in LOG.finditer(text):
        if not ONE_WAY.search(match.group(2)):
            add(carried(match.group(2)), {"kind": "log", "call": match.group(1), "file": path,
                                          "line": _line(text, match.start())})
    return findings, True


# if (!is_logged_in()) <body>: a negated call to a function that answers from the session
PREDICATE_GUARD = re.compile(r"\bif\s*\(\s*!\s*(?P<fn>[A-Za-z_]\w*)\s*\(\s*\)\s*\)\s*(?P<body>\{[^{}]{0,800}\}|[^;{}]{0,300};)",
                             re.S)
SESSION_KEY = re.compile(r"\$_SESSION\s*\[\s*['\"]([^'\"]{1,60})['\"]\s*\]")


def _guard_in(text: str, predicates: dict[str, str] | None = None) -> tuple[int, str, str | None] | None:
    """(offset, session key, '401' / '403' or None) of a session check that ends the request."""
    for match in GUARD.finditer(text):
        ends = ENDS.search(match.group("body"))
        if ends and MISSING.search(match.group("cond")):
            return match.start(), match.group("key"), ends.group(1) or ends.group(2)
    for match in PREDICATE_GUARD.finditer(text):
        key = (predicates or {}).get(match.group("fn").lower())
        ends = ENDS.search(match.group("body"))
        if key and ends:
            return match.start(), key, ends.group(1) or ends.group(2)
    return None


def _split(path: str, text: str) -> tuple[str, dict[str, str]]:
    """(top-level code with function and class bodies blanked, {function name: its source})."""
    from sade_code_worker.scan.php.source import PARSER
    raw = text.encode("utf-8", "replace")
    tree = PARSER.parse(raw)
    top, functions = bytearray(raw), {}
    for node in tree.root_node.named_children:
        if node.type in FUNCTION_SPANS:
            if node.type == "function_definition" and node.child_by_field_name("name") is not None:
                functions[node.child_by_field_name("name").text.decode("utf-8", "replace").lower()] = \
                    node.text.decode("utf-8", "replace")
            top[node.start_byte:node.end_byte] = re.sub(rb"[^\n]", b" ", raw[node.start_byte:node.end_byte])
    return top.decode("utf-8", "replace"), functions


class Logins:
    """Session login checks reachable from a file's top-level code."""

    def __init__(self, php: dict[str, str]):
        self.php = php
        self.top: dict[str, str] = {}
        self.functions: dict[str, tuple[str, str]] = {}         # name -> (defining file, source)
        for path, text in php.items():
            self.top[path], functions = _split(path, text)
            for name, source in functions.items():
                self.functions.setdefault(name, (path, source))
        # functions that answer "logged in?" from the session: is_logged_in() { return isset($_SESSION['uid']); }
        self.predicates = {name: key.group(1) for name, (_, source) in self.functions.items()
                           if re.search(r"\breturn\b[^;]*\$_SESSION", source) and (key := SESSION_KEY.search(source))}
        self.guards: dict[str, tuple] = {}                     # function name -> (file, line, key, status)
        for _ in range(3):                                      # a guard function may call another one
            for name, (path, source) in self.functions.items():
                if name in self.guards:
                    continue
                found = _guard_in(source, self.predicates)
                if found:
                    offset, key, status = found
                    line = _line(self.php[path], self.php[path].find(source)) + _line(source, offset) - 1
                    self.guards[name] = (path, line, key, status)
                    continue
                called = self._calls(source)
                if called:
                    self.guards[name] = self.guards[called]
        self.memo: dict[str, tuple | None] = {}

    def _calls(self, code: str) -> str | None:
        for name in self.guards:
            if re.search(rf"(?<![\w$>:]){re.escape(name)}\s*\(", code, re.I):
                return name
        return None

    def of(self, path: str, depth: int = 0) -> tuple | None:
        """(file, line, session key, '401' / '403' or None) of the check that guards a request to `path`."""
        if path in self.memo:
            return self.memo[path]
        self.memo[path] = None                                  # include cycles end here
        code = self.top.get(path, "")
        found = _guard_in(code, self.predicates)
        if found:
            offset, key, status = found
            result = (path, _line(code, offset), key, status)
        elif (called := self._calls(code)) is not None:
            result = self.guards[called]
        else:
            result = None
            directory = posixpath.dirname(path)
            for match in INCLUDE.finditer(code) if depth < 4 else []:
                for quoted in QUOTED.finditer(match.group(1)):
                    name = quoted.group(2)
                    for candidate in (posixpath.normpath(posixpath.join(directory, name.lstrip("/"))),
                                      posixpath.normpath(name.lstrip("/"))):
                        if candidate in self.php and (result := self.of(candidate, depth + 1)):
                            break
                    if result:
                        break
                if result:
                    break
        self.memo[path] = result
        return result


RAW_BODY = re.compile(r"(\$\w+)\s*=\s*file_get_contents\s*\(\s*['\"]php://input['\"]\s*\)")


def json_body(text: str) -> tuple[set, dict]:
    """The JSON request body of a file: (variables holding the decoded body, {key: first offset} read from them).

    $data = json_decode(file_get_contents('php://input'), true), or json_decode($raw, ...) of a variable holding it."""
    raws = {match.group(1) for match in RAW_BODY.finditer(text)}
    argument = "|".join([r"file_get_contents\s*\(\s*['\"]php://input['\"]\s*\)", *map(re.escape, raws)])
    variables = {match.group(1) for match in re.finditer(
        rf"(\$\w+)\s*=\s*json_decode\s*\(\s*(?:{argument})\s*[,)]", text)}
    keys: dict[str, int] = {}
    for variable in variables:
        for match in re.finditer(rf"{re.escape(variable)}\s*\[\s*(['\"])([^'\"]{{1,100}})\1\s*\]", text):
            keys.setdefault(match.group(2), match.start())
    return variables, keys


def _fields(text: str, methods: list[str]) -> dict[str, tuple]:
    """Per method: (parameters, required, body)."""
    reads: dict[str, dict[str, dict]] = {"query": {}, "body": {}, "file": {}, "cookie": {}}
    _, json_keys = json_body(text)
    for match in [*FIELD.finditer(text), *FILTER.finditer(text)]:
        where, name = match.group(1).upper(), match.group(3)
        target = {"GET": ["query"], "POST": ["body"], "REQUEST": ["query", "body"], "FILES": ["file"],
                  "COOKIE": ["cookie"]}[where]
        # A superglobal value is the request's text as PHP received it: a string (an array only for name[] keys,
        # which the key pattern above does not match).
        for place in target:
            reads[place].setdefault(name, {"type": "string", "format": "binary"} if place == "file"
                                    else {"type": "string"})
    result = {}
    for method in methods:
        parameters = [{"in": "query", "name": name, "schema": schema} for name, schema in sorted(reads["query"].items())]
        parameters += [{"in": "cookie", "name": name, "schema": schema} for name, schema in sorted(reads["cookie"].items())]
        required = [False] * len(parameters)
        if method == "GET":
            body = {"state": "absent"}
        else:
            properties = {**reads["body"], **reads["file"]}
            if json_keys and not properties:        # a JSON value may be any type: the schema says nothing more
                body = {"content": [{"media_type": "application/json", "schema": {
                    "type": "object", "properties": {key: {"state": "open"} for key in sorted(json_keys)}}}]}
            elif properties:
                media = "multipart/form-data" if reads["file"] else "application/x-www-form-urlencoded"
                body = {"content": [{"media_type": media, "schema": {"type": "object", "properties": dict(sorted(properties.items()))}}]}
            else:
                body = {"state": "unresolved"}
        result[method] = (parameters, required, body)
    return result


def plain_routes(files: dict[str, str], compose: ComposeIndex, scan_root: str | None, *,
                 composer_dirs: tuple[str, ...] = ()):
    """(services by document root, [(document root, Route)], issues) for PHP served file by file, with no Composer
    project requiring a framework. Files inside `composer_dirs` (Composer projects without a framework, which may be
    tooling, not a served app) count only under a document root Compose / a Dockerfile names or a web root folder
    (public, www, ...), not the top-folder fallback."""
    php = {path: text for path, text in files.items() if path.endswith(".php")
           and (not scan_root or path.startswith(scan_root.rstrip("/") + "/"))}
    if not php:
        return {}, [], []
    sites = {site.directory: site for site in _compose_roots(files, compose)}
    docker_roots = sorted(_dockerfile_roots(files), key=len, reverse=True) if composer_dirs else []
    roots: dict[str, Site] = {}
    for path in php:
        root = next((directory for directory in sorted(sites, key=len, reverse=True)
                     if path.startswith(directory.rstrip("/") + "/") or directory == "."), None)
        if root is None and any(directory == "." or path.startswith(directory + "/") for directory in composer_dirs):
            root = next((directory for directory in docker_roots
                         if path.startswith(directory.rstrip("/") + "/") or directory == "."), None)
            if root is None and PurePosixPath(_fallback_root(path)).name.lower() in ROOT_NAMES:
                root = _fallback_root(path)
            if root is None:
                continue
        if root is None:
            root = _fallback_root(path)
        if root not in sites:
            sites[root] = Site(root, PurePosixPath(root).name if root != "." else "php-app", None)
        roots[path] = sites[root]
    included = _included(php)
    logins = Logins(php)
    services: dict[str, ServiceSettings] = {}
    found: list[tuple[str, Route]] = []
    issues: list[dict] = []
    databases: dict[str, dict | None] = {}
    for path in sorted(roots):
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
                databases[site.directory] = _database({p: t for p, t in php.items() if roots.get(p) is site}, site,
                                                      compose)
        methods = ["GET"]
        if re.search(r"\$_(POST|FILES)\b", text) or POST_CHECK.search(text) or "php://input" in text:
            methods.append("POST")
        fields = _fields(text, methods)
        sinks = _sinks(path, text)
        url = "/" + relative
        login = logins.of(path)
        for method in methods:
            route = Route("php", [method], url, {"file": path, "line": 1})
            auth = None
            if login is not None:
                guard_file, guard_line, key, status = login
                source = {"file": guard_file, "line": guard_line}
                route.middleware = [{"name": "$_SESSION", "arguments": [key], "source": source,
                                     "scope": "handler_method", "access": True}]
                auth = {"mode": "required", "conditions": ["request_ends_without_credential"],
                        "declarations": [{"name": "$_SESSION", "values": [key], "source": source}],
                        "checks": [{"kind": "credential_check", **source},
                                   *([{"kind": status, **source}] if status else [])]}
            route.plain = SimpleNamespace(fields=fields[method], sinks=sinks if method == methods[-1] else [],
                                          database=databases[site.directory], auth=auth,
                                          text=text if method == methods[-1] else None)
            found.append((site.directory, route))
    if found:
        issues.append({"code": "PLAIN_PHP_MAPPING", "at": "/apis",
                       "detail": f"PHP without a framework: {len(found)} API row(s) mapped from file paths under the "
                                 f"document root; rewrite rules (.htaccess, nginx) are not applied"})
    return services, found, issues
