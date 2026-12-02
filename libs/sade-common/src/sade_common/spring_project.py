"""Parse Spring application configuration without selecting a runtime profile."""

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

import yaml

from .service_names import NameCandidate, choose, deployment_candidates
from .source_yaml import documents
from .compose_config import ComposeIndex, ComposeService


EXTERNAL_CONFIG_PREFIX = ".sade-config/"


@dataclass(frozen=True)
class ConfigFact:
    module: str
    key: str
    value: Any
    file: str
    line: int
    profile: str | None


@dataclass
class ConfigIndex:
    facts: list[ConfigFact] = field(default_factory=list)
    issues: list[dict[str, str]] = field(default_factory=list)
    referenced_resources: dict[str, set[str]] = field(default_factory=dict)
    unread_modules: set[str] = field(default_factory=set)

    def parse_error(self, module: str, path: str, error: Exception) -> None:
        self.unread_modules.add(module)
        self.issues.append({"code": "CONFIG_PARSE", "at": "/repo",
                            "detail": f"Cannot parse {path}: {type(error).__name__}"})

    def values(self, module: str, key: str) -> list[ConfigFact]:
        return [fact for fact in self.facts if fact.module == module and fact.key == key]


def _flatten(value: Any, prefix: str = ""):
    if isinstance(value, dict):
        for key, child in value.items():
            yield from _flatten(child, f"{prefix}.{key}" if prefix else str(key))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _flatten(child, f"{prefix}.{index}" if prefix else str(index))
    else:
        yield prefix, value


def _module(path: str) -> str | None:
    marker = "/src/main/resources/"
    prefix, found, _ = ("/" + path).partition(marker)
    if not found:
        return None
    return prefix.lstrip("/") or "."


def _read_docs(path: str, content: str, index: ConfigIndex, module: str) -> list[tuple[dict, dict[str, int]]]:
    if not path.endswith(".properties"):
        docs = [(data, lines) for data, lines in documents(content) if data is not None]
        if any(not isinstance(data, dict) for data, _ in docs):
            index.parse_error(module, path, ValueError("Spring configuration must be a mapping"))
        return [(data, lines) for data, lines in docs if isinstance(data, dict)]
    docs = []
    data: dict[str, Any] = {}
    lines: dict[str, int] = {}
    for line_number, line in enumerate(content.splitlines(), 1):
        line = line.strip()
        if line == "#---":
            docs.append((data, lines))
            data, lines = {}, {}
        elif line and not line.startswith(("#", "!")):
            key, sep, value = line.partition("=")
            if not sep:
                key, _, value = line.partition(":")
            data[key.strip()] = value.strip()
            lines[key.strip()] = line_number
    docs.append((data, lines))
    return docs


def _gradle_value(expression: str, project: dict[str, str]) -> str | None:
    expression = expression.strip()
    literal = re.fullmatch(r"""["']([^"'$]*)["']""", expression)
    if literal:
        return literal.group(1)
    if expression == "rootProject.name":
        return project.get("rootName")
    return project.get(re.sub(r"^project\.", "", expression))


def _gradle_expanded(path: str, content: str, module: str, files: dict[str, str]) -> str:
    """A resource Gradle's processResources { expand(..) } rewrites at build time is read as built: `\\$` becomes `$`,
    and `${key}` / `$key` take the expand values known here. An unknown key stays as written (Gradle would fail the
    build on it, so it is not guessed)."""
    folder = "" if module == "." else module + "/"
    build = files.get(folder + "build.gradle.kts") or files.get(folder + "build.gradle") or ""
    call = re.search(r"\bexpand\s*\(", build)
    if not call:
        return content
    scope = re.findall(r"filesMatching\s*\(\s*(?:listOf\s*\()?([^)]*)\)", build[:call.start()])
    patterns = re.findall(r"""["']([^"']+)["']""", scope[-1]) if scope else []
    if patterns and not any(fnmatch.fnmatch(PurePosixPath(path).name, pattern) or fnmatch.fnmatch(path, pattern)
                            for pattern in patterns):
        return content
    settings = next((files[folder + name] for name in ("settings.gradle.kts", "settings.gradle") if folder + name in files), "")
    root_name = re.search(r"""rootProject\.name\s*=\s*["']([^"']+)["']""", settings)
    project = {"name": root_name.group(1) if root_name else (PurePosixPath(module).name if module != "." else "")}
    project["rootName"] = project["name"]
    for key in ("version", "group", "description"):
        found = re.search(rf"""^\s*(?:project\.)?{key}\s*=\s*["']([^"'$]+)["']""", build, re.MULTILINE)
        if found:
            project[key] = found.group(1)
    depth, end = 0, len(build)
    for index in range(call.end() - 1, len(build)):
        depth += {"(": 1, ")": -1}.get(build[index], 0)
        if depth == 0:
            end = index
            break
    arguments = build[call.end():end].strip()
    if re.fullmatch(r"[A-Za-z_]\w*", arguments) and arguments not in {"properties", "project"}:
        # expand(projectInfo) with `val projectInfo = mapOf(..)` (Kotlin) or `def projectInfo = [..]` (Groovy)
        declared = re.search(rf"""\b(?:val|var|def)\s+{arguments}\s*=\s*(mapOf\s*\((?:[^()]|\([^()]*\))*\)|\[[^\]]*\])""", build)
        arguments = declared.group(1) if declared else arguments
    if re.fullmatch(r"(?:project\.)?properties", arguments):
        values = {key: value for key, value in project.items() if key != "rootName" and value}
    else:
        values = {}
        for key, expression in re.findall(r"""["']?([A-Za-z_][\w.]*)["']?\s*(?:\bto\b|:)\s*([^,)\n]+)""", arguments):
            value = _gradle_value(expression, project)
            if value is not None:
                values[key] = value

    def replace(match: re.Match) -> str:
        if match.group(0) == "\\$":
            return "$"
        return values.get(match.group(1) or match.group(2), match.group(0))

    return re.sub(r"\\\$|\$\{\s*([\w.]+)\s*\}|\$([A-Za-z_]\w*)", replace, content)


# a value the configuration server or a secret store fills in at runtime: kept as an unresolved placeholder
_RUNTIME_SECRET = re.compile(r"^\s*\{cipher\}|\$\{\s*vault[:.]", re.I)
# a key whose plain value is a secret (spring.datasource.password, api-key, ...): never substituted into a path or URI
_SECRET_KEY = re.compile(r"(?:password|secret|token|credentials?|key)$", re.I)


def _external_config_files(files: dict[str, str], index: ConfigIndex) -> None:
    """Spring Cloud Config (git backend) files read for each service: application[-profile] for every service and
    {spring.application.name}[-profile] for that service, at the root of the configuration path. Remote values come
    before the service's own application.yml (Spring's order), the service's file before application, so for one
    key and profile only the strongest is kept. {cipher} and ${vault...} values, and the plain values of secret keys
    (a name ending in password, secret, token, credential or key), are not read: unresolved."""
    remote = {path: path[len(EXTERNAL_CONFIG_PREFIX):] for path in files if path.startswith(EXTERNAL_CONFIG_PREFIX)}
    if not remote:
        return
    names: dict[str, str] = {}
    for module in {fact.module for fact in index.facts}:
        values = {str(fact.value) for fact in index.values(module, "spring.application.name")
                  if fact.profile is None and fact.value and "${" not in str(fact.value)}
        if len(values) == 1:
            names[module] = next(iter(values))
    for module, name in names.items():
        found: dict[tuple[str, str | None], ConfigFact] = {}
        for path, relative in sorted(remote.items()):
            match = re.fullmatch(r"(application|" + re.escape(name) + r")(?:-(.+))?\.(?:yml|yaml|properties)", relative)
            if not match:
                continue
            strength = 1 if match.group(1) == name else 0
            try:
                docs = _read_docs(path, files[path], index, module)
            except (ValueError, yaml.YAMLError) as error:
                index.parse_error(module, path, error)
                continue
            for data, lines in docs:
                flat = list(_flatten(data))
                profile = _document_profile(dict(flat)) or match.group(2)
                for key, value in flat:
                    if isinstance(value, str) and _RUNTIME_SECRET.search(value) or _SECRET_KEY.search(key):
                        value = "${" + key + "}"             # filled in at runtime or a secret: not known here
                    fact = ConfigFact(module, key, value, path, lines.get(key, 1), profile)
                    current = found.get((key, profile))
                    if current is None or strength >= current[0]:
                        found[(key, profile)] = (strength, fact)
        if not found:
            continue
        overridden = {(key, profile) for key, profile in found}
        index.facts[:] = [fact for fact in index.facts
                          if not (fact.module == module and (fact.key, fact.profile) in overridden)]
        index.facts.extend(fact for _, fact in found.values())


def _native_config_files(files: dict[str, str], index: ConfigIndex) -> None:
    """Apply explicit classpath search locations from a native Config Server."""
    names: dict[str, str] = {}
    for module in {fact.module for fact in index.facts}:
        values = {str(fact.value) for fact in index.values(module, "spring.application.name")
                  if fact.profile is None and fact.value and "${" not in str(fact.value)}
        if len(values) == 1:
            names[module] = next(iter(values))
    for fact in list(index.facts):
        if not re.fullmatch(r"spring\.cloud\.config\.server\.native\.(?:search-locations|searchLocations)(?:\.\d+)?",
                            fact.key) or fact.profile:
            continue
        resource_root = f"{fact.module}/src/main/resources/" if fact.module != "." else "src/main/resources/"
        for location in str(fact.value).split(","):
            location = location.strip()
            if not location.startswith("classpath:") or "${" in location:
                continue
            directory = PurePosixPath(resource_root, location.removeprefix("classpath:").lstrip("/"))
            if ".." in directory.parts:
                continue
            for module, name in names.items():
                if module == fact.module:
                    continue
                for extension in ("yml", "yaml", "properties"):
                    path = str(directory / f"{name}.{extension}")
                    index.referenced_resources.setdefault(path, set()).add(module)
                    if path not in files:
                        continue
                    try:
                        docs = _read_docs(path, _gradle_expanded(path, files[path], fact.module, files), index, module)
                    except (ValueError, yaml.YAMLError) as error:
                        index.parse_error(module, path, error)
                        continue
                    for data, lines in docs:
                        flat = list(_flatten(data))
                        profile = _document_profile(dict(flat))
                        index.facts.extend(ConfigFact(module, key, value, path, lines.get(key, 1), profile)
                                           for key, value in flat)


def profile_names(expression) -> tuple[set[str], set[str]]:
    """(named profiles, negated profiles) of a document's profile expression."""
    named, negated = set(), set()
    for negation, name in re.findall(r"(!?)\s*([^\s()!&|,]+)", str(expression or "")):
        (negated if negation else named).add(name)
    return named, negated


def profile_matches(expression, active) -> bool:
    """Whether a document written for `expression` (spring.config.activate.on-profile / spring.profiles) applies when
    `active` profiles are on: a list (prod,staging) is any of them, and prod & eu, prod | staging, !dev and
    parentheses are Spring's profile expressions. None (no profile) applies always."""
    if expression is None:
        return True
    active = set(active)
    return any(_profile_expression(part, active) for part in str(expression).split(",") if part.strip())


def _profile_expression(text: str, active: set[str]) -> bool:
    tokens, position = re.findall(r"[()!&|]|[^\s()!&|]+", text), 0

    def peek():
        return tokens[position] if position < len(tokens) else None

    def take():
        nonlocal position
        position += 1
        return tokens[position - 1]

    def unary():
        token = take() if peek() is not None else ""
        if token == "!":
            return not unary()
        if token == "(":
            value = either()
            if peek() == ")":
                take()
            return value
        return token in active

    def both():
        value = unary()
        while peek() == "&":
            take()
            value = unary() and value
        return value

    def either():
        value = both()
        while peek() == "|":
            take()
            value = both() or value
        return value

    return either()


def profile_rank(expression, rank: dict[str, int]) -> int:
    """The position of the latest active profile the expression names (Spring: a later profile wins), -1 for none."""
    return max((rank.get(name, -1) for name in profile_names(expression)[0]), default=-1)


def _document_profile(flat: dict) -> str | None:
    """The profile expression a configuration document is written for (Boot 2.4+ on-profile, or the older
    spring.profiles document key); a YAML list is a list of profiles."""
    value = flat.get("spring.config.activate.on-profile") or flat.get("spring.profiles")
    if isinstance(value, (list, tuple)):
        value = ",".join(str(item) for item in value)
    return str(value or "") or None


def analyze_application_config(files: dict[str, str]) -> ConfigIndex:
    index = ConfigIndex()
    pending = [path for path in files if re.fullmatch(r"(?:application|bootstrap)(?:-[^/]+)?\.(?:yml|yaml|properties)", PurePosixPath(path).name)
               and _module(path) is not None]
    visited: set[str] = set()
    while pending:
        path = pending.pop(0)
        if path in visited:
            continue
        visited.add(path)
        module = _module(path)
        if module is None:
            continue
        file_profile = None
        match = re.fullmatch(r"(?:application|bootstrap)-(.+)\.(?:yml|yaml|properties)", PurePosixPath(path).name)
        if match:
            file_profile = match.group(1)
        try:
            docs = _read_docs(path, _gradle_expanded(path, files[path], module, files), index, module)
        except (ValueError, yaml.YAMLError) as error:
            index.parse_error(module, path, error)
            continue
        for data, lines in docs:
            flat = list(_flatten(data))
            flat_map = dict(flat)
            profile = _document_profile(flat_map) or file_profile
            for key, value in flat:
                index.facts.append(ConfigFact(module, key, value, path, lines.get(key, 1), profile))
            imported = flat_map.get("spring.config.import")
            if imported:
                for item in str(imported).split(","):
                    item = item.strip().removeprefix("optional:")
                    resource_root = f"{module}/src/main/resources/" if module != "." else "src/main/resources/"
                    if item.startswith("classpath:"):
                        candidate = resource_root + item.removeprefix("classpath:").lstrip("/")
                    elif item.startswith(("file:", "configtree:", "http:", "https:", "env:", "configserver:")):
                        index.issues.append({"code": "CONFIG_EXTERNAL", "at": "/repo", "detail": f"External config import in {path}"})
                        continue
                    else:
                        candidate = str(PurePosixPath(path).parent / item)
                    index.referenced_resources.setdefault(candidate, set()).add(module)
                    if candidate in files and candidate not in visited:
                        pending.append(candidate)
                    elif candidate not in files:
                        index.issues.append({"code": "CONFIG_IMPORT_MISSING", "at": "/repo", "detail": f"Missing config import from {path}"})
    _native_config_files(files, index)
    _external_config_files(files, index)
    return index


def _compose_matches_module(service: ComposeService, module: str) -> bool:
    if service.build_context == module or (service.dockerfile_path is not None
                                           and str(PurePosixPath(service.dockerfile_path).parent) == module):
        return True
    # one Dockerfile for a folder of services, the service picked by a build arg: context ./services, SERVICE=order
    return service.build_context is not None and any(
        module == str(PurePosixPath(service.build_context) / value) for value in service.build_args.values()
        if value and "/" not in value and value not in (".", ".."))


def _compose_for_module(module: str, compose: ComposeIndex) -> ComposeService | None:
    matches = [service for service in compose.services.values()
               if _compose_matches_module(service, module) and not service.profiles]
    return matches[0] if len(matches) == 1 else None


def _resolve_placeholders(value: str, env: dict[str, str | None] | None) -> tuple[str | None, bool]:
    if "${" not in value:
        return value, True
    resolved = value
    for match in re.finditer(r"\$\{([^}:]+)(?::([^}]*))?\}", value):
        replacement = (env or {}).get(match.group(1))
        if replacement is None:
            replacement = match.group(2)
        if replacement is None or "${" in replacement:
            return None, False
        resolved = resolved.replace(match.group(0), replacement)
    return (resolved, "${" not in resolved)


def _service_candidates(module: str, config: ConfigIndex, compose: ComposeIndex) -> list[NameCandidate]:
    """Declared names of the module's service (service_names.ORDER decides which one shows)."""
    facts = [f for f in config.values(module, "spring.application.name") if f.profile is None and f.value]
    names = {str(f.value) for f in facts}
    sources = {str(f.value): {"file": f.file, "line": f.line} for f in facts}
    for service in compose.services.values():
        if service.build_context == module and not service.profiles and service.environment.get("SPRING_APPLICATION_NAME"):
            value = str(service.environment["SPRING_APPLICATION_NAME"])
            names.add(value)
            origin = service.env_sources.get("SPRING_APPLICATION_NAME", (service.file, service.line))
            sources.setdefault(value, {"file": origin[0], "line": origin[1]})
    conditional = {str(f.value) for f in config.values(module, "spring.application.name") if f.profile and f.value}
    candidates = deployment_candidates(_compose_for_module(module, compose))
    if len(names) == 1 and not (conditional and conditional != names):
        name = next(iter(names))
        candidates.append(NameCandidate(name, "app_name", sources.get(name)))
    candidates.append(NameCandidate(PurePosixPath(module).name if module != "." else "service", "folder"))
    return candidates


def _service_name(module: str, config: ConfigIndex, compose: ComposeIndex) -> str:
    return choose(_service_candidates(module, config, compose)).name
