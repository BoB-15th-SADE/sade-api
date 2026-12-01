"""Deployment settings of Node.js services: service names, NODE_ENV and process.env values.

process.env.X (first match wins):
  1. Compose `environment` of the service that builds the package
  2. Compose `env_file` of that service (compose_config already merges 1 over 2)
  3. Dockerfile `ENV` of that service
  4. a .env file inside the scan root that the code itself loads (dotenv, import 'dotenv/config',
     @nestjs/config ConfigModule.forRoot / envFilePath)
  5. the code's own default (`process.env.X || 'd'`, `?? 'd'`), read by the evaluator as EnvDefault
  Nothing found: MAPPING_CONFIG_UNRESOLVED where the value decides a path.

NODE_ENV (the Node.js counterpart of the Spring active profile, first match wins):
  1. the scan request's profiles for the service
  2. Compose `environment` NODE_ENV   3. Compose `env_file` NODE_ENV
  4. Dockerfile `ENV NODE_ENV`
  5. package.json `scripts.start` (`NODE_ENV=x node …`, `cross-env NODE_ENV=x …`)
  6. unset: no default is assumed (`development` would be a guess about how the service runs)
"""

import json
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from sade_code_worker.scan.compose_config import ComposeIndex, ComposeService
from sade_code_worker.scan.service_names import NameCandidate, aliases as name_aliases, choose, deployment_candidates
from sade_code_worker.scan.node.detect import NodePackage

DOTENV_LOAD = re.compile(r"""require\(\s*['"]dotenv['"]\s*\)\s*\.config\s*\(|from\s+['"]dotenv/config['"]|"""
                         r"""require\(\s*['"]dotenv/config['"]\s*\)|import\s+['"]dotenv/config['"]|"""
                         r"""\bdotenv\s*\.\s*config\s*\(|\bconfig\s*\(\s*\)\s*;?\s*//\s*dotenv|"""
                         r"""ConfigModule\s*\.\s*forRoot""")
ENV_FILE_PATH = re.compile(r"""(?:envFilePath|path)\s*:\s*['"]([^'"]+)['"]""")
START_ENV = re.compile(r"(?:^|\s|&&\s*)(?:cross-env\s+)?NODE_ENV=([A-Za-z0-9_.-]+)")


def _parse_env(path: str, text: str) -> dict[str, tuple[str, dict]]:
    values = {}
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:]
        key, sep, value = line.partition("=")
        if sep and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key.strip()):
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            else:
                value = value.split(" #", 1)[0].strip()
            values[key.strip()] = (value, {"file": path, "line": number})
    return values


def dockerfile_env(path: str, text: str) -> dict[str, tuple[str, dict]]:
    """ENV KEY=VALUE [KEY=VALUE…] and the legacy ENV KEY VALUE form; a value using ${…} is left out (unresolved)."""
    values = {}
    for number, line in enumerate(text.splitlines(), 1):
        match = re.match(r"\s*ENV\s+(.+)$", line, re.IGNORECASE)
        if not match:
            continue
        body = match.group(1).strip()
        pairs = re.findall(r"""([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|'[^']*'|\S+)""", body)
        if not pairs:
            key, _, value = body.partition(" ")
            pairs = [(key, value.strip())] if key and value.strip() else []
        for key, value in pairs:
            value = value[1:-1] if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"" else value
            if "$" not in value:
                values[key] = (value, {"file": path, "line": number})
    return values


@dataclass
class ServiceSettings:
    directory: str
    name: str
    name_source: dict | None            # where the name was declared; None = folder name fallback
    compose: ComposeService | None
    env: dict[str, tuple[str, dict]] = field(default_factory=dict)      # NAME -> (value, source)
    node_env: str | None = None
    node_env_sources: list[dict] = field(default_factory=list)
    node_env_unknown: bool = False
    ports: list[int] = field(default_factory=list)
    name_taken: str | None = None       # the declared name another service of the scan already uses
    other_names: list[dict] = field(default_factory=list)   # service_names.aliases: names it also goes by


def _compose_service(directory: str, compose: ComposeIndex) -> list[ComposeService]:
    return [service for service in compose.services.values() if not service.profiles and (
        service.build_context == directory or service.dockerfile_path is not None
        and str(PurePosixPath(service.dockerfile_path).parent) == directory)]


def _scoped(name: str) -> str:
    """@acme/orders -> orders: OpenAPI documents are written as OpenAPI/{service}.json, so no slash."""
    return name.rsplit("/", 1)[-1] if name.startswith("@") else name.replace("/", "-")


def resolve_services(packages: list[NodePackage], files: dict[str, str], compose: ComposeIndex,
                     requested_profiles: dict[str, list[str]] | None, scan_root: str | None,
                     taken: set[str] | frozenset = frozenset()) -> dict[str, ServiceSettings]:
    """Settings per backend package directory (and per Nest monorepo application project).

    Service names are unique in a scan (code_flow refers to an API by service name, method and path): a declared
    name that an earlier service (another language's, or another package's) already uses gives way to the
    package's folder path, and the service says so with SERVICE_NAME_FALLBACK."""
    result: dict[str, ServiceSettings] = {}
    used = set(taken)
    roots: list[tuple[str, NodePackage, str | None, dict | None]] = []
    for package in packages:
        nest_cli = posixpath.join(package.directory, "nest-cli.json") if package.directory != "." else "nest-cli.json"
        projects = []
        if nest_cli in files:
            try:
                data = json.loads(files[nest_cli])
            except ValueError:
                data = {}
            for project, spec in ((data.get("projects") or {}) if isinstance(data, dict) else {}).items():
                if isinstance(spec, dict) and spec.get("type", "application") == "application" and isinstance(spec.get("root"), str):
                    root = posixpath.normpath(posixpath.join(package.directory, spec["root"]))
                    projects.append((root, project, {"file": nest_cli, "line": _line(files[nest_cli], project)}))
        if projects:
            roots.extend((root, package, project, source) for root, project, source in projects)
        else:
            roots.append((package.directory, package, None, None))
    for directory, package, project, project_source in roots:
        services = _compose_service(directory, compose)
        service = services[0] if len(services) == 1 else None
        candidates = deployment_candidates(service)
        if project is not None:
            candidates.append(NameCandidate(project, "app_name", project_source))
        if package.name:
            candidates.append(NameCandidate(_scoped(package.name), "app_name", {
                "file": package.manifest_file, "line": _line(files.get(package.manifest_file, ""), "name")}))
        candidates.append(NameCandidate(PurePosixPath(directory).name if directory != "." else "service", "folder"))
        chosen = choose(candidates)
        name, source = chosen.name, (None if chosen.kind == "folder" else chosen.source)
        clash = None
        if name in used:
            clash, source = name, None
            name = directory.replace("/", "-") if directory != "." else "service"
            while name in used:
                name += "-node"
        used.add(name)
        settings = ServiceSettings(directory, name, source, service, name_taken=clash,
                                   other_names=name_aliases(name, candidates))
        if service is not None:
            for key, value in service.environment.items():
                if value is not None and "${" not in value:
                    origin = service.env_sources.get(key, (service.file, service.line))
                    settings.env[key] = (value, {"file": origin[0], "line": origin[1]})
            settings.ports = sorted({internal for _, internal in service.ports})
            dockerfile = service.dockerfile_path or (posixpath.join(service.build_context, "Dockerfile")
                                                      if service.build_context else None)
            dockerfile = posixpath.normpath(dockerfile) if dockerfile else None
            if dockerfile in files:
                for key, item in dockerfile_env(dockerfile, files[dockerfile]).items():
                    settings.env.setdefault(key, item)
        _code_loaded_env(settings, package, files, scan_root)
        _node_env(settings, package, files, (requested_profiles or {}).get(name))
        result[directory] = settings
    return result


def _line(text: str, needle: str) -> int:
    index = text.find(f'"{needle}"')
    return text.count("\n", 0, index) + 1 if index >= 0 else 1


def _code_loaded_env(settings: ServiceSettings, package: NodePackage, files: dict[str, str],
                     scan_root: str | None) -> None:
    """.env files the package's code loads itself; only inside the scan root (an outside .env is never used)."""
    base = package.directory
    candidates = []
    for path, text in files.items():
        if not (base == "." or path.startswith(base + "/")) or not path.endswith((".js", ".ts", ".mjs", ".cjs")):
            continue
        for load in DOTENV_LOAD.finditer(text):
            tail = text[load.end():].lstrip()
            if "forRoot" in load.group():
                tail = tail.removeprefix("(").lstrip()
            if tail.startswith("{"):
                options = tail.split("}", 1)[0]
                if re.search(r"\b(?:envFilePath|path)\s*:", options):
                    # The evaluator resolves computed paths against the selected environment.
                    # Never supply an unrelated default .env when an explicit path is set.
                    if match := ENV_FILE_PATH.search(options):
                        candidates.append(posixpath.normpath(posixpath.join(base, match.group(1))))
                    continue
            candidates.append(posixpath.normpath(posixpath.join(base, ".env")))
    for candidate in candidates:
        within = not scan_root or candidate == scan_root or candidate.startswith(scan_root.rstrip("/") + "/")
        if candidate in files and within:
            for key, item in _parse_env(candidate, files[candidate]).items():
                settings.env.setdefault(key, item)
            return
    if "next" in (package.manifest.get("dependencies") or {}):
        # Next.js loads these itself for `next start` (production), most specific first; no dotenv call in the code
        for name in (".env.production.local", ".env.local", ".env.production", ".env"):
            candidate = posixpath.normpath(posixpath.join(base, name))
            within = not scan_root or candidate.startswith(scan_root.rstrip("/") + "/")
            if candidate in files and within:
                for key, item in _parse_env(candidate, files[candidate]).items():
                    settings.env.setdefault(key, item)


def _node_env(settings: ServiceSettings, package: NodePackage, files: dict[str, str],
              requested: list[str] | None) -> None:
    if requested:
        settings.node_env = requested[0]          # like a Spring profile requested with the scan: no file source
        settings.node_env_sources = []
        settings.env["NODE_ENV"] = (requested[0], {"origin": "scan_request"})
    elif "NODE_ENV" in settings.env:
        value, source = settings.env["NODE_ENV"]
        settings.node_env, settings.node_env_sources = value, [source]
    else:
        scripts = package.manifest.get("scripts") if isinstance(package.manifest.get("scripts"), dict) else {}
        start = scripts.get("start")
        match = START_ENV.search(start) if isinstance(start, str) else None
        if match:
            settings.node_env = match.group(1)
            settings.node_env_sources = [{"file": package.manifest_file,
                                          "line": _line(files.get(package.manifest_file, ""), "start")}]
    if settings.node_env is not None and settings.node_env_sources:
        settings.env.setdefault("NODE_ENV", (settings.node_env, settings.node_env_sources[0]))
