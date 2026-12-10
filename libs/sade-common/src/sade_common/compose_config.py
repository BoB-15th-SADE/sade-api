"""Parse Docker Compose declarations without assigning Spring meaning."""

from dataclasses import dataclass, field
from pathlib import PurePosixPath
import posixpath
import re
from typing import Any

import yaml

from .source_yaml import documents


@dataclass
class ComposeService:
    key: str
    file: str
    line: int
    build_context: str | None
    dockerfile_path: str | None
    image: str | None
    environment: dict[str, str | None]
    env_sources: dict[str, tuple[str, int]]
    networks: set[str]
    aliases: dict[str, set[str]]
    ports: list[tuple[int | None, int]]
    depends_on: set[str]
    profiles: set[str]
    container_name: str | None = None
    hostname: str | None = None
    # build.args: one shared Dockerfile per folder of services (context ./services, args SERVICE=order)
    build_args: dict[str, str] = field(default_factory=dict)
    network_mode: str | None = None       # non-default modes need a separate network reachability model
    extra_host_names: set[str] | None = field(default_factory=set)
    startup_overridden: bool = False


@dataclass
class ComposeIndex:
    services: dict[str, ComposeService] = field(default_factory=dict)
    issues: list[dict[str, str]] = field(default_factory=list)
    unread_files: set[str] = field(default_factory=set)
    invalid_modules: set[str] = field(default_factory=set)
    unresolved_network_files: set[str] = field(default_factory=set)

    def host_candidates(self, caller: str, host: str) -> set[str]:
        origin = self.services.get(caller)
        if origin is None:
            return set()
        matches = set()
        for key, service in self.services.items():
            common = origin.networks & service.networks
            if origin.file != service.file or not common or service.profiles:
                continue
            if host == key or any(host in service.aliases.get(network, set()) for network in common):
                matches.add(key)
        return matches


def _as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _repo_path(base: str, value: str) -> str | None:
    """Resolve a Compose path lexically inside the snapshot."""
    if (value.startswith("/") or "\\" in value or "$" in value
            or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", value)):
        return None
    normalized = posixpath.normpath(posixpath.join(base, value))
    return None if normalized == ".." or normalized.startswith("../") else normalized


def _env_file(path: str, content: str) -> tuple[dict[str, str | None], dict[str, tuple[str, int]]]:
    values, sources = {}, {}
    for number, line in enumerate(content.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip()] = value.strip().strip('"\'')
            sources[key.strip()] = (path, number)
    return values, sources


def _ports(value: Any) -> list[tuple[int | None, int]]:
    result = []
    for item in _as_list(value):
        try:
            if isinstance(item, dict):
                result.append((int(item["published"]) if item.get("published") else None, int(item["target"])))
            else:
                parts = str(item).split(":")
                result.append((int(parts[-2]) if len(parts) >= 2 else None, int(parts[-1].split("/")[0])))
        except (ValueError, KeyError, TypeError):
            continue
    return result


COMPOSE_NAMES = {"compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml",
             "compose.override.yml", "compose.override.yaml", "docker-compose.override.yml", "docker-compose.override.yaml"}


def analyze_compose(files: dict[str, str]) -> ComposeIndex:
    index = ComposeIndex()
    for path, content in files.items():
        if PurePosixPath(path).name not in COMPOSE_NAMES:
            continue
        try:
            docs = documents(content)
        except (ValueError, yaml.YAMLError):
            index.unread_files.add(path)
            index.issues.append({"code": "COMPOSE_PARSE", "at": "/nodes", "detail": f"Cannot parse {path}"})
            continue
        _add_services(index, files, path, docs)
    return index


def _add_services(index, files, path, docs):
    for data, lines in docs:
        if data is None:
            continue
        if not isinstance(data, dict) or (data.get("services") is not None and not isinstance(data["services"], dict)):
            index.issues.append({"code": "COMPOSE_PARSE", "at": "/nodes", "detail": f"Invalid Compose document in {path}"})
            continue
        if data.get("include"):
            index.issues.append({"code": "COMPOSE_INCLUDE_UNRESOLVED", "at": "/nodes",
                                 "detail": f"Compose include is not resolved in {path}"})
        for key, spec in (data.get("services") or {}).items():
            if key in index.services:
                index.issues.append({"code": "COMPOSE_AMBIGUOUS", "at": "/nodes", "detail": f"Multiple Compose definitions for {key}"})
                continue
            if not isinstance(spec, dict):
                index.issues.append({"code": "COMPOSE_PARSE", "at": "/nodes", "detail": f"Invalid service {key} in {path}"})
                continue
            context, dockerfile = _build_paths(path, spec)
            try:
                _add_service(index, files, path, lines, key, spec, context, dockerfile)
            except (AttributeError, TypeError, ValueError):
                if context:
                    index.invalid_modules.add(context)
                if dockerfile:
                    index.invalid_modules.add(str(PurePosixPath(dockerfile).parent))
                index.issues.append({"code": "COMPOSE_PARSE", "at": "/nodes", "detail": f"Invalid service {key} in {path}"})


def _build_paths(path, spec):
    build = spec.get("build")
    context = build.get("context") if isinstance(build, dict) else build
    context = _repo_path(str(PurePosixPath(path).parent), context) if isinstance(context, str) else None
    dockerfile = build.get("dockerfile") if isinstance(build, dict) else None
    dockerfile = _repo_path(context, dockerfile) if isinstance(dockerfile, str) and context is not None else None
    return context, dockerfile


def _extra_host_names(value):
    if value is None:
        return set()
    names = value.keys() if isinstance(value, dict) else value if isinstance(value, list) else None
    if names is None:
        return None
    out = set()
    for item in names:
        name = re.split(r'[=:]', item, maxsplit=1)[0] if isinstance(item, str) else ''
        if not re.fullmatch(r'[A-Za-z0-9_.-]+', name):
            return None
        out.add(name.lower().rstrip('.'))
    return out


def _add_service(index, files, path, lines, key, spec, context, dockerfile):
    if spec.get("extends"):
        index.unresolved_network_files.add(path)
        index.issues.append({"code": "COMPOSE_EXTENDS_UNRESOLVED", "at": "/nodes",
                             "detail": f"Compose extends is not resolved for {key} in {path}"})
    environment: dict[str, str | None] = {}
    sources: dict[str, tuple[str, int]] = {}
    for env_ref in _as_list(spec.get("env_file")):
        ref = env_ref.get("path") if isinstance(env_ref, dict) else env_ref
        if not isinstance(ref, str):
            continue
        env_path = _repo_path(str(PurePosixPath(path).parent), ref)
        if env_path not in files:
            index.issues.append({"code": "COMPOSE_ENV_MISSING", "at": "/nodes", "detail": f"Missing env_file for {key}"})
            continue
        values, origins = _env_file(env_path, files[env_path])
        environment.update(values)
        sources.update(origins)
    env = spec.get("environment") or {}
    pairs = env.items() if isinstance(env, dict) else (str(item).partition("=")[::2] for item in env)
    for name, value in pairs:
        environment[str(name)] = None if value is None else str(value)
        sources[str(name)] = (path, lines.get(f"services.{key}.environment.{name}", lines.get(f"services.{key}.environment", 1)))
        if isinstance(value, str) and "${" in value:
            index.issues.append({"code": "COMPOSE_INTERPOLATION_UNRESOLVED", "at": "/nodes",
                                 "detail": f"Compose variable {name} is unresolved for {key} in {path}"})
    networks = spec.get("networks")
    if not networks:
        networks = {"default": {}}
    if isinstance(networks, list):
        networks = {name: {} for name in networks}
    aliases = {network: set(_as_list((settings or {}).get("aliases")))
               for network, settings in networks.items()}
    dockerfile_source = files.get(dockerfile or (
        str(PurePosixPath(context) / "Dockerfile") if context is not None else ''), '')
    index.services[key] = ComposeService(
        key=key, file=path, line=lines.get(f"services.{key}", 1),
        build_context=context if isinstance(context, str) else None,
        dockerfile_path=dockerfile if isinstance(dockerfile, str) else None,
        image=spec.get("image"), environment=environment, env_sources=sources,
        networks=set(networks), aliases=aliases,
        ports=_ports(spec.get("ports")),
        depends_on=set(spec.get("depends_on") or []),
        profiles=set(_as_list(spec.get("profiles"))),
        container_name=spec.get("container_name") if isinstance(spec.get("container_name"), str) else None,
        hostname=spec.get("hostname") if isinstance(spec.get("hostname"), str) else None,
        build_args=_build_args(spec.get("build")),
        network_mode=str(spec["network_mode"]) if "network_mode" in spec else None,
        extra_host_names=_extra_host_names(spec.get("extra_hosts")),
        startup_overridden=("command" in spec or "entrypoint" in spec or bool(re.search(
            r'^\s*(?:CMD|ENTRYPOINT)\b', dockerfile_source, re.I | re.M))),
    )


def _build_args(build) -> dict[str, str]:
    args = build.get("args") if isinstance(build, dict) else None
    if isinstance(args, list):
        args = dict(str(item).partition("=")[::2] for item in args)
    if not isinstance(args, dict):
        return {}
    return {str(k): str(v) for k, v in args.items() if isinstance(v, (str, int)) and "$" not in str(v)}
