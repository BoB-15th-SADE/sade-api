"""Preview Spring profile names from the same repository configuration used by CodeScan."""
import re
from pathlib import PurePosixPath

from .compose_config import COMPOSE_NAMES, analyze_compose
from .spring_project import _compose_for_module, _module, _resolve_placeholders, _service_name, analyze_application_config, profile_names

_APP = re.compile(r"(?:bootstrap|application)(?:-(?P<name>[^/]+))?\.(?:properties|ya?ml)")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
_GROUP = re.compile(r"spring\.profiles\.group\.(.+?)(?:\.(\d+)|\[(\d+)\])?$")


def candidate_file(path: str, scan_root: str | None = None) -> bool:
    name = PurePosixPath(path).name
    if name in COMPOSE_NAMES:
        return True
    if scan_root not in (None, "", ".", "./") and not path.startswith(scan_root.rstrip("/") + "/"):
        return False
    return ((_module(path) is not None and name.endswith((".properties", ".yml", ".yaml"))) or
            name in {"build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"})


def preview_order(path: str) -> int:
    name = PurePosixPath(path).name
    match = _APP.fullmatch(name)
    if match and match["name"] is None:
        return 0
    if name in COMPOSE_NAMES:
        return 1
    if match:
        return 2
    if name.endswith((".gradle", ".gradle.kts")):
        return 3
    return 4  # Other resources are read only when Spring configuration references them.


def _names(value):
    if not isinstance(value, str):
        return []
    return [name for part in value.split(",") if _NAME.fullmatch(name := part.strip())]


def expand_groups(module, requested, config, env):
    groups = {}
    for fact in config.facts:
        match = _GROUP.fullmatch(fact.key)
        if fact.module == module and fact.profile is None and match:
            index = int(match[2] or match[3] or 0)
            groups.setdefault(match[1], {}).setdefault(index, []).append(fact)
    order, sources, unknown = [], [], False
    requested_names = set(requested)
    pending = list(reversed(sorted(requested) if isinstance(requested, set) else requested))
    seen = set()
    while pending:
        group = pending.pop()
        if group in seen:
            continue
        seen.add(group)
        order.append(group)
        members = []
        for _, facts in sorted(groups.get(group, {}).items()):
            values = set()
            for fact in facts:
                source = {"file": fact.file, "line": fact.line}
                if source not in sources:
                    sources.append(source)
                value, ok = _resolve_placeholders(fact.value, env) if isinstance(fact.value, str) else (None, False)
                values.add(value if ok else None)
            if len(values) != 1 or None in values:
                unknown = True
                continue
            value = values.pop()
            if any(not _NAME.fullmatch(part.strip()) for part in value.split(",")):
                unknown = True
            members.extend(_names(value))
        # A member explicitly listed later retains its requested precedence.
        pending.extend(name for name in reversed(members) if name not in requested_names)
    return tuple(order), sources, unknown


def discover(paths: list[str], files: dict[str, str], scan_root: str | None = None, *,
             tree_truncated: bool = False) -> tuple[list[dict], bool]:
    selected = {path: text for path, text in files.items() if candidate_file(path, scan_root)}
    config, compose = analyze_application_config(selected), analyze_compose(selected)
    unread_compose = (bool(compose.unread_files)
                      or any(PurePosixPath(path).name in COMPOSE_NAMES and path not in selected for path in paths))
    unread_modules = config.unread_modules | compose.invalid_modules
    for path in paths:
        if path not in selected and candidate_file(path, scan_root):
            unread_modules.update(config.referenced_resources.get(path, ()))
            if _APP.fullmatch(PurePosixPath(path).name):
                unread_modules.add(_module(path))
            elif preview_order(path) == 3:
                unread_modules.add(str(PurePosixPath(path).parent))
    partial = tree_truncated or unread_compose or bool(unread_modules) or any(
        issue["code"] == "COMPOSE_PARSE" for issue in compose.issues)
    modules = {}
    source_modules = set()
    def remember(module, name, source):
        if _NAME.fullmatch(name):
            modules.setdefault(module, {}).setdefault(name, set()).add(source)

    for path in paths:
        if scan_root not in (None, "", ".", "./") and not path.startswith(scan_root.rstrip("/") + "/"):
            continue
        if (module := _module(path)) is not None and (match := _APP.fullmatch(PurePosixPath(path).name)):
            modules.setdefault(module, {})
            if match["name"]:
                remember(module, match["name"], path)
        if match := re.fullmatch(r"(?:(.+)/)?src/main/(?:java|kotlin)/.+\.(?:java|kt)", path):
            source_modules.add(match[1] or ".")
    for module in source_modules:
        service = _compose_for_module(module, compose)
        if service and "SPRING_PROFILES_ACTIVE" in service.environment:
            modules.setdefault(module, {})
    for fact in config.facts:
        if re.fullmatch(r"spring\.profiles\.(?:active|default|include)(?:\.\d+|\[\d+\])?", fact.key):
            for name in _names(fact.value):
                remember(fact.module, name, fact.file)
        if fact.profile:
            named, negated = profile_names(fact.profile)
            for name in named | negated:
                remember(fact.module, name, fact.file)
        if fact.profile is None and (match := _GROUP.fullmatch(fact.key)):
            for name in [match[1], *_names(fact.value)]:
                remember(fact.module, name, fact.file)
    result = []
    for module, profiles in sorted(modules.items()):
        service = _compose_for_module(module, compose)
        if service and (raw := service.environment.get("SPRING_PROFILES_ACTIVE")):
            source = service.env_sources.get("SPRING_PROFILES_ACTIVE", (service.file, 1))[0]
            for name in _names(raw):
                remember(module, name, source)
        service_name = _service_name(module, config, compose)
        missing_env = service and not service.environment.get("OTEL_SERVICE_NAME") and any(
            issue["code"] == "COMPOSE_ENV_MISSING" and issue["detail"] == f"Missing env_file for {service.key}"
            for issue in compose.issues)
        if tree_truncated or unread_compose or module in unread_modules or missing_env or not _NAME.fullmatch(service_name):
            service_name = None
            partial = True
        result.append({"module": module, "service": service_name,
                       "profiles": [{"name": name, "sources": sorted(sources)} for name, sources in sorted(profiles.items())]})
    return result, partial
