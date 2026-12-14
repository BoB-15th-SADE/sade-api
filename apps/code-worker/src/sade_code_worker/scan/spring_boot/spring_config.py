"""Resolve Spring configuration within the scan application context."""
import re
from typing import Any

from sade_common.spring_project import (
    EXTERNAL_CONFIG_PREFIX, ConfigIndex, ConfigFact, _compose_for_module, _compose_matches_module,
    _resolve_placeholders, analyze_application_config, profile_names, profile_matches, profile_rank,
)
from sade_common.compose_config import ComposeIndex, ComposeService


def resolve_config_expression(value: str, config: ConfigIndex, compose: ComposeIndex,
                              module: str, profile: str | None = None) -> tuple[str | None, list[dict]]:
    """Resolve a route target only when every applicable Compose context agrees."""
    services = [service for service in compose.services.values()
                if _compose_matches_module(service, module)
                and (profile is None or not service.profiles or profile_matches(profile, service.profiles))]
    contexts: list[ComposeService | None] = services or [None]

    def source(file: str, line: int) -> dict:
        return {"file": file, "line": line}

    def add(sources: list[dict], extra: list[dict]) -> None:
        sources.extend(item for item in extra if item not in sources)

    def active_profiles(service: ComposeService | None) -> tuple[set[str] | None, list[dict]]:
        if profile is not None:
            return {profile}, []
        env = service.environment if service else None
        if service and "SPRING_PROFILES_ACTIVE" in service.environment:
            name = "SPRING_PROFILES_ACTIVE"
            raw = service.environment[name]
            file, line = service.env_sources.get(name, (service.file, service.line))
            origins = [source(file, line)]
            if raw is None:
                return None, origins
        else:
            facts = [fact for fact in config.values(module, "spring.profiles.active")
                     if fact.profile is None]
            origins = [source(fact.file, fact.line) for fact in facts]
            values = {str(fact.value) for fact in facts}
            if len(values) > 1:
                return None, origins
            raw = next(iter(values)) if values else None
        if raw is None:
            facts = [fact for fact in config.values(module, "spring.profiles.default")
                     if fact.profile is None]
            add(origins, [source(fact.file, fact.line) for fact in facts])
            values = {str(fact.value) for fact in facts}
            if len(values) > 1:
                return None, origins
            raw = next(iter(values)) if values else "default"
        resolved, okay = _resolve_placeholders(str(raw), env)
        if not okay or resolved is None:
            return None, origins
        if resolved == "none":
            return set(), origins
        return {item.strip() for item in resolved.split(",") if item.strip()}, origins

    def resolve_in_context(service: ComposeService | None) -> tuple[str | None, list[dict]]:
        profiles, profile_sources = active_profiles(service)
        env = service.environment if service else {}

        def expand(raw: str, stack: frozenset[str], depth: int) -> tuple[str | None, list[dict]]:
            if depth > 12:
                return None, []
            result = ""
            sources: list[dict] = []
            cursor = 0
            while (start := raw.find("${", cursor)) >= 0:
                result += raw[cursor:start]
                level = 1
                end = start + 2
                while end < len(raw) and level:
                    if raw.startswith("${", end):
                        level += 1
                        end += 2
                    elif raw[end] == "}":
                        level -= 1
                        end += 1
                    else:
                        end += 1
                if level:
                    return None, sources
                body = raw[start + 2:end - 1]
                nested = 0
                split = -1
                for index, char in enumerate(body):
                    if body.startswith("${", index):
                        nested += 1
                    elif char == "}" and nested:
                        nested -= 1
                    elif char == ":" and not nested:
                        split = index
                        break
                key = body if split < 0 else body[:split]
                fallback = None if split < 0 else body[split + 1:]
                replacement, origins, declared = resolve_key(key, stack, depth + 1)
                add(sources, origins)
                if replacement is None and not declared and fallback is not None:
                    replacement, origins = expand(fallback, stack, depth + 1)
                    add(sources, origins)
                if replacement is None:
                    return None, sources
                result += replacement
                cursor = end
            result += raw[cursor:]
            return (None if "${" in result else result), sources

        def resolve_key(key: str, stack: frozenset[str], depth: int) -> tuple[str | None, list[dict], bool]:
            if not key or key in stack or depth > 12:
                return None, [], True
            next_stack = stack | {key}
            env_names = {key, key.replace(".", "_").upper(),
                         key.replace(".", "_").replace("-", "_").upper(),
                         key.replace(".", "_").replace("-", "").upper()}
            present = sorted(name for name in env_names if name in env)
            if present:
                origins = []
                for name in present:
                    if service:
                        file, line = service.env_sources.get(name, (service.file, service.line))
                        add(origins, [source(file, line)])
                values = {env[name] for name in present}
                if len(values) != 1 or None in values:
                    return None, origins, True
                resolved, nested_sources = expand(next(iter(values)), next_stack, depth + 1)
                add(origins, nested_sources)
                return resolved, origins, True

            facts = config.values(module, key)
            if not facts:
                normalized = re.sub(r"[^a-z0-9]", "", key.lower())
                facts = [fact for fact in config.facts if fact.module == module
                         and re.sub(r"[^a-z0-9]", "", fact.key.lower()) == normalized]
            if not facts:
                return None, [], False
            origins = [source(fact.file, fact.line) for fact in facts]
            add(origins, profile_sources)
            if profiles is None:
                return None, origins, True
            applicable = [fact for fact in facts if profile_matches(fact.profile, profiles)]
            selected = [fact for fact in applicable if fact.profile is not None] or applicable
            if not selected:
                return None, profile_sources.copy(), False
            values = {str(fact.value) for fact in selected}
            if len(values) != 1:
                return None, origins, True
            origins = [source(fact.file, fact.line) for fact in selected]
            add(origins, profile_sources)
            resolved, nested_sources = expand(next(iter(values)), next_stack, depth + 1)
            add(origins, nested_sources)
            return resolved, origins, True

        return expand(value, frozenset(), 0)

    resolved = []
    evidence: list[dict] = []
    for service in contexts:
        item, sources = resolve_in_context(service)
        resolved.append(item)
        add(evidence, sources)
    return (resolved[0] if all(item is not None and item == resolved[0] for item in resolved) else None), evidence


def resolve_property(config: ConfigIndex, compose: ComposeIndex, module: str,
                     key: str, profiles: Any = None, *,
                     default_profile: list[dict] | None = None) -> tuple[str | None, list[dict]]:
    """Resolve one declared Spring key only when its applicable value is unique.
    profiles: the module's ProfileContext; when its profiles are known, profile values apply in Spring's order.
    default_profile: a list to collect into. Given, a key that profile files also set is read the way Spring reads it
    with no active profile (see _default_profile_value) when no profile was chosen or found; without it such a key
    stays unresolved."""
    service = _compose_for_module(module, compose)
    env = service.environment if service else None
    env_key = key.replace("-", "").replace(".", "_").upper()
    if service and env_key in service.environment:
        source_file, source_line = service.env_sources.get(env_key, (service.file, service.line))
        evidence = [{"file": source_file, "line": source_line}]
        value = service.environment[env_key]
        resolved, okay = _resolve_placeholders(value, env) if value is not None else (None, False)
        return (resolved if okay else None), evidence
    facts = config.values(module, key)
    if facts and profiles is not None and profiles.explicit and not profiles.unknown:
        value, known = profiles.select(facts, env)
        evidence = [{"file": fact.file, "line": fact.line} for fact in profiles.winners(facts)] + profiles.sources
        return (value if known else None), evidence
    if (default_profile is not None and profiles is not None and not profiles.explicit and not profiles.unknown
            and any(fact.profile for fact in facts) and not _includes_profiles(config, module, service)):
        return _default_profile_value(key, facts, profiles, env, default_profile)
    if not facts or any(fact.profile for fact in facts) or len({str(fact.value) for fact in facts}) != 1:
        return None, [{"file": fact.file, "line": fact.line} for fact in facts]
    value, okay = _resolve_placeholders(str(facts[0].value), env)
    return (value if okay else None), [{"file": facts[0].file, "line": facts[0].line}]


def _includes_profiles(config: ConfigIndex, module: str, service: ComposeService | None) -> bool:
    """Whether the module turns on more profiles than the default one with spring.profiles.include, which the profile
    detection does not follow: then the value Spring uses with no active profile is not known either."""
    return bool(service and "SPRING_PROFILES_INCLUDE" in service.environment) or any(
        fact.module == module and fact.profile is None
        and (fact.key == "spring.profiles.include" or fact.key.startswith("spring.profiles.include."))
        for fact in config.facts)


def _default_profile_value(key: str, facts: list[ConfigFact], profiles: Any, env: dict[str, str | None] | None,
                           collected: list[dict]) -> tuple[str | None, list[dict]]:
    """The value of a key that profile files also set, as Spring reads it with no active profile: the base
    application.(yml|properties) value, or an application-default file's, in Spring's order (profiles is the module's
    ProfileContext for that case, {"default"} plus its groups). The profile values left out are added to `collected`
    as {key, value, file, line, profiles: [{profile, value, file, line}]} when they differ from it; a key no base or
    default file sets stays unresolved and is added with value None and every profile value as a candidate."""
    applied = profiles.winners(facts)
    others = [fact for fact in facts if fact.profile is not None and not profile_matches(fact.profile, profiles.profiles)]
    if not applied:
        collected.append({"key": key, "value": None, "profiles": [
            {"profile": fact.profile, "value": str(fact.value), "file": fact.file, "line": fact.line}
            for fact in others]})
        return None, [{"file": fact.file, "line": fact.line} for fact in facts]
    evidence = [{"file": fact.file, "line": fact.line} for fact in applied] + profiles.sources
    value, known = profiles.select(facts, env)
    if not known or value is None:
        return None, evidence
    differing = []
    for fact in others:
        other, okay = _resolve_placeholders(str(fact.value), env)
        if not okay or other != value:
            differing.append({"profile": fact.profile, "value": str(fact.value), "file": fact.file, "line": fact.line})
    if differing:
        collected.append({"key": key, "value": value, "file": applied[-1].file, "line": applied[-1].line,
                          "profiles": differing})
    return value, evidence


def resolve_config_text(text: str, config: ConfigIndex, compose: ComposeIndex, module: str,
                        profiles: Any = None, *,
                        default_profile: list[dict] | None = None) -> tuple[str | None, list[dict]]:
    """Expand every ${key[:default]} in an annotation value; None when one cannot be decided.
    default_profile: as in resolve_property."""
    evidence = []
    resolved = text
    for match in re.finditer(r"\$\{([^{}]+)\}", text):
        key, separator, default = match.group(1).partition(":")
        value, sources = resolve_property(config, compose, module, key, profiles, default_profile=default_profile)
        evidence.extend(source for source in sources if source not in evidence)
        if value is None:
            if sources or not separator:
                return None, evidence
            value = default
        if "${" in value:
            return None, evidence
        resolved = resolved.replace(match.group(0), value)
    return (None if "${" in resolved else resolved), evidence


def resolve_mapping_path(path: str | None, config: ConfigIndex, compose: ComposeIndex,
                         module: str, profiles: Any = None, *,
                         default_profile: list[dict] | None = None) -> tuple[str | None, list[dict]]:
    """Expand a Java mapping in one application's declared configuration context.
    default_profile: as in resolve_property."""
    if path is None:
        return None, []
    resolved, evidence = resolve_config_text(path, config, compose, module, profiles, default_profile=default_profile)
    if not resolved:
        return None, evidence
    resolved = re.sub(r"/{2,}", "/", resolved)   # "/${base}" with base "/orders"
    # Spring adds the leading slash itself: @RequestMapping("api/v1/x") serves /api/v1/x.
    return resolved if resolved.startswith("/") else "/" + resolved, evidence
