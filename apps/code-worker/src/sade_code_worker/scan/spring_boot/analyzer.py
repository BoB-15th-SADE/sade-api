"""Conservative Spring MVC source facts and reachable destination analysis."""

import json
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import PurePosixPath
from textwrap import dedent
from typing import Any
from urllib.parse import urlparse

from tree_sitter import Node

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan.spring_boot.null_guards import unreachable_branches
from sade_code_worker.scan.spring_boot.application_context import (
    ApplicationContext, discover_applications, embedded_h2_modules, mvc_json_modules,
)
from sade_code_worker.scan.compose_config import ComposeIndex, ComposeService
from sade_code_worker.scan import call_probe
from sade_code_worker.scan.ci_inputs import CompilerInput
from sade_code_worker.scan.service_names import aliases as name_aliases, choose
from sade_common.spring_project import _compose_matches_module, _service_candidates, _service_name
from sade_common.spring_profiles import expand_groups
from sade_code_worker.scan.spring_boot.expression_types import ExpressionTypes
from sade_code_worker.scan.spring_boot.call_resolution import (
    CompilerCall, _annotation_string, binary_method_available, overload_candidates, plugin_calls, spring_field_candidate,
)
from sade_code_worker.scan.spring_boot.http_client import (
    HttpCallFact, SpringHttpClients, _feign_call, _http_call, _jdk_http_call, _relative_address, _restclient_call,
    _webclient_call, rest_template_verb,
)
from sade_code_worker.scan.spring_boot.data_jdbc_access import (
    aggregate_members, custom_naming_modules, data_stores, default_relational_name, inherited_jdbc_query,
    is_data_jdbc, jdbc_query, relational_table,
)
from sade_code_worker.scan.spring_boot.mongo_access import mongo_call, template_endpoints
from sade_code_worker.scan.spring_boot.jdbc_access import (
    JdbcCallFact, _datasource_name, _sql_details, placeholder_bindings, raw_jdbc_call, spring_jdbc_call,
)
from sade_code_worker.scan.spring_boot.jooq_access import jooq_call, jooq_codegen_targets, jooq_declarations
from sade_code_worker.scan.spring_boot.jpa_access import JpaCallFact, JpaIndex, _jpql_refs
from sade_code_worker.scan.spring_boot.querydsl_access import querydsl_call
from sade_code_worker.scan.spring_boot.mybatis_access import MyBatisCallFact, MyBatisIndex
from sade_code_worker.scan.spring_boot.r2dbc_access import (
    REACTIVE_BASE, R2dbcIndex, ReactiveRepositoryFact, is_publisher, publisher_used, r2dbc_database, r2dbc_databases,
)
from sade_code_worker.scan.spring_boot.sql_statements import analyze_sql, operation_of_statements, physical_tables
from sade_code_worker.scan.spring_boot.spring_config import (
    ConfigFact, ConfigIndex, _compose_for_module, _resolve_placeholders, profile_matches, profile_rank,
    resolve_config_expression, resolve_config_text, resolve_mapping_path, resolve_property,
)
from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, JavaMethod, JavaSymbols, _PARSER, _access, _annotation_attribute,
    _annotation_status,
    _children, _composed_annotations, _definition_candidates, _enclosing_catches, _join_path,
    _literal_strings, _mapping, _openapi_constraints, _parameters, _parse_classes,
    _kotlin_enclosing_catches, _kotlin_status_values,
    _receiver_type, _resolve_class, _response, _status_values, _text, _thrown_exceptions, _walk, controller_mappings,
    implicit_json_allowed, mapping_conditions,
)
from sade_code_worker.scan.spring_boot.dto_schemas import project_dto_schemas
from sade_code_worker.scan.spring_boot.library_endpoints import LibraryEndpoints
from sade_code_worker.scan.routing import analyze_routing, flow_rewrite
from sade_code_worker.scan.routing.gateway_routes import Extractor, spring_optional_slash_rewrites
from sade_code_worker.scan.spring_boot.privacy_flows import CallGraph, PrivacyFlows
from sade_code_worker.scan.api_matching import match_target_api
from sade_code_worker.scan.model import Analysis
from sade_code_worker.scan.spring_boot.functional_routes import functional_routes
from sade_code_worker.scan.spring_boot.generated_api import generated_sources
from sade_code_worker.scan.spring_boot.code_declarations import (
    _annotations as _java_annotations, _attributes as _java_annotation_attributes, extract_declaration,
)
from sade_code_worker.scan.spring_boot.path_prefix import path_prefix_rules, prefix_for
from sade_code_worker.scan.spring_boot.gateway_auth import UnreadAuth, apply_gateway_auth
from sade_code_worker.scan.spring_boot.gateway_dsl import read_gateway_routes
from sade_code_worker.scan.spring_boot.security_rules import SecurityRules

_Visit = tuple[JavaClass, JavaMethod, list[dict], frozenset[str], frozenset[Node], JavaClass | None]
_CONTROLLERS = {"RestController", "Controller", "RepositoryRestController", "BasePathAwareController"}
_DATA_REST_CONTROLLERS = {"RepositoryRestController", "BasePathAwareController"}


def _controller_kinds(clazz: JavaClass, composed: dict) -> set[str]:
    """Controller stereotypes on the class, also through a composed annotation such as @ApiController."""
    names = {name for name, _, _ in clazz.annotations}
    for name in list(names):
        names.update(meta for meta, _, _ in composed.get(name, ([], ""))[0])
    return names & _CONTROLLERS


@dataclass
class ProfileContext:
    """The resolved active profiles for one module, with their provenance."""
    profiles: set[str]
    unknown: bool
    sources: list[dict]
    explicit: bool = False
    order: tuple[str, ...] = ()

    def winners(self, facts: list[ConfigFact]) -> list[ConfigFact]:
        """Facts that decide the value, in Spring's order: a profile's value over the default, the profile listed
        last over earlier ones, and .properties over YAML in the same profile."""
        applicable = facts if self.unknown else [
            fact for fact in facts if profile_matches(fact.profile, self.profiles)]
        selected = [fact for fact in applicable if fact.profile is not None] or applicable
        if len({str(fact.value) for fact in selected}) > 1 and not self.unknown:
            rank = {name: index for index, name in enumerate(self.order)}
            last = max((profile_rank(fact.profile, rank) for fact in selected), default=-1)
            if last >= 0:
                selected = [fact for fact in selected if profile_rank(fact.profile, rank) == last]
            properties = [fact for fact in selected if fact.file.endswith(".properties")]
            if properties and len({str(fact.value) for fact in selected}) > 1:
                selected = properties
        return selected

    def select(self, facts: list[ConfigFact], env: dict[str, str | None] | None = None
               ) -> tuple[str | None, bool]:
        """Pick one value from facts that match the active profiles. Returns (value, known)."""
        if not facts:
            return "", True
        selected = self.winners(facts)
        if not selected:
            return None, False
        values = {str(fact.value) for fact in selected}
        if len(values) != 1:
            return None, False
        value, okay = _resolve_placeholders(next(iter(values)), env)
        return value, okay

    def is_active(self, expression: str) -> bool | None:
        """Evaluate a @Profile SpEL expression. True/False when known, None when unknown.
        Only filters when profiles were explicitly configured or requested."""
        if self.unknown or not self.explicit:
            return None
        return _eval_profile_expression(expression, self.profiles)


def _eval_profile_expression(expression: str, profiles: set[str]) -> bool | None:
    """Evaluate a Spring @Profile expression (supports !, &, | and parentheses): the same evaluator as a configuration
    document's on-profile (spring_config.profile_matches). None for an empty expression."""
    return profile_matches(expression, profiles) if expression.strip() else None


def resolve_active_profiles(module: str, config: ConfigIndex, compose: ComposeIndex,
                            requested: list[str] | set[str] | None = None) -> ProfileContext:
    """Determine the active Spring profiles for a module.
    requested: profiles explicitly provided by the scan request (highest priority), in activation order."""
    service = _compose_for_module(module, compose)
    env = service.environment if service else None
    sources: list[dict] = []

    if requested is not None:
        order, sources, unknown = expand_groups(module, requested, config, env)
        return ProfileContext(set(order), unknown, sources, explicit=True, order=order)

    active: str | None = None
    unknown = False
    explicit = False

    if service and "SPRING_PROFILES_ACTIVE" in service.environment:
        raw_active = service.environment["SPRING_PROFILES_ACTIVE"]
        source = service.env_sources.get("SPRING_PROFILES_ACTIVE", (service.file, service.line))
        sources.append({"file": source[0], "line": source[1]})
        unknown = raw_active is None
        explicit = True
    else:
        declared = [fact for fact in config.values(module, "spring.profiles.active")
                    if fact.profile is None and fact.value is not None]
        sources.extend({"file": fact.file, "line": fact.line} for fact in declared)
        values = {str(fact.value) for fact in declared}
        raw_active = next(iter(values)) if len(values) == 1 else None
        unknown = len(values) > 1
        explicit = bool(declared)

    if raw_active is not None:
        active, okay = _resolve_placeholders(str(raw_active), env)
        unknown = unknown or not okay

    if not unknown and not active:
        defaults = [fact for fact in config.values(module, "spring.profiles.default")
                    if fact.profile is None and fact.value is not None]
        sources.extend({"file": fact.file, "line": fact.line} for fact in defaults)
        values = {str(fact.value) for fact in defaults}
        if len(values) > 1:
            unknown = True
        elif values:
            active, okay = _resolve_placeholders(next(iter(values)), env)
            unknown = not okay
            explicit = True
        else:
            active = "default"

    # expand profile groups: spring.profiles.group.<name>=a,b
    order = list(dict.fromkeys(v.strip() for v in active.split(",") if v.strip())) if active and active != "none" else []
    if not unknown:
        order, group_sources, unknown = expand_groups(module, order, config, env)
        sources.extend(group_sources)

    return ProfileContext(profiles=set(order), unknown=unknown, sources=sources, explicit=explicit, order=tuple(order))


def _single_setting(module: str, config: ConfigIndex, *keys: str) -> tuple[str | None, bool]:
    """(value, known): one unconditional value of the first key that is set; ("", True) when none is."""
    for key in keys:
        facts = config.values(module, key)
        if facts:
            values = {str(fact.value) for fact in facts}
            if len(values) != 1 or any(fact.profile for fact in facts):
                return None, False
            return values.pop(), True
    return "", True


@dataclass
class SpringAnalysis(Analysis):
    """The shared Analysis plus the parsed Java / Kotlin classes, which only the Spring CI enrichment reads."""
    classes: dict[tuple[str, str], JavaClass] = field(default_factory=dict, repr=False)


def _exception_distance(thrown: str, handled: str, owner: JavaClass,
                        classes: dict[tuple[str, str], JavaClass]) -> int | None:
    thrown_class = _resolve_class(classes, owner, thrown)
    handled_class = _resolve_class(classes, owner, handled)
    if thrown_class and handled_class and thrown_class == handled_class:
        return 0
    if thrown.rsplit(".", 1)[-1] == handled.rsplit(".", 1)[-1]:
        return 0 if thrown_class is None or handled_class is None else None
    builtin_parents = {"RuntimeException": "Exception", "Exception": "Throwable", "Error": "Throwable"}
    distance = 0
    current = thrown_class
    name = thrown.rsplit(".", 1)[-1]
    seen = set()
    while name and name not in seen:
        seen.add(name)
        if name == handled.rsplit(".", 1)[-1]:
            return distance
        parent = current.superclass.rsplit(".", 1)[-1] if current and current.superclass else builtin_parents.get(name)
        current = _resolve_class(classes, current, parent) if current and parent else None
        name = parent
        distance += 1
    return None


def _handler_types(method: JavaMethod) -> list[str]:
    annotation = next((raw for name, raw, _ in method.annotations if name == "ExceptionHandler"), None)
    if annotation is None:
        return []
    declared = re.findall(r"([A-Za-z_$][\w.$]*)(?:\.class|::class)\b", annotation)   # Java X.class, Kotlin X::class
    return declared or [type_name for _, type_name, _ in method.params]


def _advice_applies(advice: JavaClass, controller: JavaClass) -> bool | None:
    raw = next((raw for name, raw, _ in advice.annotations
                if name in {"ControllerAdvice", "RestControllerAdvice"}), None)
    if raw is None:
        return False
    if "(" not in raw:
        return True
    if any(re.search(r"\b" + key + r"\s*=", raw)
           for key in ("assignableTypes", "basePackageClasses", "annotations")):
        return None
    packages = re.findall(r'"([^"\\]+)"', raw)
    if packages and not all(re.fullmatch(r"[A-Za-z_$][\w.$]*", item) for item in packages):
        return None
    return any(controller.package == item or controller.package.startswith(item + ".")
               for item in packages) if packages else True


def _advice_order(advice: JavaClass) -> int | None:
    for name, raw, _ in advice.annotations:
        if name == "Order":
            match = re.search(r"\b-?\d+\b", raw)
            return int(match.group()) if match else None
    return 2**31 - 1


def _exception_responses(thrown: str | None, source_owner: JavaClass, throw_node: Node,
                         controller: JavaClass, classes: dict[tuple[str, str], JavaClass],
                         definitions: dict, types: ExpressionTypes,
                         application: ApplicationContext | None = None, *,
                         problem_json: bool = False) -> tuple[list[dict], str | None]:
    if thrown is None:
        return [], "Exception type unresolved"
    candidates = []
    for owner in [controller, *(candidate for candidate in classes.values() if candidate != controller)]:
        if owner == controller:
            scope = 0
        elif (application.scans(owner) is True if application else owner.module == controller.module) and any(
                name in {"ControllerAdvice", "RestControllerAdvice"} for name, _, _ in owner.annotations):
            if any(item[0] == 0 for item in candidates):
                continue
            applies = _advice_applies(owner, controller)
            if applies is None:
                return [], f"Advice applicability unresolved for {owner.name}"
            if not applies:
                continue
            scope = 1
        else:
            continue
        for methods in owner.methods.values():
            for method in methods:
                distances = [_exception_distance(thrown, handled, source_owner, classes)
                             for handled in _handler_types(method)]
                distances = [distance for distance in distances if distance is not None]
                if distances:
                    order = _advice_order(owner) if scope else -1
                    if order is None:
                        return [], f"Advice order unresolved for {owner.name}"
                    candidates.append((scope, order, min(distances), owner, method))
    if candidates:
        candidates.sort(key=lambda item: item[:3])
        best = candidates[0][:3]
        selected = [item for item in candidates if item[:3] == best]
        if len(selected) != 1:
            return [], f"Multiple exception handlers match {thrown}"
        _, _, _, owner, method = selected[0]
        return _response(method, owner, classes, definitions, types, problem_json=problem_json) or [], None
    if thrown.rsplit(".", 1)[-1] == "ResponseStatusException" and source_owner.language == "kotlin":
        from sade_code_worker.scan.spring_boot.kotlin_native import calls as kotlin_calls
        expression = next(iter(throw_node.named_children), None)
        call = next(kotlin_calls(expression, source_owner.source), None) if expression is not None else None
        codes = _kotlin_status_values(call.arguments[0] if call and call.node == expression and call.arguments
                                      else None, source_owner)
        return ([{"status_code": code, "headers": None, "body": {"state": "unresolved"}}
                 for code in codes], None)
    if thrown.rsplit(".", 1)[-1] == "ResponseStatusException":
        expression = (next(iter(throw_node.named_children), None) if throw_node.type == "throw_statement" else throw_node)
        args = expression.child_by_field_name("arguments") if expression and expression.type == "object_creation_expression" else None
        first = args.named_children[0] if args and args.named_children else None
        codes = _status_values(first, source_owner) if first else [None]
        return ([{"status_code": code, "headers": None, "body": {"state": "unresolved"}}
                 for code in codes], None)
    exception_class = _resolve_class(classes, source_owner, thrown)
    if exception_class:
        raw = next((raw for name, raw, _ in exception_class.annotations if name == "ResponseStatus"), None)
        if raw:
            status = _annotation_status(raw, exception_class)
            if status:
                return [{"status_code": status, "headers": [], "body": {"state": "absent"}}], None
            return [], f"Exception response status unresolved for {thrown}"
    return [], f"No declared response mapping for {thrown}"


def _server_for_module(module: str, service_name: str, config: ConfigIndex,
                       compose: ComposeIndex, pctx: ProfileContext | None = None) -> tuple[dict[str, str] | None, list[dict[str, str]]]:
    paths = []
    sources = []
    service = _compose_for_module(module, compose)
    env = service.environment if service else None
    for key, env_key in (("server.servlet.context-path", "SERVER_SERVLET_CONTEXT_PATH"),
                         ("spring.mvc.servlet.path", "SPRING_MVC_SERVLET_PATH"),
                         ("spring.webflux.base-path", "SPRING_WEBFLUX_BASE_PATH")):
        facts = config.values(module, key)
        if service and service.environment.get(env_key):
            source_file, source_line = service.env_sources.get(env_key, (service.file, service.line))
            facts = [ConfigFact(module, key, service.environment[env_key], source_file, source_line, None)]
        if not facts:
            continue
        if pctx is not None and any(fact.profile for fact in facts):
            value, known = pctx.select(facts, env)
            if not known or value is None:
                return None, [{"code": "SERVER_PATH_UNRESOLVED", "at": "/servers",
                               "detail": f"Multiple or conditional {key} values for {service_name}"}]
            if value and not value.startswith("/"):
                return None, [{"code": "SERVER_PATH_UNRESOLVED", "at": "/servers",
                               "detail": f"Cannot resolve {key} for {service_name}"}]
            paths.append(value.rstrip("/"))
            selected = [fact for fact in facts if fact.profile is not None and profile_matches(fact.profile, pctx.profiles)]
            sources.append(f"{(selected or facts)[0].file}:{(selected or facts)[0].line}")
            continue
        values = {str(fact.value) for fact in facts}
        if len(values) != 1 or any(fact.profile for fact in facts):
            return None, [{"code": "SERVER_PATH_UNRESOLVED", "at": "/servers",
                           "detail": f"Multiple or conditional {key} values for {service_name}"}]
        value, resolved = _resolve_placeholders(str(facts[0].value), env)
        if not resolved or value is None or (value and not value.startswith("/")):
            return None, [{"code": "SERVER_PATH_UNRESOLVED", "at": "/servers",
                           "detail": f"Cannot resolve {key} for {service_name}"}]
        paths.append(value.rstrip("/"))
        sources.append(f"{facts[0].file}:{facts[0].line}")
    if not paths:
        return None, []
    return {"url": "".join(paths) or "/", "description": "Declared in " + ", ".join(sources)}, []


def _database(module: str, config: ConfigIndex, compose: ComposeIndex,
              application_modules: set[str] | None = None,
              datasource_name: str | None = None,
              pctx: ProfileContext | None = None, *, embedded_h2: bool = False,
              mongo_only: bool = False) -> tuple[list[dict], list[dict], bool]:
    service = _compose_for_module(module, compose)
    env = service.environment if service else None
    if pctx is None:
        pctx = resolve_active_profiles(module, config, compose)
    profile_sources = list(pctx.sources)
    profile_unknown = pctx.unknown
    profiles = pctx.profiles
    source_modules = sorted(application_modules or {module})
    all_facts = [fact for source_module in source_modules for fact in config.facts
                 if fact.module == source_module]
    if mongo_only:
        return _mongodb_database(module, all_facts, service, pctx)
    dynamic = {}
    for fact in all_facts:
        match = re.fullmatch(r"spring\.datasource\.dynamic\.datasource\.([^.]+)\.url", fact.key)
        if match:
            dynamic.setdefault(match.group(1), []).append(fact)
    selected_names: list[str | None]
    selection_known = True
    primary_sources: list[dict] = []
    if datasource_name == "*":
        selected_names = sorted(dynamic) if dynamic else [None]
        selection_known = False
    elif datasource_name is not None:
        if datasource_name not in dynamic:
            return [], profile_sources, False
        selected_names = [datasource_name]
    elif dynamic:
        primary_facts = [fact for fact in all_facts
                         if fact.key == "spring.datasource.dynamic.primary"
                         and (profile_unknown or profile_matches(fact.profile, profiles))]
        profile_primary = [fact for fact in primary_facts if fact.profile is not None]
        selected_primary = primary_facts if profile_unknown else (profile_primary or primary_facts)
        primary_sources = [{"file": fact.file, "line": fact.line} for fact in selected_primary]
        primary = set()
        primary_unknown = False
        for fact in selected_primary:
            value, okay = _resolve_placeholders(str(fact.value), env)
            if okay and value is not None:
                primary.add(value)
            else:
                primary_unknown = True
        if len(primary) == 1 and not primary_unknown and not profile_unknown:
            selected = next(iter(primary))
            if selected not in dynamic:
                return [], primary_sources, False
            selected_names = [selected]
        elif not primary and not primary_unknown and len(dynamic) == 1:
            selected_names = [next(iter(dynamic))]
        else:
            selected_names = sorted(dynamic)
            selection_known = False
    else:
        selected_names = [None]
    sources = [*profile_sources, *primary_sources]
    candidates: dict[tuple, dict] = {}
    all_known = selection_known
    has_facts = False
    for selected in selected_names:
        facts = (dynamic[selected] if selected is not None else
                 [fact for fact in all_facts if fact.key == "spring.datasource.url"])
        override_key = ("SPRING_DATASOURCE_DYNAMIC_DATASOURCE_" + re.sub(
            r"([a-z0-9])([A-Z])", r"\1_\2", selected).upper().replace("-", "_") + "_URL"
            if selected is not None else "SPRING_DATASOURCE_URL")
        direct_override = bool(service and service.environment.get(override_key))
        if direct_override and service:
            source = service.env_sources.get(override_key, (service.file, service.line))
            facts = [ConfigFact(module, facts[0].key if facts else "spring.datasource.url",
                                service.environment[override_key], source[0], source[1], None)]
        if not facts:
            continue
        has_facts = True
        sources.extend({"file": fact.file, "line": fact.line} for fact in facts)
        if profile_unknown and not direct_override:
            applicable = facts
            all_known = False
        else:
            applicable = [fact for fact in facts if profile_matches(fact.profile, profiles)]
            conditional = [fact for fact in applicable if fact.profile is not None]
            if conditional:
                applicable = conditional
        if not applicable:
            all_known = False
        for fact in applicable:
            evidence = [{"file": fact.file, "line": fact.line}, *profile_sources, *primary_sources]
            if service:
                evidence.append({"file": service.file, "line": service.line})
                for key in re.findall(r"\$\{([^}:]+)", str(fact.value)):
                    if key in service.env_sources:
                        file, line = service.env_sources[key]
                        evidence.append({"file": file, "line": line})
            resolved, okay = _resolve_placeholders(str(fact.value), env)
            if not okay or resolved is None:
                all_known = False
                continue
            local_db = re.fullmatch(r"jdbc:h2:(?:mem:([^;?]+)|~/([\w.-]+))(?:[;?].*)?", resolved)
            if local_db:
                system, host, port, name = "h2", None, None, local_db.group(1) or local_db.group(2)
            else:
                match = re.fullmatch(r"jdbc:([a-zA-Z0-9]+)://([A-Za-z0-9._-]+)(?::(\d+))?/([^?]+)(?:\?.*)?", resolved)
                if match is None:
                    all_known = False
                    continue
                system, host, raw_port, name = match.groups()
                port = int(raw_port) if raw_port else None
            if service and host:
                compose_targets = compose.host_candidates(service.key, host)
                if len(compose_targets) > 1:
                    all_known = False
                    continue
                if len(compose_targets) == 1:
                    target = compose.services[next(iter(compose_targets))]
                    evidence.append({"file": target.file, "line": target.line})
            key = (system, host, port, name)
            if key not in candidates:
                candidates[key] = {"kind": "database", "system": system, "name": name,
                                   "host": host, "port": port, "evidence": evidence}
            else:
                for source in evidence:
                    if source not in candidates[key]["evidence"]:
                        candidates[key]["evidence"].append(source)
    if not has_facts and not dynamic:
        if datasource_name is not None:
            return [], [], True
        if embedded_h2 and not profile_unknown and not any(
                key.startswith("SPRING_DATASOURCE_") for key in (env or {})):
            # Only a stable explicit name is useful. Do not substitute a generated UUID or a default.
            settings = [f for f in all_facts if f.key.startswith("spring.datasource.")]
            names = {str(f.value) for f in settings if f.key == "spring.datasource.name"}
            unique = {str(f.value).lower() for f in settings if f.key == "spring.datasource.generate-unique-name"}
            if (len(names) == 1 and unique == {"false"} and re.fullmatch(r"[\w.-]+", next(iter(names)))
                    and all(f.profile is None and f.key.removeprefix("spring.datasource.") in
                            {"name", "generate-unique-name", "username", "password"} for f in settings)):
                evidence = [{"file": f.file, "line": f.line} for f in settings
                            if f.key in {"spring.datasource.name", "spring.datasource.generate-unique-name"}]
                evidence.append({"file": str(PurePosixPath(module) / "pom.xml"), "line": 1})
                return [{"kind": "database", "system": "h2", "name": next(iter(names)),
                         "host": None, "port": None, "evidence": evidence}], evidence, True
        return _mongodb_database(module, all_facts, service, pctx)
    ordered = sorted(candidates.values(), key=lambda node: (
        node["system"] or "", node["host"] or "", node["port"] or 0, node["name"] or ""))
    return ordered, sources, all_known and len(ordered) == 1


def _mongodb_database(module: str, all_facts: list[ConfigFact], service: ComposeService | None,
                      pctx: ProfileContext) -> tuple[list[dict], list[dict], bool]:
    env = service.environment if service else None

    def settings(field: str) -> list[ConfigFact]:
        key = "spring.data.mongodb." + field
        override = key.upper().replace(".", "_")
        if service and override in service.environment:
            file, line = service.env_sources.get(override, (service.file, service.line))
            return [ConfigFact(module, key, service.environment[override], file, line, None)]
        return pctx.winners([fact for fact in all_facts if fact.key == key])

    applicable = settings("uri")
    if not applicable:
        values = {}
        sources = []
        for field in ("host", "port", "database"):
            facts = settings(field)
            if not facts:
                continue
            sources.extend({"file": fact.file, "line": fact.line} for fact in facts)
            value, known = pctx.select(facts, env)
            if pctx.unknown or not known or not value or any(fact.value is None for fact in facts):
                return [], sources, False
            values[field] = value
        if not values:
            return [], [], True
        sources.extend(pctx.sources)
        host, raw_port = values.get("host"), values.get("port")
        if not host or not re.fullmatch(r"[A-Za-z0-9._-]+", host):
            return [], sources, False
        if raw_port and (not re.fullmatch(r"[0-9]{1,5}", raw_port) or not 1 <= int(raw_port) <= 65535):
            return [], sources, False
        return [{"kind": "database", "system": "mongodb", "name": values.get("database"),
                 "host": host, "port": int(raw_port) if raw_port else None, "evidence": sources}], sources, bool(values.get("database"))

    database = settings("database")
    explicit_name, known = pctx.select(database, env)
    if database and (not known or not explicit_name or any(f.value is None for f in database)
                     or (pctx.unknown and not (env and env.get("SPRING_DATA_MONGODB_DATABASE")))):
        return [], [{"file": f.file, "line": f.line} for f in database], False
    profile_sources = [*pctx.sources, *({"file": f.file, "line": f.line} for f in database)]
    sources = [*profile_sources, *({"file": fact.file, "line": fact.line} for fact in applicable)]
    if pctx.unknown and not (env and env.get("SPRING_DATA_MONGODB_URI")):
        return [], sources, False
    nodes: dict[tuple, dict] = {}
    complete = True
    for fact in applicable:
        resolved, okay = _resolve_placeholders(str(fact.value), env)
        if not okay or resolved is None:
            complete = False
            continue
        try:
            parsed = urlparse(resolved)
            port = parsed.port
        except ValueError:
            complete = False
            continue
        if parsed.scheme not in {"mongodb", "mongodb+srv"} or not parsed.hostname:
            complete = False
            continue
        evidence = [{"file": fact.file, "line": fact.line}, *profile_sources]
        if service:
            evidence.append({"file": service.file, "line": service.line})
        # Spring Boot uses the separate database property ahead of the URI path.
        name = explicit_name or parsed.path.lstrip("/") or None
        if not name or "," in parsed.netloc:
            complete = False
        key = (parsed.hostname, port, name)
        nodes.setdefault(key, {"kind": "database", "system": "mongodb", "name": name,
                               "host": parsed.hostname, "port": port, "evidence": evidence})
    return list(nodes.values()), sources, complete and len(nodes) == 1


def _direct_jdbc_database(url: str) -> dict | None:
    memory = re.fullmatch(r"jdbc:h2:mem:([^;?]+)(?:[;?].*)?", url)
    if memory:
        return {"kind": "database", "system": "h2", "name": memory.group(1),
                "host": None, "port": None}
    match = re.fullmatch(r"jdbc:([a-zA-Z0-9]+)://([A-Za-z0-9._-]+)(?::(\d+))?/([^?]+)(?:\?.*)?", url)
    if not match:
        return None
    system, host, raw_port, name = match.groups()
    return {"kind": "database", "system": system, "name": name,
            "host": host, "port": int(raw_port) if raw_port else None}


def _database_node_id(module: str, node: dict, nodes: dict[str, dict]) -> str:
    db_id = "database_" + re.sub(r"[^A-Za-z0-9_]+", "_",
        module + "_" + str(node["host"]) + "_" + str(node["name"])).strip("_")
    if db_id in nodes and any(nodes[db_id].get(key) != node.get(key)
                              for key in ("system", "host", "port", "name")):
        db_id += "_" + re.sub(r"[^A-Za-z0-9_]+", "_",
                            str(node["system"]) + "_" + str(node["port"])).strip("_")
    return db_id


def _mongo_targets(module: str, config: ConfigIndex, compose: ComposeIndex, reachable: set[str],
                   nodes: dict[str, dict], profiles: ProfileContext | None,
                   templates: dict[str, dict | None] | None = None):
    custom = [templates[key] for key in reachable if templates and key in templates]
    if custom:
        if len(custom) != 1 or not custom[0]:
            return [], [], False
        return _database_targets(module, nodes, custom), custom[0]["evidence"], True
    configured, evidence, resolved = _database(
        module, config, compose, reachable, pctx=profiles, mongo_only=True)
    return _database_targets(module, nodes, configured), evidence, resolved


def _named_jdbc_targets(module: str, datasource_name: str, config: ConfigIndex,
                        compose: ComposeIndex, reachable: set[str],
                        nodes: dict[str, dict]) -> tuple[list[tuple[str, list[dict]]], list[dict], bool]:
    configured, evidence, resolved = _database(
        module, config, compose, reachable, datasource_name)
    return _database_targets(module, nodes, configured), evidence, resolved


def _r2dbc_targets(module: str, config: ConfigIndex, compose: ComposeIndex, reachable: set[str],
                   profiles: ProfileContext, nodes: dict[str, dict]) -> tuple[list[tuple[str, list[dict]]], list[dict], bool]:
    configured, evidence, resolved = r2dbc_databases(module, config, compose, reachable, profiles)
    return _database_targets(module, nodes, configured), evidence, resolved


def _database_targets(module: str, nodes: dict[str, dict], configured: list[dict]) -> list[tuple[str, list[dict]]]:
    targets = []
    for node in configured:
        db_id = _database_node_id(module, node, nodes)
        nodes.setdefault(db_id, node)
        targets.append((db_id, node["evidence"]))
    return targets


def _repository_entity(clazz: JavaClass) -> str | None:
    if clazz.language == "java" and REACTIVE_BASE.search(clazz.extends):
        return None  # Reactive repositories have their own execution and destination checks.
    match = re.search(r"(?:JpaRepositoryImplementation|JpaRepository|MongoRepository|CrudRepository|Repository)<\s*([A-Za-z_][A-Za-z0-9_]*)", clazz.extends)
    return match.group(1) if match else None


def _repository_technology(clazz: JavaClass) -> str | None:
    if re.search(r"\b(?:JpaRepositoryImplementation|JpaRepository)\s*<", clazz.extends):
        return "jpa"
    if re.search(r"\bMongoRepository\s*<", clazz.extends):
        return "mongodb"
    return None


def _table_attribute(raw: str, key: str) -> str | None:
    body = raw.partition("(")[2]
    start = 0
    depth = 0
    quoted = False
    escaped = False
    parts = []
    end = len(body)
    for index, char in enumerate(body):
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "({":
            depth += 1
        elif char in ")}":
            if depth == 0:
                end = index
                break
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(body[start:index])
            start = index + 1
    parts.append(body[start:end])
    for part in parts:
        match = re.fullmatch(r"\s*" + re.escape(key) + r'\s*=\s*"([^"\\]+)"\s*', part)
        if match:
            return match.group(1)
    return None


_OPERATION_DEPRECATED = re.compile(r"\bdeprecated\s*=\s*true\b")


def _deprecated(declarations) -> dict | None:
    """@Deprecated (Java, Kotlin) or the OpenAPI @Operation(deprecated = true) on a handler or its controller."""
    for owner, annotations in declarations:
        for name, raw, line in annotations:
            if name == "Deprecated" or (name == "Operation" and _OPERATION_DEPRECATED.search(raw)):
                return {"annotation": name, "file": owner.file, "line": line}
    return None


def _physical_table(entity: JavaClass | None, module: str, config: ConfigIndex,
                    compose: ComposeIndex, profiles: ProfileContext | None = None, *,
                    boot_jpa: bool = False) -> tuple[list[dict] | None, list[dict]]:
    if entity is None:
        return None, []
    table = next((raw for name, raw, _ in entity.annotations if name == "Table"), None)
    name = _table_attribute(table, "name") if table else None
    relational = relational_table(entity)
    if relational and re.search(r"[#$]\{", relational):
        return None, []
    if not name and relational:
        shorthand = re.fullmatch(r'@[^()]+\(\s*"([^"\\]+)"\s*\)', table)
        name = _table_attribute(table, "value") or (shorthand.group(1) if shorthand else None)
    schema = _table_attribute(table, "schema") if table else None
    sources = [entity.source_ref()]
    if not name:
        entity_raw = next((raw for annotation, raw, _ in entity.annotations if annotation == "Entity"), None)
        if not entity_raw:
            return None, []
        strategies = [resolve_property(config, compose, module, key, profiles) for key in (
            "spring.jpa.hibernate.naming.physical-strategy",
            "spring.jpa.properties.hibernate.physical_naming_strategy",
        )]
        declared = [(value, evidence) for value, evidence in strategies if value or evidence]
        physical = {value for value, _ in declared}
        if boot_jpa and not declared:
            if any(re.search(r"\bname\s*=", raw) and not _table_attribute(raw, "name")
                   for raw in (entity_raw, table or "")):
                return None, []  # An explicit nonliteral name cannot fall back to a default.
            physical = {"org.hibernate.boot.model.naming.CamelCaseToUnderscoresNamingStrategy"}
        if len(physical) != 1 or next(iter(physical)) not in {
            "org.hibernate.boot.model.naming.PhysicalNamingStrategyStandardImpl",
            "org.hibernate.boot.model.naming.CamelCaseToUnderscoresNamingStrategy",
        }:
            return None, []
        implicit = [resolve_property(config, compose, module, key, profiles) for key in (
            "spring.jpa.hibernate.naming.implicit-strategy",
            "spring.jpa.properties.hibernate.implicit_naming_strategy",
        )]
        if any(evidence and value != "org.hibernate.boot.model.naming.ImplicitNamingStrategyJpaCompliantImpl"
               for value, evidence in implicit):
            return None, []
        sources.extend(source for _, evidence in declared for source in evidence if source not in sources)
        sources.extend(source for _, evidence in implicit for source in evidence if source not in sources)
        name = next(iter(_annotation_attribute(entity_raw, "name")), None) or entity.name
        if next(iter(physical)).endswith("CamelCaseToUnderscoresNamingStrategy"):
            # A logical name already in lowercase snake case is unchanged by this strategy.
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9]*|[a-z][a-z0-9]*(?:_[a-z0-9]+)+", name):
                return None, []
            name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()
    result = {"name": name}
    if schema:
        result["schema"] = schema
    return [result], sources


_EXTRA_TABLE_MAPPINGS = {"SecondaryTable", "SecondaryTables", "ElementCollection", "CollectionTable",
                         "OneToMany", "ManyToMany", "OneToOne", "ManyToOne", "JoinTable", "Inheritance"}


def _single_table_entity(entity: JavaClass | None, classes: dict[tuple[str, str], JavaClass]) -> bool:
    seen = set()
    while entity is not None and (entity.module, entity.qualified_name) not in seen:
        seen.add((entity.module, entity.qualified_name))
        annotations = {name for name, _, _ in entity.annotations}
        annotations.update(name for fields in entity.field_annotations.values() for name, _, _ in fields)
        if annotations & _EXTRA_TABLE_MAPPINGS:
            return False
        if not entity.superclass:
            return True
        entity = _resolve_class(classes, entity, entity.superclass)
    return False


def _operation(method_name: str) -> str | None:
    if method_name in {"findAll", "findAllById", "findById", "getById", "getOne",
                       "getReferenceById", "count", "existsById"}:
        return "read"
    if method_name in {"save", "saveAll", "saveAndFlush", "saveAllAndFlush", "delete",
                       "deleteById", "deleteAll", "deleteAllById", "deleteAllInBatch",
                       "deleteAllByIdInBatch", "deleteInBatch"}:
        return "write"
    if re.fullmatch(r"(?:find|read|get|query|search|stream|count|exists)[A-Za-z0-9]*By[A-Z][A-Za-z0-9]*", method_name):
        return "read"
    if re.fullmatch(r"(?:delete|remove)[A-Za-z0-9]*By[A-Z][A-Za-z0-9]*", method_name):
        return "write"
    return None


def _repository_query(clazz: JavaClass, candidates: list[JavaMethod]) -> tuple[dict | None, str | None, dict | None]:
    if len(candidates) != 1:
        return None, None, None
    method = candidates[0]
    for name, raw, line in method.annotations:
        if name != "Query":
            continue
        source = {"file": clazz.file, "line": line}
        if clazz.language == "java":
            annotation = next((node for _, node in _java_annotations(method.node, clazz, {"Query"})
                               if node.start_point.row + 1 == line), None)
            attributes = _java_annotation_attributes(annotation, clazz) if annotation and not annotation.has_error else {}
            value = attributes.get("value")
            if value is None or value.type != "string_literal":
                return None, None, source
            literal = _text(value, clazz.source)
            # Include the closing delimiter when removing the text block's incidental indentation.
            query = dedent(literal[3:]).removesuffix('"""').strip() if literal.startswith('"""') else literal[1:-1]
            if jdbc_query(clazz, raw) and query.strip():
                operation, _, sql = _sql_details(query)
                return (sql if sql and sql["statement"] else None), operation, source
            native = _text(attributes.get("nativeQuery"), clazz.source) == "true"
        else:
            named = bool(re.search(r"\bvalue\s*=", raw))
            values = _annotation_attribute(raw, "value") if named else _literal_strings(raw)
            expression = re.split(r"\bvalue\s*=", raw, maxsplit=1)[1] if named else raw.partition("(")[2]
            if not values or not re.match(r'\s*"(?:\\.|[^"\\])*"\s*(?:,|\)|$)', expression):
                return None, None, source
            query = values[0]
            native = bool(re.search(r"nativeQuery\s*=\s*true", raw))
        if not query.strip():
            return None, None, source
        statement = re.sub(r"'[^']*'", ":literal", query)
        language = "sql" if native else "jpql"
        leading = statement.lstrip()
        while leading.startswith(("/*", "--")):
            if leading.startswith("/*"):
                end = leading.find("*/", 2)
                if end < 0:
                    break
                leading = leading[end + 2:].lstrip()
            else:
                leading = leading.partition("\n")[2].lstrip()
        first = leading.split(None, 1)[0].upper() if leading else ""
        operation = "read" if first == "SELECT" else "write" if first in {"INSERT", "UPDATE", "DELETE"} else None
        return {"language": language, "statement": statement}, operation, source
    return None, None, None


# Spring Cloud Gateway filters that change headers, the path, the status or the flow but not the body (CacheRequestBody
# only keeps it); the ones that rewrite a body. Any other filter (an own GatewayFilterFactory): not known
BODY_KEEPING_FILTERS = {
    "AddRequestHeader", "AddRequestHeadersIfNotPresent", "AddRequestParameter", "AddResponseHeader", "CircuitBreaker",
    "CacheRequestBody", "DedupeResponseHeader", "FallbackHeaders", "LocalResponseCache", "MapRequestHeader", "PrefixPath",
    "PreserveHostHeader", "RedirectTo", "RemoveRequestHeader", "RemoveRequestParameter",
    "RemoveResponseHeader", "RequestHeaderSize", "RequestRateLimiter", "RequestSize", "Retry", "RewriteLocationResponseHeader",
    "RewritePath", "RewriteRequestParameter", "RewriteResponseHeader", "SaveSession", "SecureHeaders", "SetPath",
    "SetRequestHeader", "SetRequestHostHeader", "SetResponseHeader", "SetStatus", "StripPrefix", "TokenRelay"}
BODY_CHANGING_FILTERS = {"ModifyRequestBody", "ModifyResponseBody", "JsonToGrpc", "RemoveJsonAttributesResponseBody"}


def _gateway_shortcuts(facts: dict[str, ConfigFact], kind: str) -> list[ConfigFact]:
    """Route predicates in the shortcut form (Header=X-Internal, true). The long form (- name: Header / args: ...)
    becomes the same text, on the line of its name."""
    shortcuts, long_form = [], {}
    for key, fact in sorted(facts.items()):
        if not key.startswith(kind + "."):
            continue
        index, _, rest = key[len(kind) + 1:].partition(".")
        if rest:
            long_form.setdefault(index, {})[rest] = fact
        else:
            shortcuts.append(fact)
    for parts in long_form.values():
        name = parts.get("name")
        if name is not None:
            args = ",".join(str(fact.value) for rest, fact in sorted(parts.items()) if rest.startswith("args."))
            shortcuts.append(replace(name, value=f"{name.value}={args}"))
    return shortcuts


def _gateway_edges(config: ConfigIndex, compose: ComposeIndex, nodes: dict[str, dict],
                   edges: list[dict], issues: list[dict]) -> None:
    grouped: dict[tuple[str, str, str | None, str], dict[str, ConfigFact]] = {}
    defaults: dict[tuple[str, str | None], dict[str, ConfigFact]] = {}
    for fact in config.facts:
        match = re.match(r"spring\.cloud\.gateway(?:\.server\.webflux)?\.routes\.(\d+)\.(.+)", fact.key)
        if match:
            grouped.setdefault((fact.module, fact.file, fact.profile, match.group(1)), {})[match.group(2)] = fact
        common = re.match(r"spring\.cloud\.gateway(?:\.server\.webflux)?\.(default-filters\.\d+(?:\..+)?)$", fact.key)
        if common:
            defaults.setdefault((fact.module, fact.profile), {})[common.group(1).replace("default-filters", "filters", 1)] = fact
    # default-filters apply to every route of the gateway (the profile's own and the default ones)
    default_filters = {key: _gateway_shortcuts(found, "filters") for key, found in defaults.items()}
    for (module, profile) in list(default_filters):
        if profile is not None:
            default_filters[(module, profile)] = default_filters[(module, profile)] + default_filters.get((module, None), [])
    for (module, _, _, _), facts in grouped.items():
        uri = facts.get("uri")
        if uri is None:
            issues.append({"code": "GATEWAY_URI_UNRESOLVED", "at": "/edges", "detail": f"Gateway route URI missing in {module}"})
            continue
        name = _service_name(module, config, compose)
        service_id = "service_" + re.sub(r"[^A-Za-z0-9_]+", "_", module + "_" + name).strip("_")
        nodes.setdefault(service_id, {"kind": "service", "name": name,
                                      "evidence": [{"file": uri.file, "line": uri.line}]})
        predicates = _gateway_shortcuts(facts, "predicates")
        filters = [fact for key, fact in sorted(facts.items()) if key.startswith("filters.")]
        path_value = next((str(fact.value).split("=", 1)[1] for fact in predicates
                           if str(fact.value).startswith("Path=")), None)
        if path_value is None or "," in path_value:
            issues.append({"code": "GATEWAY_MATCH_UNRESOLVED", "at": "/edges", "detail": f"Gateway path unresolved in {uri.file}"})
            match_value = None
        else:
            if path_value.endswith("/**"):
                match_value = {"kind": "segment_prefix", "path": path_value[:-3] or "/"}
            elif "{" in path_value:
                match_value = {"kind": "template", "path": path_value}
            else:
                match_value = {"kind": "exact", "path": path_value}
            method_value = next((str(fact.value).split("=", 1)[1] for fact in predicates
                                 if str(fact.value).startswith("Method=")), None)
            match_value["methods"] = [part.strip() for part in method_value.split(",")] if method_value else ["*"]
            host_value = next((str(fact.value).split("=", 1)[1] for fact in predicates
                               if str(fact.value).startswith("Host=")), None)
            if host_value:
                match_value["host"] = host_value
        # Header=, RemoteAddr=, Cookie=, Query=, ...: who the route takes, not read here (Weight only splits traffic)
        conditions = sorted({str(fact.value).split("=", 1)[0].strip().lower() for fact in predicates
                             if "=" in str(fact.value)} - {"path", "method", "host", "weight"})
        route_filters = _gateway_shortcuts(facts, "filters")
        common_filters = default_filters.get((module, uri.profile), [])
        variants = ()
        if match_value and match_value["kind"] == "segment_prefix" and route_filters:
            defaults_for_profile = common_filters or default_filters.get((module, None), [])
            variants = spring_optional_slash_rewrites(
                {"segment_prefix": match_value["path"]},
                [Extractor.scg_args(fact.value) for fact in [*defaults_for_profile, *route_filters]],
            )
        rewrite = {"kind": "identity"} if not filters else None
        raw_rewrite = None
        if match_value and not variants:
            for fact in filters:
                value = str(fact.value)
                if value.startswith("SetPath="):
                    rewrite = {"kind": "set_path", "path": value.split("=", 1)[1]}
                elif value.startswith("StripPrefix="):
                    try:
                        count = int(value.split("=", 1)[1])
                        parts = match_value["path"].strip("/").split("/")
                        if 0 < count <= len(parts):
                            rewrite = {"kind": "replace_prefix", "from": "/" + "/".join(parts[:count]), "to": ""}
                    except ValueError:
                        pass
                elif value.startswith("RewritePath="):
                    raw_rewrite = value
                    issues.append({"code": "GATEWAY_REWRITE_UNRESOLVED", "at": f"/edges/{len(edges)}/route/rewrite",
                                   "detail": f"Regex rewrite unresolved in {fact.file}:{fact.line}"})
        if raw_rewrite:
            rewrite = None
        elif match_value and rewrite is None and not variants:
            # an own filter, or one not read as a path change: the path the target gets is not known, and is said
            issues.append({"code": "GATEWAY_REWRITE_UNRESOLVED", "at": f"/edges/{len(edges)}/route/rewrite",
                           "detail": f"Gateway filters not read as a path rewrite in {filters[0].file}:{filters[0].line}"})
        resolved_uri, target_sources = resolve_config_expression(
            str(uri.value), config, compose, module, uri.profile)
        try:
            parsed = urlparse(resolved_uri) if resolved_uri is not None else None
            port = parsed.port if parsed else None
        except ValueError:
            parsed, port = None, None
        target_id = None
        if parsed and parsed.scheme in {"http", "https"} and parsed.hostname:
            target_id = "http_" + re.sub(r"[^A-Za-z0-9_]+", "_", module + "_" + parsed.scheme + "_" + parsed.hostname + "_" + str(port or "")).strip("_")
            source = {"file": uri.file, "line": uri.line}
            endpoint_sources = [source, *target_sources]
            if target_id in nodes:
                nodes[target_id]["evidence"].extend(
                    item for item in endpoint_sources if item not in nodes[target_id]["evidence"])
            else:
                nodes[target_id] = {"kind": "http_endpoint", "scheme": parsed.scheme,
                                    "host": parsed.hostname, "port": port, "evidence": endpoint_sources}
        elif parsed and parsed.scheme == "lb" and parsed.hostname:
            matches = [node_id for node_id, node in nodes.items()
                       if node["kind"] == "service" and node["name"] == parsed.hostname]
            if len(matches) == 1:
                target_id = matches[0]
            else:
                issues.append({"code": "GATEWAY_URI_UNRESOLVED", "at": "/edges",
                               "detail": f"Gateway target unresolved in {uri.file}"})
        else:
            issues.append({"code": "GATEWAY_URI_UNRESOLVED", "at": "/edges", "detail": f"Gateway target unresolved in {uri.file}"})
        evidence = [{"file": fact.file, "line": fact.line} for fact in [uri, *predicates, *filters]]
        evidence.extend(source for source in target_sources if source not in evidence)
        names = {str(item.value).split("=", 1)[0].strip() for item in [*route_filters, *common_filters]}
        passthrough = False if names & BODY_CHANGING_FILTERS else True if names <= BODY_KEEPING_FILTERS else None
        route = {"match": match_value, "rewrite": rewrite, "payload_passthrough": passthrough}
        if uri.profile:
            route["profile"] = uri.profile
        if facts.get("id") and facts["id"].value:
            route["route_id"] = str(facts["id"].value)
        if raw_rewrite:
            route["raw_rewrite"] = raw_rewrite
        if conditions:
            route["conditions"] = conditions
        edge = {"from": service_id, "to": target_id, "kind": "route",
                "resolution": "candidate" if target_id and parsed and parsed.scheme == "lb" else "resolved" if target_id else "unresolved", "evidence": evidence,
                "route": route}
        if target_id:
            edge["basis"] = "service_name" if parsed and parsed.scheme == "lb" else "route_rule"
        if variants:
            for matcher, change in variants:
                kind, path = next(iter(matcher.items()))
                rewritten = {**route, "match": {**match_value, "kind": kind, "path": path},
                             "rewrite": flow_rewrite(change.emit())}
                edges.append({**edge, "route": rewritten})
        else:
            edges.append(edge)
        if passthrough is None:
            issues.append({"code": "GATEWAY_PAYLOAD_UNRESOLVED", "at": f"/edges/{len(edges)-1}/route/payload_passthrough",
                           "detail": f"Gateway payload behavior unresolved in {uri.file}: filter "
                                     + ", ".join(sorted(names - BODY_KEEPING_FILTERS)) + " is not known"})


def _zuul_edges(config: ConfigIndex, compose: ComposeIndex, nodes: dict[str, dict],
                edges: list[dict], issues: list[dict]) -> None:
    grouped: dict[tuple[str, str], dict[str, ConfigFact]] = {}
    for fact in config.facts:
        match = re.fullmatch(r"zuul\.routes\.([^.]+)(?:\.(.+))?", fact.key)
        if match and fact.profile is None:
            grouped.setdefault((fact.module, match.group(1)), {})[match.group(2) or "path"] = fact
    for (module, route_id), facts in grouped.items():
        path = facts.get("path")
        target = facts.get("serviceId") or facts.get("service-id") or facts.get("url")
        if path is None or target is None:
            issues.append({"code": "GATEWAY_URI_UNRESOLVED", "at": "/edges",
                           "detail": f"Zuul route {route_id} incomplete in {module}"})
            continue
        name = _service_name(module, config, compose)
        service_id = "service_" + re.sub(r"[^A-Za-z0-9_]+", "_", module + "_" + name).strip("_")
        nodes.setdefault(service_id, {"kind": "service", "name": name,
                                      "evidence": [{"file": path.file, "line": path.line}]})
        raw_path = str(path.value)
        prefix = raw_path[:-3] if raw_path.endswith("/**") else raw_path
        if (not prefix.startswith("/") or "${" in prefix or "*" in prefix or "?" in prefix
                or config.values(module, "zuul.prefix")):
            match_rule = None
            issues.append({"code": "GATEWAY_MATCH_UNRESOLVED", "at": "/edges",
                           "detail": f"Zuul route path unresolved in {path.file}"})
        else:
            match_rule = {"kind": "segment_prefix" if raw_path.endswith("/**") else "exact",
                          "path": prefix or "/", "methods": ["*"]}
        strip = facts.get("stripPrefix") or facts.get("strip-prefix")
        rewrite = None
        if match_rule is not None and not config.values(module, "zuul.prefix"):
            if strip and str(strip.value).lower() == "false":
                rewrite = {"kind": "identity"}
            elif strip is None or str(strip.value).lower() == "true":
                rewrite = {"kind": "replace_prefix", "from": prefix or "/", "to": ""}
        if rewrite is None:
            issues.append({"code": "GATEWAY_REWRITE_UNRESOLVED", "at": f"/edges/{len(edges)}/route/rewrite",
                           "detail": f"Zuul route rewrite unresolved in {path.file}"})
        target_id = None
        basis = None
        resolution = "unresolved"
        resolved_target, target_sources = resolve_config_expression(
            str(target.value), config, compose, module, target.profile)
        if target.key.endswith("url") and resolved_target is not None:
            try:
                parsed = urlparse(resolved_target)
                port = parsed.port
            except ValueError:
                parsed, port = None, None
            if parsed and parsed.scheme in {"http", "https"} and parsed.hostname:
                target_id = "http_" + re.sub(r"[^A-Za-z0-9_]+", "_", module + "_" + resolved_target).strip("_")
                nodes.setdefault(target_id, {"kind": "http_endpoint", "scheme": parsed.scheme,
                                             "host": parsed.hostname, "port": port,
                                             "evidence": [{"file": target.file, "line": target.line}, *target_sources]})
                basis, resolution = "route_rule", "resolved"
        elif not target.key.endswith("url") and resolved_target is not None:
            matches = [node_id for node_id, node in nodes.items()
                       if node["kind"] == "service" and node["name"] == resolved_target]
            if len(matches) == 1:
                target_id = matches[0]
                basis, resolution = "service_name", "candidate"
        if target_id is None:
            issues.append({"code": "GATEWAY_URI_UNRESOLVED", "at": f"/edges/{len(edges)}",
                           "detail": f"Zuul target unresolved in {target.file}"})
        evidence = [{"file": fact.file, "line": fact.line} for fact in facts.values()]
        evidence.extend(source for source in target_sources if source not in evidence)
        edge = {"from": service_id, "to": target_id, "kind": "route", "resolution": resolution,
                "evidence": evidence, "route": {"match": match_rule, "rewrite": rewrite,
                                                "payload_passthrough": None}}
        if basis:
            edge["basis"] = basis
        edges.append(edge)
        issues.append({"code": "GATEWAY_PAYLOAD_UNRESOLVED", "at": f"/edges/{len(edges)-1}/route/payload_passthrough",
                       "detail": f"Gateway payload behavior unresolved in {path.file}"})


def _link_route_services(classes: dict[tuple[str, str], JavaClass], config: ConfigIndex,
                         compose: ComposeIndex, apis: list[dict], api_conditions: list[dict], nodes: dict[str, dict],
                         edges: list[dict], issues: list[dict],
                         server_urls: dict[str, dict], server_issues: dict[str, list]) -> None:
    """Gateway route edges (_gateway_edges, _zuul_edges) whose URI host is a Compose service of this scan: linked to
    that service and its API. HTTP call edges are linked by the shared IR (scan/ir/output.py)."""
    modules = {clazz.module for clazz in classes.values()} | {fact.module for fact in config.facts}
    node_modules = {}
    for module in modules:
        name = _service_name(module, config, compose)
        node_id = "service_" + re.sub(r"[^A-Za-z0-9_]+", "_", module + "_" + name).strip("_")
        if node_id in nodes:
            node_modules[node_id] = module
    compose_modules = {}
    for service in compose.services.values():
        matches = [module for module in modules if _compose_for_module(module, compose) is service]
        docker_module = (str(PurePosixPath(service.dockerfile_path).parent)
                         if service.dockerfile_path else None)
        if service.build_context == "." and docker_module in matches:
            compose_modules[service.key] = docker_module
        elif service.build_context in matches:
            compose_modules[service.key] = service.build_context
        elif len(matches) == 1:
            compose_modules[service.key] = matches[0]
    for index, edge in enumerate(edges):
        if edge["kind"] != "route":
            continue
        endpoint = nodes[edge["to"]] if edge["to"] is not None else None
        if endpoint is None or endpoint["kind"] != "http_endpoint":
            continue
        caller_module = node_modules.get(edge["from"])
        caller = _compose_for_module(caller_module, compose) if caller_module else None
        if caller is None:
            continue
        matched = []
        for candidate_key in compose.host_candidates(caller.key, endpoint["host"]):
            target = compose.services[candidate_key]
            module = compose_modules.get(candidate_key)
            if not module:
                continue
            target_name = _service_name(module, config, compose)
            target_id = "service_" + re.sub(r"[^A-Za-z0-9_]+", "_", module + "_" + target_name).strip("_")
            if target_id not in nodes:
                continue
            port = endpoint["port"] or (443 if endpoint["scheme"] == "https" else 80)
            declared_ports = {internal for _, internal in target.ports}
            if not declared_ports:
                declared_ports = {int(fact.value) for fact in config.values(module, "server.port")
                                  if fact.profile is None and str(fact.value).isdigit()}
            if port not in declared_ports:
                continue
            matched.append((target_id, target))
        if len(matched) != 1:
            if len(matched) > 1:
                issues.append({"code": "SERVICE_TARGET_AMBIGUOUS", "at": f"/edges/{index}",
                               "detail": "Multiple services match the declared HTTP address or property"})
            continue
        target_id, target = matched[0]
        edge["to"] = target_id
        edge["resolution"] = "resolved"
        edge["basis"] = "configured_address"
        source = {"file": target.file, "line": target.line}
        if source not in edge["evidence"]:
            edge["evidence"].append(source)
        target_name = nodes[target_id]["name"]
        if target_name in server_issues:
            continue
        route = edge["route"]
        match = route["match"]
        if match is None or match["kind"] != "exact" or not match["methods"] or len(match["methods"]) != 1:
            continue
        method, path = match["methods"][0], match["path"]
        rewrite = route["rewrite"]
        if rewrite is None:
            continue
        if rewrite["kind"] == "set_path":
            path = rewrite["path"]
        elif rewrite["kind"] == "replace_prefix":
            prefix = rewrite["from"]
            if not (path == prefix or path.startswith(prefix + "/")):
                continue
            path = rewrite["to"] + path[len(prefix):]
        server = server_urls.get(target_name)
        if server and path:
            prefix = server["url"].rstrip("/")
            if prefix and prefix != "/":
                if path == prefix:
                    path = "/"
                elif path.startswith(prefix + "/"):
                    path = path[len(prefix):]
                else:
                    continue
        target_api, reason = match_target_api(method, path, apis, target_name, api_conditions)
        if target_api:
            edge["target_api"] = target_api
        elif reason:
            issues.append({"code": "TARGET_API_UNRESOLVED", "at": f"/edges/{index}/target_api",
                           "detail": reason})
    referenced = {edge["to"] for edge in edges if edge["to"] is not None}
    for node_id in list(nodes):
        if nodes[node_id]["kind"] == "http_endpoint" and node_id not in referenced:
            del nodes[node_id]


def _resolve_feign_property(key: str, module: str, config: ConfigIndex,
                            compose: ComposeIndex, pctx: ProfileContext | None = None) -> tuple[str | None, list[dict], bool]:
    url, sources = resolve_property(config, compose, module, key, pctx)
    if url is not None or not sources:
        return url, sources, bool(sources)
    facts = config.values(module, key)
    if not any(fact.profile for fact in facts):
        return None, sources, True

    service = _compose_for_module(module, compose)
    override_key = key.replace("-", "").replace(".", "_").upper()
    if service and override_key in service.environment:
        return None, sources, True
    env = service.environment if service else None
    if pctx is None:
        pctx = resolve_active_profiles(module, config, compose)
    if pctx.unknown:
        return None, [*sources, *pctx.sources], True
    value, known = pctx.select(facts, env)
    if not known:
        return None, [*sources, *pctx.sources], True
    if value is None:
        return None, pctx.sources, False
    selected_facts = [fact for fact in facts if profile_matches(fact.profile, pctx.profiles)]
    return value, [*({"file": fact.file, "line": fact.line} for fact in selected_facts), *pctx.sources], True


def _resolve_feign_annotation_url(value: str, module: str, config: ConfigIndex,
                                  compose: ComposeIndex, pctx: ProfileContext | None = None) -> tuple[str | None, list[dict]]:
    evidence = []
    for match in re.finditer(r"\$\{([^{}]+)\}", value):
        key, separator, default = match.group(1).partition(":")
        replacement, sources, declared = _resolve_feign_property(key, module, config, compose, pctx)
        evidence.extend(source for source in sources if source not in evidence)
        if replacement is None:
            if declared or not separator:
                return None, evidence
            replacement = default
        if "${" in replacement:
            return None, evidence
        value = value.replace(match.group(0), replacement)
    return (None if "${" in value else value), evidence


def _append_http_edge(fact: HttpCallFact, module: str, service_id: str,
                      via: list[dict], entry: dict | None, config: ConfigIndex,
                      compose: ComposeIndex, nodes: dict[str, dict], edges: list[dict],
                      profiles: ProfileContext | None = None) -> None:
    evidence = fact.evidence.copy()
    url = fact.address
    service_name_hint = fact.service_name
    configured_feign_url = False
    if fact.library == "HttpServiceProxyFactory" and url and "${" in url:
        url, sources = resolve_config_text(url, config, compose, module, profiles)
        evidence.extend(source for source in sources if source not in evidence)
    if fact.library == "OpenFeign":
        if url is not None:
            url, sources = _resolve_feign_annotation_url(url, module, config, compose, profiles)
            evidence.extend(source for source in sources if source not in evidence)
        elif service_name_hint:
            key = f"spring.cloud.openfeign.client.config.{service_name_hint}.url"
            url, sources, configured_feign_url = _resolve_feign_property(key, module, config, compose, profiles)
            evidence.extend(source for source in sources if source not in evidence)
            if configured_feign_url:
                service_name_hint = None
    if fact.property_key:
        url, sources = resolve_property(config, compose, module, fact.property_key, profiles)
        evidence.extend(source for source in sources if source not in evidence)
    base_url = fact.base_url
    if fact.base_property_key:
        base_url, sources = resolve_property(config, compose, module, fact.base_property_key, profiles)
        evidence.extend(source for source in sources if source not in evidence)
    base_template = bool(base_url and "${" in base_url and (fact.base_from_bean or fact.library == "HttpServiceProxyFactory"))
    if base_template:
        base_url, sources = resolve_config_text(base_url, config, compose, module, profiles)
        evidence.extend(source for source in sources if source not in evidence)
    if url and base_url and _relative_address(url):
        url = base_url.rstrip("/") + "/" + url.lstrip("/")
    if url and fact.suffix:
        try:
            parsed_base = urlparse(url)
            url = parsed_base._replace(path=parsed_base.path.rstrip("/") + "/" + fact.suffix.lstrip("/")).geturl()
        except ValueError:
            url = None
    try:
        parsed = urlparse(url) if url else None
        port = parsed.port if parsed else None
    except ValueError:
        parsed = None
        port = None
    endpoint = None
    if parsed and parsed.scheme in {"http", "https"} and parsed.hostname:
        endpoint = {"kind": "http_endpoint", "scheme": parsed.scheme, "host": parsed.hostname,
                    "port": port, "evidence": evidence.copy()}
    detail = {"method": fact.method, "path": None, "library": fact.library}
    if fact.path_known:
        if endpoint:
            detail["path"] = parsed.path or "/"
        elif fact.address and _relative_address(fact.address) and "${" not in fact.address:
            detail["path"] = "/" + (fact.address.rstrip("/") + fact.suffix).lstrip("/")
        elif fact.library == "HttpServiceProxyFactory" and url and _relative_address(url) and "${" not in url:
            detail["path"] = "/" + url.lstrip("/")
        elif fact.suffix.startswith("/"):
            detail["path"] = fact.suffix
    target_id = None
    if endpoint:
        target_id = "http_" + re.sub(r"[^A-Za-z0-9_]+", "_", module + "_" + endpoint["scheme"] + "_" + endpoint["host"] + "_" + str(endpoint["port"] or "")).strip("_")
        if target_id in nodes:
            nodes[target_id]["evidence"].extend(source for source in evidence
                                                if source not in nodes[target_id]["evidence"])
        else:
            nodes[target_id] = endpoint
    edge = {"from": service_id, "to": target_id, "kind": "http_call",
            "resolution": "resolved" if target_id else "unresolved",
            "evidence": evidence, "via": via, "http_call": detail}
    if target_id:
        edge["basis"] = ("configured_address" if fact.property_key or fact.base_property_key or base_template
                         or configured_feign_url else "code_reference")
    if fact.hint:
        edge["target_hint"] = fact.hint
    if service_name_hint:
        edge["_service_name_hint"] = service_name_hint
    if entry:
        edge["entry_api"] = entry
    edges.append(edge)
    from sade_code_worker.scan.ir import SPRING_RECORDER
    if (recorder := SPRING_RECORDER.get()) is not None:
        recorder.call(fact, module, nodes[service_id]["name"] if service_id in nodes else service_id, edge, config,
                      compose, profiles)


def _append_jdbc_edges(fact: JdbcCallFact, module: str, service_id: str,
                       db_targets: list[tuple[str, list[dict]]], db_evidence: list[dict],
                       db_resolved: bool, via: list[dict], entry: dict | None,
                       nodes: dict[str, dict], edges: list[dict]) -> None:
    detail = {"technology": fact.technology, "execution": fact.execution,
              "operation": fact.operation, "tables": fact.tables}
    if isinstance(fact, ReactiveRepositoryFact):
        detail.update(repository_call=fact.execution, entity_type=fact.entity_name)
    if fact.statements is not None:
        detail["statements"] = fact.statements
    if fact.query:
        detail["query"] = fact.query
    targets = db_targets
    if fact.technology != "mongodb" and any(nodes[key].get("system") == "mongodb" for key, _ in targets):
        targets, db_evidence = [], []
    resolved = db_resolved
    if fact.direct_connection:
        parse_database = r2dbc_database if fact.technology == "r2dbc" else _direct_jdbc_database
        direct_node = parse_database(fact.address) if fact.address else None
        targets = []
        resolved = direct_node is not None
        if direct_node:
            existing = next((node_id for node_id, node in nodes.items()
                             if node.get("kind") == "database"
                             and all(node.get(key) == direct_node[key]
                                     for key in ("system", "host", "port", "name"))), None)
            db_id = existing or ("database_" + re.sub(
                r"[^A-Za-z0-9_]+", "_", module + "_" +
                str(direct_node["host"]) + "_" + str(direct_node["name"])
                + "_" + str(direct_node["port"])).strip("_"))
            direct_evidence = [fact.connection_evidence] if fact.connection_evidence else []
            nodes.setdefault(db_id, {**direct_node, "evidence": direct_evidence})
            targets = [(db_id, direct_evidence)]
    for db_id, target_evidence in (targets or [(None, db_evidence if not fact.direct_connection else [])]):
        evidence = [fact.evidence]
        evidence.extend(source for source in fact.table_sources or [] if source not in evidence)
        if fact.connection_evidence and fact.connection_evidence not in evidence:
            evidence.append(fact.connection_evidence)
        evidence.extend(source for source in target_evidence if source not in evidence)
        edge = {"from": service_id, "to": db_id, "kind": "database_access",
                "resolution": ("resolved" if resolved else "candidate") if db_id else "unresolved",
                "evidence": evidence, "via": via, "database": detail}
        if db_id:
            edge["basis"] = "code_reference" if fact.direct_connection else "configured_address"
        if entry:
            edge["entry_api"] = entry
        edges.append(edge)


def _statement_details(query: dict | None, operation: str | None,
                       tables: list[dict] | None) -> list[dict]:
    if query and query.get("language") == "sql":
        return analyze_sql(query["statement"])
    access = operation if operation in {"read", "write", "read_write"} else None
    known = [{**table, "access": access} for table in tables] if tables and access else None
    if query and query.get("language") == "jpql":
        parsed = analyze_sql(query["statement"])
        if len(parsed) == 1:
            complete = bool(known and parsed[0]["tables_complete"]
                            and len(parsed[0]["tables"] or []) == len(known))
            statement = {"command": parsed[0]["command"], "tables_complete": complete,
                         "tables": known}
            if known and not complete:
                statement["tables_incomplete_reason"] = "unresolved_mapping"
            return [statement]
    statement = {"command": None, "tables_complete": False, "tables": known}
    if known:
        statement["tables_incomplete_reason"] = "unresolved_query"
    return [statement]


def _append_mybatis_edges(fact: MyBatisCallFact, call_ref: dict, service_id: str,
                          db_targets: list[tuple[str, list[dict]]], db_evidence: list[dict],
                          db_resolved: bool, via: list[dict], entry: dict | None,
                          nodes: dict[str, dict], edges: list[dict]) -> None:
    detail = {"technology": "mybatis", "execution": fact.execution,
              "operation": fact.operation, "tables": fact.tables}
    detail["statements"] = _statement_details(fact.query, fact.operation, fact.tables)
    if fact.query:
        detail["query"] = fact.query
    targets = [(db_id, evidence) for db_id, evidence in db_targets
               if nodes[db_id].get("system") != "mongodb"]
    if len(targets) != len(db_targets):
        db_resolved, db_evidence = False, []
    for db_id, target_evidence in (targets or [(None, db_evidence)]):
        sources = []
        for source in [call_ref, *fact.sources, *target_evidence]:
            if source not in sources:
                sources.append(source)
        edge = {"from": service_id, "to": db_id, "kind": "database_access",
                "resolution": ("resolved" if db_resolved else "candidate") if db_id else "unresolved",
                "evidence": sources, "via": via, "database": detail}
        if db_id:
            edge["basis"] = "configured_address"
        if entry:
            edge["entry_api"] = entry
        edges.append(edge)


def _append_jpa_edges(fact: JpaCallFact, call_ref: dict, module: str, service_id: str,
                      db_targets: list[tuple[str, list[dict]]], db_evidence: list[dict],
                      db_resolved: bool, via: list[dict], entry: dict | None,
                      nodes: dict[str, dict], edges: list[dict], config: ConfigIndex,
                      compose: ComposeIndex, profiles: ProfileContext | None, *, boot_jpa: bool = False) -> None:
    tables, table_sources = _physical_table(fact.entity, module, config, compose, profiles)
    jpql_statement = None
    if fact.command or (fact.query and fact.query.get("language") == "jpql"):
        mapped = []
        complete = fact.jpql_complete
        table_sources = []
        for entity, access in fact.jpql_refs:
            physical, sources = _physical_table(entity, module, config, compose, profiles,
                                                boot_jpa=boot_jpa and fact.command is not None)
            if physical is None:
                complete = False
                continue
            for table in physical:
                mapped.append({**table, "access": access})
            table_sources.extend(source for source in sources if source not in table_sources)
        mapped.extend(fact.jpql_join_tables)
        command = fact.command
        if command is None:
            parsed = analyze_sql(fact.query["statement"])
            command = parsed[0]["command"] if len(parsed) == 1 else None
        jpql_statement = {"command": command,
                          "tables_complete": complete,
                          "tables": mapped or None}
        if mapped and not complete:
            jpql_statement["tables_incomplete_reason"] = "unresolved_mapping"
        tables = [{key: item[key] for key in ("name", "schema") if key in item}
                  for item in mapped] if complete else None
    detail = {"technology": fact.technology, "execution": fact.execution,
              "operation": fact.operation, "tables": fact.tables or tables}
    detail["statements"] = [jpql_statement] if jpql_statement else _statement_details(
        fact.query, fact.operation, detail["tables"])
    if fact.entity:
        detail["entity_type"] = fact.entity.name
    if fact.query:
        detail["query"] = fact.query
    targets = [(db_id, evidence) for db_id, evidence in db_targets
               if nodes[db_id].get("system") != "mongodb"]
    if len(targets) != len(db_targets):
        db_resolved, db_evidence = False, []
    for db_id, target_evidence in (targets or [(None, db_evidence)]):
        sources = []
        for source in [call_ref, *fact.sources, *table_sources, *target_evidence]:
            if source not in sources:
                sources.append(source)
        edge = {"from": service_id, "to": db_id, "kind": "database_access",
                "resolution": ("resolved" if db_resolved else "candidate") if db_id else "unresolved",
                "evidence": sources, "via": via, "database": detail}
        if db_id:
            edge["basis"] = "configured_address"
        if entry:
            edge["entry_api"] = entry
        edges.append(edge)


def _bean_active_state(candidate: JavaClass, profiles: ProfileContext | None,
                       config: ConfigIndex | None, module: str | None) -> bool | None:
    """Exclude a bean only when the selected configuration disproves its condition."""
    result = True
    for name, raw, _ in candidate.annotations:
        if name == "Profile":
            values = _literal_strings(raw)
            states = [profiles.is_active(value) if profiles else None for value in values]
            state = True if True in states else None if None in states or not states else False
        elif name == "ConditionalOnProperty" and config is not None and module is not None:
            from sade_code_worker.scan.spring_boot.kotlin_native import annotation_arguments
            named, positional = annotation_arguments(raw)
            names = named.get("name") or named.get("value") or positional
            prefix = (named.get("prefix") or [""])[0] or ""
            expected = (named.get("havingValue") or [None])[0]
            states = []
            for item in names:
                if not item:
                    states.append(None)
                    continue
                key = ".".join(part for part in (prefix.strip("."), item) if part)
                facts = config.values(module, key)
                if not facts or profiles is None:
                    states.append(None)
                    continue
                value, known = profiles.select(facts)
                states.append((value == expected if expected else str(value).lower() != "false")
                              if known and value is not None else None)
            state = False if False in states else None if None in states or not states else True
        elif name.startswith("Conditional"):
            state = None
        else:
            continue
        if state is False:
            return False
        if state is None:
            result = None
    return result


def _implementations(target: JavaClass, owner: JavaClass, current: JavaMethod, receiver: Node | None,
                     classes: dict, reachable: set[str], application: ApplicationContext | None,
                     profiles: ProfileContext | None = None, config: ConfigIndex | None = None,
                     module: str | None = None
                     ) -> tuple[list[JavaClass], list[dict], str | None]:
    """The beans behind an interface-typed call: the injected field's @Qualifier / @Primary / name candidate, else every
    implementation in the scan (@Profile / @Conditional ones too: which one runs is configuration). Returns
    (classes, evidence, issue code): CALL_TARGET_SEVERAL when more than one is followed."""
    if target.dependency is not None:
        reachable = {target.module}
        application = None  # dependency classes are outside the source repository's module graph
    implementations = [candidate for candidate in classes.values()
                       if candidate.module in reachable
                       and (target.dependency is None or any(
                           name in {"Component", "Service", "Repository"} for name, _, _ in candidate.annotations))
                       and (application is None or application.scans(candidate) is not False)
                       and any(_resolve_class(classes, candidate, interface) is target for interface in candidate.interfaces)]
    if profiles is not None:
        implementations = [candidate for candidate in implementations
                           if _bean_active_state(candidate, profiles, config, module) is not False]
    chosen, evidence, requires_qualifier = None, [], False
    if receiver is not None:
        eligible = implementations if all(application is None or application.scans(candidate) is True
                                          for candidate in implementations) else []
        chosen, evidence, requires_qualifier = spring_field_candidate(owner, current, receiver, eligible, classes)
    if chosen is not None:
        uncertain = _bean_active_state(chosen, profiles, config, module) is not True
        if uncertain and not requires_qualifier and len(implementations) > 1:
            # @Primary on a bean that may not be active: when it is not, another implementation is injected
            return [chosen, *(item for item in implementations if item is not chosen)], evidence, "CALL_TARGET_SEVERAL"
        return [chosen], evidence, None
    if requires_qualifier or not implementations:
        return [], [], "CALL_TARGET_UNRESOLVED"
    return implementations, [], "CALL_TARGET_SEVERAL" if len(implementations) > 1 else None


def _querydsl_fragment(repo: JavaClass, name: str, call: Node, owner: JavaClass, current: JavaMethod,
                       classes: dict, types: ExpressionTypes, reachable: set[str],
                       application: ApplicationContext | None) -> JavaClass | None:
    """Resolve a Spring Data fragment before treating an inherited method as a derived query."""
    if repo.node is None:
        return None
    declarations = []
    for clause in _children(repo.node, "extends_interfaces"):
        for bases in _children(clause, "type_list"):
            for base in bases.named_children:
                fragment = _resolve_class(classes, repo, _text(base, repo.source))
                if fragment and fragment.kind == "interface_declaration":
                    declarations.extend((fragment, method) for method in overload_candidates(
                        call, owner, current, fragment, name, classes, types))
    if len(declarations) != 1:
        return None
    fragment, declaration = declarations[0]
    if declaration.node.child_by_field_name("body") or any(a == "Query" for a, _, _ in declaration.annotations):
        return None
    implementations, _, _ = _implementations(fragment, owner, current, call.child_by_field_name("object"),
                                             classes, reachable, application)
    if len(implementations) != 1:
        return None
    impl = implementations[0]
    if impl.name not in {repo.name + "Impl", fragment.name + "Impl"}:
        return None
    declaring = types.declaring(impl, name)
    if not declaring:
        return None
    matches = overload_candidates(call, owner, current, declaring, name, classes, types)
    if len(matches) == 1 and any(node.type == "method_invocation"
                                 and querydsl_call(node, declaring, matches[0], classes)
                                 for node in _walk(matches[0].node)):
        return fragment
    return None


def _call_owner(call: Node, owner: JavaClass, current: JavaMethod, classes: dict, types: ExpressionTypes,
                binding: "CompilerCall | None") -> tuple[str | None, JavaClass | None]:
    """(receiver type name, class of the scan that declares the method or is the receiver's type) for a call: the
    receiver's declared type (expression_types), `this` / super and inherited methods, a static import, or a class
    named for a static call. (None, None) when the receiver's type is not known."""
    name = _text(call.child_by_field_name("name"), owner.source)
    receiver = call.child_by_field_name("object")
    if binding:
        return binding.owner.name, binding.owner
    if receiver is None or receiver.type == "this":
        anonymous = _anonymous_class(call, current)
        if anonymous is not None:            # new HashMap<>() {{ put(..) }}: `this` is the anonymous object
            target = _resolve_class(classes, owner, anonymous)
            declaring = types.declaring(target, name) if target is not None else None
            if declaring is not None or target is None:
                return anonymous, declaring
        declaring = types.declaring(owner, name)
        if declaring is None and receiver is None and (imported := types.static_import(owner, name)) is not None:
            return imported.name, types.declaring(imported, name) or imported
        if declaring is None and receiver is None and owner.static_imports.get(name):
            return owner.static_imports[name][0].rsplit(".", 1)[0], None    # import static a.lib.Collectors.toList
        library = [item.removesuffix(".*") for item in owner.static_imports.get("*", [])
                   if not types.in_scan(owner, item.removesuffix(".*"))]
        if declaring is None and receiver is None and library:
            return library[0], None          # not in the class or a class of the scan: a library's static member via *
        return owner.name, declaring or owner
    if receiver.type == "super":
        parent = _resolve_class(classes, owner, owner.superclass) if owner.superclass else None
        return (parent.name, types.declaring(parent, name) or parent) if parent else (owner.superclass, None)
    written = types.of(owner, current, receiver)
    if written is None:
        return None, None
    written = written.removeprefix("static:")
    target = _resolve_class(classes, owner, written)
    if target is not None and target.kind != "interface_declaration":
        target = types.declaring(target, name) or target
    return written, target


def _bean_conditions(implementation: JavaClass, declared: JavaClass) -> list[dict]:
    """The @Profile / @Conditional* an implementation behind an interface carries: the call goes there only when the
    condition holds, so the condition stays on the path (via)."""
    if implementation is declared:
        return []
    refs = []
    for name, raw, line in implementation.annotations:
        if name == "Profile" or name.startswith("Conditional"):
            profile = _annotation_string(raw) if name == "Profile" else None
            refs.append({**implementation.source_ref(line, f"implementation {implementation.name} {raw}"[:200]),
                         **({"profile": profile} if profile else {})})
    return refs


def _anonymous_class(call: Node, current: JavaMethod) -> str | None:
    """The type an anonymous class extends when the call is written in its body (new T() { ... })."""
    node = call.parent
    while node is not None and node != current.node:
        if node.type == "class_body" and node.parent is not None and node.parent.type == "object_creation_expression":
            written = node.parent.child_by_field_name("type")
            return written.text.decode("utf-8", "replace") if written is not None else None
        node = node.parent
    return None


def _generated_accessor(target: JavaClass, name: str) -> bool:
    """getX / isX / setX / x() named after a field or record component: written by Lombok or the compiler, no source."""
    field = re.sub(r"^(?:get|is|set)(?=[A-Z])", "", name)
    field = field[:1].lower() + field[1:] if field != name else name
    return field in target.fields or any(item == field for item, _ in target.record_fields)


def _mapstruct_mapper(target: JavaClass) -> bool:
    """A MapStruct @Mapper interface: the implementation is generated at build time."""
    return any(name == "Mapper" and (target.imports.get("Mapper") == "org.mapstruct.Mapper" or raw.startswith("@org.mapstruct."))
               for name, raw, _ in target.annotations)


def _call_targets(classes: dict[tuple[str, str], JavaClass], reachable: set[str], owner: JavaClass,
                  current: JavaMethod, call: Node, compiler_calls: dict[tuple[str, int, str], CompilerCall],
                  application: ApplicationContext | None = None) -> list[tuple[JavaClass, JavaMethod]]:
    """Methods a source call reaches, decided as the API traversal does: compiler binding when supplied, else the
    receiver type, the injected bean behind an interface, and the overload the argument types select."""
    receiver = call.child_by_field_name("object")
    target_method = _text(call.child_by_field_name("name"), owner.source)
    binding = compiler_calls.get((owner.file, call.start_byte, target_method))
    types = ExpressionTypes(classes)
    _, target = _call_owner(call, owner, current, classes, types, binding)
    if target is None or types.declaring(target, target_method) is None:
        return []
    if target.dependency is not None and owner.dependency != target.dependency:
        if binding is None or binding.owner is not target:
            return []
    if owner.dependency is not None and target.dependency != owner.dependency:
        return []
    owners = [target]
    if target.kind == "interface_declaration":
        owners, _, _ = _implementations(target, owner, current, receiver, classes, reachable, application)
        owners = [types.declaring(item, target_method) or item for item in owners]
    found, missing = [], not owners
    for item in owners:
        if binding:
            matches = [binding.method] if item is binding.owner else binding.overrides(item, classes)
        else:
            matches = overload_candidates(call, owner, current, item, target_method, classes, types)
        missing |= not matches
        for match in matches:
            body = match.node.child_by_field_name("body")
            if item.language == "kotlin":
                from sade_code_worker.scan.spring_boot.kotlin_native import child as kotlin_child
                body = (match.node if match.node.type == "lambda_literal" else
                        kotlin_child(match.node, "function_body"))
            if body and binary_method_available(item, match, classes):
                found.append((item, match))
            else:
                missing = True          # abstract or generated: what it does is not known
    # every implementation / remaining overload is followed; one that cannot be read leaves the call unknown
    return [] if missing else found


def _mark_sink_call(sink_calls: dict, marked, edges: list[dict], owner: JavaClass, call: Node | None):
    """The traversal's previous call made edges (a database or HTTP call): remember that call node, so the privacy
    trace finds the sink by the call itself, not by its line (request.getEmail() written inside jdbc.update(...) on
    the same line is not the sink). Returns the mark for this call."""
    if marked is not None and len(edges) > marked[1]:
        sink_calls.setdefault(marked[0], marked[1])
    return ((owner.file, call.start_byte), len(edges)) if call is not None else None


def _sinks(edges: list[dict], nodes: dict[str, dict], sink_calls: dict[tuple[str, int], int],
           http_sends: dict[tuple[str, int], dict] | None = None) -> dict[tuple[str, int], dict]:
    """Call sites the analyzer already linked to a database or an outbound HTTP target, by (file, call start byte).
    http_sends: outbound HTTP calls this analyzer makes no edge for (a RestTemplate URL that is no string literal: in
    Java the shared IR adds the edge after the privacy trace; in Kotlin no edge is made). Data handed to them leaves
    the service wherever it goes, so they are HTTP sinks too, with the method only; the IR output fills target and path
    where it links the call (ir/output.py _sinks). A site with an edge keeps the edge's sink."""
    out: dict[tuple[str, int], dict] = {}
    for call_site, index in sink_calls.items():
        edge = edges[index]
        site = edge["evidence"][0] if edge.get("evidence") else None
        if not site or not site.get("line"):
            continue
        target = nodes.get(edge["to"]) if edge.get("to") else None
        if edge["kind"] == "database_access":
            detail = edge.get("database") or {}
            call = detail.get("repository_call") or {}
            out.setdefault(call_site, {
                "kind": "database", "operation": detail.get("operation"),
                **({"repository": call["type_name"]} if call.get("type_name") else {}),
                **({"table": detail["tables"][0]["name"]} if detail.get("tables") else {}),
                **({"database": target.get("name") or target.get("host")} if target else {})})
        elif edge["kind"] == "http_call":
            detail = edge.get("http_call") or {}
            out.setdefault(call_site, {
                "kind": "http", "method": detail.get("method"), "path": detail.get("path"),
                **({"target": target.get("name") or target.get("host")} if target else {})})
    for call_site, sink in (http_sends or {}).items():
        out.setdefault(call_site, sink)
    return {key: {k: v for k, v in value.items() if v is not None} for key, value in out.items()}


def analyze(snapshot: SourceSnapshot, config: ConfigIndex, compose: ComposeIndex,
            on_progress: Callable[[float], None] | None = None, *, sensitive_rules: dict | None = None,
            compiler_inputs: tuple[CompilerInput, ...] = (),
            requested_profiles: dict[str, list[str]] | None = None,
            routing_declaration: str | None = None) -> Analysis:
    """requested_profiles: {service_name: ["prod", …]} from the scan request.
    routing_declaration: sade-routing.yml text entered with the scan request (replaces the repository's file)."""
    from sade_code_worker.scan.ir import SPRING_RECORDER, enabled
    if enabled("spring"):           # always true since stage 9: the IR links the calls
        from sade_code_worker.scan.spring_boot import ir_facts
        ir = ir_facts.start()
    else:
        ir = ir_facts = None
        SPRING_RECORDER.set(None)
    generated, generated_issues = generated_sources(snapshot.files)
    extra = [(path, text, module, True) for path, text, module in generated]
    classes, parse_issues = _parse_classes(
        snapshot, (lambda fraction: on_progress(0.25 * fraction)) if on_progress else None, extra)
    project_classes = classes
    stores = data_stores(snapshot.files)
    custom_naming = custom_naming_modules(project_classes)
    applications, gradle_reachable = discover_applications(project_classes, snapshot.files)
    boot_jpa_modules = {app.module for app in applications if "jpa" in stores.get(app.module, set())}
    h2_modules = (embedded_h2_modules(snapshot.files, project_classes)
                  if any(f.key == "spring.datasource.name" for f in config.facts) else set())
    json_modules = mvc_json_modules(snapshot.files, project_classes, gradle_reachable) if applications else set()
    from sade_code_worker.scan.spring_boot.ci_enrichment import pinned_library_classes
    classes = dict(project_classes)
    contexts, ambiguous_sources = [], set()
    for capture in compiler_inputs:
        checked = capture.verification_snapshot(snapshot)
        libraries = pinned_library_classes(checked, capture.build, capture.manifest, capture.attachments)
        contexts.append((capture, checked, libraries))
        for key, clazz in libraries.items():
            if classes.setdefault(key, clazz).source != clazz.source:
                ambiguous_sources.add(key)
    for key in ambiguous_sources:
        del classes[key]
    compiler_calls, compiler_issues, conflicts = {}, [], set()
    for capture, checked, libraries in contexts:
        libraries = {key: clazz for key, clazz in libraries.items() if key not in ambiguous_sources}
        calls, issues = plugin_calls(checked, {**project_classes, **libraries}, capture.build,
                                     capture.manifest, capture.attachments)
        conflicts.update(compiler_calls.keys() & calls.keys())
        compiler_calls.update(calls)
        compiler_issues.extend(issues)
    if conflicts:
        for key in conflicts:
            del compiler_calls[key]
        compiler_issues.append({"code": "COMPILER_PLUGIN_EVIDENCE_PARTIAL", "at": "/edges",
                                "detail": "Compiler modules claimed overlapping source call sites."})
    parse_issues = [*parse_issues, *generated_issues]
    if on_progress:
        on_progress(0.25)
    constants = JavaSymbols(classes)
    jooq_targets = jooq_codegen_targets(snapshot.files)
    jooq_classes = jooq_declarations(snapshot, classes)
    mongo_templates = template_endpoints(project_classes, constants)
    http_clients = SpringHttpClients(project_classes, constants)
    unread_auth = UnreadAuth(snapshot.files, classes)
    security_rules = SecurityRules(classes, constants, config, unread_auth)
    mybatis_index = MyBatisIndex(snapshot.files, classes)
    jpa_index = JpaIndex(classes)
    r2dbc_index = R2dbcIndex(project_classes, constants, config, compose, _operation)
    composed = _composed_annotations(
        snapshot.files, (lambda fraction: on_progress(0.25 + 0.15 * fraction)) if on_progress else None)
    if on_progress:
        on_progress(0.4)
    definitions: dict[str, dict] = {}
    apis: list[dict] = []
    api_history_eligible: list[bool] = []
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    inv_issues = list(parse_issues)
    flow_issues = [*config.issues, *compose.issues, *compiler_issues]
    server_urls: dict[str, dict[str, str]] = {}
    server_issues: dict[str, list[dict[str, str]]] = {}
    openapi_meta: list[dict[str, Any]] = []
    api_conditions: list[dict] = []
    covered_sites: set[tuple[str, int]] = set()
    controller_contexts: list[tuple[str, JavaClass, ApplicationContext | None, list[tuple] | None]] = []
    prefix_rules = path_prefix_rules(project_classes, constants)
    routes, route_problems = functional_routes(project_classes, constants)
    route_mappings: dict[tuple[str, str], list[tuple]] = {}
    route_sources: dict[int, dict] = {}
    for route in routes:
        route_mappings.setdefault((route.owner.file, route.owner.qualified_name), []).append(
            # the handler method is read in its own class's source; the route's file and line are kept apart below
            (route.handler[0], route.handler[1], route.handler[0], route.handler[1], route.method, route.path,
             None, None, []))
        route_sources[id(route_mappings[(route.owner.file, route.owner.qualified_name)][-1])] = {
            "file": route.owner.file, "line": route.line, **({"conditions": route.conditions} if route.conditions else {}),
            **({"loops": route.loops} if route.loops else {}), **({"mount": route.mount} if route.mount else {})}
    for owner, line, reason in route_problems:
        inv_issues.append({"code": "FUNCTIONAL_ROUTE_UNRESOLVED", "at": "/apis", "detail": f"{owner.file}:{line}: {reason}"})
    graph = CallGraph()
    sink_calls: dict[tuple[str, int], int] = {}     # (file, call start byte) -> the first edge that call made
    http_sends: dict[tuple[str, int], dict] = {}    # (file, call start byte) -> HTTP sink of a call made no edge here
    db_bindings: dict[tuple[str, int], tuple] = {}  # (file, call start byte) -> the column each SQL value is bound to
    expression_types = ExpressionTypes(classes)
    implemented_interfaces = {interface.rsplit(".", 1)[-1] for clazz in classes.values() for interface in clazz.interfaces}
    flow_entries: list[tuple[int, dict, JavaClass, JavaMethod, JavaMethod, JavaClass, str]] = []
    code_declarations: list[tuple] = []
    library = LibraryEndpoints(snapshot.files, project_classes, config,
                               lambda module: _service_name(module, config, compose))
    boot_2_apps = {app.source_file for app in applications if (library.boot_version(app) or ())[:1] == (2,)}
    security_rules.boot_version = library.boot_version
    # every application's active profiles before anything reads its settings: a library controller's
    # @ConditionalOnProperty and spring.autoconfigure.exclude are judged with the same profiles as its APIs
    profile_cache: dict[str, ProfileContext] = {}
    for application in applications:
        if application.module not in profile_cache:
            svc_name = _service_name(application.module, config, compose)
            req = (requested_profiles or {}).get(svc_name)
            profile_cache[application.module] = resolve_active_profiles(application.module, config, compose, req)
    library.profile_contexts = profile_cache
    activated: dict[tuple[str, str, str], dict] = {}
    for clazz in classes.values():
        if clazz.dependency is not None:
            continue
        fixed = route_mappings.get((clazz.file, clazz.qualified_name))
        if not fixed and not _controller_kinds(clazz, composed):
            continue
        if not applications:
            controller_contexts.append((clazz.module, clazz, None, fixed))
            continue
        verdicts = []
        for application in applications:
            included = application.scans(clazz)
            verdicts.append(included)
            if included is None:
                inv_issues.append({"code": "APPLICATION_SCAN_UNRESOLVED", "at": "/apis",
                                   "detail": f"Component scan scope of {application.source_file} is unresolved for {clazz.file}"})
                continue
            if not included:
                # outside the component scan, but an auto-configuration, @Import or @EnableX of the application turns it on
                why = library.activation(application, clazz)
                if why is None:
                    continue
                verdicts[-1] = True
                activated[(application.source_file, clazz.file, clazz.name)] = why
            controller_contexts.append((application.module, clazz, application, fixed))
        if all(verdict is False for verdict in verdicts):
            # Every application rules the controller out: say so, so an empty result is not read as "no APIs".
            inv_issues.append({"code": "CONTROLLER_NOT_IN_APPLICATION", "at": "/apis",
                               "detail": f"No application in the scan includes {clazz.file}; candidates: " +
                                         ", ".join(app.source_file for app in applications)})
    inactive_apis: list[dict] = []
    for context_index, (module, clazz, application, fixed) in enumerate(controller_contexts):
        if on_progress:
            on_progress(0.4 + 0.4 * context_index / len(controller_contexts))
        if module not in profile_cache:
            svc_name = _service_name(module, config, compose)
            req = (requested_profiles or {}).get(svc_name)
            profile_cache[module] = resolve_active_profiles(module, config, compose, req)
        pctx = profile_cache[module]
        json_default = (
            application is not None and module in json_modules
            and "RestController" in _controller_kinds(clazz, composed)
            and not config.values(module, "spring.autoconfigure.exclude")
            and not any(str(fact.value).lower() != "jackson"
                        for key in ("spring.mvc.converters.preferred-json-mapper",
                                    "spring.http.converters.preferred-json-mapper")
                        for fact in config.values(module, key))
        )
        candidates = _service_candidates(module, config, compose)
        chosen = choose(candidates)
        service_name = chosen.name
        if chosen.kind == "folder":
            inv_issues.append({"code": "SERVICE_NAME_FALLBACK", "at": "/apis",
                               "detail": f"Using module name for service in {module}"})
        if service_name not in server_urls and service_name not in server_issues:
            server, issues = _server_for_module(module, service_name, config, compose, pctx)
            if server:
                server_urls[service_name] = server
            if issues:
                server_issues[service_name] = issues
        if ir is not None:
            ir.service(service_name, module, server_urls.get(service_name), config, compose)
        service_id = "service_" + re.sub(r"[^A-Za-z0-9_]+", "_", module + "_" + service_name).strip("_")
        evidence = ([{"file": application.source_file, "line": application.source_line}]
                    if application else []) + [clazz.source_ref()]
        node = nodes.setdefault(service_id, {"kind": "service", "name": service_name, "evidence": evidence})
        if other_names := name_aliases(service_name, candidates):
            node.setdefault("aliases", other_names)
        db_nodes, db_evidence, db_resolved = _database(
            module, config, compose, gradle_reachable.get(module, {module}), pctx=pctx, embedded_h2=module in h2_modules)
        if db_nodes and not db_resolved:
            flow_issues.append({"code": "DATABASE_CANDIDATE", "at": "/nodes",
                                "detail": f"Multiple or conditional datasource destinations for {module}"})
        elif not db_resolved:
            flow_issues.append({"code": "DATABASE_UNRESOLVED", "at": "/nodes", "detail": f"Datasource destination unresolved for {module}"})
        db_targets = []
        for db_node in db_nodes:
            db_id = _database_node_id(module, db_node, nodes)
            nodes[db_id] = db_node
            db_targets.append((db_id, db_node["evidence"]))
        kinds = _controller_kinds(clazz, composed)
        mappings, mapping_issues = controller_mappings(clazz, classes, constants, composed) if kinds else ([], [])
        mappings = [*mappings, *(fixed or [])]       # a controller may also declare RouterFunction beans
        inv_issues.extend(mapping_issues)
        in_scope = ((lambda owner: application.scans(owner) is True) if application is not None
                    else (lambda owner: owner.module == clazz.module))
        prefix, prefix_known = prefix_for(clazz, prefix_rules, in_scope, classes, composed) if kinds else (None, True)
        if not prefix_known:
            inv_issues.append({"code": "PATH_PREFIX_UNRESOLVED", "at": "/apis",
                               "detail": f"{prefix.text} at {prefix.owner.file}:{prefix.line} is not statically known; "
                                         f"paths of {clazz.file} are listed without it"})
        data_rest_base, data_rest_known = (
            _single_setting(module, config, "spring.data.rest.base-path", "spring.data.rest.basePath")
            if kinds & _DATA_REST_CONTROLLERS else ("", True))
        if not data_rest_known:
            inv_issues.append({"code": "DATA_REST_BASE_PATH_UNRESOLVED", "at": "/apis",
                               "detail": f"Multiple or conditional spring.data.rest.base-path for {clazz.file}"})
        for mapping_index, mapping in enumerate(mappings):
            method_owner, method, api_owner, api_method, method_name, api_path, type_path, method_path, type_owners = mapping
            if on_progress:
                on_progress(0.4 + 0.4 * (context_index + mapping_index / len(mappings)) / len(controller_contexts))
            original_path = api_path
            route_source = route_sources.get(id(mapping)) if fixed else None
            if route_source is None:      # annotated mappings: the stable definitions of code_evidence.json
                code_declarations.extend((module, *row) for row in extract_declaration(
                    module, clazz, method_owner, method, api_owner, api_method, method_name, original_path,
                    type_path, method_path, type_owners, classes, constants, composed))
            if data_rest_base and route_source is None:
                api_path = _join_path(data_rest_base, api_path)
            if prefix is not None and prefix_known and route_source is None:   # addPathPrefix is for annotated controllers
                api_path = _join_path(prefix.prefix, api_path)
            path_sources = []
            path_profiles: list[dict] = []    # keys read as with no active profile (spring_config._default_profile_value)
            if application is not None:
                api_path, path_sources = resolve_mapping_path(api_path, config, compose, module, pctx,
                                                              default_profile=path_profiles)
                path_profiles = list({item["key"]: item for item in path_profiles}.values())
            if application is not None and api_path is None and original_path is not None and "${" in original_path:
                location = ", ".join(f"{source['file']}:{source['line']}" for source in path_sources)
                candidates = "; ".join(
                    f"{item['key']} is set only in profiles: " + ", ".join(
                        f"{value['profile']}={value['value']} ({value['file']}:{value['line']})"
                        for value in item["profiles"])
                    for item in path_profiles if item["value"] is None)
                inv_issues.append({"code": "MAPPING_CONFIG_UNRESOLVED",
                                   "at": f"/apis/{len(apis)}/path",
                                   "detail": f"Cannot resolve mapping in {module} at {method_owner.file}:{method.node.start_point.row + 1}"
                                             + (f" using {location}" if location else "")
                                             + (f" (no profile chosen; {candidates})" if candidates else "")})
            path_profiles = [item for item in path_profiles if api_path is not None and item["value"] is not None]
            if path_profiles:
                inv_issues.append({"code": "MAPPING_PROFILE_DEPENDENT",
                                   "at": f"/apis/{len(apis)}/path",
                                   "detail": f"{api_path} uses the values Spring reads with no active profile: " + "; ".join(
                                       f"{item['key']}={item['value']} ({item['file']}:{item['line']}), other profiles: "
                                       + ", ".join(f"{value['profile']}={value['value']} ({value['file']}:{value['line']})"
                                                   for value in item["profiles"])
                                       for item in path_profiles)})
            if route_source is not None:
                # the handler reads a ServerRequest: its request and response contract is not analysed
                parameters, body, unannotated, meta = [], {"state": "unresolved"}, False, {"parameters_required": []}
            else:
                parameters, body, unannotated, meta = _parameters(api_method, api_owner, classes, definitions)
                for parameter in parameters:
                    if application is not None and "${" in parameter["name"]:
                        name, _ = resolve_config_text(parameter["name"], config, compose, module, pctx)
                        if name:
                            parameter["name"] = name.lower() if parameter["in"] == "header" else name
                        else:
                            inv_issues.append({"code": "PARAMETER_CONFIG_UNRESOLVED",
                                               "at": f"/apis/{len(apis)}/fields/request/parameters",
                                               "detail": f"Cannot resolve parameter {parameter['name']} in {module} "
                                                         f"at {method_owner.file}:{method.node.start_point.row + 1}"})
            if api_path:
                bound_paths = {item["name"] for item in parameters if item["in"] == "path"}
                for path_name in re.findall(r"\{([^}:]+)(?::[^}]+)?\}", api_path):
                    if path_name not in bound_paths:
                        parameters.append({"in": "path", "name": path_name,
                                           "schema": {"type": "string", "state": "unresolved"}})
                        meta["parameters_required"].append(True)
                        bound_paths.add(path_name)
            response = (_response(api_method, api_owner, classes, definitions, expression_types, problem_json=json_default)
                        if route_source is None else
                        [{"status_code": None, "headers": None, "body": {"state": "unresolved"}}])
            if json_default:
                meta["infer_request_json"] = implicit_json_allowed(api_method, api_owner, "consumes")
                if implicit_json_allowed(api_method, api_owner, "produces"):
                    meta["infer_response_json_count"] = len(response or [])
            access = _access(method_owner, method, composed)
            access_declarations = _access(method_owner, method, composed, scope_prefix="handler")
            if api_method is not method:
                access.extend(_access(api_owner, api_method, composed))
                access_declarations.extend(_access(api_owner, api_method, composed, scope_prefix="route"))
            api = {"service": {"name": service_name}, "method": method_name, "path": api_path,
                   "fields": {"request": {"parameters": parameters, "body": body}, "responses": response},
                   "code": {"file": method_owner.file, "line": method.node.start_point.row + 1,
                            "handler": method.name, "access": access,
                            "access_declarations": {"schema_version": "code-access-declarations-v1",
                                                    "items": access_declarations}}}
            auth_evidence, openapi_security = security_rules.evidence(
                    application, module, api_path, method_name, access_declarations,
                    servlet_path=bool(config.values(module, "spring.mvc.servlet.path")),
                    boot_2=application is not None and application.source_file in boot_2_apps)
            if auth_evidence:
                api["code"]["auth_evidence"] = auth_evidence
            if openapi_security:
                meta["security"] = openapi_security
            if method_owner.language == "kotlin":
                api["code"]["language"] = "kotlin"
            if application is not None and (why := activated.get((application.source_file, clazz.file, clazz.name))):
                api["code"]["registration"] = {"kind": "library-controller", **why}
            if api_owner.generated:
                api["code"]["registration"] = {"kind": "openapi-generated", "spec": {
                    "file": api_owner.file, "line": api_method.node.start_point.row + 1}}
            if route_source is not None:
                api["code"].update(file=route_source["file"], line=route_source["line"])
                api["code"]["registration"] = {"kind": "functional-route", "handler": {
                    "file": method_owner.file, "line": method.node.start_point.row + 1, "name": method.name},
                    **({"conditions": route_source["conditions"]} if "conditions" in route_source else {}),
                    **({"loops": route_source["loops"]} if "loops" in route_source else {}),
                    **({"mount": route_source["mount"]} if "mount" in route_source else {})}
            if prefix is not None and prefix_known and original_path is not None and route_source is None:
                api["code"]["path_prefix"] = {"prefix": prefix.prefix, "file": prefix.owner.file, "line": prefix.line}
            if path_profiles:
                api["code"]["path_profile"] = {"profile": "default", "settings": path_profiles}
            if deprecated := _deprecated(((method_owner, method.annotations), (api_owner, api_method.annotations),
                                          (clazz, clazz.annotations), (method_owner, method_owner.annotations),
                                          (api_owner, api_owner.annotations))):
                api["code"]["deprecated"] = deprecated
            apis.append(api)
            api_history_eligible.append(method_owner is api_owner and method is api_method
                                        and original_path is not None and "${" not in original_path)
            conditions = list(dict.fromkeys(
                (name, owner.file, line)
                for owner, annotations in ((clazz, clazz.annotations),
                                           (method_owner, method.annotations),
                                           (api_owner, api_method.annotations))
                for name, _, line in annotations
                if name == "Profile" or name.startswith("Conditional")
            ))
            profile_inactive = False
            if not pctx.unknown:
                for owner, annotations in ((clazz, clazz.annotations),
                                           (method_owner, method.annotations),
                                           (api_owner, api_method.annotations)):
                    for name, raw, line in annotations:
                        if name != "Profile":
                            continue
                        values = _annotation_attribute(raw, "value") or _literal_strings(raw)
                        for expr in values:
                            result = pctx.is_active(str(expr))
                            if result is False:
                                profile_inactive = True
                                break
                        if profile_inactive:
                            break
                    if profile_inactive:
                        break
            if profile_inactive:
                inactive_apis.append({
                    "service": api.get("service", {}).get("name"), "method": method_name, "path": api_path,
                    "reason": "profile", "profiles": sorted(pctx.profiles),
                    "file": method_owner.file, "line": method.node.start_point.row + 1})
                apis.pop()
                api_history_eligible.pop()
                continue
            if conditions:
                declarations = ", ".join(f"@{name} at {file}:{line}" for name, file, line in conditions)
                inv_issues.append({"code": "API_CONDITIONAL", "at": f"/apis/{len(apis)-1}",
                                   "detail": f"Activation depends on runtime configuration: {declarations}"})
            openapi_meta.append(meta)
            api_conditions.append(mapping_conditions(clazz.annotations, api_method.annotations))
            if ir is not None:
                ir.api(len(apis) - 1, api, service_name, module, original_path, type_path, method_path,
                       prefix if prefix is not None and prefix_known else None, data_rest_base,
                       route_source is not None, conditions, api_conditions[-1], application is not None, config,
                       compose, pctx)
            if unannotated:
                inv_issues.append({"code": "PARAMETERS_PARTIAL", "at": f"/apis/{len(apis)-1}/fields/request/parameters",
                                   "detail": f"Unannotated parameters in {method_owner.file}:{method.node.start_point.row + 1}"})
            if api_path is None or method_name is None:
                missing = "path" if api_path is None else "method"
                inv_issues.append({"code": "API_MAPPING_UNRESOLVED",
                                   "at": f"/apis/{len(apis)-1}/{missing}",
                                   "detail": f"Mapping unresolved at {method_owner.file}:{method.node.start_point.row + 1}"})
            entry = {"method": method_name, "path": api_path} if method_name and api_path else None
            graph.entry(method_owner, method, service_name, {"service": service_name, **entry} if entry else None)
            if entry:
                flow_entries.append((len(apis) - 1, {"service": service_name, **entry}, method_owner, method, api_method,
                                     clazz, module))
            # Explore consumed publishers first, so an ignored invocation cannot mark the same
            # helper seen before a wrapper returns it. Still visit ignored calls for eager effects.
            # An inherited method can use a different repository for each concrete receiver.
            discarded: list[_Visit] = []
            queue: list[_Visit] = [
                (method_owner, method, [], frozenset(), frozenset(), clazz if method_owner is not clazz else None)]
            # Kotlin top-level functions reached from source (auditEmail(r.email), r.email.normalized()) wait until the
            # rest is walked, so they take only what is left of the call limit and never push out a call followed before
            later: list[_Visit] = []
            seen: set[tuple[str, int, frozenset[str], frozenset[Node], int]] = set()
            thrown_facts: list[tuple[str | None, JavaClass, Node]] = []
            while queue or later or discarded:
                result_used = bool(queue or later)
                owner, current, via, caught_context, excluded, subclass = (queue or later or discarded).pop(0)
                key = (owner.file, current.node.start_byte, caught_context, excluded, id(subclass))
                if key in seen:
                    continue
                seen.add(key)
                if len(seen) > 100:
                    flow_issues.append({"code": "CALL_LIMIT", "at": "/edges", "detail": f"Call graph limit at {clazz.file}"})
                    break
                body_node = current.node.child_by_field_name("body")
                if owner.language == "kotlin":
                    from sade_code_worker.scan.spring_boot.kotlin_native import child as kotlin_child
                    body_node = (current.node if current.node.type == "lambda_literal"
                                 else kotlin_child(current.node, "function_body"))
                if body_node is None:
                    continue
                try:                      # a Kotlin function the scan fails on costs only what it reads there
                    exceptions = _thrown_exceptions(current, owner, expression_types)
                    thrown_facts.extend((type_name, owner, throw_node)
                                        for type_name, throw_node, local_catches in exceptions
                                        if type_name is None or not any(
                                            _exception_distance(type_name, caught, owner, classes) is not None
                                            for caught in caught_context | local_catches))
                except Exception as error:
                    if owner.language != "kotlin":
                        raise
                    flow_issues.append({"code": "KOTLIN_ANALYSIS_ERROR", "at": "/edges",
                                        "detail": f"{owner.file}:{current.node.start_point.row + 1}: exceptions thrown "
                                                  f"in {current.name} are not read ({type(error).__name__})"})
                next_via = via + [owner.source_ref(current.node.start_point.row + 1, current.name)]
                if owner.language == "kotlin":
                    from sade_code_worker.scan.spring_boot.kotlin_native import calls as kotlin_calls
                    from sade_code_worker.scan.spring_boot.kotlin_native import fluent_http as kotlin_fluent_http
                    from sade_code_worker.scan.spring_boot.kotlin_native import method_candidates as kotlin_candidates
                    from sade_code_worker.scan.spring_boot.kotlin_native import receiver_type as kotlin_receiver_type
                    from sade_code_worker.scan.spring_boot.kotlin_native import top_level_call as kotlin_top_level_call
                    from sade_code_worker.scan.spring_boot.kotlin_native import extension_call as kotlin_extension_call
                    from sade_code_worker.scan.spring_boot.kotlin_native import (
                        shadowed_by_import as kotlin_shadowed_by_import)
                    try:
                        for native_call in kotlin_calls(body_node, owner.source):
                            call_node = native_call.node
                            call_ref = owner.source_ref(native_call.site_line)
                            receiver_type = kotlin_receiver_type(owner, current, native_call.receiver, classes,
                                                                 site=call_node, name=native_call.name)
                            target = _resolve_class(classes, owner, receiver_type) if receiver_type else None
                            method_name = native_call.name
                            if not method_name:
                                continue
                            binding = compiler_calls.get((owner.file, native_call.site_byte, method_name))
                            if binding:
                                target = binding.owner
                            qualified_type = owner.imports.get(receiver_type, receiver_type)
                            fluent = kotlin_fluent_http(native_call, owner, current, classes)
                            if fluent:
                                # a URI the source does not give keeps the call, its path unknown (as in Java)
                                fact = HttpCallFact(fluent.verb, fluent.library, fluent.address, None, "",
                                                    fluent.address is not None,
                                                    [call_ref, *(ref for ref in fluent.evidence if ref != call_ref)],
                                                    base_url=fluent.base_url, base_property_key=fluent.base_property_key)
                                covered_sites.add((owner.file, native_call.site_byte))
                                edge_index = len(edges)
                                _append_http_edge(fact, module, service_id, next_via, entry,
                                                  config, compose, nodes, edges, profile_cache.get(module))
                                if len(edges) > edge_index:
                                    sink_calls.setdefault((owner.file, native_call.site_byte), edge_index)
                                continue
                            if (qualified_type in {"jakarta.persistence.EntityManager", "javax.persistence.EntityManager"}
                                    and method_name in {"persist", "merge", "remove", "find", "refresh"}):
                                entity_type = None
                                if native_call.arguments:
                                    first_arg = native_call.arguments[0]
                                    argument_name = _text(first_arg, owner.source)
                                    entity_type = next((kind for name, kind, _ in current.params
                                                        if name == argument_name), None)
                                    if entity_type is None and first_arg.type == "call_expression":
                                        callee_name = _text(first_arg.named_children[0], owner.source)
                                        entity_type = callee_name if callee_name[:1].isupper() else None
                                    if entity_type is None and "::class" in argument_name:
                                        entity_type = argument_name.split("::class", 1)[0]
                                entity = _resolve_class(classes, owner, entity_type) if entity_type else None
                                fact = JpaCallFact("jpa", "read" if method_name in {"find", "refresh"} else "write",
                                                   None, None,
                                                   {"type_name": "EntityManager", "method_name": method_name},
                                                   entity, [call_ref])
                                covered_sites.add((owner.file, native_call.site_byte))
                                edge_index = len(edges)
                                _append_jpa_edges(fact, call_ref, module, service_id, db_targets, db_evidence,
                                                  db_resolved, next_via, entry, nodes, edges, config, compose,
                                                  profile_cache.get(module))
                                if len(edges) > edge_index:
                                    sink_calls.setdefault((owner.file, native_call.site_byte), edge_index)
                                continue
                            http_methods = {"getForObject": "GET", "getForEntity": "GET",
                                            "postForObject": "POST", "postForEntity": "POST",
                                            "put": "PUT", "delete": "DELETE"}
                            if receiver_type == "RestTemplate" and (verb := rest_template_verb(receiver_type, method_name)):
                                # sent whatever form its URL has: a privacy HTTP sink even with no edge (as in Java)
                                http_sends.setdefault((owner.file, native_call.site_byte), {"kind": "http", "method": verb})
                            if (receiver_type == "RestTemplate" and method_name in http_methods
                                    and native_call.arguments and native_call.arguments[0].type == "string_literal"):
                                address = _literal_strings(_text(native_call.arguments[0], owner.source))
                                if address:
                                    fact = HttpCallFact(http_methods[method_name], "RestTemplate", address[0],
                                                        None, "", True, [call_ref])
                                    covered_sites.add((owner.file, native_call.site_byte))
                                    edge_index = len(edges)
                                    _append_http_edge(fact, module, service_id, next_via, entry,
                                                      config, compose, nodes, edges, profile_cache.get(module))
                                    if len(edges) > edge_index:
                                        sink_calls.setdefault((owner.file, native_call.site_byte), edge_index)
                                    continue
                            if (qualified_type in {"org.springframework.jdbc.core.JdbcTemplate",
                                                   "org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate"}
                                    and method_name in {"query", "queryForList", "queryForObject", "queryForMap",
                                                        "update", "batchUpdate", "execute", "call", "stream"}):
                                statement = (_text(native_call.arguments[0], owner.source).strip('"')
                                             if native_call.arguments and native_call.arguments[0].type == "string_literal"
                                             else None)
                                statements = analyze_sql(statement) if statement else None
                                operation = operation_of_statements(statements) if statements else None
                                jdbc = JdbcCallFact(operation, physical_tables(statements) if statements else None,
                                                    {"language": "sql", "statement": statement} if statement else None,
                                                    call_ref, "jdbc_template",
                                                    {"type_name": receiver_type, "method_name": method_name},
                                                    statements=statements)
                                covered_sites.add((owner.file, native_call.site_byte))
                                edge_index = len(edges)
                                _append_jdbc_edges(jdbc, module, service_id, db_targets, db_evidence, db_resolved,
                                                   next_via, entry, nodes, edges)
                                if len(edges) > edge_index:
                                    sink_calls.setdefault((owner.file, native_call.site_byte), edge_index)
                                continue
                            top_level = None
                            shadowed = (native_call.receiver is None and binding is None and target is not None and
                                        kotlin_shadowed_by_import(classes, owner, current, call_node, method_name))
                            if native_call.receiver is None and binding is None and (
                                    target is None or shadowed or
                                    not kotlin_candidates(target, method_name, len(native_call.arguments),
                                                          native_call.argument_names)):
                                # auditEmail(r.email): a top-level function no implicit receiver has a member for
                                top_level = kotlin_top_level_call(classes, owner, current, call_node, method_name,
                                                                  len(native_call.arguments), native_call.argument_names,
                                                                  gradle_reachable.get(module, {module}))
                                target = top_level[0] if top_level else None if shadowed else target
                            if target is None and binding is None and receiver_type and not shadowed:
                                # r.email.normalized(): an extension of a type outside the scan (fun String.normalized())
                                top_level = kotlin_extension_call(classes, owner, receiver_type, method_name,
                                                                  len(native_call.arguments), native_call.argument_names,
                                                                  gradle_reachable.get(module, {module}))
                                target = top_level[0] if top_level else None
                            if target is None:
                                continue
                            matches = ([binding.method] if binding else [top_level[1]] if top_level else
                                       kotlin_candidates(target, method_name, len(native_call.arguments),
                                                         native_call.argument_names))
                            if not matches and not binding:
                                extensions = [(candidate, item) for candidate in classes.values()
                                              if candidate.kind == "kotlin_file" and candidate.module in
                                              gradle_reachable.get(module, {module})
                                              for item in candidate.methods.get(method_name, ())
                                              if item.extension_receiver and
                                              item.extension_receiver.rsplit(".", 1)[-1] == target.name and
                                              item in kotlin_candidates(candidate, method_name,
                                                                        len(native_call.arguments),
                                                                        native_call.argument_names)]
                                if len(extensions) == 1:
                                    target, extension = extensions[0]
                                    matches = [extension]
                            mapper = mybatis_index.mapper_call(target, method_name, matches)
                            if mapper:
                                covered_sites.add((owner.file, native_call.site_byte))
                                edge_index = len(edges)
                                _append_mybatis_edges(mapper, call_ref, service_id, db_targets, db_evidence,
                                                      db_resolved, next_via, entry, nodes, edges)
                                if len(edges) > edge_index:
                                    sink_calls.setdefault((owner.file, native_call.site_byte), edge_index)
                                continue
                            if any(name == "FeignClient" for name, _, _ in target.annotations):
                                feign = _feign_call(target, matches[0], call_ref, constants) if len(matches) == 1 else None
                                if feign is not None:
                                    edge_index = len(edges)
                                    _append_http_edge(feign, module, service_id, next_via, entry,
                                                      config, compose, nodes, edges, profile_cache.get(module))
                                    if len(edges) > edge_index:
                                        sink_calls.setdefault((owner.file, native_call.site_byte), edge_index)
                                else:
                                    flow_issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": "/edges",
                                                        "detail": f"Feign call unresolved at {owner.file}:"
                                                                  f"{native_call.site_line}"})
                                continue
                            if entity_name := _repository_entity(target):
                                entity = _resolve_class(classes, target, entity_name)
                                tables, table_sources = _physical_table(entity, module, config, compose,
                                                                        profile_cache.get(module))
                                query, query_operation, query_source = _repository_query(target, matches)
                                operation = query_operation if query_source else _operation(method_name)
                                detail = {"technology": _repository_technology(target),
                                          "execution": {"type_name": target.name, "method_name": method_name},
                                          "operation": operation, "tables": tables,
                                          "entity_type": entity_name,
                                          "repository_call": {"type_name": target.name, "method_name": method_name},
                                          "statements": _statement_details(query, operation, tables)}
                                if query:
                                    detail["query"] = query
                                covered_sites.add((owner.file, native_call.site_byte))
                                edge_index = len(edges)
                                for db_id, evidence in (db_targets or [(None, db_evidence)]):
                                    edge = {"from": service_id, "to": db_id, "kind": "database_access",
                                            "resolution": ("resolved" if db_resolved else "candidate") if db_id else "unresolved",
                                            "evidence": [call_ref, *table_sources, *([query_source] if query_source else []),
                                                         *evidence], "via": next_via, "database": detail}
                                    if db_id:
                                        edge["basis"] = "configured_address"
                                    if entry:
                                        edge["entry_api"] = entry
                                    edges.append(edge)
                                if len(edges) > edge_index:
                                    sink_calls.setdefault((owner.file, native_call.site_byte), edge_index)
                                continue
                            callees = [(target, matches, target)]
                            bean_evidence = []
                            if target.kind == "interface_declaration":
                                chosen, bean_evidence, problem = _implementations(
                                    target, owner, current, native_call.receiver, classes,
                                    gradle_reachable.get(module, {module}), application, pctx, config, module)
                                if not chosen:
                                    flow_issues.append({"code": problem or "CALL_TARGET_UNRESOLVED", "at": "/edges",
                                                        "detail": f"Implementation of {target.name} unresolved at "
                                                                  f"{owner.file}:{native_call.site_line}"})
                                    continue
                                if problem == "CALL_TARGET_SEVERAL":
                                    flow_issues.append({"code": problem, "at": "/edges",
                                                        "detail": f"{len(chosen)} implementations of {target.name} at "
                                                                  f"{owner.file}:{native_call.site_line}; every one is followed"})
                                callees = [(item, binding.overrides(item, classes) if binding else
                                            kotlin_candidates(item, method_name, len(native_call.arguments),
                                                              native_call.argument_names), item)
                                           for item in chosen]
                            for callee_owner, candidates, bean in callees:
                                for callee in candidates:
                                    graph.call((owner, current), (callee_owner, callee), native_call.site_line,
                                               service_name, compiler_resolved=binding is not None)
                                    # a callee's exception caught around this call is no response of the API
                                    (later if top_level else queue).append(
                                        (callee_owner, callee, [*next_via, *bean_evidence, *_bean_conditions(bean, target)],
                                         caught_context | _kotlin_enclosing_catches(call_node, owner, current.node),
                                         frozenset(), None))
                    except Exception as error:
                        flow_issues.append({"code": "KOTLIN_ANALYSIS_ERROR", "at": "/edges",
                                            "detail": f"{owner.file}:{current.node.start_point.row + 1}: calls of "
                                                      f"{current.name} are not read ({type(error).__name__})"})
                    continue
                marked = None
                for call in [*_walk(body_node), None]:
                    marked = _mark_sink_call(sink_calls, marked, edges, owner, call)
                    if call is None:
                        break
                    if any(branch.start_byte <= call.start_byte < branch.end_byte for branch in excluded):
                        continue
                    if call.type == "method_reference" and len(call.named_children) >= 2:
                        receiver, referred = call.named_children[:2]
                        if receiver.type == "this":
                            name = _text(referred, owner.source)
                            references = owner.methods.get(name, [])
                            call_probe.note("java", "followed" if len(references) == 1 else "ambiguous" if references
                                            else "not_found", owner.file, call.start_point.row + 1, _text(call, owner.source))
                            if len(references) == 1:
                                graph.call((owner, current), (owner, references[0]), call.start_point.row + 1, service_name)
                                queue.append((owner, references[0], next_via, caught_context, frozenset(), subclass))
                            elif len(references) > 1:
                                flow_issues.append({"code": "CALL_AMBIGUOUS", "at": "/edges",
                                    "detail": f"Method reference ambiguous at {owner.file}:{call.start_point.row + 1}"})
                            continue
                    if call.type not in ("method_invocation", "method_reference"):
                        continue
                    reactive = r2dbc_index.call(call, owner, current, module, subclass)
                    if call.type == "method_reference" and reactive is None:
                        continue
                    if (reactive and not result_used
                            and not publisher_used(call, owner, returned=False)):
                        covered_sites.add((owner.file, call.start_byte))
                        continue
                    site_line, site_text = call.start_point.row + 1, _text(call, owner.source)[:120]
                    chained_mapper = mybatis_index.chained_mapper_call(call, owner, current)
                    mybatis_session = (chained_mapper[0] if chained_mapper else
                                       mybatis_index.session_call(call, owner, current, constants))
                    if mybatis_session:
                        covered_sites.add((owner.file, call.start_byte))
                        targets, evidence, resolved = db_targets, db_evidence, db_resolved
                        selector = (_datasource_name(chained_mapper[1], chained_mapper[2]) if chained_mapper
                                    else _datasource_name(owner, current, call.child_by_field_name("object")))
                        if selector is None and chained_mapper:
                            selector = _datasource_name(owner, current, call.child_by_field_name("object"))
                        if selector is not None:
                            targets, evidence, resolved = _named_jdbc_targets(
                                module, selector, config, compose,
                                gradle_reachable.get(module, {module}), nodes)
                        _append_mybatis_edges(mybatis_session,
                                              owner.source_ref(call.start_point.row + 1), service_id,
                                              targets, evidence, resolved, next_via, entry, nodes, edges)
                        continue
                    jpa = (jpa_index.call(call, owner, current, constants)
                           or querydsl_call(call, owner, current, classes))
                    if jpa:
                        covered_sites.add((owner.file, call.start_byte))
                        targets, evidence, resolved = db_targets, db_evidence, db_resolved
                        selector = _datasource_name(owner, current, call.child_by_field_name("object"))
                        if selector is not None:
                            targets, evidence, resolved = _named_jdbc_targets(
                                module, selector, config, compose,
                                gradle_reachable.get(module, {module}), nodes)
                        _append_jpa_edges(jpa, owner.source_ref(call.start_point.row + 1), module,
                                          service_id, targets, evidence, resolved, next_via, entry,
                                          nodes, edges, config, compose, profile_cache.get(module),
                                          boot_jpa=module in boot_jpa_modules)
                        continue
                    jdbc = (spring_jdbc_call(call, owner, current, constants)
                            or jooq_call(call, owner, current, constants, jooq_classes, jooq_targets)
                            or raw_jdbc_call(call, owner, current, constants)
                            or mongo_call(call, owner, current, constants, classes)
                            or reactive)
                    if jdbc and (bound := placeholder_bindings(call, owner, current, constants, jdbc)):
                        db_bindings.setdefault((owner.file, call.start_byte), bound)
                    if jdbc:
                        call_probe.note("java", "sink", owner.file, site_line, site_text)
                        covered_sites.add((owner.file, call.start_byte))
                        targets, evidence, resolved = db_targets, db_evidence, db_resolved
                        if jdbc.technology == "mongodb":
                            targets, evidence, resolved = _mongo_targets(
                                module, config, compose, gradle_reachable.get(module, {module}), nodes, pctx, mongo_templates)
                        elif jdbc.technology == "r2dbc" and not jdbc.direct_connection:
                            targets, evidence, resolved = _r2dbc_targets(
                                module, config, compose, gradle_reachable.get(module, {module}), pctx, nodes)
                        elif jdbc.datasource_name is not None and not jdbc.direct_connection:
                            targets, evidence, resolved = _named_jdbc_targets(
                                module, jdbc.datasource_name, config, compose,
                                gradle_reachable.get(module, {module}), nodes)
                        _append_jdbc_edges(jdbc, module, service_id, targets, evidence,
                                           resolved, next_via, entry, nodes, edges)
                        continue
                    jdk_client = _jdk_http_call(call, owner, current, classes, constants)
                    if jdk_client:
                        call_probe.note("java", "sink", owner.file, site_line, site_text)
                        covered_sites.add((owner.file, call.start_byte))
                        _append_http_edge(jdk_client, module, service_id, next_via, entry,
                                          config, compose, nodes, edges, profile_cache.get(module))
                        if edges[-1]["to"] is None or edges[-1]["http_call"]["method"] is None or edges[-1]["http_call"]["path"] is None:
                            flow_issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": f"/edges/{len(edges)-1}",
                                                "detail": f"JDK HTTP request partly unresolved at {owner.file}:{call.start_point.row + 1}"})
                        continue
                    restclient = (_restclient_call(
                        call, owner, current, classes, constants, bean_base=lambda receiver: http_clients.restclient_base(
                            owner, current, receiver, module, application, pctx.is_active))
                                  or _webclient_call(call, owner, current, constants, classes))
                    if restclient:
                        call_probe.note("java", "sink", owner.file, site_line, site_text)
                        covered_sites.add((owner.file, call.start_byte))
                        _append_http_edge(restclient, module, service_id, next_via, entry,
                                          config, compose, nodes, edges, profile_cache.get(module))
                        continue
                    target_method = _text(call.child_by_field_name("name"), owner.source)
                    binding = compiler_calls.get((owner.file, call.start_byte, target_method))
                    receiver = call.child_by_field_name("object")
                    target_name, target = _call_owner(call, owner, current, classes, expression_types, binding)
                    if not target_name or not target_method:
                        call_probe.note("java", "type_unknown", owner.file, site_line, site_text)
                        continue
                    if target is None:
                        call_probe.note("java", "library", owner.file, site_line, site_text)
                    if target is not None and target.dependency is not None and owner.dependency != target.dependency:
                        if binding is None or binding.owner is not target:
                            continue
                    if owner.dependency is not None and target is not None and target.dependency != owner.dependency:
                        continue
                    call_ref = owner.source_ref(call.start_point.row + 1,
                                                binding.signature if binding else f"{target_name}.{target_method}")
                    matches = [binding.method] if binding else (
                        overload_candidates(call, owner, current, target, target_method, classes, expression_types)
                        if target else [])
                    if target is not None and target.dependency is not None:
                        matches = [method for method in matches if binary_method_available(target, method, classes)]
                        if not matches:
                            continue
                    if verb := rest_template_verb(target_name, target_method):
                        # the request is sent whatever form its URL has (literal, @Value field, constant, variable):
                        # a privacy HTTP sink even when no edge is made here (_sinks)
                        http_sends.setdefault((owner.file, call.start_byte), {"kind": "http", "method": verb})
                    mybatis_mapper = mybatis_index.mapper_call(target, target_method, matches) if target else None
                    repository_entity = _repository_entity(target) if target else None
                    if (repository_entity and not matches and target.kind == "interface_declaration"
                            and _repository_technology(target) == "jpa"):
                        fragment = _querydsl_fragment(target, target_method, call, owner, current, classes,
                                                      expression_types, gradle_reachable.get(module, {module}), application)
                        if fragment:
                            target, repository_entity = fragment, None
                    implemented_repo = (repository_entity and (
                        target.kind == "class_declaration" or
                        (target.kind == "interface_declaration" and target.name in implemented_interfaces)))
                    repo_methods = matches
                    if implemented_repo and not matches and (parent := expression_types.declaring(target, target_method)):
                        repo_methods = overload_candidates(call, owner, current, parent, target_method,
                                                           classes, expression_types)
                    if (implemented_repo and len(repo_methods) == 1
                            and not any(name == "Query" for name, _, _ in repo_methods[0].annotations)):
                        # Follow a concrete query override through ordinary call traversal
                        # instead of emitting a second, derived repository query.
                        overrides = _call_targets(classes, gradle_reachable.get(module, {module}), owner,
                                                  current, call, compiler_calls, application)
                        if len(overrides) == 1:
                            impl, override = overrides[0]
                            if any(node.type == "method_invocation" and (
                                    querydsl_call(node, impl, override, classes)
                                    or jooq_call(node, impl, override, constants, jooq_classes, jooq_targets))
                                   for node in _walk(override.node)):
                                repository_entity = None
                    if mybatis_mapper:
                        covered_sites.add((owner.file, call.start_byte))
                        targets, evidence, resolved = db_targets, db_evidence, db_resolved
                        selector = _datasource_name(target, matches[0])
                        if selector is None:
                            selector = _datasource_name(owner, current, receiver)
                        if selector is not None:
                            targets, evidence, resolved = _named_jdbc_targets(
                                module, selector, config, compose,
                                gradle_reachable.get(module, {module}), nodes)
                        _append_mybatis_edges(mybatis_mapper, call_ref, service_id,
                                              targets, evidence, resolved, next_via, entry, nodes, edges)
                    elif target and repository_entity:
                        entity_name = repository_entity
                        entity = _resolve_class(classes, target, entity_name) if entity_name else None
                        technology = _repository_technology(target)
                        if is_data_jdbc(target, entity, stores.get(target.module, set())):
                            technology = "spring_data_jdbc"
                        query, query_operation, query_source = _repository_query(target, matches)
                        if not matches and technology == "spring_data_jdbc":
                            inherited = inherited_jdbc_query(target, classes, lambda parent: overload_candidates(
                                call, owner, current, parent, target_method, classes, expression_types))
                            if inherited:
                                declaring, declaration = inherited
                                if declaration:
                                    query, query_operation, query_source = _repository_query(declaring, [declaration])
                                else:
                                    query_source = declaring.source_ref()
                        tables, table_sources = _physical_table(entity, module, config, compose, profile_cache.get(module))
                        if technology == "spring_data_jdbc":
                            if query_source and not query:
                                tables, table_sources = None, []
                            elif (not query_source and not tables and entity
                                  and not custom_naming.intersection(gradle_reachable.get(module, {module}))
                                  and (default_name := default_relational_name(entity))):
                                tables, table_sources = [{"name": default_name}], [entity.source_ref()]
                        statements = _statement_details(query, query_operation if query_source else _operation(target_method), tables)
                        if (technology == "spring_data_jdbc" and not query_source and entity and tables
                                and _operation(target_method) == "write"):
                            children, complete = aggregate_members(entity, classes)
                            for child in children:
                                mapped, sources = _physical_table(child, module, config, compose, profile_cache.get(module))
                                if not mapped:
                                    complete = False
                                tables.extend(table for table in mapped or [] if table not in tables)
                                table_sources.extend(source for source in sources if source not in table_sources)
                            statements = [{"command": None, "tables_complete": complete,
                                           "tables": [{**table, "access": "write"} for table in tables]}]
                            if not complete:
                                statements[0]["tables_incomplete_reason"] = "unresolved_mapping"
                        elif not query_source and target_method == "save" and tables:
                            if _single_table_entity(entity, classes):
                                statements = [{"command": None, "tables_complete": True,
                                               "tables": [{**table, "access": "write"} for table in tables]}]
                            else:
                                statements[0]["tables_incomplete_reason"] = "unresolved_mapping"
                        if query and query["language"] == "sql":
                            statements = analyze_sql(query["statement"])
                            tables, table_sources = physical_tables(statements), []
                            query_operation = operation_of_statements(statements)
                        elif query and query["language"] == "jpql":
                            refs, join_tables, complete = _jpql_refs(classes, target, query["statement"])
                            mapped, table_sources = [], []
                            for referenced, access in refs:
                                physical, sources = _physical_table(
                                    referenced, module, config, compose, profile_cache.get(module))
                                if physical is None:
                                    complete = False
                                    continue
                                mapped.extend({**table, "access": access} for table in physical)
                                table_sources.extend(source for source in sources if source not in table_sources)
                            mapped.extend(join_tables)
                            parsed = analyze_sql(query["statement"])
                            statements = [{"command": parsed[0]["command"] if len(parsed) == 1 else None,
                                           "tables_complete": complete, "tables": mapped or None}]
                            if mapped and not complete:
                                statements[0]["tables_incomplete_reason"] = "unresolved_mapping"
                            tables = [{key: table[key] for key in ("name", "schema") if key in table}
                                      for table in mapped] if complete else None
                        execution = {"type_name": target.name, "method_name": target_method}
                        database_detail = {"technology": technology,
                                           "execution": execution,
                                           "operation": query_operation if query_source else _operation(target_method),
                                           "tables": tables,
                                           "entity_type": entity_name,
                                           "repository_call": execution}
                        database_detail["statements"] = statements
                        if query:
                            database_detail["query"] = query
                        call_probe.note("java", "sink", owner.file, site_line, site_text)
                        targets, evidence, resolved = db_targets, db_evidence, db_resolved
                        if technology == "mongodb":
                            targets, evidence, resolved = _mongo_targets(
                                module, config, compose, gradle_reachable.get(module, {module}), nodes, pctx)
                        elif technology and any(nodes[key].get("system") == "mongodb" for key, _ in targets):
                            targets, evidence = [], []
                        for db_id, target_evidence in (targets or [(None, evidence)]):
                            edge = {"from": service_id, "to": db_id, "kind": "database_access",
                                    "resolution": ("resolved" if resolved else "candidate") if db_id else "unresolved",
                                    "evidence": [call_ref, *table_sources, *([query_source] if query_source else []), *target_evidence],
                                    "via": next_via, "database": database_detail}
                            if db_id:
                                edge["basis"] = "configured_address"
                            if entry:
                                edge["entry_api"] = entry
                            edges.append(edge)
                            if query_source and query is None:
                                flow_issues.append({"code": "QUERY_UNRESOLVED", "at": f"/edges/{len(edges)-1}/database/query",
                                                    "detail": f"Repository query unresolved at {query_source['file']}:{query_source['line']}"})
                    elif http_fact := (ir_facts.kept(_http_call(target_name, target_method, call, owner),
                                                     ir_facts.rest_template_call, target_name, target_method, call,
                                                     owner, current, classes, module, service_name,
                                                     config, compose, profile_cache.get(module), entry, next_via)
                                       if ir is not None else _http_call(target_name, target_method, call, owner)):
                        call_probe.note("java", "sink", owner.file, site_line, site_text)
                        _append_http_edge(http_fact, module, service_id, next_via, entry,
                                          config, compose, nodes, edges, profile_cache.get(module))
                    elif target and any(name == "FeignClient" for name, _, _ in target.annotations):
                        feign = _feign_call(target, matches[0], call_ref, constants) if len(matches) == 1 else None
                        call_probe.note("java", "sink" if feign else "unresolved", owner.file, site_line, site_text)
                        if feign is None:
                            flow_issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": "/edges",
                                "detail": f"Feign call unresolved at {owner.file}:{call.start_point.row + 1}"})
                            continue
                        _append_http_edge(feign, module, service_id, next_via, entry,
                                          config, compose, nodes, edges, profile_cache.get(module))
                    elif target and (proxy := http_clients.call(target, matches, call_ref, owner, current,
                                                               receiver, module, application)):
                        call_probe.note("java", "sink", owner.file, site_line, site_text)
                        covered_sites.add((owner.file, call.start_byte))
                        _append_http_edge(proxy, module, service_id, next_via, entry,
                                          config, compose, nodes, edges, profile_cache.get(module))
                        if edges[-1]["to"] is None or any(edges[-1]["http_call"][key] is None for key in ("method", "path")):
                            flow_issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": f"/edges/{len(edges)-1}",
                                                "detail": f"HTTP service proxy request partly unresolved at {owner.file}:{site_line}"})
                    elif target and expression_types.declaring(target, target_method) is not None:
                        bean_evidence = []
                        callees = [(target, matches, target)]
                        if target.kind == "interface_declaration":
                            chosen, bean_evidence, problem = _implementations(
                                target, owner, current, receiver, classes, gradle_reachable.get(module, {module}), application)
                            if not chosen:
                                call_probe.note("java", "generated" if _mapstruct_mapper(target) else "unresolved",
                                                owner.file, site_line, site_text)
                                flow_issues.append({"code": problem, "at": "/edges",
                                    "detail": f"Implementation of {target.name} unresolved at {owner.file}:{call.start_point.row + 1}"})
                                continue
                            if problem == "CALL_TARGET_SEVERAL":
                                flow_issues.append({"code": problem, "at": "/edges",
                                    "detail": f"{len(chosen)} implementations of {target.name} at {owner.file}:"
                                              f"{call.start_point.row + 1}; every one is followed"})
                            callees = []
                            for implementation in chosen:
                                declaring = expression_types.declaring(implementation, target_method) or implementation
                                callees.append((declaring, binding.overrides(declaring, classes) if binding else
                                                overload_candidates(call, owner, current, declaring, target_method, classes,
                                                                    expression_types), implementation))
                        followed = [(callee_class, item, bean) for callee_class, items, bean in callees for item in items
                                    if binary_method_available(callee_class, item, classes)]
                        call_probe.note("java", "several" if len(followed) > 1 else "followed" if followed else "not_found",
                                        owner.file, site_line, site_text)
                        if any(len(items) > 1 for _, items, _ in callees):
                            flow_issues.append({"code": "CALL_AMBIGUOUS", "at": "/edges",
                                "detail": f"Overloaded call at {owner.file}:{call.start_point.row + 1}: the argument types "
                                          "do not pick one; every candidate is followed"})
                        for callee_class, callee, bean in followed:
                            for item in _access(callee_class, callee, composed):
                                if item not in api["code"]["access"]:
                                    api["code"]["access"].append(item)
                            for item in _access(callee_class, callee, composed, scope_prefix="callee"):
                                if item not in access_declarations:
                                    access_declarations.append(item)
                            catches = _enclosing_catches(call, owner)
                            graph.call((owner, current), (callee_class, callee), call.start_point.row + 1, service_name,
                                       compiler_resolved=binding is not None)
                            call_via = [*next_via, *([call_ref] if binding else []), *bean_evidence,
                                        *_bean_conditions(bean, target)]
                            ignored = is_publisher(callee_class, callee.returns) and not publisher_used(
                                call, owner, returned=result_used)
                            skipped = unreachable_branches(call, owner, current, callee_class, callee, classes)
                            inherited = r2dbc_index.inherited_receiver(
                                owner, current, receiver, subclass, callee_class, callee.name)
                            (discarded if ignored else queue).append(
                                (callee_class, callee, call_via, caught_context | frozenset(catches), skipped, inherited))
                        if not followed:
                            flow_issues.append({"code": "CALL_TARGET_UNRESOLVED", "at": "/edges",
                                "detail": f"No matching method at {owner.file}:{call.start_point.row + 1}"})
                    elif target is not None:
                        call_probe.note("java", "generated" if target.generated or _generated_accessor(target, target_method)
                                        else "not_found",
                                        owner.file, site_line, site_text)
            for type_name, throw_owner, throw_node in thrown_facts:
                added, unresolved = _exception_responses(type_name, throw_owner, throw_node, clazz, classes,
                                                         definitions, expression_types, application, problem_json=json_default)
                for item in added:
                    if item not in api["fields"]["responses"]:
                        api["fields"]["responses"].append(item)
                if unresolved:
                    inv_issues.append({"code": "EXCEPTION_RESPONSE_UNRESOLVED",
                                       "at": f"/apis/{len(apis)-1}/fields/responses",
                                       "detail": f"{unresolved} at {throw_owner.file}:{throw_node.start_point.row + 1}"})
    # A source call can exist without a provable Controller path. Preserve the
    # declaration as an outbound call, but leave entry_api absent and explain it.
    if on_progress:
        on_progress(0.8)
    for class_index, clazz in enumerate(project_classes.values()):
        if on_progress:
            on_progress(0.8 + 0.15 * class_index / len(project_classes))
        http_owners = [app for app in applications if app.scans(clazz) is True]
        http_application = http_owners[0] if len(http_owners) == 1 else None
        http_module = http_application.module if http_application else clazz.module
        http_profiles = profile_cache.get(http_module)
        for methods in clazz.methods.values():
            for method in methods:
                body = method.node.child_by_field_name("body")
                if body is None:
                    continue
                marked = None
                for call in [*_walk(body), None]:
                    marked = _mark_sink_call(sink_calls, marked, edges, clazz, call)
                    if call is None:
                        break
                    if call.type not in ("method_invocation", "method_reference"):
                        continue
                    reactive = r2dbc_index.call(call, clazz, method, http_module)
                    if call.type == "method_reference" and reactive is None:
                        continue
                    chained_mapper = mybatis_index.chained_mapper_call(call, clazz, method)
                    mybatis_datasource = (_datasource_name(chained_mapper[1], chained_mapper[2]) if chained_mapper
                                          else None)
                    if mybatis_datasource is None:
                        mybatis_datasource = _datasource_name(clazz, method, call.child_by_field_name("object"))
                    mybatis = (chained_mapper[0] if chained_mapper else
                               mybatis_index.session_call(call, clazz, method, constants))
                    if mybatis is None:
                        receiver = call.child_by_field_name("object")
                        target_name = _receiver_type(clazz, method, receiver, clazz.source) if receiver else None
                        target = _resolve_class(classes, clazz, target_name) if target_name else None
                        if target:
                            call_name = _text(call.child_by_field_name("name"), clazz.source)
                            matches = overload_candidates(call, clazz, method, target, call_name, classes)
                            mybatis = mybatis_index.mapper_call(target, call_name, matches)
                            if mybatis is not None:
                                mapper_datasource = _datasource_name(target, matches[0])
                                if mapper_datasource is not None:
                                    mybatis_datasource = mapper_datasource
                    jpa = (jpa_index.call(call, clazz, method, constants)
                           or querydsl_call(call, clazz, method, classes)) if mybatis is None else None
                    jdbc = (spring_jdbc_call(call, clazz, method, constants)
                            or jooq_call(call, clazz, method, constants, jooq_classes, jooq_targets)
                            or raw_jdbc_call(call, clazz, method, constants)
                            or mongo_call(call, clazz, method, constants, classes)
                            or reactive) if mybatis is None and jpa is None else None
                    if jdbc is not None and (bound := placeholder_bindings(call, clazz, method, constants, jdbc)):
                        db_bindings.setdefault((clazz.file, call.start_byte), bound)
                    if jdbc is not None or mybatis is not None or jpa is not None:
                        site = (clazz.file, call.start_byte)
                        if site in covered_sites:
                            continue
                        covered_sites.add(site)
                        source_module = clazz.module
                        if applications:
                            owners = [app for app in applications if app.scans(clazz) is True]
                            if len(owners) != 1:
                                flow_issues.append({"code": "ENTRY_APP_UNRESOLVED", "at": "/edges",
                                    "detail": f"No unique application for database call at {clazz.file}:{call.start_point.row + 1}"})
                                continue
                            source_module = owners[0].module
                        name = _service_name(source_module, config, compose)
                        service_id = "service_" + re.sub(r"[^A-Za-z0-9_]+", "_", source_module + "_" + name).strip("_")
                        nodes.setdefault(service_id, {"kind": "service", "name": name,
                                                      "evidence": [clazz.source_ref()]})
                        if jdbc is not None and jdbc.technology == "r2dbc":
                            profiles = profile_cache.get(source_module) or resolve_active_profiles(
                                source_module, config, compose, (requested_profiles or {}).get(name))
                            targets, db_evidence, db_resolved = _r2dbc_targets(
                                source_module, config, compose, gradle_reachable.get(source_module, {source_module}),
                                profiles, nodes)
                        elif jdbc is not None and jdbc.technology == "mongodb":
                            targets, db_evidence, db_resolved = _mongo_targets(
                                source_module, config, compose, gradle_reachable.get(source_module, {source_module}),
                                nodes, profile_cache.get(source_module), mongo_templates)
                        else:
                            db_nodes, db_evidence, db_resolved = _database(
                                source_module, config, compose, gradle_reachable.get(source_module, {source_module}),
                                embedded_h2=source_module in h2_modules)
                            targets = _database_targets(source_module, nodes, db_nodes)
                        if jdbc is not None and jdbc.datasource_name is not None and not jdbc.direct_connection:
                            targets, db_evidence, db_resolved = _named_jdbc_targets(
                                source_module, jdbc.datasource_name, config, compose,
                                gradle_reachable.get(source_module, {source_module}), nodes)
                        if mybatis is not None and mybatis_datasource is not None:
                            targets, db_evidence, db_resolved = _named_jdbc_targets(
                                source_module, mybatis_datasource, config, compose,
                                gradle_reachable.get(source_module, {source_module}), nodes)
                        if jpa is not None:
                            selector = _datasource_name(clazz, method, call.child_by_field_name("object"))
                            if selector is not None:
                                targets, db_evidence, db_resolved = _named_jdbc_targets(
                                    source_module, selector, config, compose,
                                    gradle_reachable.get(source_module, {source_module}), nodes)
                        previous = len(edges)
                        via = [clazz.source_ref(method.node.start_point.row + 1, method.name)]
                        if mybatis is not None:
                            _append_mybatis_edges(mybatis, clazz.source_ref(call.start_point.row + 1),
                                                  service_id, targets, db_evidence, db_resolved, via, None, nodes, edges)
                        elif jpa is not None:
                            _append_jpa_edges(jpa, clazz.source_ref(call.start_point.row + 1),
                                              source_module, service_id, targets, db_evidence, db_resolved,
                                              via, None, nodes, edges, config, compose,
                                              profile_cache.get(source_module), boot_jpa=source_module in boot_jpa_modules)
                        else:
                            _append_jdbc_edges(jdbc, source_module, service_id, targets, db_evidence,
                                               db_resolved, via, None, nodes, edges)
                        for index in range(previous, len(edges)):
                            flow_issues.append({"code": "ENTRY_API_UNRESOLVED", "at": f"/edges/{index}",
                                "detail": f"No Controller path confirmed for database call at {clazz.file}:{call.start_point.row + 1}"})
                        continue
                    found = (_jdk_http_call(call, clazz, method, classes, constants)
                             or _restclient_call(
                                 call, clazz, method, classes, constants, bean_base=lambda receiver: http_clients.restclient_base(
                                     clazz, method, receiver, http_module, http_application,
                                     http_profiles.is_active if http_profiles else None))
                             or _webclient_call(call, clazz, method, constants, classes))
                    if found is None:
                        continue
                    site = (clazz.file, call.start_byte)
                    if site in covered_sites:
                        continue
                    covered_sites.add(site)
                    source_module = clazz.module
                    if applications:
                        if http_application is None:
                            flow_issues.append({"code": "ENTRY_APP_UNRESOLVED", "at": "/edges",
                                                "detail": f"No unique application for outbound call at {clazz.file}:{found.evidence[0]['line']}"})
                            continue
                        source_module = http_module
                    name = _service_name(source_module, config, compose)
                    service_id = "service_" + re.sub(r"[^A-Za-z0-9_]+", "_", source_module + "_" + name).strip("_")
                    nodes.setdefault(service_id, {"kind": "service", "name": name,
                                                  "evidence": [clazz.source_ref()]})
                    _append_http_edge(found, source_module, service_id,
                                      [clazz.source_ref(method.node.start_point.row + 1, method.name)],
                                      None, config, compose, nodes, edges, profile_cache.get(source_module))
                    if found.library == "java.net.http.HttpClient" and (
                        edges[-1]["to"] is None or edges[-1]["http_call"]["method"] is None
                        or edges[-1]["http_call"]["path"] is None
                    ):
                        flow_issues.append({"code": "HTTP_CLIENT_UNRESOLVED", "at": f"/edges/{len(edges)-1}",
                                            "detail": f"JDK HTTP request partly unresolved at {clazz.file}:{call.start_point.row + 1}"})
                    flow_issues.append({"code": "ENTRY_API_UNRESOLVED", "at": f"/edges/{len(edges)-1}",
                                        "detail": f"No Controller path confirmed for call at {clazz.file}:{found.evidence[0]['line']}"})
    # APIs Spring Boot libraries register at runtime (Actuator, Data REST, API docs, Security pages, /error);
    # a controller that declares the same route wins.
    service_applications: dict[str, list[ApplicationContext]] = {}
    for application in applications:
        service_applications.setdefault(_service_name(application.module, config, compose).lower(), []).append(application)
    for api, meta in library.generate(applications, {(a["service"]["name"], a["method"], a["path"]) for a in apis}):
        # The application's URL rules take these requests like any other (an Actuator path on an exclude list).
        # Login, logout and authorization-server endpoints are answered by security filters before those rules.
        owners = service_applications.get(api["service"]["name"].lower()) or []
        library_name = (api["code"].get("registration") or {}).get("library")
        if len(owners) == 1 and api["path"] and library_name != "spring-authorization-server":
            auth_evidence, openapi_security = security_rules.evidence(
                owners[0], owners[0].module, api["path"], api["method"], [],
                servlet_path=bool(config.values(owners[0].module, "spring.mvc.servlet.path")),
                boot_2=owners[0].source_file in boot_2_apps,
                filter_handler=api["code"]["handler"] if library_name == "spring-security" else None)
            if auth_evidence:
                api["code"]["auth_evidence"] = auth_evidence
            if openapi_security:
                meta["security"] = openapi_security
        apis.append(api)
        openapi_meta.append(meta)
        api_history_eligible.append(False)
        api_conditions.append({})
        if ir is not None:
            ir.library(len(apis) - 1, api)
    inv_issues.extend(library.issues)
    seen_apis: dict[tuple[str, str | None, str | None], int] = {}
    for index, api in enumerate(apis):
        if api["method"] is None or api["path"] is None:
            continue
        identity = (api["service"]["name"], api["method"], api["path"])
        if identity in seen_apis:
            inv_issues.append({"code": "API_DUPLICATE", "at": f"/apis/{index}",
                               "detail": f"{api['code']['file']}:{api['code']['line']} conflicts with /apis/{seen_apis[identity]}"})
        else:
            seen_apis[identity] = index
    _gateway_edges(config, compose, nodes, edges, flow_issues)
    _zuul_edges(config, compose, nodes, edges, flow_issues)
    linked_at = len(flow_issues)
    _link_route_services(classes, config, compose, apis, api_conditions, nodes, edges, flow_issues,
                         server_urls, server_issues)
    linked_at = (linked_at, len(flow_issues))   # where the HTTP call link issues go, among the route ones (ir/output.py)
    for edge in edges:
        if edge["kind"] != "database_access" or not edge.get("to"):
            continue
        detail = edge["database"]
        query = detail.get("query") or {}
        if query.get("language") != "sql":
            continue
        statements = analyze_sql(query["statement"], nodes[edge["to"]].get("system"))
        detail = {**detail, "statements": statements, "tables": physical_tables(statements)}
        detail["operation"] = operation_of_statements(statements) or detail["operation"]
        edge["database"] = detail
    routing = analyze_routing(snapshot.files, apis, snapshot.repo.rsplit("/", 1)[-1], nodes, edges, flow_issues,
                              routing_declaration, code_routes=read_gateway_routes)
    service_modules = {name: owners[0].module for name, owners in service_applications.items()
                       if len({owner.module for owner in owners}) == 1}
    apply_gateway_auth(apis, service_modules, security_rules, unread_auth)
    privacy = PrivacyFlows(classes, lambda owner, current, call, module: _call_targets(
        classes, gradle_reachable.get(module, {module}), owner, current, call, compiler_calls),
        _sinks(edges, nodes, sink_calls, http_sends), sensitive_rules, lambda module: gradle_reachable.get(module, {module}),
        kotlin_beans=lambda target, owner, current, receiver, module: _implementations(
            target, owner, current, receiver, classes, gradle_reachable.get(module, {module}),
            None, profile_cache.get(module), config, module)[0], bindings=db_bindings)
    for index, entry_api, owner, method, route, controller, module in flow_entries:
        apis[index]["code"]["privacy_taint"] = privacy.run(entry_api, owner, method, module, route, controller)
    if on_progress:
        on_progress(1.0)
    for edge in edges:
        edge.pop("_service_name_hint", None)
    definition_sources = {}
    candidates_by_name = _definition_candidates(classes, definitions)
    for definition_name, candidates in candidates_by_name.items():
        if len(candidates) == 1:
            definition_sources[definition_name] = candidates[0].source_ref()
    openapi_constraints = _openapi_constraints(classes, definitions, candidates_by_name)
    project_dto_schemas(apis, definitions, openapi_constraints, definition_sources)
    profile_summary = {}
    for module, pc in profile_cache.items():
        service = _service_name(module, config, compose)
        row = {"service": service, "framework": "spring", "profiles": list(pc.order), "unknown": pc.unknown,
               "sources": pc.sources, "explicit": pc.explicit}
        if service in (requested_profiles or {}):
            row["requested_profiles"] = list(requested_profiles[service])
        profile_summary[module] = row
    application_counts = Counter(app.module for app in applications)
    service_counts = Counter(row["service"] for row in profile_summary.values())
    service_aliases = {}
    for module, row in profile_summary.items():
        name = row["service"]
        if (application_counts[module] <= 1 and service_counts[name] == 1
                and sum(_compose_matches_module(service, module) for service in compose.services.values()) <= 1):
            declared = name_aliases(name, _service_candidates(module, config, compose)) if application_counts[module] else ()
            service_aliases[module] = (name, frozenset(alias["name"] for alias in declared))
    result = SpringAnalysis(apis, definitions, nodes, edges, inv_issues, flow_issues,
                            server_urls, server_issues, openapi_meta,
                            openapi_constraints, definition_sources,
                            api_history_eligible, routing, graph.output(), privacy.output(), code_declarations,
                            inactive_apis=inactive_apis, active_profiles=profile_summary, classes=classes,
                            spring_service_aliases=service_aliases)
    if ir is not None:
        ir.sites(sink_calls, edges)
        result.ir_ledger = ir.finish(apis)      # not a dataclass field: the analysis and its digest stay the same
        result.ir_ledger.linked_at = linked_at
    return result
