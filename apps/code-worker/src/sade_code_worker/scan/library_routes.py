"""Import registered Spring routes attributed to a library in a build report."""

import re
from collections import defaultdict
from typing import TYPE_CHECKING

from sade_common.paths import make_path_key

if TYPE_CHECKING:
    from sade_code_worker.scan.spring_boot.analyzer import Analysis


LIBRARY_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"})
MAX_LIBRARY_ROUTES = 5_000
# libraries whose APIs are handler methods in the dispatcher's mappings (Actuator and Security filters are not)
DISPATCHER_LIBRARIES = {"spring-data-rest", "springdoc", "springfox", "spring-boot-error"}
CAPTURE_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~-]{0,199}")
_MAX_MAPPING_KEYS = 25_000
_ROUTE_SEGMENT = re.compile(r"(?:[A-Za-z0-9._~-]|\{[A-Za-z_][A-Za-z0-9_.-]*\})+")
_JAVA_NAME = r"[A-Za-z_$][A-Za-z0-9_$]*"
_HANDLER = re.compile(rf"{_JAVA_NAME}(?:\.{_JAVA_NAME})*#{_JAVA_NAME}")


def is_library_route_path(value: object) -> bool:
    """Accept only paths with a direct representation in the Inventory and OpenAPI."""
    if not isinstance(value, str) or len(value) > 512 or not value.startswith("/"):
        return False
    if value == "/":
        return True
    segments = value[1:].removesuffix("/").split("/")
    return all(segment not in {".", ".."} and _ROUTE_SEGMENT.fullmatch(segment) for segment in segments)


def is_library_handler(value: object) -> bool:
    return isinstance(value, str) and len(value) <= 512 and _HANDLER.fullmatch(value) is not None


def _application_mappings(mappings: dict) -> list:
    contexts = mappings.get("contexts")
    if not isinstance(contexts, dict):
        return []

    # Child (typically management) contexts and non-default dispatchers are
    # separate routing scopes. Patterns are relative to the default dispatcher.
    groups = []
    for context in contexts.values():
        if not isinstance(context, dict) or context.get("parentId") is not None:
            continue
        registered = context.get("mappings")
        if not isinstance(registered, dict):
            continue
        for kind, default_bean in (("dispatcherServlets", "dispatcherServlet"), ("dispatcherHandlers", "webHandler")):
            dispatchers = registered.get(kind)
            if isinstance(dispatchers, dict) and isinstance(dispatchers.get(default_bean), list):
                groups.append(dispatchers[default_bean])
    return groups[0] if len(groups) == 1 else []


_EXPORT_HANDLERS = ("org.springframework.boot.actuate.endpoint.web.",
                    "org.springframework.boot.webmvc.actuate.endpoint.web.",
                    "org.springframework.boot.webflux.actuate.endpoint.web.")


def _is_export(mapping: dict, class_name: object, patterns: object) -> bool:
    """The mappings endpoint that exported this report, exposed perhaps only for the capture. Every other actuator
    endpoint shares its handler class (OperationHandler) and stays."""
    return (isinstance(class_name, str) and class_name.startswith(_EXPORT_HANDLERS)
            and ("'mappings'" in str(mapping.get("handler", "")) or isinstance(patterns, list) and any(
                isinstance(path, str) and path.rstrip("/").endswith("/mappings") for path in patterns)))


TARGET_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*")
TARGET_NAMESPACE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def valid_target(target: object) -> bool:
    """A deployment's address as gateways name it: {host?, port?, namespace?}, at least one."""
    return (isinstance(target, dict) and bool(target) and target.keys() <= {"host", "port", "namespace"}
            and ("host" not in target or isinstance(target["host"], str) and len(target["host"]) <= 253
                 and TARGET_HOST.fullmatch(target["host"]) is not None)
            and ("port" not in target or type(target["port"]) is int and 0 < target["port"] < 65536)
            and ("namespace" not in target or isinstance(target["namespace"], str)
                 and TARGET_NAMESPACE.fullmatch(target["namespace"]) is not None))


def extract_registered_routes(mappings: dict) -> list[dict]:
    """Every method and literal path the application dispatcher registers, whoever owns the handler."""
    found = set()
    for mapping in _application_mappings(mappings):
        details = mapping.get("details") if isinstance(mapping, dict) else None
        handler = (details or {}).get("handlerMethod") if isinstance(details, dict) else None
        conditions = (details or {}).get("requestMappingConditions") if isinstance(details, dict) else None
        if not isinstance(handler, dict) or not isinstance(conditions, dict):
            continue
        methods, patterns = conditions.get("methods"), conditions.get("patterns")
        if not isinstance(methods, list) or not isinstance(patterns, list):
            continue
        if _is_export(mapping, handler.get("className"), patterns):
            continue
        # a mapping without methods answers every method
        for method in [m for m in methods if m in LIBRARY_HTTP_METHODS] or sorted(LIBRARY_HTTP_METHODS):
            found.update((method, path) for path in patterns if is_library_route_path(path))
        if len(found) > MAX_LIBRARY_ROUTES:
            raise ValueError("Too many routes in the application dispatcher")
    return [{"method": method, "path": path} for method, path in sorted(found)]


def extract_library_routes(mappings: dict, class_owners: dict[str, str]) -> list[dict]:
    """Match concrete registered routes to uniquely attributed library handler classes."""
    by_key = defaultdict(set)
    for mapping in _application_mappings(mappings):
        details = mapping.get("details") if isinstance(mapping, dict) else None
        if not isinstance(details, dict):
            continue
        handler = details.get("handlerMethod")
        conditions = details.get("requestMappingConditions")
        if not isinstance(handler, dict) or not isinstance(conditions, dict):
            continue
        class_name, name = handler.get("className"), handler.get("name")
        if not isinstance(class_name, str) or not isinstance(name, str):
            continue
        if _is_export(mapping, class_name, conditions.get("patterns")):
            continue
        handler_name = f"{class_name}#{name}"
        if not is_library_handler(handler_name):
            continue
        descriptor = handler.get("descriptor")
        if descriptor is not None and (not isinstance(descriptor, str) or len(descriptor) > 1024):
            continue
        methods, patterns = conditions.get("methods"), conditions.get("patterns")
        if not isinstance(methods, list) or not isinstance(patterns, list):
            continue
        # a mapping without methods answers every method (BasicErrorController's /error)
        selected_methods = ({method for method in methods if isinstance(method, str) and method in LIBRARY_HTTP_METHODS}
                            if methods else set(LIBRARY_HTTP_METHODS))
        # produces/consumes/params/headers narrow the mapping to some requests of the same method and path
        narrowed = any(conditions.get(name) for name in ("produces", "consumes", "params", "headers"))
        archive = class_owners.get(class_name)
        for path in patterns:
            if not is_library_route_path(path):
                continue
            path_key = make_path_key(path, "declared")
            for method in selected_methods:
                # Retain non-library handlers here to detect a collision before attribution.
                by_key[(method, path_key)].add((path, handler_name, descriptor, archive, narrowed))
            if len(by_key) > _MAX_MAPPING_KEYS:
                raise ValueError("Too many mappings in the application dispatcher")

    routes = []
    for (method, _), handlers in by_key.items():
        if len(handlers) != 1:
            # one library class with one unconditioned mapping and narrowed variants of it (error and errorHtml):
            # the route belongs to that class; the unconditioned handler names it
            if len({(h[1].partition("#")[0], h[3]) for h in handlers}) != 1:
                continue
            handlers = {h for h in handlers if not h[4]}
            if len(handlers) != 1:
                continue
        path, handler, _, archive, _ = next(iter(handlers))
        if archive:
            routes.append({"method": method, "path": path, "handler": handler, "archive": archive})
    if len(routes) > MAX_LIBRARY_ROUTES:
        raise ValueError("Too many library routes in the application dispatcher")
    return sorted(routes, key=lambda route: (route["method"], route["path"]))


def _environment(report: dict) -> str | None:
    capture = report.get("capture") or {}
    return capture.get("environment") if capture.get("mappings_sha256") else None


def environment_status(registered: set[str], captured: set[str], expected) -> dict[str, str]:
    """registered: the environments whose mapping snapshot lists the API; captured: those with a snapshot."""
    return {env: "registered" if env in registered else "not_registered" if env in captured else "unconfirmed"
            for env in sorted(expected)}


def apply_library_routes(analysis: "Analysis", reports: list[tuple[str, dict]], *, revision_match: str,
                         environments: set[str] = frozenset(), service: str | None = None) -> None:
    """Append uniquely registered routes without degrading source API evidence.
    environments: every environment some deployment capture in this scan names; an environment this service has
    no capture for is reported as unconfirmed."""
    service = service or reports[0][1]["service"]
    captured = {env for _, report in reports if (env := _environment(report))}
    expected = set(environments) | captured
    source_keys = {
        (method, make_path_key(api["path"], "declared"))
        for api in analysis.apis
        if api["service"]["name"] == service and api["method"] and api["path"]
        # a library API listed once for every method (/error) covers the build's other methods of that path
        for method in ([api["method"], *LIBRARY_HTTP_METHODS]
                       if (api["code"].get("registration") or {}).get("all_methods") else [api["method"]])
    }
    routes_by_key = defaultdict(list)
    for path, report in reports:
        for route in report["library_routes"]:
            key = (route["method"], make_path_key(route["path"], "declared"))
            routes_by_key[key].append((path, report, route))

    def place(index: int, registered: set[str]) -> None:
        if not expected:
            return
        api = analysis.apis[index]
        api["code"]["environments"] = status = environment_status(registered, captured, expected)
        missing = [env for env, state in status.items() if state == "not_registered"]
        if registered and missing:
            analysis.inventory_issues.append({
                "code": "LIBRARY_API_NOT_IN_ENVIRONMENT", "at": f"/apis/{index}/code/environments",
                "detail": f"{api['method']} {api['path']} is registered in {', '.join(sorted(registered))} "
                          f"but not in {', '.join(missing)}.",
            })

    for key, routes in sorted(routes_by_key.items()):
        registered = {env for _, report, _ in routes if (env := _environment(report))}
        if key in source_keys:
            # the build registers what the source scan inferred (a library API, or a controller from a jar)
            origins = {(route["path"], route["handler"]) for _, _, route in routes}   # environments may ship other versions
            if len(origins) != 1:
                analysis.inventory_issues.append({
                    "code": "LIBRARY_MAPPING_AMBIGUOUS", "at": "/build_evidence",
                    "detail": f"The supplied captures for {service} disagree on the handler for {key[0]} {key[1]}.",
                })
            else:
                path, first_report, route = routes[0]
                captures = [report["capture"] for _, report, _ in routes if report.get("capture", {}).get("mappings_sha256")]
                library = {"archive": route["archive"], "handler": route["handler"], "revision_match": revision_match,
                           **({"build_sha256": first_report["build"]["sha256"], "captures": captures} if captures else {})}
                for index, api in enumerate(analysis.apis):
                    # only an API the source already attributes to a library; an application controller keeps its own
                    if ((api["code"].get("registration") or {}).get("kind") in {"library-generated", "library-controller"}
                            and api["service"]["name"] == service and api["method"] and api["path"]
                            and (api["method"], make_path_key(api["path"], "declared")) == key):
                        api["code"]["library"] = library
                        api["code"]["build_status"] = "confirmed"
                        place(index, registered)
            continue
        origins = {(route["path"], route["handler"]) for _, _, route in routes}
        if len(origins) != 1:
            analysis.inventory_issues.append({
                "code": "LIBRARY_MAPPING_AMBIGUOUS", "at": "/build_evidence",
                "detail": f"The supplied captures for {service} disagree on the handler for {key[0]} {key[1]}.",
            })
            continue
        path, first_report, route = routes[0]
        captures = [report["capture"] for _, report, _ in routes if report.get("capture", {}).get("mappings_sha256")]
        library = {"archive": route["archive"], "handler": route["handler"], "revision_match": revision_match}
        if captures:
            library.update(build_sha256=first_report["build"]["sha256"], captures=captures)
        index = len(analysis.apis)
        analysis.apis.append({
            "service": {"name": service},
            "method": route["method"],
            "path": route["path"],
            "fields": {"request": {"parameters": None, "body": {"state": "unresolved"}}, "responses": None},
            "code": {
                "file": None if path.startswith(".sade-ci/") else path,
                "line": None,
                "handler": route["handler"],
                "access": None,
                "library": library,
            },
        })
        analysis.openapi_meta.append({})
        analysis.api_history_eligible.append(False)
        analysis.inventory_issues.append({
            "code": "LIBRARY_MAPPING_SCOPE_LIMITED",
            "at": f"/apis/{index}",
            "detail": "Registered in the supplied mapping snapshot. Request conditions, field types and access are unresolved.",
        })
        place(index, registered)
    # A library API the source scan inferred, served by the dispatcher, but missing from a captured mapping snapshot:
    # the source reading and the build disagree (a setting, a profile, or a rule that does not hold for this build).
    has_capture = any(report.get("capture", {}).get("mappings_sha256") for _, report in reports)
    for index, api in enumerate(analysis.apis):
        registration = api["code"].get("registration") or {}
        if (api["service"]["name"] == service and registration.get("kind") == "library-generated"
                and registration.get("library") in DISPATCHER_LIBRARIES and api["method"] and api["path"]
                and (api["method"], make_path_key(api["path"], "declared")) not in routes_by_key):
            place(index, set())
            if not has_capture:
                continue
            api["code"]["build_status"] = "unconfirmed"
            settings = registration.get("settings") or []
            profile_dependent = any(
                s.get("key") in ("spring.profiles.active", "spring.profiles.include",
                                 "spring.config.activate.on-profile")
                or s.get("profile") is not None
                for s in settings if isinstance(s, dict))
            code = "LIBRARY_API_PROFILE_DEPENDENT" if profile_dependent else "LIBRARY_API_NOT_IN_BUILD"
            analysis.inventory_issues.append({
                "code": code, "at": f"/apis/{index}",
                "detail": f"{api['method']} {api['path']} is inferred from source but not registered in the "
                          f"supplied mapping snapshot for {service}.",
            })
    if unconfirmed := sorted(expected - captured):
        analysis.inventory_issues.append({
            "code": "LIBRARY_API_ENVIRONMENT_UNCONFIRMED", "at": "/build_evidence",
            "detail": f"No registered-API snapshot for {service} in {', '.join(unconfirmed)}; "
                      "its library APIs are unconfirmed there.",
        })


def mark_unconfirmed_environments(analysis: "Analysis", services: set[str], environments: set[str]) -> None:
    """Library APIs of services with no build report at all, in a scan where deployments captured environments."""
    if not environments:
        return
    for service in sorted({api["service"]["name"] for api in analysis.apis} - services):
        indexes = [index for index, api in enumerate(analysis.apis) if api["service"]["name"] == service
                   and (api["code"].get("registration") or {}).get("kind") in {"library-generated", "library-controller"}]
        for index in indexes:
            analysis.apis[index]["code"]["environments"] = environment_status(set(), set(), environments)
        if indexes:
            analysis.inventory_issues.append({
                "code": "LIBRARY_API_ENVIRONMENT_UNCONFIRMED", "at": "/build_evidence",
                "detail": f"No registered-API snapshot for {service} in {', '.join(sorted(environments))}; "
                          "its library APIs are unconfirmed there.",
            })
