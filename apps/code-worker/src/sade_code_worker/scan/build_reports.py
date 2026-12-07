"""Read build reports for the selected scan and link deployments to CI evidence."""

import hashlib
import json
import re
from collections import defaultdict
from datetime import datetime
from pathlib import PurePosixPath

from sade_common.paths import make_path_key
from sade_common.node_evidence import valid_capture, valid_build_path

from sade_code_worker.github_source_reader import BUILD_EVIDENCE_FILE, SourceSnapshot
from sade_code_worker.scan.deployment_links import link_deployments
from sade_code_worker.scan.database_deployments import valid_database_connections
from sade_code_worker.scan.library_routes import (
    CAPTURE_LABEL, LIBRARY_HTTP_METHODS, MAX_LIBRARY_ROUTES, apply_library_routes, is_library_handler,
    is_library_route_path, mark_unconfirmed_environments, valid_target,
)
from sade_code_worker.scan.spring_boot.analyzer import Analysis

MAX_REPORT_BYTES = 4 * 1024**2
MAX_REPORTS = 20
MAX_INDEXED_REPORTS = 64
MAX_DEPENDENCIES = 1_000
ARCHIVE = re.compile(r"BOOT-INF/lib/[A-Za-z0-9][A-Za-z0-9._+!-]{0,230}\.jar")
SHA256 = re.compile(r"[a-f0-9]{64}")
REVISION = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")
DEPLOY_PATH = re.compile(r"\.sade-ci/deploy-([0-9]+)/")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~-]{0,199}")
SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
GITHUB_REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
COORDINATES = {"group", "artifact", "version"}
REPORT_FIELDS = {"schema_version", "service", "build", "dependencies", "library_routes"}
CAPTURE_LABELS = {"profile", "deployment_version", "environment"}
DEPLOYMENT_METADATA = {"image_digest", "config_revision", "observed_at"}
IMAGE_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)", re.ASCII)


def _matches(value, pattern: re.Pattern) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _metadata(row, required, optional) -> bool:
    return (
        isinstance(row, dict)
        and required <= row.keys()
        and row.keys() <= required | optional
        and _matches(row["sha256"], SHA256)
        and all(_matches(row[name], LABEL) for name in COORDINATES & row.keys())
    )


def _configurations(value: object) -> bool:
    return (isinstance(value, list) and len(value) <= 1500
            and all(isinstance(name, str) and is_library_handler(f"{name}#config") for name in value))


def _observation_time(value: object) -> bool:
    if not _matches(value, TIMESTAMP):
        return False
    try:
        return datetime.fromisoformat(value).utcoffset() is not None
    except ValueError:
        return False


def _gateway_route(route: object) -> bool:
    return (isinstance(route, dict) and route.keys() == {"host", "method", "path"}
            and valid_target({"host": route["host"]}) and isinstance(route["method"], str)
            and route["method"] in LIBRARY_HTTP_METHODS and is_library_route_path(route["path"]))


def _registered_route(route: object) -> bool:
    return (isinstance(route, dict) and route.keys() == {"method", "path"}
            and isinstance(route["method"], str) and route["method"] in LIBRARY_HTTP_METHODS
            and is_library_route_path(route["path"]))


def _capture_valid(capture: object, *, spring: bool) -> bool:
    extra = {"mappings_sha256", "database_connections"} if spring else set()
    return (isinstance(capture, dict)
            and capture.keys() <= CAPTURE_LABELS | DEPLOYMENT_METADATA | {"context_path", "target"} | extra
            and ("database_connections" not in capture or ("environment" in capture
                 and valid_database_connections(capture["database_connections"])))
            and ("target" not in capture or ("environment" in capture and valid_target(capture["target"])))
            and all(_matches(capture[key], CAPTURE_LABEL) for key in capture.keys() & CAPTURE_LABELS)
            and (("environment" in capture) == ("deployment_version" in capture))
            and (not (DEPLOYMENT_METADATA & capture.keys()) or "environment" in capture)
            and ("image_digest" not in capture or _matches(capture["image_digest"], IMAGE_DIGEST))
            and ("config_revision" not in capture or _matches(capture["config_revision"], LABEL))
            and ("observed_at" not in capture or _observation_time(capture["observed_at"]))
            and ("mappings_sha256" not in capture or _matches(capture["mappings_sha256"], SHA256))
            and ("context_path" not in capture or (is_library_route_path(capture["context_path"])
                 and "{" not in capture["context_path"])))


def _runtime_routes(report: dict, capture: dict, *, spring: bool) -> None:
    if "registered_routes" in report:
        registered = report["registered_routes"]
        required = "mappings_sha256" if spring else "observed_at"
        if (required not in capture or not isinstance(registered, list) or len(registered) > MAX_LIBRARY_ROUTES
                or not all(_registered_route(route) for route in registered)):
            raise ValueError("Invalid registered route list.")
    if "gateway_routes" in report:
        gateway = report["gateway_routes"]
        if ("observed_at" not in capture or not isinstance(gateway, list) or len(gateway) > MAX_LIBRARY_ROUTES
                or not all(_gateway_route(route) for route in gateway)):
            raise ValueError("Invalid gateway observations.")


def _generic_report(report: dict) -> dict:
    required = {"schema_version", "source", "service", "build"}
    ci_fields = {"node_implementation", "typescript_evidence"}
    node_fields = ci_fields | {"route_collection", "node_package", "node_registrations", "node_build_paths"}
    if not required <= report.keys() <= required | {"dependencies", "capture", "registered_routes", "gateway_routes"} | node_fields:
        raise ValueError("Invalid version 3 evidence fields.")
    source, build = report["source"], report["build"]
    if (not isinstance(source, dict) or source.keys() != {"repo", "commit"}
            or not _matches(source["repo"], GITHUB_REPO) or not _matches(source["commit"], REVISION)
            or not isinstance(build, dict) or not {"sha256", "build_id"} <= build.keys() <= {"sha256", "build_id", "digest_kind"}
            or ("digest_kind" in build and build["digest_kind"] not in ("oci-manifest", "package-file"))
            or not _matches(build["sha256"], SHA256) or not _matches(build["build_id"], LABEL)):
        raise ValueError("Invalid generic source or build identity.")
    dependencies = report.get("dependencies", [])
    if (not isinstance(dependencies, list) or len(dependencies) > MAX_DEPENDENCIES
            or not all(isinstance(dep, dict) and {"name"} <= dep.keys() <= {"name", "version", "sha256"}
                       and isinstance(dep["name"], str) and 0 < len(dep["name"]) <= 256 and dep["name"].isprintable()
                       and ("version" not in dep or isinstance(dep["version"], str)
                            and 0 < len(dep["version"]) <= 200 and dep["version"].isprintable())
                       and ("sha256" not in dep or _matches(dep["sha256"], SHA256)) for dep in dependencies)):
        raise ValueError("Invalid generic dependencies.")
    capture = report.get("capture", {})
    if not _capture_valid(capture, spring=False):
        raise ValueError("Invalid deployment capture metadata.")
    _runtime_routes(report, capture, spring=False)
    if node_fields & report.keys():
        if "digest_kind" not in build:
            raise ValueError("Node workflow evidence requires a digest kind.")
        if "environment" in capture:
            if ci_fields & report.keys() or not valid_capture(report.get("route_collection"), report.get("registered_routes")):
                raise ValueError("Invalid runtime route collection.")
        elif (node_fields - ci_fields) & report.keys():
            raise ValueError("Runtime observations require a deployment.")
        if "node_build_paths" in report and not (isinstance(report["node_build_paths"], list)
                and len(report["node_build_paths"]) <= MAX_LIBRARY_ROUTES and all(map(valid_build_path, report["node_build_paths"]))):
            raise ValueError("Invalid Next build paths.")
    return {**report, "build": {**build, "revision": source["commit"]}, "dependencies": dependencies, "library_routes": []}


def _route(route, archives: set[str], *, candidate: bool = False) -> bool:
    keys = {"method", "path", "handler", "archive"}
    optional = {"auto_configurations"} if candidate else set()
    return (isinstance(route, dict) and keys <= route.keys() <= keys | optional
            and isinstance(route["method"], str) and route["method"] in LIBRARY_HTTP_METHODS
            and is_library_route_path(route["path"]) and is_library_handler(route["handler"])
            and isinstance(route["archive"], str) and route["archive"] in archives
            and ("auto_configurations" not in route or _configurations(route["auto_configurations"])))


def _parse(text: str) -> dict:
    if len(text.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ValueError("Report exceeds the size limit.")
    report = json.loads(text)
    if (not isinstance(report, dict) or type(report.get("schema_version")) is not int
            or not _matches(report.get("service"), SERVICE)):
        raise ValueError("Expected a supported build evidence report.")
    version = report["schema_version"]
    if version == 3:
        return _generic_report(report)
    if version not in {1, 2} or not REPORT_FIELDS <= report.keys():
        raise ValueError("Expected a supported build evidence report.")
    if version == 1 and report.keys() != REPORT_FIELDS:
        raise ValueError("Invalid version 1 build evidence.")
    if version == 2:
        required = REPORT_FIELDS | {"capture", "library_candidates", "bytecode_complete"}
        if not required <= report.keys() <= required | {"registered_routes", "gateway_routes"}:
            raise ValueError("Invalid version 2 build evidence.")
        capture = report["capture"]
        if (not _capture_valid(capture, spring=True)
                or (report["library_routes"] and "mappings_sha256" not in capture)
                or type(report["bytecode_complete"]) is not bool):
            raise ValueError("Invalid build capture metadata.")
    build = report["build"]
    if (not _metadata(build, {"sha256"}, COORDINATES | {"revision"})
            or ("revision" in build and not _matches(build["revision"], REVISION))):
        raise ValueError("Invalid build metadata.")

    dependencies = report["dependencies"]
    if not isinstance(dependencies, list) or len(dependencies) > MAX_DEPENDENCIES:
        raise ValueError("Invalid runtime dependency list.")
    archives = set()
    for dependency in dependencies:
        optional = COORDINATES | ({"auto_configurations"} if version == 2 else set())
        if (not _metadata(dependency, {"archive", "sha256"}, optional)
                or not _matches(dependency["archive"], ARCHIVE)
                or dependency["archive"] in archives
                or ("auto_configurations" in dependency and not _configurations(dependency["auto_configurations"]))):
            raise ValueError("Invalid or duplicate runtime archive.")
        archives.add(dependency["archive"])

    routes = report["library_routes"]
    if not isinstance(routes, list) or len(routes) > MAX_LIBRARY_ROUTES:
        raise ValueError("Invalid library mapping list.")
    if not all(_route(route, archives) for route in routes):
        raise ValueError("Invalid library mapping or unknown runtime archive.")
    _runtime_routes(report, report.get("capture", {}), spring=True)
    candidates = report.get("library_candidates", [])
    if (not isinstance(candidates, list) or len(candidates) > MAX_LIBRARY_ROUTES
            or not all(_route(route, archives, candidate=True) for route in candidates)):
        raise ValueError("Invalid bytecode route candidates.")
    return report


def _revision_match(revision: str | None, commit: str | None) -> str:
    if not revision or not commit:
        return "unknown"
    return "match" if revision == commit.lower() else "different"


def _indexed_spring_service(analysis: Analysis, service: str, modules: set[str], scanned: set[str]) -> str | None:
    if not modules:
        return service
    exact = service if service in scanned else None
    if len(modules) != 1:
        return exact
    module = next(iter(modules))
    if module not in analysis.active_profiles:
        return service if service not in scanned else None
    identity = analysis.spring_service_aliases.get(module)
    if identity is None:
        return exact
    name, aliases = identity
    if service == name or (service in aliases and service not in scanned):
        return name
    return None


def _unresolved_service(path: str, service: str) -> dict:
    return {"code": "BUILD_EVIDENCE_SERVICE_UNRESOLVED", "at": "/build_evidence",
            "detail": f"{path} describes {service}, but the scanned service it belongs to could not be determined."}


def import_build_reports(snapshot: SourceSnapshot, analysis: Analysis, *, include_spring: bool = True,
                         node_services: frozenset[str] = frozenset()) -> list[dict]:
    modules = snapshot.verified_build_modules
    paths = sorted((path for path in snapshot.files if PurePosixPath(path).name == BUILD_EVIDENCE_FILE),
                   key=lambda path: (path not in modules, path))
    limit = MAX_INDEXED_REPORTS if modules else MAX_REPORTS
    if len(paths) > limit:
        analysis.inventory_issues.append({
            "code": "BUILD_EVIDENCE_LIMIT", "at": "/build_evidence",
            "detail": f"Only the first {limit} build evidence reports were examined.",
        })
    by_service: dict[str, list[tuple[str, dict]]] = {}
    report_digests = set()
    verified_builds = {}
    verified_paths = {}
    indexed_spring_modules = defaultdict(set)

    def source_identity(report):
        return report["service"], report["build"].get("revision")

    scanned = (node_services | {api["service"]["name"] for api in analysis.apis}
               | {node["name"] for node in analysis.nodes.values() if node.get("kind") == "service"})
    for path in paths[:limit]:
        try:
            report = _parse(snapshot.files[path])
            if report["schema_version"] == 3:
                if "digest_kind" in report["build"] and path not in snapshot.workflow_evidence_files:
                    raise ValueError("Node evidence must come from a downloaded workflow artifact.")
                if (not path.startswith(".sade-ci/") or report["source"]["repo"].lower() != snapshot.repo.lower()
                        or bool(DEPLOY_PATH.match(path)) != ("environment" in report.get("capture", {}))):
                    raise ValueError("Generic evidence must describe this source and match its CI/CD artifact type.")
            elif not include_spring:
                continue
            module = modules.get(path)
            if module is None and DEPLOY_PATH.match(path):
                module = verified_builds.get(source_identity(report))
            if path.startswith(".sade-ci/") and (path in snapshot.blob_shas or (module is None
                    and _revision_match(report["build"].get("revision"), snapshot.commit) != "match")):
                raise ValueError("Workflow report does not match the selected revision.")
        except (ValueError, RecursionError):
            analysis.inventory_issues.append({
                "code": "BUILD_EVIDENCE_INVALID", "at": "/build_evidence",
                "detail": f"Invalid build evidence format in {path}.",
            })
            continue
        scoped_service = report["service"]
        if report["schema_version"] != 3 and module is not None:
            if path in modules:
                indexed_spring_modules[report["service"]].add(module)
            if snapshot.scan_root:
                scoped_service = _indexed_spring_service(analysis, report["service"], {module}, scanned)
        if scoped_service is None:
            analysis.inventory_issues.append(_unresolved_service(path, report["service"]))
            continue
        if snapshot.scan_root and path.startswith(".sade-ci/") and scoped_service not in scanned:
            # a workflow artifact may carry every service of the repository; only this scan's services apply
            analysis.inventory_issues.append({
                "code": "BUILD_EVIDENCE_OUT_OF_SCOPE", "at": "/build_evidence",
                "detail": f"{path} describes {report['service']}, which is not a service in {snapshot.scan_root}.",
            })
            continue
        digest = hashlib.sha256(json.dumps(report, sort_keys=True, separators=(",", ":")).encode()).digest()
        if digest not in report_digests:
            report_digests.add(digest)
            by_service.setdefault(report["service"], []).append((path, report))
            if module is not None:
                verified_paths[path] = module
                if path in modules:
                    verified_builds[source_identity(report)] = module

    def key(report):
        return (report["build"]["sha256"], report["build"].get("revision"),
                tuple(sorted((name, json.dumps(value, sort_keys=True)) for name, value in report.get("capture", {}).items()
                             if name not in {"mappings_sha256", "database_connections"})))

    def target(report):
        capture = report.get("capture", {})
        return capture.get("environment"), json.dumps(capture.get("target"), sort_keys=True)

    def newest_deploys(reports):
        """A redeployment to the same environment and address, whatever its build or version: the newest
        deployment run's capture holds."""
        newest = {}
        for path, report in reports:
            if (match := DEPLOY_PATH.match(path)) and newest.get(target(report), (-1,))[0] < int(match.group(1)):
                newest[target(report)] = (int(match.group(1)), path)
        return [(path, report) for path, report in reports
                if not DEPLOY_PATH.match(path) or newest[target(report)][1] == path]

    selections, comparisons, unverified_services = {}, {}, set()
    for service, reports in by_service.items():
        by_service[service] = reports = newest_deploys(reports)
        ci_builds = {(report["build"]["sha256"], report["build"].get("build_id"), report["build"].get("digest_kind")) for path, report in reports
                     if path.startswith(".sade-ci/") and not DEPLOY_PATH.match(path)
                     and "environment" not in report.get("capture", {})}
        selected = selections[service] = []
        for path, report in reports:
            if path not in verified_paths and _revision_match(report["build"].get("revision"), snapshot.commit) != "match":
                continue
            # Legacy standalone mapping snapshots can still describe registration. A CI-backed
            # capture or a report with deployment metadata must verify the actual build first.
            if DEPLOY_PATH.match(path) and (ci_builds or report["schema_version"] == 3 or "gateway_routes" in report
                                           or DEPLOYMENT_METADATA & report.get("capture", {}).keys()):
                generic = report["schema_version"] == 3
                candidates = {(digest, build_id if generic else None, kind) for digest, build_id, kind in ci_builds
                              if not generic or build_id is not None}
                identity = (report["build"]["sha256"], report["build"].get("build_id"), report["build"].get("digest_kind"))
                match = "unknown"
                if len(candidates) == 1:
                    match = "match" if identity in candidates else "different"
                comparisons[path] = match
                if match != "match":
                    unverified_services.add(service)
                    analysis.inventory_issues.append({
                        "code": "DEPLOYMENT_BUILD_MISMATCH" if match == "different" else "DEPLOYMENT_BUILD_UNVERIFIED",
                        "at": "/build_evidence",
                        "detail": f"The deployment artifact in {path} could not be matched to one CI build for {service}.",
                    })
                    continue
            selected.append((path, report))
    environments = {report["capture"]["environment"] for selected in selections.values() for _, report in selected
                    if report.get("capture", {}).get("mappings_sha256") and report["capture"].get("environment")}

    evidence, deployments = [], []
    captured_services = set()
    spring_by_service = defaultdict(list)
    spring_registrations = defaultdict(set)
    for service, reports in by_service.items():
        selected = selections[service]
        keys = [key(report) for _, report in selected]
        builds = defaultdict(set)   # each environment may run its own build of the commit; one environment may not
        for (_, report), report_key in zip(selected, keys):
            builds[report.get("capture", {}).get("environment")].add(report_key[:2])
        if len(set(keys)) != len(keys) or any(len(found) > 1 for found in builds.values()):
            analysis.inventory_issues.append({
                "code": "BUILD_EVIDENCE_AMBIGUOUS", "at": "/build_evidence",
                "detail": f"Conflicting build reports for the service {service}.",
            })
            selected = []
        # The original name remains the CI/CD receipt key. Reconcile the selected Spring reports only after validation.
        spring_modules = indexed_spring_modules.get(service, set())
        spring_service = _indexed_spring_service(analysis, service, spring_modules, scanned)
        selected_paths = {path for path, _ in selected}
        for path, report in reports:
            build = report["build"]
            match = _revision_match(build.get("revision"), snapshot.commit)
            item = {
                "file": path, "service": service, "build": build,
                "dependencies": report["dependencies"], "revision_match": match,
                **{key: report[key] for key in ("library_candidates", "bytecode_complete", "library_routes", "gateway_routes")
                   if key in report},
                **({"capture": {k: v for k, v in report["capture"].items() if k != "database_connections"}}
                   if "capture" in report else {}),
            }
            if path in verified_paths:
                item.update(module=verified_paths[path], build_inputs_match="match")
            if spring_service and spring_service != service and path in selected_paths and report["schema_version"] != 3:
                item["resolved_service"] = spring_service
            if path in comparisons:
                item["ci_build_match"] = comparisons[path]
                item.update({k: report[k] for k in ("route_collection", "node_build_paths") if k in report})
                if "registered_routes" in report:
                    item["registered_routes"] = report["registered_routes"]
            evidence.append(item)
            if match != "match" and path not in verified_paths and report["library_routes"]:
                analysis.inventory_issues.append({
                    "code": "BUILD_EVIDENCE_REVISION_UNVERIFIED", "at": f"/build_evidence/{len(evidence) - 1}",
                    "detail": f"Library mappings in {path} describe the supplied build. "
                              "The build revision could not be matched to this scan.",
                })
        node_captures = [(path, report) for path, report in selected if "route_collection" in report and comparisons.get(path) == "match"]
        if node_captures and service in node_services:
            from sade_code_worker.scan.node.deployments import apply_registrations
            apply_registrations(analysis, service, node_captures, selected)
        for path, report in selected:
            is_spring = report["schema_version"] != 3
            target_service = spring_service if is_spring else service
            if target_service is None:
                analysis.inventory_issues.append(_unresolved_service(path, service))
                continue
            captured_services.add(target_service)
            if is_spring:
                spring_by_service[target_service].append((path, report))
            capture = report.get("capture") or {}
            if capture.get("environment") and (capture.get("mappings_sha256") or "registered_routes" in report):
                routes = report.get("registered_routes")
                route_keys = None if routes is None else {(route["method"], make_path_key(route["path"], "declared"))
                                                         for route in routes}
                if is_spring and spring_modules and comparisons.get(path) == "match" and route_keys:
                    for method, route in route_keys:
                        spring_registrations[(target_service, method, route)].add(capture["environment"])
                deployments.append({
                    "service": target_service, "environment": capture["environment"],
                    "deployment_version": capture["deployment_version"], "build_sha256": report["build"]["sha256"],
                    "target": capture.get("target"),
                    "observed_at": capture.get("observed_at"),
                    "partial": report.get("route_collection") == "partial",
                    "gateway_routes": {(route["host"].lower(), route["method"], make_path_key(route["path"], "declared"))
                                       for route in report.get("gateway_routes", ())},
                    "routes": route_keys})
    for service, spring_reports in spring_by_service.items():
        path, report = spring_reports[0]
        apply_library_routes(analysis, spring_reports, service=service, environments=environments,
                             revision_match=("match" if path in verified_paths else
                                             _revision_match(report["build"].get("revision"), snapshot.commit)))
    for api in analysis.apis:
        if api["method"] and api["path"] and (registered := spring_registrations.get((
                api["service"]["name"], api["method"], make_path_key(api["path"], "declared")))):
            api["code"].setdefault("environments", {}).update(dict.fromkeys(sorted(registered), "registered"))
    mark_unconfirmed_environments(analysis, captured_services, environments)
    link_deployments(analysis, deployments, unverified_services=unverified_services)
    return evidence
