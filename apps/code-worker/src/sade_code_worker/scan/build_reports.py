"""Read optional build evidence committed within the selected scan scope."""

import hashlib
import json
import re
from collections import defaultdict
from pathlib import PurePosixPath

from sade_common.paths import make_path_key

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
MAX_DEPENDENCIES = 1_000
ARCHIVE = re.compile(r"BOOT-INF/lib/[A-Za-z0-9][A-Za-z0-9._+!-]{0,230}\.jar")
SHA256 = re.compile(r"[a-f0-9]{64}")
REVISION = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")
DEPLOY_PATH = re.compile(r"\.sade-ci/deploy-([0-9]+)/")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~-]{0,199}")
SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
COORDINATES = {"group", "artifact", "version"}
REPORT_FIELDS = {"schema_version", "service", "build", "dependencies", "library_routes"}
CAPTURE_LABELS = {"profile", "deployment_version", "environment"}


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
    if (not isinstance(report, dict) or not REPORT_FIELDS <= report.keys()
            or type(report["schema_version"]) is not int or report["schema_version"] not in {1, 2}
            or not _matches(report["service"], SERVICE)):
        raise ValueError("Expected a supported build evidence report.")
    version = report["schema_version"]
    if version == 1 and report.keys() != REPORT_FIELDS:
        raise ValueError("Invalid version 1 build evidence.")
    if version == 2:
        required = REPORT_FIELDS | {"capture", "library_candidates", "bytecode_complete"}
        if not required <= report.keys() <= required | {"registered_routes"}:
            raise ValueError("Invalid version 2 build evidence.")
        capture = report["capture"]
        if (not isinstance(capture, dict) or not capture.keys() <= CAPTURE_LABELS | {"mappings_sha256", "context_path", "target", "database_connections"}
                or ("database_connections" in capture and ("environment" not in capture
                    or not valid_database_connections(capture["database_connections"])))
                or ("target" in capture and ("environment" not in capture or not valid_target(capture["target"])))
                or any(not _matches(capture[key], CAPTURE_LABEL) for key in capture.keys() & CAPTURE_LABELS)
                or ("environment" in capture) != ("deployment_version" in capture)
                or ("mappings_sha256" in capture and not _matches(capture["mappings_sha256"], SHA256))
                or ("context_path" in capture and (not is_library_route_path(capture["context_path"])
                                                   or "{" in capture["context_path"]))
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
    registered = report.get("registered_routes", [])
    if (not isinstance(registered, list) or len(registered) > MAX_LIBRARY_ROUTES
            or ("registered_routes" in report and "mappings_sha256" not in report["capture"])
            or not all(isinstance(route, dict) and route.keys() == {"method", "path"}
                       and route["method"] in LIBRARY_HTTP_METHODS and is_library_route_path(route["path"])
                       for route in registered)):
        raise ValueError("Invalid registered route list.")
    candidates = report.get("library_candidates", [])
    if (not isinstance(candidates, list) or len(candidates) > MAX_LIBRARY_ROUTES
            or not all(_route(route, archives, candidate=True) for route in candidates)):
        raise ValueError("Invalid bytecode route candidates.")
    return report


def _revision_match(revision: str | None, commit: str | None) -> str:
    if not revision or not commit:
        return "unknown"
    return "match" if revision == commit.lower() else "different"


def import_build_reports(snapshot: SourceSnapshot, analysis: Analysis) -> list[dict]:
    paths = sorted(path for path in snapshot.files if PurePosixPath(path).name == BUILD_EVIDENCE_FILE)
    if len(paths) > MAX_REPORTS:
        analysis.inventory_issues.append({
            "code": "BUILD_EVIDENCE_LIMIT", "at": "/build_evidence",
            "detail": f"Only the first {MAX_REPORTS} build evidence reports were examined.",
        })
    by_service: dict[str, list[tuple[str, dict]]] = {}
    report_digests = set()
    scanned = ({api["service"]["name"] for api in analysis.apis}
               | {node["name"] for node in analysis.nodes.values() if node.get("kind") == "service"})
    for path in paths[:MAX_REPORTS]:
        try:
            report = _parse(snapshot.files[path])
            if path.startswith(".sade-ci/") and (path in snapshot.blob_shas or
                    _revision_match(report["build"].get("revision"), snapshot.commit) != "match"):
                raise ValueError("Workflow report does not match the selected revision.")
        except (ValueError, RecursionError):
            analysis.inventory_issues.append({
                "code": "BUILD_EVIDENCE_INVALID", "at": "/build_evidence",
                "detail": f"Invalid build evidence format in {path}.",
            })
            continue
        if snapshot.scan_root and path.startswith(".sade-ci/") and report["service"] not in scanned:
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

    selections = {}
    for service, reports in by_service.items():
        by_service[service] = reports = newest_deploys(reports)
        selections[service] = [(path, report) for path, report in reports
                               if _revision_match(report["build"].get("revision"), snapshot.commit) == "match"]
    environments = {report["capture"]["environment"] for selected in selections.values() for _, report in selected
                    if report.get("capture", {}).get("mappings_sha256") and report["capture"].get("environment")}

    evidence, deployments = [], []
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
        for path, report in reports:
            build = report["build"]
            match = _revision_match(build.get("revision"), snapshot.commit)
            evidence.append({
                "file": path, "service": service, "build": build,
                "dependencies": report["dependencies"], "revision_match": match,
                **{key: report[key] for key in ("library_candidates", "bytecode_complete", "library_routes")
                   if key in report},
                **({"capture": {k: v for k, v in report["capture"].items() if k != "database_connections"}}
                   if "capture" in report else {}),
            })
            if match != "match" and report["library_routes"]:
                analysis.inventory_issues.append({
                    "code": "BUILD_EVIDENCE_REVISION_UNVERIFIED", "at": f"/build_evidence/{len(evidence) - 1}",
                    "detail": f"Library mappings in {path} describe the supplied build. "
                              "The build revision could not be matched to this scan.",
                })
        for _, report in selected:
            capture = report.get("capture") or {}
            if capture.get("environment") and capture.get("mappings_sha256"):
                routes = report.get("registered_routes")
                deployments.append({
                    "service": service, "environment": capture["environment"],
                    "deployment_version": capture["deployment_version"], "build_sha256": report["build"]["sha256"],
                    "target": capture.get("target"),
                    "routes": None if routes is None else {(route["method"], make_path_key(route["path"], "declared"))
                                                           for route in routes}})
        if selected:
            apply_library_routes(analysis, selected, environments=environments,
                                 revision_match=_revision_match(selected[0][1]["build"].get("revision"), snapshot.commit))
    mark_unconfirmed_environments(analysis, {service for service, selected in selections.items() if selected},
                                  environments)
    link_deployments(analysis, deployments)
    return evidence
