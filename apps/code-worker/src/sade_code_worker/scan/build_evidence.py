"""Collect metadata from a built Spring Boot JAR and optional exported mappings."""

import argparse
import hashlib
import json
import os
import re
import urllib.request
from pathlib import Path
from urllib.parse import urlparse
from tempfile import NamedTemporaryFile, SpooledTemporaryFile
from zipfile import BadZipFile, ZipFile, ZipInfo

from sade_code_worker.scan.library_bytecode import BytecodeBudget, inspect_library_bytecode
from sade_code_worker.scan.library_routes import CAPTURE_LABEL, MAX_LIBRARY_ROUTES, is_library_route_path, valid_target

MAX_BUILD_BYTES = 512 * 1024**2
MAX_LIBRARY_BYTES = 128 * 1024**2
MAX_ARCHIVE_ENTRIES = 250_000
MAX_DEPENDENCIES = 1_000
MAX_MAPPINGS_BYTES = 16 * 1024**2
MAX_REPORT_BYTES = 4 * 1024**2
_PROPERTY_BYTES = 64 * 1024
_ARCHIVE_NAME = re.compile(r"BOOT-INF/lib/[A-Za-z0-9][A-Za-z0-9._+!-]{0,230}\.jar")
_COORDINATE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~-]{0,127}")
_CLASS_NAME = re.compile(r"(?:[A-Za-z_$][\w$]*/)*[A-Za-z_$][\w$]*\.class", re.ASCII)
_POM_PROPERTIES = re.compile(r"META-INF/maven/([^/]+)/([^/]+)/pom\.properties")


def _properties(archive: ZipFile, entries: list[ZipInfo], keys: dict[str, str]) -> dict[str, str]:
    if len(entries) != 1 or entries[0].file_size > _PROPERTY_BYTES:
        return {}
    with archive.open(entries[0]) as stream:
        lines = stream.read(_PROPERTY_BYTES + 1).decode("latin-1").splitlines()
    values = {}
    for line in lines:
        key, separator, value = line.strip().partition("=")
        key = key.strip()
        value = value.strip()
        if key in keys and separator:
            if keys[key] in values or not _COORDINATE.fullmatch(value):
                return {}
            values[keys[key]] = value
    return values


def _dependency_coordinates(archive: ZipFile, entries: list[ZipInfo], name: str) -> dict[str, str]:
    pom_entries = [entry for entry in entries if _POM_PROPERTIES.fullmatch(entry.filename)]
    if len(pom_entries) != 1:
        return {}
    match = _POM_PROPERTIES.fullmatch(pom_entries[0].filename)
    info = _properties(archive, pom_entries, {"groupId": "group", "artifactId": "artifact", "version": "version"})
    if (not match or len(info) != 3
            or (info["group"], info["artifact"]) != match.groups()):
        return {}
    expected = info["artifact"] + "-" + info["version"]
    filename = name.rsplit("/", 1)[-1][:-4]
    return info if filename == expected or filename.startswith(expected + "-") else {}


def _record_class_owners(
    owners: dict[str, str | None], entries: list[ZipInfo], prefix: str, owner: str | None,
) -> None:
    for entry in entries:
        if not entry.filename.startswith(prefix) or entry.filename != entry.orig_filename:
            continue
        path = entry.filename[len(prefix):]
        if len(path) > 512 or not _CLASS_NAME.fullmatch(path):
            continue
        binary = path[:-6].replace("/", ".")
        # Actuator can report the canonical name of a nested class.
        for name in (binary, binary.replace("$", ".")):
            if owners.setdefault(name, owner) != owner:
                owners[name] = None


def _read_library(
    outer: ZipFile, entry: ZipInfo, owners: dict[str, str | None], remaining_entries: int,
    budget: BytecodeBudget,
) -> tuple[dict, int, list[dict]]:
    digest = hashlib.sha256()
    count = 0
    with SpooledTemporaryFile(max_size=8 * 1024**2) as payload, outer.open(entry) as source:
        while chunk := source.read(1024**2):
            count += len(chunk)
            if count > entry.file_size:
                raise ValueError("Embedded JAR exceeds its declared size")
            digest.update(chunk)
            payload.write(chunk)
        with ZipFile(payload) as nested:
            entries = nested.infolist()
            if len(entries) > remaining_entries:
                raise ValueError("Build exceeds the supported number of archive entries")
            coordinates = _dependency_coordinates(nested, entries, entry.filename)
            _record_class_owners(owners, entries, "", entry.filename)
            candidates, auto_configurations = inspect_library_bytecode(nested, entries, entry.filename, budget)
    dependency = {"archive": entry.filename, "sha256": digest.hexdigest(), **coordinates}
    if auto_configurations:
        dependency["auto_configurations"] = sorted(auto_configurations)
    return dependency, len(entries), candidates


def collect_build_evidence(
    jar: Path, service: str, mappings: dict | None = None, *, revision: str | None = None,
    profile: str | None = None, deployment_version: str | None = None, environment: str | None = None,
    context_path: str | None = None, target: dict | None = None,
) -> dict:
    """Return dependency metadata and library routes attributed by exported handler class.
    target: the deployment's address as gateways name it ({host, port, namespace}), from the deployment pipeline."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", service):
        raise ValueError("Provide a valid service name")
    if revision is not None and not re.fullmatch(r"(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})", revision):
        raise ValueError("Provide a full hexadecimal source revision")
    if mappings is not None and not isinstance(mappings, dict):
        raise ValueError("Mappings must be a JSON object")
    capture = {key: value for key, value in {
        "profile": profile, "deployment_version": deployment_version, "environment": environment,
    }.items() if value is not None}
    if (any(not CAPTURE_LABEL.fullmatch(value) for value in capture.values())
            or (deployment_version is None) != (environment is None)):
        raise ValueError("Use safe capture labels and provide deployment version and environment together")
    if context_path is not None:
        if not is_library_route_path(context_path) or "{" in context_path:
            raise ValueError("Use a literal application context path")
        capture["context_path"] = context_path.rstrip("/") or "/"
    if target is not None:
        target = {key: value for key, value in target.items() if value is not None}
        if not valid_target(target) or environment is None:
            raise ValueError("Give a target host, port or namespace, with the environment it is deployed in")
        capture["target"] = target
    if mappings is not None:
        encoded = json.dumps(mappings, sort_keys=True, separators=(",", ":")).encode("utf-8")
        capture["mappings_sha256"] = hashlib.sha256(encoded).hexdigest()

    dependencies = []
    candidates = []
    owners: dict[str, str | None] = {}
    budget = BytecodeBudget()
    with jar.open("rb") as source:
        before = os.fstat(source.fileno())
        if before.st_size > MAX_BUILD_BYTES:
            raise ValueError("Build JAR exceeds the supported size")
        build = {"sha256": hashlib.file_digest(source, "sha256").hexdigest()}
        source.seek(0)
        with ZipFile(source) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ARCHIVE_ENTRIES:
                raise ValueError("Build exceeds the supported number of archive entries")
            if not any(entry.filename.startswith(("BOOT-INF/classes/", "BOOT-INF/lib/")) for entry in entries):
                raise ValueError("Expected a Spring Boot JAR containing BOOT-INF")
            libraries = [
                entry for entry in entries if entry.filename.startswith("BOOT-INF/lib/")
                and entry.filename.endswith(".jar")
            ]
            if (len(libraries) > MAX_DEPENDENCIES
                    or sum(entry.file_size for entry in libraries) > MAX_BUILD_BYTES
                    or any(entry.file_size > MAX_LIBRARY_BYTES for entry in libraries)):
                raise ValueError("Embedded JARs exceed the supported count or size")
            names = {entry.filename for entry in libraries}
            if len(names) != len(libraries) or any(
                not _ARCHIVE_NAME.fullmatch(entry.filename) or entry.filename != entry.orig_filename
                for entry in libraries
            ):
                raise ValueError("Build contains an ambiguous or unsupported embedded JAR path")
            build.update(_properties(
                archive,
                [entry for entry in entries if entry.filename == "BOOT-INF/classes/META-INF/build-info.properties"],
                {"build.group": "group", "build.artifact": "artifact", "build.version": "version"},
            ))
            _record_class_owners(owners, entries, "BOOT-INF/classes/", None)
            remaining = MAX_ARCHIVE_ENTRIES - len(entries)
            for entry in sorted(libraries, key=lambda item: item.filename):
                dependency, used, routes = _read_library(archive, entry, owners, remaining, budget)
                dependencies.append(dependency)
                candidates.extend(routes)
                remaining -= used
        after = os.fstat(source.fileno())
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise ValueError("Build JAR changed while it was being read")

    library_routes, registered = [], None
    if mappings is not None:
        from sade_code_worker.scan.library_routes import extract_library_routes, extract_registered_routes

        library_routes = extract_library_routes(
            mappings, {name: owner for name, owner in owners.items() if owner is not None},
        )
        registered = extract_registered_routes(mappings)
    if revision is not None:
        build["revision"] = revision.lower()
    candidates = sorted((route for route in candidates
                         if owners.get(route["handler"].split("#", 1)[0]) == route["archive"]),
                        key=lambda route: (route["method"], route["path"], route["archive"], route["handler"]))
    return {"schema_version": 2, "service": service, "build": build, "capture": capture,
            "dependencies": dependencies, "library_routes": library_routes,
            "library_candidates": candidates[:MAX_LIBRARY_ROUTES],
            "bytecode_complete": budget.complete and len(candidates) <= MAX_LIBRARY_ROUTES,
            **({"registered_routes": registered} if registered is not None else {})}


def _fetch_mappings(url: str) -> bytes:
    """GET the running application's Actuator mappings (after a deployment). SADE_MAPPINGS_AUTHORIZATION, when set,
    is sent as the Authorization header so a token never appears on the command line."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Mappings URL must be an http(s) URL without credentials")
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    if authorization := os.environ.get("SADE_MAPPINGS_AUTHORIZATION"):
        request.add_header("Authorization", authorization)
    with urllib.request.urlopen(request, timeout=15) as response:   # noqa: S310 - scheme checked above
        return response.read(MAX_MAPPINGS_BYTES + 1)


def _load_mappings(path: Path | None = None, url: str | None = None) -> dict:
    if url is not None:
        data = _fetch_mappings(url)
    else:
        with path.open("rb") as stream:
            data = stream.read(MAX_MAPPINGS_BYTES + 1)
    if len(data) > MAX_MAPPINGS_BYTES:
        raise ValueError("Mappings export exceeds the supported size")
    mappings = json.loads(data)
    if not isinstance(mappings, dict):
        raise ValueError("Mappings must be a JSON object")
    return mappings


def _write_report(path: Path, report: dict) -> None:
    content = (json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(content) > MAX_REPORT_BYTES:
        raise ValueError("Build evidence exceeds the supported report size")
    with NamedTemporaryFile(dir=path.parent, prefix=".sade-build-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(content)
            stream.close()
            temporary.replace(path)
        finally:
            stream.close()
            temporary.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jar", required=True, type=Path, help="Built Spring Boot JAR")
    parser.add_argument("--service", required=True, help="SADE service name")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--mappings", type=Path, help="Exported Spring Boot Actuator mappings JSON")
    source.add_argument("--mappings-url", help="Actuator mappings URL of the deployed application, read after deployment")
    parser.add_argument("--revision", help="Full source revision used by the build")
    parser.add_argument("--profile", help="Label for the captured Spring profile set")
    parser.add_argument("--deployment-version", help="Value emitted as service.version by this deployment")
    parser.add_argument("--environment", help="Value emitted as deployment.environment.name")
    parser.add_argument("--context-path", help="Optional application prefix included in the server's http.route")
    parser.add_argument("--target-host", help="Deployment address a gateway forwards to (Service name, host name)")
    parser.add_argument("--target-port", type=int, help="Deployment port a gateway forwards to")
    parser.add_argument("--namespace", help="Kubernetes namespace of the deployment")
    parser.add_argument("--image-digest", help="Digest of the image actually deployed (sha256:...)")
    parser.add_argument("--config-revision", help="Revision of the configuration applied to this deployment")
    parser.add_argument("--observed-at", help="RFC 3339 timestamp of the runtime capture")
    parser.add_argument("--gateway-routes", type=Path, help="JSON array of observed gateway routes with host, method and path")
    parser.add_argument("--out", required=True, type=Path, help="Path to sade-build-evidence.json")
    args = parser.parse_args(argv)
    try:
        if any(args.out.resolve() == path.resolve() for path in (args.jar, args.mappings, args.gateway_routes) if path is not None):
            raise ValueError("Output must be separate from the input files")
        mappings = (_load_mappings(args.mappings) if args.mappings is not None
                    else _load_mappings(url=args.mappings_url) if args.mappings_url else None)
        report = collect_build_evidence(args.jar, args.service, mappings, revision=args.revision,
                                        profile=args.profile, deployment_version=args.deployment_version,
                                        environment=args.environment, context_path=args.context_path,
                                        target={"host": args.target_host, "port": args.target_port,
                                                "namespace": args.namespace}
                                        if args.target_host or args.target_port or args.namespace else None)
        report["capture"].update({key: value for key, value in {
            "image_digest": args.image_digest, "config_revision": args.config_revision, "observed_at": args.observed_at,
        }.items() if value is not None})
        if args.gateway_routes is not None:
            with args.gateway_routes.open("rb") as stream:
                routes = stream.read(MAX_REPORT_BYTES + 1)
            if len(routes) > MAX_REPORT_BYTES:
                raise ValueError("Gateway route report exceeds the supported size")
            report["gateway_routes"] = json.loads(routes)
        from sade_code_worker.scan.build_reports import _parse

        _parse(json.dumps(report))
        _write_report(args.out, report)
    except (OSError, ValueError, BadZipFile, RuntimeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
