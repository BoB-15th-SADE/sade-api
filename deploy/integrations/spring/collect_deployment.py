"""Capture Spring Boot deployment evidence from an already running Docker container."""

import argparse
import hashlib
import json
import posixpath
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import BadZipFile, ZipFile

from sade_code_worker.scan.build_evidence import (
    MAX_BUILD_BYTES, MAX_MAPPINGS_BYTES, MAX_REPORT_BYTES, _write_report, collect_build_evidence,
)
from sade_code_worker.scan.build_reports import _observation_time, _parse


def _docker(*args, stdout=subprocess.PIPE):
    try:
        return subprocess.run(["docker", *args], check=True, stdout=stdout,
                              stderr=subprocess.DEVNULL, timeout=60).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"Docker {args[0]} failed while collecting deployment evidence") from exc


def _inspect(container):
    inspected, = json.loads(_docker("inspect", "--type", "container", "--", container))
    if not inspected["State"]["Running"] or not re.fullmatch(r"[a-f0-9]{64}", inspected["Id"]):
        raise ValueError("Expected a running Docker container")
    return inspected


def _identity(container):
    return container["Id"], container["Config"]["Image"], container["State"]["StartedAt"]


def _image_digest(image):
    match = re.search(r"@(sha256:[a-f0-9]{64})$", image)
    if not match:
        raise ValueError("Expected a digest-pinned container image")
    return match[1]


def _launch_jar(container, override):
    path = override
    if path is None:
        args = container["Args"]
        if "-jar" not in args or args.index("-jar") + 1 == len(args):
            raise ValueError("Set container-jar-path for a container without a direct -jar command")
        path = posixpath.join(container["Config"]["WorkingDir"] or "/", args[args.index("-jar") + 1])
    if not path.startswith("/") or not path.endswith(".jar") or any(char in path for char in "\0\r\n"):
        raise ValueError("Expected an absolute container JAR path")
    return posixpath.normpath(path)


def _actuator(container, jar, args):
    name = "BOOT-INF/classes/application.properties"
    properties = {}
    with ZipFile(jar) as archive:
        if name in archive.namelist():
            with archive.open(name) as stream:
                raw = stream.read(64 * 1024 + 1)
            if len(raw) > 64 * 1024:
                raise ValueError("Application properties exceed the supported size")
            properties = dict(re.findall(r"^[ \t]*([\w.-]+)[ \t]*[:=][ \t]*(.*?)[ \t]*$", raw.decode("latin-1"), re.M))
    env = dict(item.split("=", 1) for item in container["Config"]["Env"] or () if "=" in item)
    overrides = dict(item[2:].split("=", 1) for item in container["Args"] if item.startswith("--") and "=" in item)

    def setting(name, default):
        key = name.replace(".", "_").upper()
        value = overrides.get(name, env.get(key.replace("-", ""),
                                            env.get(key.replace("-", "_"), properties.get(name, default))))
        if placeholder := re.fullmatch(r"\$\{([^}:]+)(?::([^}]*))?}", value):
            return env.get(placeholder[1], placeholder[2] if placeholder[2] is not None else default)
        return value

    context = args.context_path if args.context_path is not None else setting("server.servlet.context-path", "")
    server_port = setting("server.port", "8080")
    management_port = setting("management.server.port", server_port)
    port = args.mappings_port or management_port
    base = setting("management.server.base-path", "") if port != server_port else context
    endpoint = setting("management.endpoints.web.base-path", "/actuator")
    mapping = setting("management.endpoints.web.path-mapping.mappings", "mappings")
    path = args.mappings_path or "/" + "/".join(part.strip("/") for part in (base, endpoint, mapping) if part.strip("/"))
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 0 < int(port) <= 65535:
        raise ValueError("Set mappings-port to the container's active management port")
    if not re.fullmatch(r"/[^\s?#]*", path):
        raise ValueError("Set mappings-path to an absolute loopback endpoint path")
    profiles = setting("spring.profiles.active", "").split(",")
    profile = args.profile or "+".join(part.strip() for part in profiles if part.strip())
    return f"http://127.0.0.1:{port}{path}", context or None, profile or None


def _read_json(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_REPORT_BYTES + 1)
    if len(data) > MAX_REPORT_BYTES:
        raise ValueError("Build or gateway evidence exceeds the supported size")
    return json.loads(data)


def _jar_digest(path):
    if not path.is_file() or path.stat().st_size > MAX_BUILD_BYTES:
        raise ValueError("Expected a build JAR within the supported size")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def collect(args):
    build = _read_json(args.ci_release / "sade-ci-input.json")["build"]
    digest = build.get("artifact_sha256")
    if (build.get("commit") != args.revision or build.get("build_id") != args.ci_build_id
            or not isinstance(build.get("module"), str) or not build["module"]
            or not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)):
        raise ValueError("CI release does not match the requested commit and build ID")
    report = _read_json(args.ci_release / "sade-build-evidence.json")
    service = report.get("service")
    if (not isinstance(service, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", service)
            or report["build"].get("revision") != args.revision or report["build"].get("sha256") != digest):
        raise ValueError("CI build evidence does not match the verified release")
    expected = args.ci_release / "service.jar"
    if not expected.is_file():
        expected = args.ci_release / f"{service}.jar"
    if _jar_digest(expected) != digest:
        raise ValueError("CI release JAR does not match the build receipt")

    inspected = _inspect(args.container)
    container_id, image, started = _identity(inspected)
    image_digest = _image_digest(image)
    if args.release_image and _image_digest(args.release_image) != image_digest:
        raise ValueError("Running image does not match the released digest")
    with TemporaryDirectory() as work:
        jar = Path(work) / "service.jar"
        _docker("cp", f"{container_id}:{_launch_jar(inspected, args.container_jar_path)}", str(jar))
        if _jar_digest(jar) != digest:
            raise ValueError("Running JAR differs from the verified CI release")
        url, context, profile = _actuator(inspected, jar, args)
        try:
            with (Path(work) / "mappings.json").open("w+b") as stream:
                _docker("exec", container_id, "wget", "-q", "-T", "15", "-O", "-", url, stdout=stream)
                stream.seek(0)
                raw = stream.read(MAX_MAPPINGS_BYTES + 1)
        except RuntimeError as exc:
            raise ValueError("Actuator mappings collection failed at the container's loopback endpoint. "
                             "Check mappings-port and mappings-path.") from exc
        if len(raw) > MAX_MAPPINGS_BYTES:
            raise ValueError("Mappings export exceeds the supported size")
        if _identity(_inspect(args.container)) != (container_id, image, started):
            raise ValueError("The container changed during evidence collection")
        target = {"host": args.target_host, "port": args.target_port, "namespace": args.namespace}
        report = collect_build_evidence(jar, service, json.loads(raw), revision=args.revision, profile=profile,
                                        deployment_version=args.deployment_version, environment=args.environment,
                                        context_path=context, target=target if any(target.values()) else None)
    if report["build"]["sha256"] != digest or not report["registered_routes"]:
        raise ValueError("Expected the verified CI JAR and a nonempty Actuator API list")

    now = datetime.now(timezone.utc)
    observed_at = now.isoformat(timespec="seconds")
    if args.gateway_export:
        gateway = _read_json(args.gateway_export)
        observed_at = gateway["observed_at"]
        if (gateway["image_digest"] != image_digest or gateway["config_revision"] != args.config_revision
                or not _observation_time(observed_at)
                or not datetime.fromisoformat(started) <= datetime.fromisoformat(observed_at) <= now):
            raise ValueError("Gateway observations do not describe this deployment")
        report["gateway_routes"] = gateway["gateway_routes"]
    report["capture"].update(image_digest=image_digest, config_revision=args.config_revision, observed_at=observed_at)
    _parse(json.dumps(report))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container", required=True)
    parser.add_argument("--ci-release", type=Path, required=True)
    parser.add_argument("--ci-build-id", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--environment", required=True)
    parser.add_argument("--deployment-version", required=True)
    parser.add_argument("--config-revision", required=True)
    parser.add_argument("--release-image")
    parser.add_argument("--container-jar-path")
    parser.add_argument("--mappings-port")
    parser.add_argument("--mappings-path")
    parser.add_argument("--context-path")
    parser.add_argument("--profile")
    parser.add_argument("--target-host")
    parser.add_argument("--target-port", type=int)
    parser.add_argument("--namespace")
    parser.add_argument("--gateway-export", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        inputs = [args.ci_release / "sade-build-evidence.json", args.gateway_export]
        if any(path is not None and args.out.resolve() == path.resolve() for path in inputs):
            raise ValueError("Output must be separate from the input files")
        _write_report(args.out, collect(args))
    except (OSError, ValueError, BadZipFile, RuntimeError) as exc:
        parser.error(str(exc))
    except (AttributeError, KeyError, TypeError):
        parser.error("Invalid Docker inspection metadata or build evidence")


if __name__ == "__main__":
    main()
