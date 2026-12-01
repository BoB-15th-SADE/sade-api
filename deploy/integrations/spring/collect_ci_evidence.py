"""Entry point for the SADE GitHub build evidence action."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys

from maven_evidence import collect_maven
from sade_code_worker.scan.build_evidence import main as collect_jar


REPORT = "sade-build-evidence.json"
SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


def output_file(path):
    if path.name != REPORT:
        raise ValueError(f"Expected an output file named {REPORT}")
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def collect_manifest(manifest, revision, directory):
    with Path(manifest).open("rb") as stream:
        raw = stream.read(64 * 1024 + 1)
    if len(raw) > 64 * 1024:
        raise ValueError("The JAR manifest exceeds 64 KiB")
    rows = json.loads(raw)
    if not isinstance(rows, list) or not 1 <= len(rows) <= 32:
        raise ValueError("The JAR manifest must contain between 1 and 32 services")
    services = {}
    for row in rows:
        if not isinstance(row, dict) or row.keys() != {"jar", "service"}:
            raise ValueError("Expected jar and service in every JAR manifest entry")
        jar, service = row["jar"], row["service"]
        if not isinstance(jar, str) or not jar or not isinstance(service, str) or not SERVICE.fullmatch(service):
            raise ValueError("Expected a JAR path and a valid service name")
        if service in services:
            raise ValueError("Service names in the JAR manifest must be unique")
        services[service] = jar
    reports = []
    for service, jar in services.items():
        path = output_file(directory / service / REPORT)
        collect_jar(["--jar", jar, "--service", service, "--revision", revision, "--out", str(path)])
        reports.append(path)
    return reports


def action_outputs(values, reports):
    paths = [str(path) for path in reports]
    if any("\n" in value or "\r" in value for value in (*values.values(), *paths)):
        raise ValueError("Action output paths and values cannot contain line breaks")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as stream:
        for key, value in values.items():
            stream.write(f"{key}={value}\n")
        # The upload step receives exactly the reports from this invocation.
        stream.write("artifact-paths<<SADE_REPORTS\n" + "\n".join(paths) + "\nSADE_REPORTS\n")


def main():
    env = os.environ
    jar = env.get("SADE_JAR", "")
    service = env.get("SADE_SERVICE", "")
    manifest = env.get("SADE_JAR_MANIFEST", "")
    module = env.get("SADE_MAVEN_MODULE", "")
    if sum(map(bool, (jar, manifest, module))) != 1:
        raise ValueError("Provide exactly one of jar, jar-manifest, or maven-module")
    output = Path(env.get("SADE_OUTPUT") or ("sade-evidence" if manifest else f"sade-evidence/{REPORT}")).resolve()
    revision = env.get("SADE_REVISION") or subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if manifest:
        reports = collect_manifest(manifest, revision, output)
        action_outputs({}, reports)
        return
    output_file(output)
    if module:
        jar, service, ci_input = collect_maven(
            Path.cwd().resolve(), module, service, revision, env.get("SADE_MAVEN_PROFILE") or "sade-ci",
            env.get("SADE_MAVEN_FLATTEN") == "true", output)
        action_outputs({"jar": jar.relative_to(Path.cwd().resolve()).as_posix(), "service": service,
                        "build-report": str(output), "ci-input": str(ci_input)}, [output, ci_input])
        return
    if not service:
        raise ValueError("The jar input requires a service name")
    options = ["--jar", jar, "--service", service, "--revision", revision, "--out", str(output)]
    for flag, name in (("--mappings", "SADE_MAPPINGS"), ("--profile", "SADE_PROFILE"),
                       ("--deployment-version", "SADE_VERSION"), ("--environment", "SADE_ENVIRONMENT"),
                       ("--context-path", "SADE_CONTEXT_PATH")):
        if value := env.get(name):
            options.extend((flag, value))
    collect_jar(options)
    action_outputs({"jar": jar, "service": service, "build-report": str(output)}, [output])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
