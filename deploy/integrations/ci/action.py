"""Collect CI evidence and verify the scan of the uploaded artifact."""

import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, Request, build_opener

# The action runs from a checkout of the application, with the collector beside its own manifest.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from node.workflow import NoRedirect, prepare, read_json

REPORT = "sade-build-evidence.json"
COMPILER = "sade-ci-input.json"
FILE_LIMIT = 4 * 1024**2


def write_report(path, report):
    serialized = json.dumps(report, ensure_ascii=False).encode()
    if len(serialized) > FILE_LIMIT:
        raise ValueError(f"{path.name} exceeds the 4 MiB artifact reader limit")
    path.write_bytes(serialized)


def collect(env, directory):
    commit = env["GITHUB_SHA"]
    if subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != commit:
        raise ValueError("Check out the workflow commit before collecting evidence")
    jar, artifact, digest = (env.get(key) for key in ("JAR", "ARTIFACT_FILE", "DIGEST"))
    if sum(map(bool, (jar, artifact, digest))) != 1:
        raise ValueError("Provide exactly one of jar, artifact-file or digest")
    directory.mkdir(parents=True, exist_ok=True)
    if jar:
        from sade_code_worker.scan.build_evidence import collect_build_evidence

        report = collect_build_evidence(Path(jar), env["SERVICE"], revision=commit)
        if env.get("COMPILER_INPUT"):
            compiler = read_json(env["COMPILER_INPUT"])
            if (compiler["repo"].lower() != env["GITHUB_REPOSITORY"].lower()
                    or compiler["branch"] != env["GITHUB_REF_NAME"] or compiler["build"]["commit"] != commit
                    or compiler["build"]["artifact_sha256"] != report["build"]["sha256"]):
                raise ValueError("Compiler evidence must describe the supplied JAR and workflow commit")
            write_report(directory / COMPILER, compiler)
    else:
        _, report = prepare({**env, "PHASE": "ci", "SOURCE_COMMIT": commit,
                             "SOURCE_REPO": env["GITHUB_REPOSITORY"],
                             "BUILD_ID": env.get("BUILD_ID") or f"{env['GITHUB_RUN_ID']}-{env['GITHUB_RUN_ATTEMPT']}"})
    write_report(directory / REPORT, report)


def stage(source, directory):
    files = sorted(file for file in source.rglob("*") if file.is_file() and file.name in {REPORT, COMPILER})
    size = sum(file.stat().st_size for file in files)
    if not any(file.name == REPORT for file in files) or len(files) > 35 or size > 20 * 1024**2:
        raise ValueError("Missing build reports or evidence exceeds the artifact reader limits")
    for file in files:
        relative = file.relative_to(source)
        if not file.resolve().is_relative_to(source) or not re.fullmatch(r"[A-Za-z0-9_.\-/]+", relative.as_posix()):
            raise ValueError("Invalid evidence path")
        path = directory / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        write_report(path, read_json(file))


def client(env):
    server = urlsplit(env["SERVER"])
    if (server.scheme != "https" or not server.hostname or server.username or server.password
            or server.query or server.fragment):
        raise ValueError("Set server to the SADE HTTPS address")
    token = env.get("SADE_CODE_SCAN_API_TOKEN", "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
        raise ValueError("A valid SADE_CODE_SCAN_API_TOKEN is required for automatic scans")
    opener = build_opener(HTTPSHandler(context=ssl.create_default_context(cafile=env.get("CA_CERT") or None)),
                          NoRedirect)
    base = env["SERVER"].rstrip("/")

    def request(path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = Request(base + path, data=data,
                      headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        try:
            with opener.open(req, timeout=30) as response:
                payload = response.read(32 * 1024**2 + 1)
        except HTTPError as exc:
            raise ValueError(f"SADE request {path} failed with HTTP {exc.code}") from None
        if len(payload) > 32 * 1024**2:
            raise ValueError("SADE response exceeded 32 MiB")
        return json.loads(payload)

    return request


def scan(env, directory):
    request = client(env)
    digest = env["ARTIFACT_DIGEST"].removeprefix("sha256:")
    if not re.fullmatch(r"[a-f0-9]{64}", digest) or not re.fullmatch(r"[1-9][0-9]*", env["ARTIFACT_ID"]):
        raise ValueError("A published evidence artifact ID and SHA-256 digest are required")
    commit = env["GITHUB_SHA"]
    result = request(f"/api/v1/sources/code/{uuid.UUID(env['SOURCE_ID'])}/scans", {
        "repo": env["GITHUB_REPOSITORY"], "branch": env["GITHUB_REF_NAME"], "commit": commit,
        "workflow_artifacts": {"ci_id": int(env["ARTIFACT_ID"]), "release_key": digest},
    })
    job, scan_id = result["job_id"], result["scan_id"]
    print(f"SADE scan ID: {scan_id}", flush=True)
    deadline = time.monotonic() + 25 * 60
    while time.monotonic() < deadline:
        status = request(f"/api/v1/jobs/{job}")["status"]
        if status in {"failed", "superseded"}:
            raise ValueError(f"SADE scan {scan_id} finished with job status {status}")
        if status == "done":
            break
        time.sleep(10)
    else:
        raise ValueError(f"SADE scan {scan_id} exceeded the wait limit")

    base = f"/api/v1/sources/code/scans/{scan_id}/artifacts"
    inventory = request(f"{base}/code_inventory")
    if inventory["repo"]["commit"] != commit:
        raise ValueError("SADE scanned a different commit")
    matches = {(row["service"], row["build"]["sha256"]) for row in inventory.get("build_evidence", [])
               if row.get("revision_match") == "match"}
    for file in directory.rglob(REPORT):
        expected = read_json(file)
        if (expected["service"], expected["build"]["sha256"]) not in matches:
            raise ValueError(f"SADE did not verify the build evidence for {expected['service']}")
    compiler_inputs = list(directory.rglob(COMPILER))
    if compiler_inputs:
        evidence = request(f"{base}/code_evidence")
        modules = evidence["payload"].get("ci_enrichment", {}).get("modules", [])
        for file in compiler_inputs:
            expected = read_json(file)["build"]
            accepted = any(row["compiler"]["status"] == "accepted"
                           and all(row["build"].get(key) == value for key, value in expected.items())
                           for row in modules)
            if not accepted:
                raise ValueError(f"SADE did not accept compiler evidence for {expected['module']}")
    return scan_id


def output(**values):
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as stream:
        for key, value in values.items():
            print(f"{key}={value}", file=stream)


def main():
    if sys.argv[1] == "collect":
        directory = Path(tempfile.mkdtemp(prefix="sade-ci-", dir=os.environ["RUNNER_TEMP"]))
        source, build_plan = (os.environ.get(key) for key in ("EVIDENCE_DIRECTORY", "BUILD_PLAN"))
        if source:
            stage(Path(source).resolve(), directory)
        elif build_plan:
            from build import build

            build(os.environ, directory, json.loads(build_plan))
        else:
            collect(os.environ, directory)
        if not any(directory.rglob(REPORT)):
            raise ValueError("No build evidence was collected")
        output(directory=directory)
    elif sys.argv[1] == "scan":
        scan_id = scan(os.environ, Path(os.environ["EVIDENCE_DIRECTORY"]))
        output(**{"scan-id": scan_id})
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as summary:
            print(f"SADE scan `{scan_id}` verified the build evidence for `{os.environ['GITHUB_SHA']}`.", file=summary)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
