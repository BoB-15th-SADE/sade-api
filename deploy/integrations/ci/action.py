"""Collect CI or CD evidence and verify the scan of the uploaded artifacts."""

import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path, PurePosixPath
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, Request, build_opener

# The action runs from a checkout of the application, with the collector beside its own manifest.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from node.workflow import NoRedirect, prepare, read_json

REPORT = "sade-build-evidence.json"
COMPILER = "sade-ci-input.json"
INDEX = "sade-build-index.json"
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


def source_identity(env):
    repo, commit, branch = (env[key] for key in ("GITHUB_REPOSITORY", "GITHUB_SHA", "GITHUB_REF_NAME"))
    if env.get("PHASE") == "cd":
        repo = env.get("APP_REPO") or repo
        commit = env.get("APP_SHA") or commit
        branch = env.get("APP_BRANCH") or branch
        if not re.fullmatch(r"[a-f0-9]{40}", commit):
            raise ValueError("Provide the full application commit SHA")
        if repo.lower() == env["GITHUB_REPOSITORY"].lower():
            if commit != env["GITHUB_SHA"]:
                raise ValueError("Same-repository deployment evidence must run at the application commit")
        elif not all(env.get(key) for key in ("APP_SHA", "APP_BRANCH")):
            raise ValueError("A separate deployment repository requires app-sha and app-branch")
    return repo, commit, branch


def collect_deployment(env, directory):
    repo, commit, _ = source_identity(env)
    same_repo = repo.lower() == env["GITHUB_REPOSITORY"].lower()
    spring = any(env.get(key) for key in ("SADE_CONTAINER", "SADE_JAR", "SADE_MAPPINGS_URL"))
    package = any(env.get(key) for key in ("DIGEST", "ARTIFACT_FILE"))
    if spring == package:
        raise ValueError("Provide either a Spring Boot deployment or a deployed Node.js package or image digest")
    path = directory / REPORT
    if spring:
        if not same_repo:
            raise ValueError("Spring Boot deployment evidence must be collected in the application repository")
        tool_root = Path(__file__).resolve().parents[3]
        script = tool_root / "deploy/integrations/spring/collect_deploy_evidence.sh"
        subprocess.run(["bash", str(script)], env={**env, "SADE_TOOL_ROOT": str(tool_root),
                       "SADE_REVISION": commit, "SADE_OUTPUT": str(path)}, check=True)
        return "sade-deploy-evidence"

    name, report = prepare({**env, "PHASE": "cd", "SOURCE_REPO": repo, "SOURCE_COMMIT": commit,
                            "BUILD_ID": env.get("BUILD_ID", ""), "ENVIRONMENT": env["SADE_ENVIRONMENT"],
                            "DEPLOYMENT_VERSION": env["SADE_VERSION"]})
    write_report(path, report)
    return name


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
    repo, commit, branch = source_identity(env)
    deployment = env.get("PHASE") == "cd"
    index_id = env.get("CI_INDEX_ID", "")
    artifact_id = env.get("ARTIFACT_ID", "")
    digest = env.get("ARTIFACT_DIGEST", "")
    if index_id and not deployment:
        artifact_id, digest = index_id, env.get("CI_INDEX_DIGEST", "")
    digest = digest.removeprefix("sha256:")
    if not re.fullmatch(r"[a-f0-9]{64}", digest) or not re.fullmatch(r"[1-9][0-9]*", artifact_id):
        raise ValueError("A published evidence artifact ID and SHA-256 digest are required")
    ci_id = artifact_id
    artifacts = {"release_key": digest}
    if deployment:
        bundle_id = env.get("CI_ARTIFACT_ID", "")
        ci_id = index_id or bundle_id
        if (index_id and bundle_id) or not re.fullmatch(r"[1-9][0-9]*", ci_id):
            raise ValueError("A deployment scan requires one CI evidence artifact ID or CI index ID")
        artifacts["deploy_id"] = int(artifact_id)
    artifacts["ci_index_id" if index_id else "ci_id"] = int(ci_id)
    result = request(f"/api/v1/sources/code/{uuid.UUID(env['SOURCE_ID'])}/scans", {
        "repo": repo, "branch": branch, "commit": commit, "workflow_artifacts": artifacts,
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
    if deployment:
        expected = read_json(directory / REPORT)
        if not any(row["service"] == expected["service"] and row["revision_match"] == "match"
                   and row.get("ci_build_match") == "match"
                   and all(row["build"].get(key) == value for key, value in expected["build"].items())
                   and all(row.get(key) == expected[key] for key in ("capture", "registered_routes", "gateway_routes")
                           if key in expected)
                   for row in inventory.get("build_evidence", [])):
            raise ValueError(f"SADE did not verify the deployment evidence for {expected['service']}")
        return scan_id

    if index_id:
        modules = {row["module"] for row in read_json(directory / INDEX)["modules"]}
        verified = {item["module"] for item in inventory.get("build_evidence", [])
                    if item.get("module") in modules and item.get("build_inputs_match") == "match"
                    and item.get("file") == f".sade-ci/modules/{item['module']}/{REPORT}"}
        missing = modules - verified
        if not verified or (missing and env.get("SADE_ALLOW_PARTIAL") != "true"):
            raise ValueError("SADE did not verify indexed build evidence for: " + ", ".join(sorted(missing)))
        if missing:
            with Path(env["GITHUB_STEP_SUMMARY"]).open("a") as summary:
                print("Missing verified indexed build evidence for: " + ", ".join(sorted(missing)), file=summary)
        return scan_id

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


def release(env, *, restore):
    workspace = Path.cwd().resolve()
    bundle = Path(env["RELEASE_DIRECTORY"])
    module = PurePosixPath(env["MODULE"])
    if not module.parts or module.is_absolute() or ".." in module.parts:
        raise ValueError("Set MODULE to a repository-relative Maven module")
    metadata = bundle / "sade-release.json"
    if restore:
        relative = read_json(metadata)["jar_path"]
        jar = bundle / "app.jar"
        evidence = bundle / "evidence" / module
    else:
        jar = Path(env["JAR"]).resolve()
        relative = jar.relative_to(workspace).as_posix()
        evidence = Path(env["EVIDENCE_DIRECTORY"]) / module
    if not isinstance(relative, str):
        raise ValueError("Set jar_path to a repository-relative JAR path")
    parts = relative.split("/")
    target = workspace / relative
    module_root = (workspace / module).resolve()
    if (any(not re.fullmatch(r"[A-Za-z0-9_.-]+", part) or part in {".", ".."} for part in parts)
            or target.suffix != ".jar" or not module_root.is_relative_to(workspace)
            or not target.resolve().is_relative_to(module_root)
            or not PurePosixPath(relative).is_relative_to(module)):
        raise ValueError("The release JAR must be inside its build module")
    receipt = read_json(evidence / COMPILER)["build"]
    build_report = read_json(evidence / REPORT)["build"]
    commit = env["GITHUB_SHA"]
    with jar.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if (receipt["module"] != str(module) or receipt["commit"] != commit or build_report["revision"] != commit
            or receipt["artifact_sha256"] != digest or build_report["sha256"] != digest):
        raise ValueError("The release JAR does not match this module's CI build evidence")
    if restore:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(jar, target)
    else:
        target_reports = bundle / "evidence" / module
        target_reports.mkdir(parents=True)
        for name in (REPORT, COMPILER):
            shutil.copyfile(evidence / name, target_reports / name)
        shutil.copyfile(jar, bundle / "app.jar")
        write_report(metadata, {"jar_path": relative})


def main():
    command = sys.argv[1]
    if command in {"pack-release", "restore-release"}:
        release(os.environ, restore=command == "restore-release")
    elif command == "collect":
        phase = os.environ.get("PHASE", "ci")
        if phase not in {"ci", "cd"}:
            raise ValueError("Set phase to ci or cd")
        directory = Path(tempfile.mkdtemp(prefix=f"sade-{phase}-", dir=os.environ["RUNNER_TEMP"]))
        if phase == "cd":
            name = collect_deployment(os.environ, directory)
            output(directory=directory, **{"artifact-name": name})
            return
        source, build_plan = (os.environ.get(key) for key in ("EVIDENCE_DIRECTORY", "BUILD_PLAN"))
        jar = None
        if source:
            stage(Path(source).resolve(), directory)
        elif build_plan:
            from build import build

            jar = build(os.environ, directory, json.loads(build_plan))
        else:
            collect(os.environ, directory)
        if not any(directory.rglob(REPORT)):
            raise ValueError("No build evidence was collected")
        output(directory=directory, jar=jar or "")
    elif command == "scan":
        scan_id = scan(os.environ, Path(os.environ["EVIDENCE_DIRECTORY"]))
        output(**{"scan-id": scan_id})
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as summary:
            evidence = "deployment" if os.environ.get("PHASE") == "cd" else "build"
            print(f"SADE scan `{scan_id}` verified the {evidence} evidence for `{source_identity(os.environ)[1]}`.",
                  file=summary)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
