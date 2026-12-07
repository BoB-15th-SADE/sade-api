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


def stage(source, directory, names=(REPORT, COMPILER)):
    files = sorted(file for file in source.rglob("*") if file.is_file() and file.name in names)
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


def deployment_reports(directory):
    paths = sorted(directory.rglob(REPORT))
    if paths == [directory / REPORT]:
        return [(REPORT, read_json(paths[0]))]
    reports = []
    for path in paths:
        report = read_json(path)
        if (len(path.relative_to(directory).parts) != 2 or report["service"] != path.parent.name
                or "environment" not in report.get("capture", {})):
            raise ValueError("A deployment bundle requires one report under each service name")
        reports.append((path.relative_to(directory).as_posix(), report))
    if not reports:
        raise ValueError("No deployment evidence reports were collected")
    return reports


def deploy_targets(env, directory):
    failed = []
    workspace = Path.cwd().resolve()
    optional_capture_fields = (
        "PROFILE", "CONTEXT_PATH", "TARGET_HOST", "TARGET_PORT", "NAMESPACE", "CONFIG_REVISION",
        "CONTAINER", "CI_RELEASE", "CI_BUILD_ID", "RELEASE_IMAGE", "CONTAINER_JAR_PATH",
        "MAPPINGS_PORT", "MAPPINGS_PATH", "GATEWAY_EXPORT", "IMAGE_DIGEST", "OBSERVED_AT", "GATEWAY_ROUTES",
    )
    for target in json.loads(env["DEPLOY_TARGETS"]):
        service, module = target["service"], target["module"]
        fingerprint = target["fingerprint"]
        if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", service)
                or not re.fullmatch(r"[0-9a-f]{64}", fingerprint) or (directory / service).exists()):
            raise ValueError("Invalid service or fingerprint in the deployment plan")
        bundle = Path(env["RELEASE_DIRECTORY"]) / f"sade-index-deploy-jar-{fingerprint}"
        report_dir = directory / service
        try:
            release({**env, "RELEASE_DIRECTORY": str(bundle), "MODULE": module}, restore=True)
            script = Path(target["script"])
            if not script.is_file() or script.is_symlink() or not script.resolve().is_relative_to(workspace):
                raise ValueError("Deployment script must be a regular file inside the checkout")
            with tempfile.TemporaryDirectory(prefix="sade-rollout-", dir=env["RUNNER_TEMP"]) as temporary:
                outputs, exports = (Path(temporary) / name for name in ("outputs", "exports"))
                outputs.touch()
                exports.touch()
                subprocess.run(["bash", "--", str(script)], check=True, env={
                    **env, "SADE_MODULE": module, "SADE_SERVICE": service,
                    "SADE_EVIDENCE_DIRECTORY": str(bundle / "evidence"),
                    "GITHUB_OUTPUT": str(outputs), "GITHUB_ENV": str(exports),
                })
                values = dict(line.split("=", 1) for line in outputs.read_text().splitlines() if "=" in line)
                auth = dict(line.split("=", 1) for line in exports.read_text().splitlines() if "=" in line)
                if not values.get("jar") or not values.get("mappings-url"):
                    raise ValueError("Deployment script must return jar and mappings-url")
                report_dir.mkdir(parents=True)
                collect_deployment({
                    **env, **{f"SADE_{key}": "" for key in optional_capture_fields},
                    "PHASE": "cd", "SADE_SERVICE": service, "SADE_JAR": values["jar"],
                    "SADE_MAPPINGS_URL": values["mappings-url"],
                    "SADE_MAPPINGS_AUTHORIZATION": auth.get("SADE_MAPPINGS_AUTHORIZATION", ""),
                    "SADE_VERSION": env["GITHUB_SHA"],
                }, report_dir)
        except (KeyError, OSError, ValueError, subprocess.CalledProcessError):
            # Keep the other services' evidence and let the workflow report a partial rollout.
            (report_dir / REPORT).unlink(missing_ok=True)
            print(f"Deployment or evidence collection failed for {service} ({module})", file=sys.stderr)
            failed.append(service)
    return failed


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
        unverified = []
        for path, expected in deployment_reports(directory):
            if not any(row["service"] == expected["service"] and row["revision_match"] == "match"
                       and (path == REPORT or row.get("file") == f".sade-ci/deploy-{artifact_id}/{path}")
                       and row.get("ci_build_match") == "match"
                       and all(row["build"].get(key) == value for key, value in expected["build"].items())
                       and all(row.get(key) == expected[key] for key in ("capture", "registered_routes", "gateway_routes")
                               if key in expected)
                       for row in inventory.get("build_evidence", [])):
                unverified.append(expected["service"])
        if unverified:
            raise ValueError("SADE did not verify the deployment evidence for " + ", ".join(unverified))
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
    elif command == "deploy-targets":
        directory = Path(tempfile.mkdtemp(prefix="sade-cd-targets-", dir=os.environ["RUNNER_TEMP"]))
        failed = deploy_targets(os.environ, directory)
        output(directory=directory if any(directory.rglob(REPORT)) else "", failed=", ".join(failed))
    elif command == "collect":
        phase = os.environ.get("PHASE", "ci")
        if phase not in {"ci", "cd"}:
            raise ValueError("Set phase to ci or cd")
        directory = Path(tempfile.mkdtemp(prefix=f"sade-{phase}-", dir=os.environ["RUNNER_TEMP"]))
        if phase == "cd":
            source = os.environ.get("DEPLOYMENT_EVIDENCE_DIRECTORY")
            if source:
                if not os.environ.get("CI_INDEX_ID"):
                    raise ValueError("A deployment evidence bundle requires a CI index ID")
                stage(Path(source).resolve(), directory, (REPORT,))
                deployment_reports(directory)
                name = "sade-deploy-evidence"
            else:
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
