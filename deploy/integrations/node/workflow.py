"""Produce one bounded report on Linux Actions runners. Credentials are only sent to the configured HTTPS origin."""
import hashlib
import json
import os
import re
import sys
import subprocess
import tempfile
import urllib.request
import uuid
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "libs/sade-common/src"))
from sade_common.node_evidence import LABEL, scoped_artifact_name, valid_build_path, valid_capture, valid_identity, valid_implementation


def read_json(path):
    with Path(path).open("rb") as f:
        data = f.read(4 * 1024**2 + 1)
    if len(data) > 4 * 1024**2:
        raise ValueError("Evidence file exceeds 4 MiB")
    return json.loads(data)


def prepare(e):
    phase = e["PHASE"]
    scope = e.get("ARTIFACT_SCOPE", "legacy")
    if scope not in {"legacy", "service"}:
        raise ValueError("artifact-scope must be service or legacy")
    if e.get("REQUEST_SCAN", "auto") not in ("auto", "true", "false"):
        raise ValueError("request-scan must be auto, true or false")
    repo, commit, service, build_id = (e[k] for k in ("SOURCE_REPO", "SOURCE_COMMIT", "SERVICE", "BUILD_ID"))
    if (phase not in ("ci", "cd") or not re.fullmatch(r"[\w.-]{1,100}/[\w.-]{1,100}", repo, re.ASCII)
            or not re.fullmatch("[a-f0-9]{40}", commit) or not re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", service)
            or not LABEL.fullmatch(build_id)):
        raise ValueError("Invalid phase or application identity")
    if phase == "ci" and (repo.lower() != e["GITHUB_REPOSITORY"].lower() or commit != e["GITHUB_SHA"]):
        raise ValueError("CI evidence must originate from the application workflow commit")
    if bool(e.get("DIGEST")) == bool(e.get("ARTIFACT_FILE")):
        raise ValueError("Provide exactly one OCI manifest digest or artifact file")
    if e.get("DIGEST"):
        if not re.fullmatch("sha256:[a-f0-9]{64}", e["DIGEST"]):
            raise ValueError("Expected an OCI manifest digest")
        digest, kind = e["DIGEST"][7:], "oci-manifest"
    else:
        h = hashlib.sha256()
        with Path(e["ARTIFACT_FILE"]).open("rb") as f:
            while chunk := f.read(1024**2):
                h.update(chunk)
        digest, kind = h.hexdigest(), "package-file"
    data = {"schema_version": 3, "source": {"repo": repo, "commit": commit}, "service": service,
            "build": {"build_id": build_id, "sha256": digest, "digest_kind": kind}}
    if phase == "ci":
        if e.get("ROUTES"):
            raise ValueError("Runtime registrations belong in CD")
        if e.get("IMPLEMENTATION"):
            receipt = read_json(e["IMPLEMENTATION"])
            if not valid_implementation(receipt):
                raise ValueError("Invalid package receipt")
            data["node_implementation"] = receipt
        if e.get("TSCONFIG"):
            attach_typescript(data, e)
        base = "sade-code-evidence"
        return (scoped_artifact_name(base, data) if scope == "service" else base), data
    env, version = e["ENVIRONMENT"], e["DEPLOYMENT_VERSION"]
    if not LABEL.fullmatch(env) or not LABEL.fullmatch(version) or e.get("IMPLEMENTATION") or e.get("TSCONFIG"):
        raise ValueError("CD requires environment and deployment version; package implementations belong in CI")
    data.update(capture={"environment": env, "deployment_version": version}, route_collection="not_collected")
    if e.get("ROUTES"):
        capture = read_json(e["ROUTES"])
        identity = [repo, commit, service, build_id, env, version]
        if capture.get("identity") != identity or not valid_capture(capture.get("state"), capture.get("routes")):
            raise ValueError("Registration capture does not match this service and deployment")
        from datetime import datetime
        stamp = capture["observed_at"]
        if not isinstance(stamp,str) or datetime.fromisoformat(stamp.replace("Z","+00:00")).utcoffset() is None:
            raise ValueError("Capture requires a timestamp with timezone")
        data["capture"]["observed_at"] = stamp
        data["route_collection"] = capture["state"]
        data["registered_routes"] = capture["routes"]
        for key in ("package", "registrations", "build_paths"):
            if key in capture:
                data["node_" + key] = capture[key]
        if "node_package" in data and not valid_identity(data["node_package"]):
            raise ValueError("Invalid runtime package identity")
        if "node_build_paths" in data:
            paths = data["node_build_paths"]
            if not isinstance(paths, list) or len(paths) > 5000 or not all(map(valid_build_path, paths)):
                raise ValueError("Invalid manifest paths")
        if "node_registrations" in data:
            keys = {(row["method"], row["path"]) for row in data["registered_routes"]}
            bindings = data["node_registrations"]
            if ("node_package" not in data or not isinstance(bindings, list) or len(bindings) > 5000
                    or any(not isinstance(b, dict) or b.keys() != {"method", "path", "symbol"}
                           or not all(isinstance(v, str) for v in b.values())
                           or (b["method"], b["path"]) not in keys
                           or not re.fullmatch(r"[A-Za-z_$][\w$]{0,199}", b["symbol"], flags=re.ASCII)
                           for b in bindings)):
                raise ValueError("Invalid handler registration evidence")
    external = repo.lower() != e["GITHUB_REPOSITORY"].lower()
    base = "sade-deploy-evidence" + ("-" + commit if external else "")
    return (scoped_artifact_name(base, data) if scope == "service" else base), data


def attach_typescript(data, e):
    # Optional analysis must never discard valid build or package evidence.
    with tempfile.TemporaryDirectory(dir=e["RUNNER_TEMP"]) as temp:
        out = Path(temp) / "calls.json"
        try:
            subprocess.run([
                "node", str(Path(__file__).with_name("typescript.mjs")),
                "--root", e["GITHUB_WORKSPACE"], "--workspace", e.get("TYPESCRIPT_WORKSPACE") or ".",
                "--project", e["TSCONFIG"], "--repo", data["source"]["repo"],
                "--commit", data["source"]["commit"], "--output", str(out),
            ], check=True, timeout=180)
            data["typescript_evidence"] = read_json(out)
        except (OSError, subprocess.SubprocessError, ValueError):
            print("::warning::TypeScript call evidence unavailable. Continuing with build evidence.", file=sys.stderr)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def reuse(e):
    """Retry within one Actions run without deleting an artifact pinned by an existing scan."""
    repo, run, name = e["GITHUB_REPOSITORY"], str(int(e["GITHUB_RUN_ID"])), e["NAME"]
    endpoint = f"repos/{repo}/actions/runs/{run}/artifacts?name={name}&per_page=100"
    result = json.loads(subprocess.check_output(["gh", "api", endpoint]))
    found = [a for a in result["artifacts"] if a["name"] == name]
    if not found:
        return
    if len(found) != 1 or found[0]["expired"]:
        raise ValueError("Pinned evidence is expired or ambiguous. Start a new workflow run.")
    with tempfile.TemporaryDirectory(dir=e["RUNNER_TEMP"]) as dest:
        subprocess.run(["gh", "run", "download", run, "--repo", repo, "--name", name, "--dir", dest], check=True)
        evidence = Path(dest) / "sade-build-evidence.json"
        if (list(Path(dest).iterdir()) != [evidence] or evidence.is_symlink() or not evidence.is_file()
                or read_json(evidence) != read_json(e["RECEIPT"])):
            raise ValueError("This run already published different evidence. Start a new workflow run.")
    with open(e["GITHUB_OUTPUT"], "a", encoding="utf8") as output:
        print(f"id={int(found[0]['id'])}", file=output)


def scan(e):
    server = urlsplit(e["SERVER"])
    if server.scheme != "https" or not server.hostname or server.username or server.password or server.query or server.fragment:
        raise ValueError("Provide an HTTPS SADE URL")
    report = read_json(e["RECEIPT"])
    phase = e["PHASE"]
    if not re.fullmatch(r"[1-9][0-9]*", e.get("UPLOAD_ID", "")):
        raise ValueError("Scan requires the published evidence artifact ID")
    if phase == "cd" and not re.fullmatch(r"[1-9][0-9]*", e.get("CI_ARTIFACT_ID", "")):
        raise ValueError("Set ci-artifact-id to the CI evidence step's artifact-id output")
    token = e.get("SADE_CODE_SCAN_API_TOKEN", "")
    if not token or not e.get("BRANCH") or not e.get("SOURCE_ID"):
        raise ValueError("Scan requires branch, source-id and SADE_CODE_SCAN_API_TOKEN")
    ids = {"ci_id": int(e["CI_ARTIFACT_ID"] if phase == "cd" else e["UPLOAD_ID"])}
    if phase == "cd":
        ids["deploy_id"] = int(e["UPLOAD_ID"])
    # Retries reuse the uploaded artifact IDs and the same release identity.
    release = [report["source"], report["service"], report["build"], report.get("capture", {}).get("environment"),
               report.get("capture", {}).get("deployment_version")]
    ids["release_key"] = hashlib.sha256(json.dumps(release, sort_keys=True).encode()).hexdigest()
    body = {**report["source"], "branch": e["BRANCH"], "workflow_artifacts": ids}
    url = e["SERVER"].rstrip("/") + "/api/v1/sources/code/" + str(uuid.UUID(e["SOURCE_ID"])) + "/scans"
    request = urllib.request.Request(url, data=json.dumps(body).encode(), headers={
        "Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with urllib.request.build_opener(NoRedirect).open(request, timeout=30) as response:
        print("SADE CodeScan", json.load(response)["scan_id"])


if __name__ == "__main__":
    if sys.argv[1] == "scan":
        scan(os.environ)
    elif sys.argv[1] == "reuse":
        reuse(os.environ)
    else:
        name, report = prepare(os.environ)
        path = Path(tempfile.mkdtemp(dir=os.environ["RUNNER_TEMP"])) / "sade-build-evidence.json"
        serialized = json.dumps(report, ensure_ascii=False)
        if len(serialized.encode()) > 4 * 1024**2:
            raise ValueError("Report exceeds the 4 MiB reader limit")
        path.write_text(serialized, encoding="utf8")
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf8") as output:
            print(f"name={name}\npath={path}", file=output)
