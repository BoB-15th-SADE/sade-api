"""A scanned revision may use an older JAR only when its build inputs are identical."""

import json
from hashlib import sha256
from io import BytesIO
from zipfile import ZipFile

import httpx
import pytest

from sade_code_worker.github_build_artifact import add_build_artifact
from sade_code_worker.github_source_reader import GitHubSourceReader, SourceSnapshot
from sade_code_worker.scan.build_reports import import_build_reports
from sade_code_worker.scan.spring_boot.analyzer import Analysis


CURRENT, ORIGINAL = "a" * 40, "b" * 40
ROOT, OLD_ROOT = "c" * 40, "d" * 40
REPO = "team/shop"


def zipped(files):
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        for name, body in files.items():
            archive.writestr(name, json.dumps(body))
    return buffer.getvalue()


@pytest.mark.parametrize("case", ["unchanged", "dependency_changed", "jar_mismatch", "module_forbidden"])
def test_current_and_previous_shards_with_one_changed_service(case):
    paths = {"cart": "1" * 40, "catalog": "2" * 40, "pom.xml": "3" * 40, "shared": "4" * 40}
    previous = {**paths, "cart": "5" * 40, "shared": ("6" if case == "dependency_changed" else "4") * 40}
    archives = {}
    modules = []

    def add(name, commit, files):
        data = zipped(files)
        index = len(archives) + 1
        archives[index] = (data, {
            "id": index, "name": name, "expired": False, "size_in_bytes": len(data),
            "digest": "sha256:" + sha256(data).hexdigest(),
            "workflow_run": {"head_sha": commit, "repository_id": 2, "head_repository_id": 2},
        })

    for module, revision in (("cart", CURRENT), ("catalog", ORIGINAL)):
        inputs = sorted((module, "pom.xml", "shared"))
        body = {"module": module, "inputs": {path: paths[path] for path in inputs}}
        fingerprint = sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        modules.append({"module": module, "inputs": inputs, "fingerprint": fingerprint})
        digest = sha256(module.encode()).hexdigest()
        build = {"commit": revision, "module": module, "build_id": "22-1", "artifact_sha256": digest}
        ci_input = {"repo": REPO, "branch": "feat/ci", "build": build, "ci": {"manifest": {
            "payload": {"build": {"repository_id": f"github.com/{REPO}", **build}}}}}
        report = {"schema_version": 2, "service": module, "build": {"sha256": digest, "revision": revision},
                  "dependencies": [], "library_candidates": [], "library_routes": [],
                  "capture": {}, "bytecode_complete": True}
        add(f"sade-module-{fingerprint}", revision, {"sade-ci-input.json": ci_input,
                                                     "sade-build-evidence.json": report})
        if module == "catalog":
            add("sade-deploy-evidence", revision, {"sade-build-evidence.json": {
                **report, "build": {"revision": revision, "sha256": "9" * 64 if case == "jar_mismatch" else digest},
                "capture": {"environment": "dev", "deployment_version": "v1",
                                      "mappings_sha256": "7" * 64, "image_digest": "sha256:" + "8" * 64},
                "registered_routes": [{"method": "GET", "path": "/products"}],
            }})
    add("sade-code-evidence-index", CURRENT, {"sade-build-index.json": {"schema_version": 1, "modules": modules}})

    def request(req):
        route = req.url.path
        if req.url.host == "actions.githubusercontent.com":
            assert "authorization" not in req.headers
            return httpx.Response(200, content=archives[int(route[1:])][0])
        if route.endswith("/actions/artifacts"):
            if case == "module_forbidden" and req.url.params["name"] == f"sade-module-{modules[1]['fingerprint']}":
                return httpx.Response(403, json={"message": "private-response"})
            return httpx.Response(200, json={"artifacts": [
                row for _, row in archives.values() if row["name"] == req.url.params["name"]]})
        if route.endswith("/zip"):
            return httpx.Response(302, headers={"location":
                f"https://actions.githubusercontent.com/{route.split('/')[-2]}"})
        if "/git/commits/" in route:
            return httpx.Response(200, json={"tree": {"sha": ROOT if route.endswith(CURRENT) else OLD_ROOT}})
        if "/git/trees/" in route:
            objects = paths if route.endswith(ROOT) else previous
            return httpx.Response(200, json={"tree": [{"path": path, "sha": sha,
                "type": "blob" if path == "pom.xml" else "tree"} for path, sha in objects.items()]})
        raise AssertionError(route)

    snapshot = SourceSnapshot(REPO, f"https://github.com/{REPO}", CURRENT, None,
                              {".github/sade-build-index.yml": "schema_version: 1\n"})
    with httpx.Client(transport=httpx.MockTransport(request)) as client:
        snapshot = add_build_artifact(GitHubSourceReader("https://api.github.com", "token", client=client), snapshot)
    analysis = Analysis([], {}, {}, [], [], [])
    reports = import_build_reports(snapshot, analysis)
    builds = {row.get("module"): row for row in reports if not row["file"].startswith(".sade-ci/deploy-")}
    assert builds["cart"]["revision_match"] == "match"
    compiler_paths = {path for path in snapshot.files if path.endswith("/sade-ci-input.json")}
    expected = {"cart"} if case in {"dependency_changed", "module_forbidden"} else {"cart", "catalog"}
    assert compiler_paths == {f".sade-ci/modules/{module}/sade-ci-input.json" for module in expected}
    if case in {"dependency_changed", "module_forbidden"}:
        assert "catalog" not in builds
        assert not any(row.get("ci_build_match") == "match" for row in reports)
        assert any(issue["code"] == "BUILD_ARTIFACT_UNAVAILABLE" for issue in snapshot.issues)
        if case == "module_forbidden":
            issue, = snapshot.issues
            assert "HTTP 403 while listing module artifacts" in issue["detail"]
            assert "Actions: Read" in issue["detail"]
    else:
        assert builds["catalog"]["build"]["revision"] == ORIGINAL
        assert builds["catalog"]["revision_match"] == "different"
        assert builds["catalog"]["build_inputs_match"] == "match"
        deployment = next(row for row in reports if row["file"].startswith(".sade-ci/deploy-"))
        assert deployment["ci_build_match"] == ("different" if case == "jar_mismatch" else "match")
        assert deployment["registered_routes"] == [{"method": "GET", "path": "/products"}]
