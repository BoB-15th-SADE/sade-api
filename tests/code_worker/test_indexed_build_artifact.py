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
BRANCH = "feat/ci"


def zipped(files):
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        for name, body in files.items():
            archive.writestr(name, json.dumps(body))
    return buffer.getvalue()


@pytest.mark.parametrize("case", ["unchanged", "dependency_changed", "jar_mismatch", "module_forbidden",
                                  "older_with_higher_id", "newer_with_lower_id", "older_unknown_time",
                                  "index_unknown_time", "older_invalid_time", "older_offset_time",
                                  "eligible_after_ineligible", "newest_index_by_time", "undeclared"])
def test_current_and_previous_shards_with_one_changed_service(case):
    paths = {"cart": "1" * 40, "catalog": "2" * 40, "pom.xml": "3" * 40, "shared": "4" * 40}
    previous = {**paths, "cart": "5" * 40, "shared": ("6" if case == "dependency_changed" else "4") * 40}
    archives = {}
    modules = []

    def add(name, commit, files):
        data = zipped(files)
        artifact_id = len(archives) + 1
        if commit == ORIGINAL and name.startswith("sade-module-") and case == "older_with_higher_id":
            artifact_id = 10
        if name == "sade-code-evidence-index":
            created_at = "2026-12-02T07:51:16Z"
        elif name.startswith("sade-module-") and (commit == CURRENT or case == "newer_with_lower_id"):
            created_at = "2026-12-02T07:52:00Z"
        elif case == "older_offset_time":
            created_at = "2026-12-02T09:49:21+02:00"
        else:
            created_at = "2026-12-02T07:49:21Z"
        if commit == ORIGINAL and case == "older_unknown_time":
            created_at = "2026-12-02T07:49:21"
        if commit == ORIGINAL and case == "older_invalid_time":
            created_at = "2026-12-02X07:49:21Z"
        if name == "sade-code-evidence-index" and case == "index_unknown_time":
            created_at = None
        archives[artifact_id] = (data, {
            "id": artifact_id, "name": name, "expired": False, "size_in_bytes": len(data), "created_at": created_at,
            "digest": "sha256:" + sha256(data).hexdigest(),
            "workflow_run": {"head_sha": commit, "head_branch": BRANCH, "repository_id": 2, "head_repository_id": 2},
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
    if case == "newest_index_by_time":
        _, current_index = archives[len(archives)]
        stale = zipped({"sade-build-index.json": {"schema_version": 1, "modules": []}})
        archives[99] = (stale, {**current_index, "id": 99, "created_at": "2026-12-02T07:49:21Z",
                                "size_in_bytes": len(stale), "digest": "sha256:" + sha256(stale).hexdigest()})

    def request(req):
        route = req.url.path
        if req.url.host == "actions.githubusercontent.com":
            assert "authorization" not in req.headers
            return httpx.Response(200, content=archives[int(route[1:])][0])
        if route.endswith("/actions/artifacts"):
            if case == "module_forbidden" and req.url.params["name"] == f"sade-module-{modules[1]['fingerprint']}":
                return httpx.Response(403, json={"message": "private-response"})
            rows = [row for _, row in archives.values() if row["name"] == req.url.params["name"]]
            if case == "eligible_after_ineligible" and req.url.params["name"] == f"sade-module-{modules[1]['fingerprint']}":
                rows[:0] = [{**rows[0], "id": n, "created_at": "2026-12-02T07:52:00Z"} for n in range(10, 15)]
            return httpx.Response(200, json={"artifacts": rows})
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

    # undeclared: a generated workflow uploads only the index, and a rescan from the UI requests no artifact
    declaration = {} if case == "undeclared" else {".github/sade-build-index.yml": "schema_version: 1\n"}
    snapshot = SourceSnapshot(REPO, f"https://github.com/{REPO}", CURRENT, None, declaration)
    with httpx.Client(transport=httpx.MockTransport(request)) as client:
        snapshot = add_build_artifact(GitHubSourceReader("https://api.github.com", "token", client=client), snapshot,
                                      branch=BRANCH)
    analysis = Analysis([], {}, {}, [], [], [])
    reports = import_build_reports(snapshot, analysis)
    builds = {row.get("module"): row for row in reports if not row["file"].startswith(".sade-ci/deploy-")}
    assert builds["cart"]["revision_match"] == "match"
    compiler_paths = {path for path in snapshot.files if path.endswith("/sade-ci-input.json")}
    expected = {"cart"} if case in {"dependency_changed", "module_forbidden", "newer_with_lower_id",
                                   "older_unknown_time", "index_unknown_time", "older_invalid_time"} else {"cart", "catalog"}
    assert compiler_paths == {f".sade-ci/modules/{module}/sade-ci-input.json" for module in expected}
    if "catalog" not in expected:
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


@pytest.mark.parametrize("case", ["fresh", "reused", "wrong_run", "wrong_branch", "wrong_index_commit",
                                  "wrong_index_id", "wrong_repo", "stale_pin", "late_pin", "altered_context",
                                  "stale_attempt", "same_second", "deploy_match", "deploy_mismatch",
                                  "deploy_wrong_branch", "deploy_external_link",
                                  "deploy_bundle", "deploy_bundle_mismatch", "deploy_bundle_wrong_path"])
def test_pinned_v2_index_uses_only_its_fresh_or_explicitly_reused_module(case):
    paths = {"cart": "1" * 40, "pom.xml": "3" * 40}
    context = {"tool_ref": "f" * 40, "java_version": "21", "service": "cart-api"}
    project = {"module": "cart", "inputs": sorted(paths), "context": context}
    body = {"module": "cart", "inputs": paths, "context": context}
    fingerprint = sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    module_name = f"sade-module-{fingerprint}"
    origin = ORIGINAL if case in {"reused", "stale_pin", "late_pin"} else CURRENT
    if origin == ORIGINAL:
        project["artifact_id"] = 99 if case == "stale_pin" else 93
    if case == "altered_context":
        project["context"] = {**context, "java_version": "17"}
    digest = sha256(b"cart").hexdigest()
    build = {"commit": origin, "module": "cart", "build_id": "22-1", "artifact_sha256": digest}
    ci = {"repo": REPO, "branch": BRANCH, "build": build, "ci": {"manifest": {
        "payload": {"build": {"repository_id": f"github.com/{REPO}", **build}}}}}
    report = {"schema_version": 2, "service": "cart-api", "build": {"sha256": digest, "revision": origin},
              "dependencies": [], "library_candidates": [], "library_routes": [], "capture": {},
              "bytecode_complete": True}
    deployment = {**report, "capture": {"environment": "dev", "deployment_version": "v1"}}
    if case == "deploy_mismatch":
        deployment["build"] = {**report["build"], "sha256": "9" * 64}
    archives = {}

    def add(identifier, name, files, *, commit=CURRENT, run=22, branch=BRANCH, created_at="2026-12-02T07:52:00Z"):
        payload = zipped(files)
        archives[identifier] = (payload, {"id": identifier, "name": name, "expired": False,
            "size_in_bytes": len(payload), "digest": "sha256:" + sha256(payload).hexdigest(),
            "created_at": created_at, "workflow_run": {"id": run, "head_sha": commit, "head_branch": branch,
                                                   "repository_id": 2, "head_repository_id": 2}})

    index_rows = [{**project, "fingerprint": fingerprint}]
    deployments = {"sade-build-evidence.json": deployment}
    if case.startswith("deploy_bundle"):
        paths["product"] = "8" * 40
        product_paths = {"product": paths["product"], "pom.xml": paths["pom.xml"]}
        product_context = {**context, "service": "product"}
        product_fingerprint = sha256(json.dumps(
            {"module": "product", "inputs": product_paths, "context": product_context},
            sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        index_rows.append({"module": "product", "inputs": sorted(product_paths), "context": product_context,
                           "fingerprint": product_fingerprint})
        product_digest = sha256(b"product").hexdigest()
        product_build = {**build, "module": "product", "artifact_sha256": product_digest}
        product_report = {**report, "service": "product", "build": {**report["build"], "sha256": product_digest}}
        product_ci = {**ci, "build": product_build, "ci": {"manifest": {"payload": {
            "build": {"repository_id": f"github.com/{REPO}", **product_build}}}}}
        add(95, f"sade-module-{product_fingerprint}", {
            "sade-build-evidence.json": product_report, "sade-ci-input.json": product_ci})
        product_deploy = {**product_report, "capture": deployment["capture"]}
        if case == "deploy_bundle_mismatch":
            product_deploy["build"] = {**product_report["build"], "sha256": "b" * 64}
        folder = "other" if case == "deploy_bundle_wrong_path" else "product"
        deployments = {"cart-api/sade-build-evidence.json": deployment,
                       f"{folder}/sade-build-evidence.json": product_deploy}

    add(32, "sade-code-evidence-index", {"sade-build-index.json": {"schema_version": 2, "modules": index_rows}},
        commit=ORIGINAL if case == "wrong_index_commit" else CURRENT,
        branch="other" if case == "wrong_branch" else BRANCH, created_at="2026-12-02T07:51:16Z")
    created_at = "2026-12-02T07:52:00Z"
    if (origin == ORIGINAL and case != "late_pin") or case == "stale_attempt":
        created_at = "2026-12-02T07:49:21Z"
    if case == "same_second":
        created_at = "2026-12-02T07:51:16Z"
    add(93, module_name, {"sade-ci-input.json": ci, "sade-build-evidence.json": report}, commit=origin,
        run=23 if case == "wrong_run" else 22 if origin == CURRENT else 21,
        created_at=created_at)
    add(94, "sade-deploy-evidence", deployments,
        branch="other" if case == "deploy_wrong_branch" else BRANCH)
    if case == "wrong_index_id":
        archives[32][1]["id"] = 33
    if case == "wrong_repo":
        archives[93][1]["workflow_run"].update(repository_id=5, head_repository_id=5)
    downloaded = []

    def request(req):
        route = req.url.path
        if req.url.host == "actions.githubusercontent.com":
            downloaded.append(int(route[1:]))
            return httpx.Response(200, content=archives[int(route[1:])][0])
        if route.endswith("/zip"):
            return httpx.Response(302, headers={"location":
                f"https://actions.githubusercontent.com/{route.split('/')[-2]}"})
        if route.endswith("/artifacts"):
            return httpx.Response(200, json={"artifacts": [
                row for _, row in archives.values() if row["name"] == req.url.params["name"]]})
        if "/actions/artifacts/" in route:
            artifact = archives.get(int(route.split("/")[-1]))
            return httpx.Response(200, json=artifact[1]) if artifact else httpx.Response(404)
        if "/git/commits/" in route:
            return httpx.Response(200, json={"tree": {"sha": ROOT}})
        if "/git/trees/" in route:
            return httpx.Response(200, json={"tree": [{"path": path, "sha": sha,
                "type": "blob" if path == "pom.xml" else "tree"} for path, sha in paths.items()]})
        raise AssertionError(route)

    snapshot = SourceSnapshot(REPO, f"https://github.com/{REPO}", CURRENT, None, {})
    pins = {"ci_index_id": 32, **({"deploy_id": 94} if case.startswith("deploy_") else {})}
    linked_repo = "ops/deploy" if case == "deploy_external_link" else None
    with httpx.Client(transport=httpx.MockTransport(request)) as client:
        snapshot = add_build_artifact(GitHubSourceReader("https://api.github.com", "token", client=client), snapshot,
                                      workflow_artifacts=pins, branch=BRANCH, deployment_repo=linked_repo)
    if case.startswith("deploy_bundle"):
        rows = import_build_reports(snapshot, Analysis([], {}, {}, [], [], []))
        deployed = {row["service"]: row.get("ci_build_match") for row in rows if "/deploy-94/" in row["file"]}
        assert deployed == ({"cart-api": "match", "product": "match"} if case == "deploy_bundle" else {"cart-api": "match"})
        assert set(snapshot.verified_build_modules.values()) == {"cart", "product"}
        if case == "deploy_bundle":
            assert not snapshot.issues
        else:
            affected = "other" if case == "deploy_bundle_wrong_path" else "product"
            assert len(snapshot.issues) == 1 and f"for {affected}." in snapshot.issues[0]["detail"]
        return
    if case in {"fresh", "same_second", "reused"} or case.startswith("deploy_"):
        assert snapshot.verified_build_modules == {".sade-ci/modules/cart/sade-build-evidence.json": "cart"}
        assert downloaded[:2] == [32, 93]
    else:
        assert snapshot.files == {}
        assert 93 not in downloaded
    assert any("/deploy-94/" in path for path in snapshot.files) == (case in {"deploy_match", "deploy_external_link"})
    expected_issue = ("DEPLOY_ARTIFACT_UNAVAILABLE" if case.startswith("deploy_") else "BUILD_ARTIFACT_UNAVAILABLE")
    assert [issue["code"] for issue in snapshot.issues] == (
        [] if case in {"fresh", "same_second", "reused", "deploy_match", "deploy_external_link"} else [expected_issue])
