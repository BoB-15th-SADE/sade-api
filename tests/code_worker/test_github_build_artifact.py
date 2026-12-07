"""The scan uses only same-repository, same-commit Actions evidence."""

import hashlib
import io
import json
from zipfile import ZipFile

import httpx
import pytest

from sade_code_worker.github_build_artifact import add_build_artifact
from sade_code_worker.github_source_reader import GitHubSourceReader, SourceSnapshot
from sade_code_worker.scan.artifact_builder import build_artifacts
from sade_code_worker.scan.spring_boot.analyzer import Analysis


def _artifact(*, valid_digest=True, redirect="https://productionresultssa1.blob.core.windows.net/evidence.zip"):
    buffer = io.BytesIO()
    with ZipFile(buffer, "w") as archive:
        archive.writestr("shop/sade-build-evidence.json", "{}")
        archive.writestr("other/sade-build-evidence.json", "{}")
        archive.writestr("shop/readme.md", "ignored")
    payload = buffer.getvalue()
    commit = "a" * 40
    row = {"id": 4, "expired": False, "name": "sade-code-evidence", "size_in_bytes": len(payload),
           "digest": "sha256:" + (hashlib.sha256(payload).hexdigest() if valid_digest else "0" * 64),
           "workflow_run": {"head_sha": commit, "repository_id": 2, "head_repository_id": 2}}
    requests = []

    def request(req):
        requests.append(req)
        if req.url.host != "api.github.com":
            assert "authorization" not in req.headers
            return httpx.Response(200, content=payload)
        assert req.headers["authorization"] == "Bearer example-token"
        if req.url.path.endswith("/artifacts"):
            return httpx.Response(200, json={"artifacts": [row, {**row, "id": 8, "workflow_run": {
                **row["workflow_run"], "head_repository_id": 9}}, {**row, "id": 9, "workflow_run": {
                    **row["workflow_run"], "head_sha": "b" * 40}}]})
        assert req.url.path.endswith("/artifacts/4/zip")
        return httpx.Response(302, headers={"location": redirect})

    snapshot = SourceSnapshot("team/shop", "https://github.com/team/shop", commit, "shop", {"shop/pom.xml": "source"})
    with httpx.Client(transport=httpx.MockTransport(request), headers={"authorization": "Bearer client-default"}) as client:
        reader = GitHubSourceReader("https://api.github.com", "example-token", client=client)
        return add_build_artifact(reader, snapshot), requests


def test_artifact_reads_matching_build_and_java_facts_in_scan_root():
    snapshot, requests = _artifact()
    assert list(snapshot.files) == ["shop/pom.xml", ".sade-ci/shop/sade-build-evidence.json"]
    assert len(requests) == 4 and not snapshot.issues   # the deployment artifact search finds none


@pytest.mark.parametrize("kwargs, requests_count", [({"valid_digest": False}, 4),
    ({"redirect": "https://unrelated.example/evidence.zip"}, 3)])
def test_invalid_artifact_preserves_the_source_scan(kwargs, requests_count):
    snapshot, requests = _artifact(**kwargs)
    assert list(snapshot.files) == ["shop/pom.xml"]
    assert snapshot.issues[0]["code"] == "BUILD_ARTIFACT_UNAVAILABLE"
    assert len(requests) == requests_count


def _zip(files):
    buffer = io.BytesIO()
    with ZipFile(buffer, "w") as archive:
        for name, text in files.items():
            archive.writestr(name, text)
    return buffer.getvalue()


@pytest.mark.parametrize("status", [401, 403, 404, 429])
@pytest.mark.parametrize(("stage", "expected"), [
    ("list", False), ("list", True), ("download", False), ("storage", False),
])
@pytest.mark.parametrize(("name", "code"), [
    ("sade-code-evidence", "BUILD_ARTIFACT_UNAVAILABLE"),
    ("sade-deploy-evidence", "DEPLOY_ARTIFACT_UNAVAILABLE"),
])
def test_artifact_access_errors_warn_when_evidence_is_expected_or_found(status, stage, expected, name, code):
    commit = "a" * 40
    linked = expected and name == "sade-deploy-evidence"
    artifact_name = f"{name}-{commit}" if linked else name
    archive = _zip({"sade-build-evidence.json": "{}"})
    row = {"id": 3, "name": artifact_name, "expired": False, "size_in_bytes": len(archive),
           "digest": "sha256:" + hashlib.sha256(archive).hexdigest(),
           "workflow_run": {"head_sha": commit, "repository_id": 2, "head_repository_id": 2}}
    storage = "https://actions.githubusercontent.com/fixture?signature=private-link"

    def request(req):
        if req.url.host == "actions.githubusercontent.com":
            assert "authorization" not in req.headers
            assert stage == "storage"
        elif req.url.path.endswith("/zip"):
            if stage != "download":
                return httpx.Response(302, headers={"location": storage})
        elif req.url.params["name"] != row["name"]:
            return httpx.Response(200, json={"artifacts": []})
        elif stage != "list":
            return httpx.Response(200, json={"artifacts": [row]})
        return httpx.Response(status, json={"message": "private-response"})

    snapshot = SourceSnapshot("team/shop", "https://github.com/team/shop", commit, None, {"pom.xml": "source"})
    with httpx.Client(transport=httpx.MockTransport(request)) as client:
        reader = GitHubSourceReader("https://api.github.com", "private-token", client=client)
        result = add_build_artifact(reader, snapshot, deployment_repo="team/deploy" if linked else None,
                                    deployment_reader=reader if linked else None,
                                    pinned_build={"commit": commit, "module": "shop"} if expected and not linked else None)
    assert result.files == snapshot.files
    inventory = build_artifacts(result, "scan-1", Analysis([], {}, {}, [], [], []))["code_inventory.json"]
    if stage == "list" and not expected and status in {401, 403, 404}:
        assert not result.issues
        assert inventory["scan"]["status"] == "completed"
        return
    issue, = result.issues
    assert issue["code"] == code
    assert f"HTTP {status}" in issue["detail"]
    assert all(secret not in issue["detail"] for secret in ("private-token", "private-link", "private-response"))
    assert inventory["scan"]["status"] == "partial"
    assert issue in inventory["scan"]["issues"]


@pytest.mark.parametrize("indexed", [False, True])
def test_scan_without_a_token_warns_when_ci_evidence_is_configured(indexed):
    snapshot = SourceSnapshot("team/shop", "https://github.com/team/shop", "a" * 40, None,
                              {".github/sade-build-index.yml": "schema_version: 1"} if indexed else {})
    with httpx.Client(transport=httpx.MockTransport(lambda req: pytest.fail("Unexpected GitHub request"))) as client:
        result = add_build_artifact(GitHubSourceReader("https://api.github.com", "", client=client), snapshot)
    if not indexed:
        assert result is snapshot
        return
    issue, = result.issues
    assert issue["code"] == "BUILD_ARTIFACT_UNAVAILABLE"
    assert "Actions: Read" in issue["detail"]


def test_each_deployment_artifact_for_the_commit_is_read_in_its_own_folder():
    commit = "a" * 40
    payloads = {11: _zip({"sade-build-evidence.json": '{"env": "dev"}', "sade-ci-input.json": "ignored"}),
                12: _zip({"sade-build-evidence.json": '{"env": "prod"}'})}

    def row(identifier, sha=commit):
        return {"id": identifier, "expired": False, "name": "sade-deploy-evidence",
                "size_in_bytes": len(payloads.get(identifier, b"x")),
                "digest": "sha256:" + hashlib.sha256(payloads.get(identifier, b"x")).hexdigest(),
                "workflow_run": {"head_sha": sha, "repository_id": 2, "head_repository_id": 2}}

    def request(req):
        if req.url.host != "api.github.com":
            return httpx.Response(200, content=payloads[int(req.url.path.strip("/").split("/")[0])])
        if req.url.path.endswith("/artifacts"):
            rows = [row(11), row(12), row(13, "b" * 40)] if req.url.params["name"] == "sade-deploy-evidence" else []
            return httpx.Response(200, json={"artifacts": rows})
        identifier = req.url.path.split("/")[-2]
        return httpx.Response(302, headers={"location": f"https://productionresultssa1.blob.core.windows.net/{identifier}/e.zip"})

    snapshot = SourceSnapshot("team/shop", "https://github.com/team/shop", commit, None, {"pom.xml": "source"})
    with httpx.Client(transport=httpx.MockTransport(request)) as client:
        result = add_build_artifact(GitHubSourceReader("https://api.github.com", "example-token", client=client), snapshot)
    assert result.files == {"pom.xml": "source", ".sade-ci/deploy-12/sade-build-evidence.json": '{"env": "prod"}',
                            ".sade-ci/deploy-11/sade-build-evidence.json": '{"env": "dev"}'}
    assert not result.issues


def test_linked_deployment_repo_uses_its_credential_and_binds_the_report_to_the_source():
    commit, cd_commit = "a" * 40, "b" * 40
    name = f"sade-deploy-evidence-{commit}"
    report = {"schema_version": 3, "source": {"repo": "team/shop", "commit": commit}, "service": "shop",
              "build": {"build_id": "42-1", "sha256": "c" * 64},
              "capture": {"environment": "prod", "deployment_version": "v3"}}
    payloads = {
        1: _zip({"sade-build-evidence.json": json.dumps(report)}),
        2: _zip({"sade-build-evidence.json": json.dumps({**report, "source": {"repo": "team/other", "commit": commit}})}),
        3: _zip({"sade-build-evidence.json": json.dumps(report)}),
    }

    def row(identifier, head_repo):
        data = payloads[identifier]
        return {"id": identifier, "name": name, "expired": False, "size_in_bytes": len(data),
                "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
                "workflow_run": {"head_sha": cd_commit, "repository_id": 4, "head_repository_id": head_repo}}

    def request(req):
        path = req.url.path
        if req.url.host != "api.github.com":
            assert "authorization" not in req.headers
            return httpx.Response(200, content=payloads[int(path.rsplit('/', 1)[1])])
        if path == "/repos/team/shop/actions/artifacts":
            assert req.headers["authorization"] == "Bearer code-token"
            assert req.url.params["name"] in {"sade-code-evidence", "sade-code-evidence-index"}
            return httpx.Response(200, json={"artifacts": []})
        assert path.startswith("/repos/operations/deploy/actions/artifacts")
        assert req.headers["authorization"] == "Bearer deploy-token"
        if path.endswith("/artifacts"):
            assert req.url.params["name"] == name
            return httpx.Response(200, json={"artifacts": [row(1, 4), row(2, 4), row(3, 5)]})
        identifier = path.split('/')[-2]
        assert identifier != "3"
        return httpx.Response(302, headers={"location": f"https://actions.githubusercontent.com/{identifier}"})

    snapshot = SourceSnapshot("team/shop", "https://github.com/team/shop", commit, None, {})
    with httpx.Client(transport=httpx.MockTransport(request)) as client:
        source = GitHubSourceReader("https://api.github.com", "code-token", client=client)
        deployment = GitHubSourceReader("https://api.github.com", "deploy-token", client=client)
        result = add_build_artifact(source, snapshot, deployment_repo="operations/deploy", deployment_reader=deployment)
    assert result.files == {".sade-ci/deploy-1/external/sade-build-evidence.json": json.dumps(report)}
    assert [issue["code"] for issue in result.issues] == ["DEPLOY_ARTIFACT_UNAVAILABLE"]


@pytest.mark.parametrize(("status", "hint"), [
    (200, "No deployment evidence in this repository matched the scanned commit"),
    (401, "token configured in the SADE GitHub connection is valid"),
    (403, "Actions: Read"),
    (404, "GitHub can return 404 for resources the token cannot access"),
])
@pytest.mark.parametrize("configured", [False, True])
def test_same_repository_deployment_warning_requires_opt_in(status, hint, configured):
    def request(req):
        assert req.url.path == "/repos/team/shop/actions/artifacts"
        if req.url.params["name"] == "sade-code-evidence":
            return httpx.Response(200, json={"artifacts": []})
        return httpx.Response(status, json={"artifacts": []})

    snapshot = SourceSnapshot("team/shop", "https://github.com/team/shop", "a" * 40, None, {"pom.xml": "source"})
    with httpx.Client(transport=httpx.MockTransport(request)) as client:
        reader = GitHubSourceReader("https://api.github.com", "example-token", client=client)
        result = add_build_artifact(reader, snapshot, deployment_repo="team/shop" if configured else None)
    assert result.files == snapshot.files
    inventory = build_artifacts(result, "scan-1", Analysis([], {}, {}, [], [], []))["code_inventory.json"]
    if configured:
        issue, = result.issues
        assert issue["code"] == "DEPLOY_ARTIFACT_UNAVAILABLE"
        assert hint in issue["detail"]
        assert inventory["scan"]["status"] == "partial"
    else:
        assert not result.issues
        assert inventory["scan"]["status"] == "completed"


def _deploy_run(archives, *, scan_root=None, pages=1, extra_rows=0, deployment_repo=None):
    """archives: {artifact id: zip payload or None for a broken download}, all for the scanned commit."""
    commit = "a" * 40
    rows = []
    for identifier, payload in archives.items():
        body = payload or b"broken"
        rows.append({"id": identifier, "expired": False, "name": "sade-deploy-evidence", "size_in_bytes": len(body),
                     "digest": "sha256:" + hashlib.sha256(payload or b"other").hexdigest(),
                     "workflow_run": {"head_sha": commit, "repository_id": 2, "head_repository_id": 2}})
    other = {**rows[0], "workflow_run": {**rows[0]["workflow_run"], "head_sha": "b" * 40}}
    index = rows + [{**other, "id": 1000 + n} for n in range(extra_rows)]

    def request(req):
        if req.url.host != "api.github.com":
            identifier = int(req.url.path.rsplit("/", 1)[-1])
            return httpx.Response(200, content=archives[identifier] or b"broken")
        if req.url.path.endswith("/artifacts"):
            page = int(req.url.params["page"])
            if "sade-code-evidence" in str(req.url):
                return httpx.Response(200, json={"artifacts": []})
            # the scanned commit's artifacts sit on the last page, after other commits' rows
            chunk = index[::-1][(page - 1) * 100:page * 100]
            return httpx.Response(200, json={"artifacts": chunk})
        identifier = req.url.path.split("/")[-2]
        return httpx.Response(302, headers={"location": f"https://productionresultssa1.blob.core.windows.net/{identifier}"})

    snapshot = SourceSnapshot("team/shop", "https://github.com/team/shop", commit, scan_root, {"services/shop/pom.xml": "x"})
    with httpx.Client(transport=httpx.MockTransport(request)) as client:
        return add_build_artifact(GitHubSourceReader("https://api.github.com", "example-token", client=client),
                                  snapshot, deployment_repo=deployment_repo)


def _zip_of(*names):
    buffer = io.BytesIO()
    with ZipFile(buffer, "w") as archive:
        for name in names:
            archive.writestr(name, "{}")
    return buffer.getvalue()


def test_an_archive_without_the_scan_root_prefix_is_still_read():
    """upload-artifact drops the common parent folder, so a scan of services/shop sees shop/... in the archive."""
    snapshot = _deploy_run({5: _zip_of("shop/sade-build-evidence.json")}, scan_root="services/shop",
                           deployment_repo="team/shop")
    assert ".sade-ci/deploy-5/shop/sade-build-evidence.json" in snapshot.files
    assert not snapshot.issues


def test_one_broken_deploy_artifact_keeps_the_others():
    snapshot = _deploy_run({5: _zip_of("dev/sade-build-evidence.json"), 6: None})
    assert ".sade-ci/deploy-5/dev/sade-build-evidence.json" in snapshot.files
    assert [issue["code"] for issue in snapshot.issues] == ["DEPLOY_ARTIFACT_UNAVAILABLE"]


def test_a_long_artifact_history_keeps_what_was_found():
    snapshot = _deploy_run({5: _zip_of("dev/sade-build-evidence.json")}, extra_rows=600)
    assert not snapshot.issues
