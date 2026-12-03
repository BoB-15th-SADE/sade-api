"""Service, environment and release stay bound through pinned Actions artifact retrieval."""
import hashlib
import io
import json
from pathlib import Path
import runpy
from zipfile import ZipFile

import httpx
import pytest

from sade_code_worker.github_build_artifact import add_build_artifact
from sade_code_worker.github_source_reader import GitHubSourceReader, SourceSnapshot


WORKFLOW = runpy.run_path(str(Path(__file__).resolve().parents[2] / "deploy/integrations/node/workflow.py"))
COMMIT = "a" * 40
BASE = dict(GITHUB_SHA=COMMIT, SOURCE_COMMIT=COMMIT, GITHUB_REPOSITORY="team/app", SOURCE_REPO="team/app",
            SERVICE="api", BUILD_ID="build-1", DIGEST="sha256:" + "b" * 64, ARTIFACT_SCOPE="service")


def prepare(phase, **changes):
    return WORKFLOW["prepare"](dict(BASE, PHASE=phase, **changes))


def cd(**changes):
    return prepare("cd", **dict({"ENVIRONMENT": "qa", "DEPLOYMENT_VERSION": "release-1"}, **changes))


def test_names_are_stable_per_release_and_separate_services_environments_and_rollback():
    original = cd()[0]
    assert cd()[0] == original
    assert len({original, cd(SERVICE="web")[0], cd(ENVIRONMENT="prod")[0], cd(BUILD_ID="previous")[0],
                cd(DEPLOYMENT_VERSION="rollback-1")[0]}) == 5
    assert prepare("ci")[0] != prepare("ci", SERVICE="web")[0]
    assert prepare("ci", ARTIFACT_SCOPE="legacy")[0] == "sade-code-evidence"
    assert cd(ARTIFACT_SCOPE="legacy", GITHUB_REPOSITORY="team/deploy")[0] == "sade-deploy-evidence-" + COMMIT


@pytest.mark.parametrize("case", ["paired", "ci_only", "external_cd", "renamed", "expired"])
def test_pinned_scoped_artifacts(case):
    ci_name, ci = prepare("ci")
    cd_name, deployment = cd(GITHUB_REPOSITORY="team/deploy" if case == "external_cd" else "team/app")
    reports = {1: (ci_name, ci), 2: (cd_name, deployment)}
    if case == "renamed":
        reports[2] = cd(SERVICE="wrong")[0], deployment
    def transport(req):
        parts = req.url.path.split("/")
        identifier = int(parts[-2] if parts[-1] == "zip" else parts[-1])
        name, report = reports[identifier]
        buf = io.BytesIO()
        with ZipFile(buf, "w") as archive:
            archive.writestr("sade-build-evidence.json", json.dumps(report))
        # Use the same archive bytes for metadata and download.
        body = payloads.setdefault(identifier, buf.getvalue())
        if req.url.host == "objects.githubusercontent.com":
            return httpx.Response(200, content=body)
        if parts[-1] == "zip":
            return httpx.Response(302, headers={"location": f"https://objects.githubusercontent.com/{identifier}"})
        return httpx.Response(200, json={"id": identifier, "name": name, "expired": case == "expired" and identifier == 2,
            "size_in_bytes": len(body), "digest": "sha256:" + hashlib.sha256(body).hexdigest(),
            "workflow_run": {"head_sha": "c" * 40 if case == "external_cd" and identifier == 2 else COMMIT,
                             "repository_id": 1, "head_repository_id": 1}})
    payloads = {}
    snapshot = SourceSnapshot("team/app", "https://github.com/team/app", COMMIT, None, {})
    with httpx.Client(transport=httpx.MockTransport(transport)) as client:
        reader = GitHubSourceReader("https://api.github.com", "example", client=client)
        ids = {"ci_id": 1} if case == "ci_only" else {"ci_id": 1, "deploy_id": 2}
        external = dict(deployment_repo="team/deploy", deployment_reader=reader) if case == "external_cd" else {}
        snapshot = add_build_artifact(reader, snapshot, workflow_artifacts=ids, **external)
    assert len(snapshot.files) == (2 if case in {"paired", "external_cd"} else 1)
    if case == "expired":
        assert "marked the requested artifact as expired" in snapshot.issues[0]["detail"]
    elif case == "renamed":
        assert snapshot.issues[0]["code"] == "DEPLOY_ARTIFACT_UNAVAILABLE"
    else:
        assert not snapshot.issues


def test_optional_checker_failure_keeps_build_evidence(tmp_path, monkeypatch, capsys):
    def unavailable(*args, **kwargs):
        raise FileNotFoundError()
    monkeypatch.setattr(WORKFLOW["subprocess"], "run", unavailable)
    _, report = prepare("ci", TSCONFIG="tsconfig.json", GITHUB_WORKSPACE=str(tmp_path), RUNNER_TEMP=str(tmp_path))
    assert report["build"]["build_id"] == BASE["BUILD_ID"]
    assert "typescript_evidence" not in report
    assert "warning" in capsys.readouterr().err
