import hashlib
import json
import subprocess
from zipfile import ZipFile

import pytest


@pytest.fixture
def action_env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    subprocess.run(["git", "init", "-q"], check=True)
    subprocess.run(["git", "-c", "user.email=tests@example.com", "-c", "user.name=Tests",
                    "commit", "--allow-empty", "-qm", "build"], check=True)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    return {"GITHUB_SHA": commit, "GITHUB_REPOSITORY": "example/app", "GITHUB_REF_NAME": "main",
            "GITHUB_RUN_ID": "12", "GITHUB_RUN_ATTEMPT": "1", "SERVICE": "orders"}


def test_keeps_the_exact_jar_and_its_revision(tmp_path, action_env):
    from deploy.integrations.ci.action import collect

    jar = tmp_path / "app.jar"
    with ZipFile(jar, "w") as archive:
        archive.writestr("BOOT-INF/classes/application.properties", "spring.application.name=orders")
    digest = hashlib.sha256(jar.read_bytes()).hexdigest()
    directory = tmp_path / "reports"
    collect({**action_env, "JAR": str(jar)}, directory)
    report = json.loads((directory / "sade-build-evidence.json").read_text())
    assert report["build"] == {"sha256": digest, "revision": action_env["GITHUB_SHA"]}
    assert hashlib.sha256(jar.read_bytes()).hexdigest() == digest


def test_creates_node_evidence_from_the_existing_package(tmp_path, action_env):
    from deploy.integrations.ci.action import collect

    package = tmp_path / "app.tgz"
    package.write_bytes(b"packaged output")
    directory = tmp_path / "reports"
    collect({**action_env, "ARTIFACT_FILE": str(package)}, directory)
    report = json.loads((directory / "sade-build-evidence.json").read_text())
    assert report["source"] == {"repo": "example/app", "commit": action_env["GITHUB_SHA"]}
    assert report["build"] == {"sha256": hashlib.sha256(package.read_bytes()).hexdigest(),
                               "digest_kind": "package-file", "build_id": "12-1"}


def test_refuses_a_checkout_from_a_different_revision(tmp_path, action_env):
    from deploy.integrations.ci.action import collect

    with pytest.raises(ValueError, match="workflow commit"):
        collect({**action_env, "GITHUB_SHA": "a" * 40, "DIGEST": "sha256:" + "b" * 64}, tmp_path / "reports")


def test_request_pins_uploaded_artifact_and_checks_result(tmp_path, action_env, monkeypatch):
    from deploy.integrations.ci import action

    directory = tmp_path / "reports"
    action.collect({**action_env, "DIGEST": "sha256:" + "b" * 64}, directory)
    report = json.loads((directory / "sade-build-evidence.json").read_text())
    calls = []

    def request(path, body=None):
        calls.append((path, body))
        if body:
            return {"job_id": "test-job", "scan_id": "test-scan"}
        if path.endswith("test-job"):
            return {"status": "done"}
        return {"repo": {"commit": action_env["GITHUB_SHA"]},
                "build_evidence": [{**report, "revision_match": "match"}]}

    monkeypatch.setattr(action, "client", lambda env: request)
    assert action.scan({**action_env, "ARTIFACT_ID": "42", "ARTIFACT_DIGEST": "c" * 64,
                        "SOURCE_ID": "12345678-1234-1234-1234-123456789abc"}, directory) == "test-scan"
    assert calls[0][1]["commit"] == action_env["GITHUB_SHA"]
    assert calls[0][1]["workflow_artifacts"] == {"ci_id": 42, "release_key": "c" * 64}
