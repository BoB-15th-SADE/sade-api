import hashlib
import json
import subprocess
import time
from pathlib import Path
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


@pytest.mark.parametrize("outcome", ["match", "different", "missing_routes"])
def test_cd_pins_both_artifacts_and_requires_a_matching_deployment(tmp_path, action_env, monkeypatch, outcome):
    from deploy.integrations.ci import action

    directory = tmp_path / "deployment"
    directory.mkdir()
    env = {**action_env, "PHASE": "cd", "DIGEST": "sha256:" + "b" * 64, "BUILD_ID": "12-1",
           "SADE_ENVIRONMENT": "staging", "SADE_VERSION": "1.0", "CI_ARTIFACT_ID": "42",
           "ARTIFACT_ID": "43", "ARTIFACT_DIGEST": "c" * 64,
           "SOURCE_ID": "12345678-1234-1234-1234-123456789abc"}
    routes = tmp_path / "routes.json"
    routes.write_text(json.dumps({
        "identity": ["example/app", action_env["GITHUB_SHA"], "orders", "12-1", "staging", "1.0"],
        "state": "complete", "routes": [{"method": "GET", "path": "/orders"}],
        "observed_at": "2026-01-01T00:00:00Z",
    }))
    env["ROUTES"] = str(routes)
    assert action.collect_deployment(env, directory) == "sade-deploy-evidence"
    report = json.loads((directory / "sade-build-evidence.json").read_text())
    assert report["registered_routes"] == [{"method": "GET", "path": "/orders"}]
    assert report["capture"]["environment"] == "staging"
    calls = []

    def request(path, body=None):
        calls.append((path, body))
        if body:
            return {"job_id": "test-job", "scan_id": "test-scan"}
        if path.endswith("test-job"):
            return {"status": "done"}
        observed = {**report, "revision_match": "match",
                    "ci_build_match": "different" if outcome == "different" else "match"}
        if outcome == "missing_routes":
            del observed["registered_routes"]
        return {"repo": {"commit": action_env["GITHUB_SHA"]}, "build_evidence": [observed]}

    monkeypatch.setattr(action, "client", lambda env: request)
    if outcome == "match":
        assert action.scan(env, directory) == "test-scan"
    else:
        with pytest.raises(ValueError, match="deployment evidence"):
            action.scan(env, directory)
    payload = calls[0][1]
    assert payload["commit"] == action_env["GITHUB_SHA"]
    assert payload["workflow_artifacts"] == {"ci_id": 42, "deploy_id": 43, "release_key": "c" * 64}


def test_cd_names_node_evidence_for_the_app_commit_in_a_separate_repository(tmp_path, action_env):
    from deploy.integrations.ci.action import collect_deployment

    env = {**action_env, "PHASE": "cd", "APP_REPO": "example/orders", "APP_SHA": "a" * 40, "APP_BRANCH": "release",
           "DIGEST": "sha256:" + "b" * 64, "BUILD_ID": "12-1", "SADE_ENVIRONMENT": "staging", "SADE_VERSION": "1.0"}
    assert collect_deployment(env, tmp_path) == "sade-deploy-evidence-" + "a" * 40
    report = json.loads((tmp_path / "sade-build-evidence.json").read_text())
    assert report["source"] == {"repo": "example/orders", "commit": "a" * 40}


def test_actions_plan_detects_npm_from_the_selected_module(tmp_path, action_env):
    from deploy.integrations.ci.build import plan

    app = tmp_path / "app"
    app.mkdir()
    (app / "package.json").write_text('{"name":"orders"}')
    (app / "package-lock.json").write_text("{}")
    subprocess.run(["git", "add", "."], check=True)
    result = plan(tmp_path, "app", "auto")
    assert result["tool"] == "npm"
    assert result["modules"] == ["app"]


def test_actions_plan_respects_maven_reactor_and_java(tmp_path, action_env):
    from deploy.integrations.ci.build import plan

    (tmp_path / "pom.xml").write_text("""<project><artifactId>parent</artifactId><packaging>pom</packaging>
      <version>${revision}</version><properties><java.version>25</java.version></properties>
      <modules><module>shop</module></modules></project>""")
    app = tmp_path / "shop"
    src = app / "src/main/java"
    src.mkdir(parents=True)
    (src / "App.java").touch()
    (app / "pom.xml").write_text("""<project><parent><artifactId>parent</artifactId></parent>
      <build><plugins><plugin><groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-maven-plugin</artifactId></plugin></plugins></build></project>""")
    subprocess.run(["git", "add", "."], check=True)
    assert plan(tmp_path, ".", "auto") == {"tool": "maven", "modules": ["shop"], "java": 25, "flatten": True}


def test_maven_profile_is_added_for_the_build_and_restored_on_failure(tmp_path, monkeypatch):
    integration = Path(__file__).resolve().parents[2] / "deploy/integrations/spring"
    monkeypatch.syspath_prepend(str(integration))
    from maven_evidence import capture_profile

    original = b'<project xmlns="http://maven.apache.org/POM/4.0.0"><artifactId>shop</artifactId></project>'
    pom = tmp_path / "pom.xml"
    pom.write_bytes(original)
    with pytest.raises(RuntimeError):
        with capture_profile(tmp_path, tmp_path, "sade-ci", True):
            assert b"SadeCiSymbols" in pom.read_bytes()
            assert b"sade-javac-plugin" in pom.read_bytes()
            raise RuntimeError("failed compile")
    assert pom.read_bytes() == original


@pytest.mark.parametrize(("error", "recover_on", "attempts", "succeeds"), [
    ("Could not transfer artifact org.example:app:jar:1, status code: 429", 2, 2, True),
    ("Failed to transfer artifact org.example:app:jar:1, HTTP 503", 4, 3, False),
    ("Could not transfer artifact org.example:app:jar:1, status code: 401", 2, 1, False),
    ("Compilation failure: unexpected HTTP 429 constant", 2, 1, False),
])
def test_maven_retries_only_transient_downloads(tmp_path, monkeypatch, capsys, error, recover_on, attempts, succeeds):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "deploy/integrations/spring"))
    from maven_evidence import maven_runner

    counter = tmp_path / "attempts"
    (tmp_path / "mvnw").write_text(
        'count=0\n[ ! -f "$COUNTER" ] || count=$(cat "$COUNTER")\n'
        'count=$((count + 1))\nprintf "%s" "$count" > "$COUNTER"\n'
        'if [ "$count" -lt "$RECOVER_ON" ]; then printf "[ERROR] %s\\n" "$ERROR" >&2; exit 1; fi\n'
        'echo "Apache Maven 3.9.11"\n'
    )
    monkeypatch.setenv("COUNTER", str(counter))
    monkeypatch.setenv("RECOVER_ON", str(recover_on))
    monkeypatch.setenv("ERROR", error)
    sleeps = []
    monkeypatch.setattr(time, "sleep", sleeps.append)
    run = maven_runner(tmp_path, tmp_path)
    if succeeds:
        run("package")
    else:
        with pytest.raises(subprocess.CalledProcessError):
            run("package")
    assert counter.read_text() == str(attempts)
    assert len(sleeps) == attempts - 1
    transcript = capsys.readouterr().out
    assert error in transcript
    assert ("Apache Maven 3.9.11" in transcript) is succeeds


@pytest.mark.parametrize(("allow_partial", "successful"), [(True, True), (True, False), (False, True)])
def test_partial_maven_collection_only_keeps_complete_successes(tmp_path, action_env, monkeypatch,
                                                               allow_partial, successful):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "deploy/integrations/spring"))
    import maven_evidence
    from deploy.integrations.ci.build import build

    seen = []

    def collect(repository, module, service, revision, profile, flatten, report, *, install_profile):
        seen.append(module)
        report.with_name("sade-ci-input.json").write_text("{}")
        if module == "cart" or not successful:
            raise subprocess.CalledProcessError(1, ["mvn", "package"])
        report.write_text("{}")

    monkeypatch.setattr(maven_evidence, "collect_maven", collect)
    directory, summary = tmp_path / "evidence", tmp_path / "summary"
    directory.mkdir()
    env = {**action_env, "SADE_ALLOW_PARTIAL": str(allow_partial).lower(), "GITHUB_STEP_SUMMARY": str(summary)}
    plan = {"tool": "maven", "modules": ["cart", "catalog"], "flatten": False}
    if allow_partial and successful:
        build(env, directory, plan)
        assert sorted(file.name for file in (directory / "catalog").iterdir()) == [
            "sade-build-evidence.json", "sade-ci-input.json",
        ]
    else:
        with pytest.raises((ValueError, subprocess.CalledProcessError)):
            build(env, directory, plan)
        assert not list(directory.rglob("*.json"))
    assert not (directory / "cart").exists()
    assert seen == (["cart", "catalog"] if allow_partial else ["cart"])
    if allow_partial:
        assert "cart" in summary.read_text()
