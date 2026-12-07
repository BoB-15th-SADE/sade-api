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


@pytest.mark.parametrize("after_packing", ["original", "tampered_jar", "invalid_destination"])
def test_indexed_deploy_restores_only_the_verified_ci_jar(tmp_path, action_env, after_packing):
    from deploy.integrations.ci import action

    jar = tmp_path / "cart/target/cart.jar"
    jar.parent.mkdir(parents=True)
    jar.write_bytes(b"CI Cart JAR")
    digest = hashlib.sha256(jar.read_bytes()).hexdigest()
    reports = tmp_path / "reports/cart"
    reports.mkdir(parents=True)
    commit = action_env["GITHUB_SHA"]
    action.write_report(reports / action.REPORT, {"build": {"revision": commit, "sha256": digest}})
    action.write_report(reports / action.COMPILER, {"build": {
        "module": "cart", "commit": commit, "artifact_sha256": digest}})
    bundle = tmp_path / "release"
    env = {**action_env, "MODULE": "cart", "JAR": str(jar), "RELEASE_DIRECTORY": str(bundle),
           "EVIDENCE_DIRECTORY": str(reports.parent)}

    action.release(env, restore=False)
    jar.unlink()
    if after_packing == "tampered_jar":
        (bundle / "app.jar").write_bytes(b"different JAR")
        with pytest.raises(ValueError, match="does not match"):
            action.release(env, restore=True)
        assert not jar.exists()
    elif after_packing == "invalid_destination":
        action.write_report(bundle / "sade-release.json", {"jar_path": "product/target/cart.jar"})
        with pytest.raises(ValueError, match="inside its build module"):
            action.release(env, restore=True)
        assert not (tmp_path / "product").exists()
    else:
        action.release(env, restore=True)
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
@pytest.mark.parametrize("indexed", [False, True])
def test_cd_pins_both_artifacts_and_requires_a_matching_deployment(tmp_path, action_env, monkeypatch, outcome, indexed):
    from deploy.integrations.ci import action

    directory = tmp_path / "deployment"
    directory.mkdir()
    env = {**action_env, "PHASE": "cd", "DIGEST": "sha256:" + "b" * 64, "BUILD_ID": "12-1",
           "SADE_ENVIRONMENT": "staging", "SADE_VERSION": "1.0", "CI_ARTIFACT_ID": "42",
           "ARTIFACT_ID": "43", "ARTIFACT_DIGEST": "c" * 64,
           "SOURCE_ID": "12345678-1234-1234-1234-123456789abc"}
    if indexed:
        env["CI_INDEX_ID"] = env.pop("CI_ARTIFACT_ID")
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
    assert payload["workflow_artifacts"] == {
        "ci_index_id" if indexed else "ci_id": 42, "deploy_id": 43, "release_key": "c" * 64,
    }


@pytest.mark.parametrize("mismatch", [False, True])
def test_cd_bundle_scans_once_and_checks_each_service(tmp_path, action_env, monkeypatch, mismatch):
    from deploy.integrations.ci import action

    calls = []
    reports = []
    for service in ("cart", "product"):
        path = tmp_path / service / action.REPORT
        path.parent.mkdir()
        report = {"service": service, "build": {"revision": action_env["GITHUB_SHA"], "sha256": "b" * 64},
                  "capture": {"environment": "staging"}, "registered_routes": [{"path": f"/{service}"}]}
        action.write_report(path, report)
        reports.append({**report, "ci_build_match": "different" if service == "product" and mismatch else "match",
                        "revision_match": "match", "file": f".sade-ci/deploy-43/{service}/{action.REPORT}"})

    def request(path, body=None):
        if body:
            calls.append(body)
            return {"job_id": "test-job", "scan_id": "test-scan"}
        if path.endswith("/test-job"):
            return {"status": "done"}
        return {"repo": {"commit": action_env["GITHUB_SHA"]}, "build_evidence": reports}

    env = {**action_env, "PHASE": "cd", "CI_INDEX_ID": "42", "ARTIFACT_ID": "43", "ARTIFACT_DIGEST": "c" * 64,
           "SOURCE_ID": "12345678-1234-1234-1234-123456789abc"}
    monkeypatch.setattr(action, "client", lambda env: request)
    if mismatch:
        with pytest.raises(ValueError, match="for product"):
            action.scan(env, tmp_path)
    else:
        assert action.scan(env, tmp_path) == "test-scan"
    assert len(calls) == 1
    assert calls[0]["workflow_artifacts"] == {"ci_index_id": 42, "deploy_id": 43, "release_key": "c" * 64}


def test_batch_deployment_keeps_good_reports_and_isolates_script_outputs(tmp_path, action_env, monkeypatch):
    from deploy.integrations.ci import action

    script = tmp_path / "deploy.sh"
    script.write_text('test "$SADE_SERVICE" != product || exit 1\n'
                      'printf "jar=%s.jar\\nmappings-url=http://localhost/mappings\\n" "$SADE_MODULE" >> "$GITHUB_OUTPUT"\n'
                      'printf "SADE_MAPPINGS_AUTHORIZATION=Bearer test-only\\n" >> "$GITHUB_ENV"\n')
    subprocess.run(["git", "add", "deploy.sh"], check=True)
    released = []

    def restore(env, *, restore):
        assert restore
        released.append((env["MODULE"], Path(env["RELEASE_DIRECTORY"]).name))

    def capture(env, directory):
        assert env["SADE_JAR"] == "cart.jar"
        assert env["SADE_MAPPINGS_AUTHORIZATION"] == "Bearer test-only"
        assert env["SADE_SERVICE"] == "cart"
        action.write_report(directory / action.REPORT, {"service": env["SADE_SERVICE"]})

    monkeypatch.setattr(action, "release", restore)
    monkeypatch.setattr(action, "collect_deployment", capture)
    targets = [{"module": service, "service": service, "script": "deploy.sh", "fingerprint": digest * 64}
               for service, digest in (("product", "a"), ("cart", "b"))]
    env = {**action_env, "DEPLOY_TARGETS": json.dumps(targets), "RUNNER_TEMP": str(tmp_path),
           "RELEASE_DIRECTORY": str(tmp_path / "releases")}
    directory = tmp_path / "bundle"
    assert action.deploy_targets(env, directory) == ["product"]
    assert released == [("product", "sade-index-deploy-jar-" + "a" * 64), ("cart", "sade-index-deploy-jar-" + "b" * 64)]
    assert list(directory.rglob(action.REPORT)) == [directory / "cart" / action.REPORT]


@pytest.mark.parametrize(("available", "allow_partial", "succeeds"), [
    (["cart", "product"], False, True), (["cart"], False, False),
    (["cart"], True, True), ([], True, False),
])
def test_scan_pins_the_index_and_requires_verified_modules(tmp_path, action_env, monkeypatch,
                                                      available, allow_partial, succeeds):
    from deploy.integrations.ci import action

    directory = tmp_path / "index"
    directory.mkdir()
    (directory / "sade-build-index.json").write_text(json.dumps({
        "schema_version": 2, "modules": [{"module": "cart"}, {"module": "product"}],
    }))
    calls = []
    env = {**action_env, "CI_INDEX_ID": "42", "CI_INDEX_DIGEST": "c" * 64,
           "SADE_ALLOW_PARTIAL": str(allow_partial).lower(), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
           "SOURCE_ID": "12345678-1234-1234-1234-123456789abc"}

    def request(path, body=None):
        calls.append((path, body))
        if body:
            return {"job_id": "test-job", "scan_id": "test-scan"}
        if path.endswith("/test-job"):
            return {"status": "done"}
        return {"repo": {"commit": env["GITHUB_SHA"]}, "build_evidence": [
            {"module": module, "file": f".sade-ci/modules/{module}/sade-build-evidence.json",
             "build_inputs_match": "match", "revision_match": "different" if module == "product" else "match"}
            for module in available
        ]}

    monkeypatch.setattr(action, "client", lambda env: request)
    if succeeds:
        assert action.scan(env, directory) == "test-scan"
    else:
        with pytest.raises(ValueError, match="verify indexed build evidence"):
            action.scan(env, directory)
    assert calls[0][1]["workflow_artifacts"] == {"ci_index_id": 42, "release_key": "c" * 64}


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


@pytest.mark.parametrize(("processor_path", "compiler_arg", "package_fails", "expected"), [
    (False, "complete", True, "missing sade-javac-plugin in annotationProcessorPaths"),
    (True, "missing", False, "missing -Xplugin:SadeCiSymbols in compilerArgs"),
    (True, "short", True, "missing the report output path in -Xplugin:SadeCiSymbols"),
    (True, "complete", False, "did not write the compiler report"),
    (True, "complete", True, None),
])
def test_maven_diagnoses_the_active_compiler_profile_when_capture_fails(
    tmp_path, action_env, monkeypatch, processor_path, compiler_arg, package_fails, expected,
):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "deploy/integrations/spring"))
    import maven_evidence

    root_pom = tmp_path / "pom.xml"
    root_pom.write_text('<project xmlns="http://maven.apache.org/POM/4.0.0"><artifactId>app</artifactId>'
                        '<profiles><profile><id>sade-ci</id></profile></profiles></project>')
    module = tmp_path / "orders"
    module.mkdir()
    pom = module / "pom.xml"
    pom.write_text('<project xmlns="http://maven.apache.org/POM/4.0.0">'
                   '<parent><artifactId>app</artifactId></parent><artifactId>orders</artifactId></project>')
    original = pom.read_bytes()
    calls = []

    def run(*args, stdout=None):
        calls.append(args)
        if "package" in args and package_fails:
            raise subprocess.CalledProcessError(1, ["mvn", "package"])
        if "-Psade-ci" not in args or not any(arg.endswith(":effective-pom") for arg in args):
            return
        assert pom.read_bytes() == original
        properties = dict(arg[2:].split("=", 1) for arg in args if arg.startswith("-D") and "=" in arg)
        paths = [properties[key] for key in ("sade.source.root", "sade.approved.tsv", "sade.report.out")]
        processor = ('<annotationProcessorPaths><path><groupId>io.github.bob15thsade</groupId>'
                     '<artifactId>sade-javac-plugin</artifactId></path></annotationProcessorPaths>'
                     if processor_path else "")
        values = " ".join(paths if compiler_arg == "complete" else paths[:2])
        arg = f"<compilerArgs><arg>-Xplugin:SadeCiSymbols {values}</arg></compilerArgs>" if compiler_arg != "missing" else ""
        Path(properties["output"]).write_text(
            '<project xmlns="http://maven.apache.org/POM/4.0.0"><build><plugins>'
            '<plugin><artifactId>maven-compiler-plugin</artifactId><executions><execution>'
            '<id>default-compile</id><goals><goal>compile</goal></goals>'
            f'<configuration>{processor}{arg}</configuration></execution></executions></plugin></plugins></build></project>'
        )

    monkeypatch.setattr(maven_evidence, "maven_runner", lambda *_: run)
    monkeypatch.setattr(maven_evidence, "prepare", lambda *_: (module / "target/orders.jar", "orders"))
    monkeypatch.setattr(maven_evidence, "load_inputs", lambda *_: ({}, {}))
    monkeypatch.setattr(maven_evidence, "policy", lambda *_: "")

    with pytest.raises(ValueError if expected else subprocess.CalledProcessError, match=expected) as error:
        maven_evidence.collect_maven(tmp_path.resolve(), "orders", "", action_env["GITHUB_SHA"], "sade-ci", False,
                                     tmp_path / "evidence.json", install_profile=True)
    if expected:
        assert "orders" in str(error.value) and "sade-ci" in str(error.value)
    else:
        assert error.value.cmd == ["mvn", "package"]
    active = [args for args in calls if "-Psade-ci" in args]
    assert len(active) == 2 and "package" in active[0] and any(arg.endswith(":effective-pom") for arg in active[1])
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
        return repository / module / "app.jar", module, report.with_name("sade-ci-input.json")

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
