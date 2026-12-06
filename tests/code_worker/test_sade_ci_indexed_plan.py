import io
import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

import pytest


TOOL = Path(__file__).resolve().parents[2]
SCRIPT = TOOL / "deploy/integrations/ci/indexed.py"
SERVICE_PLUGIN = """
<build><plugins><plugin>
  <groupId>org.springframework.boot</groupId>
  <artifactId>spring-boot-maven-plugin</artifactId>
</plugin></plugins></build>
"""


def write(root, path, data):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(data)


def git(root, *arguments):
    return subprocess.check_output(["git", "-C", str(root), *arguments], text=True).strip()


def commit(root):
    git(root, "add", ".")
    git(root, "-c", "user.email=tests@example.com", "-c", "user.name=Tests", "commit", "-qm", "fixtures")
    return git(root, "rev-parse", "HEAD")


def create_service(root, module, dependencies=""):
    name = module.rsplit("/", 1)[-1]
    write(root, f"{module}/pom.xml", f"""
      <project><artifactId>{name}</artifactId>{dependencies}{SERVICE_PLUGIN}</project>
    """)
    write(root, f"{module}/src/main/java/App.java", "class App {}")


@pytest.fixture
def reactor(tmp_path):
    git(tmp_path, "init", "-q")
    write(tmp_path, "pom.xml", """
      <project><artifactId>root</artifactId><packaging>pom</packaging><modules>
        <module>services/cart</module><module>services/catalog</module><module>services/order</module>
        <module>common</module><module>bridge</module>
      </modules></project>
    """)
    create_service(tmp_path, "services/cart")
    create_service(tmp_path, "services/catalog", """
      <properties><java.version>25</java.version></properties>
      <dependencies><dependency><artifactId>bridge</artifactId></dependency></dependencies>
    """)
    create_service(tmp_path, "services/order")
    write(tmp_path, "common/pom.xml", "<project><artifactId>common</artifactId></project>")
    write(tmp_path, "bridge/pom.xml", """
      <project><artifactId>bridge</artifactId><dependencies>
        <dependency><artifactId>cart</artifactId></dependency>
      </dependencies></project>
    """)
    write(tmp_path, "services/shared/config.txt", "shared")
    write(tmp_path, "common/src/main/java/Library.java", "class Library {}")
    env = {"GITHUB_SHA": commit(tmp_path), "TOOL_REF": "a" * 40,
           "GITHUB_REPOSITORY": "example/app", "GITHUB_REPOSITORY_ID": "42", "GITHUB_REF_NAME": "main"}
    return tmp_path, env


def indexed_modules(root, env):
    from deploy.integrations.ci.indexed import plan

    index, _, _ = plan(root, env)
    assert index["schema_version"] == 2
    return {row["module"]: row for row in index["modules"]}


def changed_modules(before, after):
    return {module for module in before if before[module]["fingerprint"] != after[module]["fingerprint"]}


def test_plan_uses_committed_trees_and_includes_transitive_service_dependencies(reactor):
    root, env = reactor
    before = indexed_modules(root, env)
    assert set(before) == {"services/cart", "services/catalog", "services/order"}
    assert "services/cart" in before["services/catalog"]["inputs"]
    assert "services/cart" not in before["services/order"]["inputs"]
    assert "services" not in before["services/order"]["inputs"]

    write(root, "services/cart/src/main/java/App.java", "class App {int price;}")
    after = indexed_modules(root, {**env, "GITHUB_SHA": commit(root)})
    assert changed_modules(before, after) == {"services/cart", "services/catalog"}
    assert indexed_modules(root, env) == before


@pytest.mark.parametrize("path", ["services/shared/config.txt", "common/src/main/java/Library.java"])
def test_shared_paths_invalidate_each_indexed_service(reactor, path):
    root, env = reactor
    before = indexed_modules(root, env)
    write(root, path, "shared input changed")
    after = indexed_modules(root, {**env, "GITHUB_SHA": commit(root)})
    assert changed_modules(before, after) == before.keys()


def test_plan_scopes_service_and_deployment_target(reactor):
    from deploy.integrations.ci.indexed import plan

    root, env = reactor
    target_env = {**env, "MODULE": "services/cart", "SERVICE": "shop-cart", "JAVA_VERSION": "24.0.1"}
    index, matrix, deploy = plan(root, target_env)
    assert [row["module"] for row in index["modules"]] == ["services/cart"]
    assert deploy is False
    assert matrix[0]["service"] == "shop-cart"
    assert matrix[0]["java_version"] == "24.0.1"
    assert index["modules"][0]["context"] == {
        "tool_ref": env["TOOL_REF"], "java_version": "24.0.1", "service": "shop-cart",
    }
    baseline = indexed_modules(root, env)
    assert baseline["services/catalog"]["context"]["java_version"] == "25"
    for override in [{"TOOL_REF": "b" * 40}, {"JAVA_VERSION": "24"}]:
        assert changed_modules(baseline, indexed_modules(root, {**env, **override})) == baseline.keys()

    deployment_env = {**env, "MODULE": "services/cart", "SERVICE": "shop-cart", "DEPLOY_SCRIPT": "deploy.sh"}
    index, matrix, deploy = plan(root, deployment_env)
    assert deploy is True
    assert [row["module"] for row in index["modules"]] == list(baseline)
    services = {row["module"]: row["service"] for row in matrix}
    assert services == {"services/cart": "shop-cart", "services/catalog": "", "services/order": ""}
    current = {row["module"]: row for row in index["modules"]}
    assert changed_modules(baseline, current) == {"services/cart"}
    with pytest.raises(ValueError, match="explicit.*module"):
        plan(root, {**env, "DEPLOY_SCRIPT": "deploy.sh"})
    with pytest.raises(ValueError, match="one.*module"):
        plan(root, {**env, "SERVICE": "shop-cart"})


def test_plan_pins_only_the_newest_eligible_artifact_and_skips_cached_deployment(reactor, monkeypatch):
    from deploy.integrations.ci import indexed

    root, env = reactor
    deployment_env = {**env, "MODULE": "services/cart", "DEPLOY_SCRIPT": "deploy.sh"}
    name = "sade-module-" + indexed_modules(root, deployment_env)["services/cart"]["fingerprint"]
    run = {"id": 123, "repository_id": 42, "head_repository_id": 42, "head_branch": "main",
           "head_sha": env["GITHUB_SHA"]}
    artifact = {"name": name, "id": 9, "size_in_bytes": 90, "digest": "sha256:" + "b" * 64, "expired": False,
                "created_at": "2023-01-03T01:00:00Z", "workflow_run": run}
    candidates = [
        {**artifact, "id": 100, "created_at": "2023-01-02T00:00:00Z"},
        {**artifact, "id": 101, "created_at": "2023-01-04T00:00:00Z", "expired": True},
        {**artifact, "id": 102, "created_at": "2023-01-04T00:00:00Z",
         "workflow_run": {**run, "head_branch": "other"}},
        {**artifact, "id": 103, "created_at": "2023-01-04T00:00:00Z",
         "workflow_run": {**run, "repository_id": 40, "head_repository_id": 40}},
        {**artifact, "id": 104, "created_at": "2023-01-04T00:00:00Z",
         "workflow_run": {**run, "head_repository_id": 43}},
        {**artifact, "id": 105, "created_at": "2023-01-04T00:00:00Z", "size_in_bytes": 0},
        {**artifact, "id": 106, "created_at": "2023-01-04T00:00:00Z", "digest": None},
        {**artifact, "id": 107, "created_at": "2023-01-04T00:00:00"},
        {**artifact, "id": 108, "created_at": "2023-01-04T00:00:00+02:00"},
        {**artifact, "id": True, "created_at": "2023-01-04T00:00:00Z"},
        artifact,
    ]

    class GitHub:
        def open(self, request, timeout):
            url = urlsplit(request.full_url)
            assert (url.scheme, url.netloc, url.path) == ("https", "api.github.com", "/repos/example/app/actions/artifacts")
            assert request.get_header("Authorization") == "Bearer test-token"
            rows = candidates if parse_qs(url.query)["name"] == [name] else []
            return io.BytesIO(json.dumps({"artifacts": rows}).encode())

    monkeypatch.setattr(indexed, "build_opener", lambda *_: GitHub())
    index, matrix, deploy = indexed.plan(root, {**deployment_env, "GH_TOKEN": "test-token"})
    assert [row.get("artifact_id") for row in index["modules"]] == [9, None, None]
    assert [row["module"] for row in matrix] == ["services/catalog", "services/order"]
    assert deploy is False
    _, retry_matrix, retry_deploy = indexed.plan(root, {**deployment_env, "GH_TOKEN": "test-token",
                                                       "GITHUB_RUN_ID": str(run["id"])})
    assert retry_matrix == matrix
    assert retry_deploy is True


def test_artifact_lookup_failure_preserves_full_fresh_matrix(reactor, monkeypatch, capsys):
    from deploy.integrations.ci import indexed

    class UnavailableGitHub:
        def open(self, request, timeout):
            raise HTTPError(request.full_url, 403, "message with test-token", {}, None)

    monkeypatch.setattr(indexed, "build_opener", lambda *_: UnavailableGitHub())
    root, env = reactor
    index, matrix, _ = indexed.plan(root, {**env, "GH_TOKEN": "test-token"})
    assert len(matrix) == len(index["modules"]) == 3
    assert all("artifact_id" not in row for row in index["modules"])
    assert "test-token" not in capsys.readouterr().err


def test_deployment_targets_select_services_and_skip_a_cached_target(reactor, monkeypatch):
    from deploy.integrations.ci import indexed

    root, env = reactor
    write(root, "deploy.sh", "exit 0")
    targets = [{"module": f"services/{service}", "service": service, "script": "deploy.sh"}
               for service in ("cart", "order")]
    env = {**env, "GITHUB_SHA": commit(root), "DEPLOY_TARGETS": json.dumps(targets)}
    index, matrix, selected = indexed.plan(root, env)
    fingerprints = {row["module"]: row["fingerprint"] for row in index["modules"]}
    assert selected == [{**target, "fingerprint": fingerprints[target["module"]]} for target in targets]
    assert {row["module"] for row in matrix if row.get("deploy")} == {"services/cart", "services/order"}

    monkeypatch.setattr(indexed, "_find_artifact", lambda opener, env, digest:
                        {"id": 89, "workflow_run": {"id": 123}} if digest == fingerprints["services/order"] else None)
    index, matrix, selected = indexed.plan(root, {**env, "GH_TOKEN": "test-token", "GITHUB_RUN_ID": "456"})
    assert [row["module"] for row in selected] == ["services/cart"]
    assert next(row for row in index["modules"] if row["module"] == "services/order")["artifact_id"] == 89


@pytest.mark.parametrize("invalid", ["duplicate_service", "untracked_script", "unknown_module", "mixed_inputs"])
def test_invalid_deployment_target_configuration_is_rejected(reactor, invalid):
    from deploy.integrations.ci.indexed import plan

    root, env = reactor
    write(root, "deploy.sh", "exit 0")
    targets = [{"module": "services/cart", "service": "cart", "script": "deploy.sh"},
               {"module": "services/order", "service": "order", "script": "deploy.sh"}]
    env["GITHUB_SHA"] = commit(root)
    if invalid == "duplicate_service":
        targets[1]["service"] = "cart"
    elif invalid == "untracked_script":
        targets[1]["script"] = "not-tracked.sh"
    elif invalid == "unknown_module":
        targets[1]["module"] = "missing"
    elif invalid == "mixed_inputs":
        env["MODULE"] = "services/cart"
    with pytest.raises(ValueError, match="deploy-targets"):
        plan(root, {**env, "DEPLOY_TARGETS": json.dumps(targets)})


def test_ci_index_script_writes_index_and_fresh_matrix(reactor):
    root, env = reactor
    index_file, github_output = root / "sade-build-index.json", root / "output"
    result = subprocess.run(
        [sys.executable, str(SCRIPT)], cwd=root, capture_output=True, text=True,
        env={**os.environ, **env, "INDEX_FILE": str(index_file), "GITHUB_OUTPUT": str(github_output), "GH_TOKEN": "",
             "MODULE": "services/cart", "DEPLOY_SCRIPT": "deploy.sh"},
    )
    assert result.returncode == 0, result.stderr
    index = json.loads(index_file.read_text())
    outputs = dict(line.split("=", 1) for line in github_output.read_text().splitlines())
    matrix = json.loads(outputs["matrix"])
    assert outputs["deploy"] == "true"
    assert [row["fingerprint"] for row in index["modules"]] == [row["fingerprint"] for row in matrix]
