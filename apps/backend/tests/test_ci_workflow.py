from base64 import b64encode
from contextlib import nullcontext
from uuid import uuid4

import yaml
from fastapi.testclient import TestClient

from sade_backend import code_sources
from sade_backend.main import app


ROOT = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <artifactId>shop</artifactId><packaging>pom</packaging><version>${revision}</version>
  <properties><java.version>25</java.version></properties>
  <modules><module>orders</module><module>catalog</module><module>common</module></modules>
</project>"""
SERVICE = """<project><parent><artifactId>shop</artifactId></parent>
  <build><plugins><plugin><groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-maven-plugin</artifactId>
  </plugin></plugins></build>
</project>"""
PROFILE = """<profiles><profile><id>sade-ci</id><build><plugins><plugin><configuration>
  <annotationProcessorPaths><path><groupId>io.github.bob15thsade</groupId>
    <artifactId>sade-javac-plugin</artifactId><version>1.0.0</version>
  </path></annotationProcessorPaths>
</configuration></plugin></plugins></build></profile></profiles>"""


def request_workflow(monkeypatch, files, branch="release/1.2"):
    sha = "a" * 40

    def github(api, token, path, params=None, **kwargs):
        assert (api, token) == ("https://api.github.com", "connection-secret")
        suffix = path.removeprefix("/repos/acme/shop/")
        if suffix == "branches/release%2F1.2":
            return {"name": branch, "commit": {"sha": sha}}
        if suffix == f"git/trees/{sha}":
            assert params == {"recursive": "1"}
            return {"tree": [{"type": "blob", "mode": "100644", "path": name} for name in files]}
        assert params == {"ref": sha}
        path = suffix.removeprefix("contents/")
        assert path.endswith("pom.xml")
        contents = b64encode(files[path].encode()).decode()
        return {"type": "file", "encoding": "base64", "content": contents}

    monkeypatch.setattr(code_sources.db, "connect", lambda: nullcontext(None))
    monkeypatch.setattr(code_sources, "_repository_access", lambda *args: ("https://github.com/acme", "connection-secret"))
    monkeypatch.setattr(code_sources, "_github_get", github)
    return TestClient(app).post(f"/api/v1/sources/code/{uuid4()}/ci-workflow",
                                json={"repo": "acme/shop", "branch": branch})


def test_generates_a_read_only_workflow_for_the_branch_reactor(monkeypatch):
    monkeypatch.delenv("SADE_CI_TOOL_REF", raising=False)
    monkeypatch.delenv("SADE_CI_MULTI_DEPLOY_TOOL_REF", raising=False)
    response = request_workflow(monkeypatch, {"pom.xml": ROOT,
        "orders/pom.xml": SERVICE.replace("</project>", PROFILE.replace("io.github.bob15thsade", "com.example.sade") + "</project>"),
        "catalog/pom.xml": SERVICE.replace("</project>", PROFILE + "</project>"),
        "common/pom.xml": "<project><artifactId>common</artifactId></project>",
        **{f"{module}/src/main/java/App.java": "" for module in ("orders", "catalog", "common", "unrelated")}})
    assert response.status_code == 200, response.text
    assert "connection-secret" not in response.text
    plan = response.json()
    assert plan["commit"] == "a" * 40
    assert plan["path"] == ".github/workflows/sade-cicd.yml"
    assert plan["modules"] == [
        {"path": "catalog", "java": 25, "needs_maven_profile": False},
        {"path": "orders", "java": 25, "needs_maven_profile": True},
    ]
    workflow = yaml.safe_load(plan["yaml"])
    assert workflow["on"] == {"push": {"branches": ["release/1.2"]}}
    assert workflow["permissions"] == {"actions": "read", "contents": "read", "packages": "read"}
    job = workflow["jobs"]["sade"]
    ref = "6bdbe998f2b1b99cea0bbceca76bd251d3775516"
    assert job["uses"] == f"BoB-15th-SADE/sade-api/.github/workflows/sade-cicd.yml@{ref}"
    assert job["with"]["build-tool"] == "maven"
    assert job["with"]["maven-index-tool-ref"] == ref
    assert job["secrets"]["SADE_CODE_SCAN_API_TOKEN"] == "${{ secrets.SADE_CODE_SCAN_API_TOKEN }}"
    assert list(workflow["jobs"]) == ["sade"]
    # The default release supports deploy-targets without SADE_CI_MULTI_DEPLOY_TOOL_REF.
    assert job["with"]["deploy-targets"] == "${{ vars.SADE_DEPLOY_TARGETS }}"
    assert "SADE_DEPLOY_SCRIPT" in job["with"]["deploy-script"]
    for key in ("module", "service", "deploy-script"):
        assert "vars.SADE_DEPLOY_TARGETS == ''" in job["with"][key]
    assert "SADE_CICD_MODULE" in job["with"]["module"]
    assert "SADE_DEPLOY_SCRIPT" in job["with"]["module"]
    assert "SADE_DEPLOY_RUNNER" in job["with"]["scan-runner"]
    assert "SADE_SERVICE" in job["with"]["service"]
    step, = yaml.safe_load(plan["action_yaml"])
    assert step["uses"] == f"BoB-15th-SADE/sade-api/.github/actions/sade-action@{ref}"
    assert step["with"]["jar"] == "target/app.jar"


def test_generates_indexed_workflow_for_an_existing_maven_index(monkeypatch):
    ref = "a" * 40
    monkeypatch.setenv("SADE_CI_TOOL_REF", ref)
    monkeypatch.delenv("SADE_CI_MULTI_DEPLOY_TOOL_REF", raising=False)
    response = request_workflow(monkeypatch, {
        ".github/sade-build-index.yml": "schema_version: 1", "pom.xml": ROOT,
        "orders/pom.xml": SERVICE, "catalog/pom.xml": SERVICE,
        "common/pom.xml": "<project><artifactId>common</artifactId></project>",
        "orders/src/main/java/App.java": "", "catalog/src/main/java/App.java": "",
    })
    assert response.status_code == 200, response.text
    data = response.json()
    job = yaml.safe_load(data["yaml"])["jobs"]["sade"]
    assert job["uses"].endswith(f"/sade-cicd.yml@{ref}")
    assert job["with"]["maven-index-tool-ref"] == ref
    # A custom tool ref may predate deploy-targets, so it keeps the single-target inputs.
    assert "deploy-targets" not in job["with"]
    assert job["with"]["deploy-script"] == "${{ vars.SADE_DEPLOY_SCRIPT }}"
    assert yaml.safe_load(data["action_yaml"])[0]["uses"].endswith(f"/sade-action@{ref}")


def test_generated_workflow_forwards_multi_deploy_targets_and_keeps_single_target_fallback(monkeypatch):
    ref = "b" * 40
    monkeypatch.setenv("SADE_CI_TOOL_REF", "a" * 40)
    monkeypatch.setenv("SADE_CI_MULTI_DEPLOY_TOOL_REF", ref)
    response = request_workflow(monkeypatch, {
        "pom.xml": ROOT, "orders/pom.xml": SERVICE, "catalog/pom.xml": SERVICE,
        "common/pom.xml": "<project><artifactId>common</artifactId></project>",
        "orders/src/main/java/App.java": "", "catalog/src/main/java/App.java": "",
    })
    assert response.status_code == 200, response.text
    job = yaml.safe_load(response.json()["yaml"])["jobs"]["sade"]
    assert job["uses"].endswith(f"sade-cicd.yml@{ref}")
    assert job["with"]["maven-index-tool-ref"] == ref
    assert job["with"]["deploy-targets"] == "${{ vars.SADE_DEPLOY_TARGETS }}"
    for key in ("module", "service", "deploy-script"):
        assert "vars.SADE_DEPLOY_TARGETS == ''" in job["with"][key]


def test_keeps_guard_for_legacy_index_without_supported_maven_modules(monkeypatch):
    response = request_workflow(monkeypatch, {
        ".github/sade-build-index.yml": "schema_version: 1",
        "package.json": "{}", "package-lock.json": "{}",
    })
    assert response.status_code == 409, response.text
    assert ".github/sade-build-index.yml" in response.text


def test_root_maven_project_uses_regular_workflow(monkeypatch):
    monkeypatch.delenv("SADE_CI_TOOL_REF", raising=False)
    monkeypatch.delenv("SADE_CI_MULTI_DEPLOY_TOOL_REF", raising=False)
    response = request_workflow(monkeypatch, {
        "pom.xml": SERVICE, "src/main/java/App.java": "",
    })
    assert response.status_code == 200, response.text
    job = yaml.safe_load(response.json()["yaml"])["jobs"]["sade"]
    assert "/sade-cicd.yml@" in job["uses"]
    assert job["with"]["build-tool"] == "maven"
    assert "maven-index-tool-ref" not in job["with"]
    assert "deploy-targets" not in job["with"]


def test_node_npm_workflow_uses_the_same_public_interfaces(monkeypatch):
    response = request_workflow(monkeypatch, {"package.json": "{}", "package-lock.json": "{}", "index.js": ""})
    assert response.status_code == 200
    plan = response.json()
    workflow = yaml.safe_load(plan["yaml"])
    assert workflow["jobs"]["sade"]["with"]["build-tool"] == "npm"
    assert "/sade-cicd.yml@" in workflow["jobs"]["sade"]["uses"]
    assert "maven-index-tool-ref" not in workflow["jobs"]["sade"]["with"]
    assert "deploy-script" not in workflow["jobs"]["sade"]["with"]
    assert "cicd" not in workflow["jobs"]
    step, = yaml.safe_load(plan["action_yaml"])
    assert step["with"]["artifact-file"] == "dist/app.tgz"


def test_npm_requires_a_lockfile(monkeypatch):
    response = request_workflow(monkeypatch, {"package.json": "{}", "index.js": ""})
    assert response.status_code == 422, response.text
    assert "Maven" in response.text
