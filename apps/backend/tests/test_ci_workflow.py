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
    assert workflow["permissions"] == {"contents": "read", "packages": "read"}
    job = workflow["jobs"]["sade"]
    assert job["uses"].startswith("BoB-15th-SADE/sade-api/.github/workflows/sade-ci.yml@")
    assert len(job["uses"].split("@")[-1]) == 40
    assert job["with"]["build-tool"] == "maven"
    assert job["secrets"]["SADE_CODE_SCAN_API_TOKEN"] == "${{ secrets.SADE_CODE_SCAN_API_TOKEN }}"
    assert "SADE_DEPLOY_SCRIPT == ''" in job["if"]
    deployment = workflow["jobs"]["cicd"]
    assert "SADE_DEPLOY_SCRIPT != ''" in deployment["if"]
    _, ci, deploy, cd = deployment["steps"]
    assert ci["id"] == "ci"
    assert ci["with"]["request-scan"] == "false"
    assert deploy["id"] == "deploy"
    assert cd["uses"].endswith("@58ec8dbe39312f1675b01a6873eb139eb0478285")
    assert cd["with"]["phase"] == "cd"
    assert cd["with"]["ci-artifact-id"] == "${{ steps.ci.outputs.artifact-id }}"
    assert cd["with"]["jar"] == "${{ steps.deploy.outputs.jar }}"
    step, = yaml.safe_load(plan["action_yaml"])
    assert step["uses"].startswith("BoB-15th-SADE/sade-api/.github/actions/sade-action@")
    assert step["with"]["jar"] == "target/app.jar"


def test_existing_index_is_reported_instead_of_generating_incompatible_artifacts(monkeypatch):
    response = request_workflow(monkeypatch, {".github/sade-build-index.yml": "schema_version: 1"})
    assert response.status_code == 409, response.text
    assert ".github/sade-build-index.yml" in response.text


def test_node_npm_workflow_uses_the_same_public_interfaces(monkeypatch):
    response = request_workflow(monkeypatch, {"package.json": "{}", "package-lock.json": "{}", "index.js": ""})
    assert response.status_code == 200
    plan = response.json()
    workflow = yaml.safe_load(plan["yaml"])
    assert workflow["jobs"]["sade"]["with"]["build-tool"] == "npm"
    assert "cicd" not in workflow["jobs"]
    step, = yaml.safe_load(plan["action_yaml"])
    assert step["with"]["artifact-file"] == "dist/app.tgz"


def test_npm_requires_a_lockfile(monkeypatch):
    response = request_workflow(monkeypatch, {"package.json": "{}", "index.js": ""})
    assert response.status_code == 422, response.text
    assert "Maven" in response.text
