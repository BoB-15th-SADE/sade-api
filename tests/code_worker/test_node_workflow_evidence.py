"""Deployment-only registrations must survive optional package tracing failures."""
import json
from copy import deepcopy
from pathlib import Path
import runpy
import subprocess

import pytest
import httpx

from sade_common.node_evidence import implementation_digest
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.github_source_reader import GitHubSourceReader
from sade_code_worker.github_build_artifact import add_build_artifact
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.analysis.sensitive.validation import validate_bundle

CI = ".sade-ci/sade-build-evidence.json"
CD = ".sade-ci/deploy-17/sade-build-evidence.json"
COMMIT = "a" * 40


def reports():
    files = {"list.cjs": "exports.list = async () => fetch('https://catalog.example/items');"}
    package = {"name": "library", "version": "2.0.0", "entry": "list.cjs", "mode": "require",
               "sha256": implementation_digest(files)}
    ci = {"source": {"repo": "example/service", "commit": COMMIT}, "schema_version": 3, "service": "catalog",
          "build": {"build_id": "run-2", "sha256": "b" * 64, "digest_kind": "oci-manifest"}}
    cd = deepcopy(ci)
    ci["node_implementation"] = {"package": package, "files": files}
    cd.update(capture={"environment": "test", "deployment_version": "v2", "observed_at": "2026-01-01T00:00:00Z"},
              registered_routes=[{"method": "GET", "path": "/reports"}], route_collection="partial",
              node_package=deepcopy(package), node_registrations=[{"method": "GET", "path": "/reports", "symbol": "list"}])
    return ci, cd


def scan(ci, cd, *, trust=True):
    sources = {"package.json": json.dumps({"name": "catalog", "dependencies": {"fastify": "5.0.0"}}),
               "server.js": "const app = require('fastify')(); app.get('/health', () => true); app.listen({port:3000});",
               CI: json.dumps(ci), CD: json.dumps(cd)}
    snapshot = SourceSnapshot("example/service", "https://github.com/example/service", COMMIT, None, sources,
                              workflow_evidence_files=frozenset({CI, CD}) if trust else frozenset())
    result = scan_snapshot(snapshot, "node-release")
    inv, flow = result["code_inventory.json"], result["code_flow.json"]
    docs = {p[8:-5]: doc for p, doc in result.items() if p.startswith("OpenAPI/")}
    validate_bundle({"inventory": inv, "flow": flow, "openapi": docs})
    return {api["path"]: api["code"] for api in inv["apis"]}, flow["edges"]


def test_deployment_binding_and_partial_negative():
    ci, cd = reports()
    rows, edges = scan(ci, cd)
    assert set(rows) == {"/health", "/reports"}
    assert rows["/health"]["environments"] == {"test": "unconfirmed"}
    assert rows["/reports"]["deployment_registrations"][0]["version"] == "2.0.0"
    assert [(e["entry_api"]["path"], e["evidence"][0]) for e in edges if e.get("package_implementation")] == [
        ("/reports", {"file": "packages/library@2.0.0/list.cjs", "line": 1})]


@pytest.mark.parametrize("change", ("tamper", "version", "entry", "mode"))
def test_package_mismatch_preserves_only_registration(change):
    ci, cd = reports()
    if change == "tamper":
        ci["node_implementation"]["files"]["list.cjs"] += "// changed"
    else:
        cd["node_package"][change] = {"version": "2.0.1", "entry": "other.cjs", "mode": "import"}[change]
    rows, edges = scan(ci, cd)
    assert rows["/reports"]["deployment_registrations"]
    assert not any(edge.get("package_implementation") for edge in edges)


@pytest.mark.parametrize("change", ("build_id", "sha256", "digest_kind", "service", "repo", "commit", "omitted", "untrusted"))
def test_uncorrelated_deployment_cannot_create_api(change):
    ci, cd = reports()
    if change in cd["build"]:
        cd["build"][change] = {"build_id": "other", "sha256": "c" * 64, "digest_kind": "package-file"}[change]
    elif change == "service":
        cd["service"] = "another"
    elif change in cd["source"]:
        cd["source"][change] = {"repo": "example/another", "commit": "d" * 40}[change]
    elif change == "omitted":
        cd["route_collection"] = "not_collected"
        for key in ("registered_routes", "node_package", "node_registrations"):
            del cd[key]
    rows, _ = scan(ci, cd, trust=change != "untrusted")
    assert set(rows) == {"/health"}


def test_action_reuses_only_identical_evidence_from_the_same_run(monkeypatch, tmp_path):
    workflow = runpy.run_path(str(Path(__file__).resolve().parents[2] / "deploy/integrations/node/workflow.py"))
    receipt = tmp_path / "report.json"
    receipt.write_text('{"service":"sample"}')
    outputs = tmp_path / "outputs"
    env = dict(GITHUB_REPOSITORY="example/service", GITHUB_RUN_ID="17", NAME="sade-code-evidence",
               RECEIPT=str(receipt), RUNNER_TEMP=str(tmp_path), GITHUB_OUTPUT=str(outputs))
    def lookup(cmd):
        assert "/runs/17/artifacts?" in cmd[-1]
        return json.dumps({"artifacts": [{"id": 23, "name": "sade-code-evidence", "expired": False}]})
    def download(cmd, *, check):
        assert check and cmd[:4] == ["gh", "run", "download", "17"]
        (Path(cmd[-1]) / "sade-build-evidence.json").write_text('{"service":"sample"}')
    monkeypatch.setattr(subprocess, "check_output", lookup)
    monkeypatch.setattr(subprocess, "run", download)
    workflow["reuse"](env)
    assert outputs.read_text().strip() == "id=23"
    receipt.write_text('{"service":"different"}')
    with pytest.raises(ValueError, match="different evidence"):
        workflow["reuse"](env)


@pytest.mark.parametrize(("on_list", "message"), [(200, "missing"), (403, "Actions: Read"), (404, "GitHub returned HTTP 404")])
def test_pinned_artifact_missing_and_private_access_are_distinguished(on_list, message):
    def github(request):
        if request.url.path.endswith("/artifacts/17"):
            return httpx.Response(404)
        return httpx.Response(on_list, json={"artifacts": []})
    with httpx.Client(transport=httpx.MockTransport(github)) as client:
        reader = GitHubSourceReader("https://api.github.com", "example", client=client)
        snapshot = SourceSnapshot("example/service", "https://github.com/example/service", COMMIT, None, {})
        result = add_build_artifact(reader, snapshot, workflow_artifacts={"ci_id": 17})
    assert any(i["code"] == "BUILD_ARTIFACT_UNAVAILABLE" and message in i["detail"] for i in result.issues)
