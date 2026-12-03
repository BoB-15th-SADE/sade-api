"""Exercise the demo's CI/CD examples with the production CodeScan entry point."""
import json
from pathlib import Path
import sys

import pytest
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deploy/public-bank"))
from evidence import COMPARE, LEDGER, PARTNER, RUN, enrich, workflow_files


@pytest.mark.parametrize("run_id,expected", [(RUN, "registered"), (COMPARE, "unconfirmed")])
def test_registered_library_api_and_two_package_calls(run_id, expected):
    service, method, path = PARTNER
    commit, repo = "a" * 40, "meridian-platform/partner-service"
    reports = workflow_files(service, commit, repo, [(method, path), ("GET", "/health")], run_id)
    files = {
        "package.json": json.dumps({"name":service, "dependencies":{"fastify":"5.4.0"}}),
        "server.cjs": "const app=require('fastify')(); app.get('/health',()=>true); app.listen({port:3000});",
        **reports,
    }
    result = scan_snapshot(SourceSnapshot(repo, "https://example.test/partner", commit, None, files,
                                           workflow_evidence_files=frozenset(reports)), run_id)
    apis = result["code_inventory.json"]["apis"]
    assert len(apis) == 2
    [plugin] = [row for row in apis if row["path"] == path and row["method"] == method]
    [registration] = plugin["code"]["deployment_registrations"]
    assert registration["package"] == "@meridian/account-access" and registration["symbol"] == "readAccount"
    [health] = [row for row in apis if row["path"] == "/health"]
    assert health["code"]["environments"]["staging"] == expected
    graph = result["code_flow.json"]
    edges = [edge for edge in graph["edges"] if edge.get("package_implementation")]
    expected_sites = {("consent-service", 4), ("account-service", 10)}
    assert {(graph["nodes"][e["to"]]["host"], e["evidence"][0]["line"]) for e in edges} == expected_sites
    assert all(e["entry_api"]["path"] == path for e in edges)
    api = dict(service=service, method=method, path=path, code=plugin["code"], commit=commit)
    deployments = enrich(api, run_id, result["code_inventory.json"]["build_evidence"])["deployments"]
    [display] = deployments
    assert display["status"] == ("일치" if run_id == RUN else "부분 수집")
    assert display["registered"] and "@meridian/account-access@1.0.0" in display["detail"]
    assert display["ci_digest"] == display["digest"] == registration["sha256"]
    assert enrich(dict(api, commit="b"*40), run_id, result["code_inventory.json"]["build_evidence"])["deployments"] == []


def test_comparison_uses_a_different_deployed_jar_with_same_source():
    _, method, path = LEDGER
    default = workflow_files(LEDGER[0], "c"*40, "meridian-platform/ledger", [(method, path)], RUN)
    compare = workflow_files(LEDGER[0], "c"*40, "meridian-platform/ledger", [(method, path)], COMPARE)
    ci, cd = sorted(default, key=lambda loc: "deploy-" in loc)
    assert default[ci] == compare[ci]
    receipt = json.loads(default[cd])
    assert receipt["registered_routes"] == [{"method":"POST", "path":path}]
    assert receipt["build"]["sha256"] == json.loads(default[ci])["build"]["sha256"]
    assert receipt["build"]["sha256"] != json.loads(compare[cd])["build"]["sha256"]
    reports = [{"file": loc, "revision_match": "match", **json.loads(raw)} for loc, raw in compare.items()]
    next(item for item in reports if item["file"] == cd)["ci_build_match"] = "different"
    api = dict(service=LEDGER[0], method=method, path=path, commit="c"*40)
    [display] = enrich(api, COMPARE, reports)["deployments"]
    assert display["status"] == "불일치" and display["registered"] is None
