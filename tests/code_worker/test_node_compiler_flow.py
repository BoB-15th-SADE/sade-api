"""A compiler receipt cannot redirect a different snapshot, API, workspace or call."""
import hashlib
import json

import pytest
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.analysis.sensitive.validation import validate_bundle

REV = "f" * 40
REPO = "example/service"
CI = ".sade-ci/sade-build-evidence.json"
SERVICE = """import { load } from './catalog';
const app = require('fastify')();
app.get('/entries', async () => { const label = '목록😀'; return load(); });
app.get('/health', () => true);
app.listen({port:3000});
"""
TARGET = "export function load() { return fetch('https://catalog.example/items'); }"
CONFIG = '{"compilerOptions":{"moduleSuffixes":[".native",""]}}'


def digest(data):
    return hashlib.sha256(data.encode()).hexdigest()


def fixture():
    ref = {"file": "catalog.native.ts", "sha256": digest(TARGET), "workspace": ".",
           "start_byte": len("export "), "end_byte": len(TARGET), "name": "load", "line": 1}
    before = SERVICE.split("return load", 1)[0]
    prefix = before + "return "
    start = len(prefix.encode())
    row = {"file": "server.ts", "sha256": digest(SERVICE), "start_byte": start, "end_byte": start + 6,
           "call_sha256": digest("load()"), "column_utf16": len(prefix.splitlines()[-1].encode("utf-16-le")) // 2,
           "line": 3, "declaration": dict(ref), "implementation": dict(ref),
           "signature": "(): Promise<Response>", "kind": "implementation"}
    receipt = {"version": 1, "repo": REPO, "commit": REV, "workspace": ".", "typescript_version": "5.9.3",
               "tsconfig": {"file": "tsconfig.json", "sha256": digest(CONFIG)}, "calls": [row], "truncated": False}
    return {"schema_version": 3, "service": "catalog", "source": {"repo": REPO, "commit": REV},
            "build": {"sha256": "0" * 64, "build_id": "build-1", "digest_kind": "oci-manifest"},
            "typescript_evidence": receipt}


def scan_flow(report=None, *, trusted=True, files_extra=None):
    files = {"package.json": '{"name":"catalog","dependencies":{"fastify":"5"}}', "server.ts": SERVICE,
             "catalog.native.ts": TARGET, "tsconfig.json": CONFIG}
    files.update(files_extra or {})
    if report:
        files[CI] = json.dumps(report)
    snapshot = SourceSnapshot(REPO, "https://github.com/" + REPO, REV, None, files,
                              workflow_evidence_files=frozenset([CI]) if report and trusted else frozenset())
    artifacts = scan_snapshot(snapshot, "node-ts")
    flow = artifacts["code_flow.json"]
    validate_bundle({"inventory": artifacts["code_inventory.json"], "flow": flow,
                     "openapi": {"catalog": artifacts["OpenAPI/catalog.json"]}})
    return flow


def scan(report=None, *, trusted=True, files_extra=None, only_host=None):
    flow = scan_flow(report, trusted=trusted, files_extra=files_extra)
    return ([e["entry_api"]["path"] for e in flow["edges"] if e.get("entry_api") and e["kind"] == "http_call"
             and (only_host is None or flow["nodes"].get(e["to"], {}).get("host") == only_host)],
            [p for e in flow["call_graph"]["edges"] for p in e.get("compiler_evidence", [])])


def test_compiler_fills_only_the_verified_source_call():
    assert scan() == ([], [])
    routes, proofs = scan(fixture())
    assert routes == ["/entries"]
    assert len(proofs) == 1
    assert proofs[0]["implementation"]["file"] == "catalog.native.ts"
    assert proofs[0]["call"]["line"] == 3


def test_conflicting_static_resolution_keeps_compiler_flow_conditional():
    files = {"catalog.ts": TARGET.replace("catalog.example", "default.example")}
    assert scan(files_extra=files, only_host="default.example")[0] == ["/entries"]
    assert scan(fixture(), files_extra=files, only_host="default.example")[0] == []
    routes, proofs = scan(fixture(), files_extra=files, only_host="catalog.example")
    assert routes == ["/entries"]
    assert proofs[0]["implementation"]["file"] == "catalog.native.ts"
    flow = scan_flow(fixture(), files_extra=files)
    edge, = [e for e in flow["edges"] if e.get("entry_api") and e["kind"] == "http_call"]
    assert edge.get("conditional_call") is True
    assert any(i["code"] == "CALL_TARGET_SEVERAL" and "catalog.native.ts" in i["detail"]
               and "catalog.ts" in i["detail"] for i in flow["scan"]["issues"])


def test_truncated_receipt_reports_partial_coverage_only_for_its_verified_workspace():
    report = fixture()
    report["typescript_evidence"]["truncated"] = True
    flow = scan_flow(report)
    assert any(edge.get("entry_api") for edge in flow["edges"])
    issues = [i for i in flow["scan"]["issues"] if i["code"] == "TYPESCRIPT_EVIDENCE_TRUNCATED"]
    assert len(issues) == 1 and "catalog" in issues[0]["detail"]
    report["typescript_evidence"]["workspace"] = "wrong"
    assert not any(i["code"] == "TYPESCRIPT_EVIDENCE_TRUNCATED" for i in scan_flow(report)["scan"]["issues"])


@pytest.mark.parametrize(("section", "key", "value"), [
    ("report", "service", "other"), ("source", "commit", "1" * 40),
    ("typescript_evidence", "commit", "2" * 40), ("typescript_evidence", "repo", "other/service"),
    ("typescript_evidence", "workspace", "packages/other"), ("tsconfig", "sha256", "3" * 64),
    ("row", "start_byte", 0), ("row", "column_utf16", 0), ("row", "sha256", "4" * 64),
    ("row", "call_sha256", "0" * 64), ("row", "kind", "declaration"), ("row", "kind", "candidate"),
    ("implementation", "end_byte", 9), ("implementation", "sha256", "5" * 64),
    ("implementation", "workspace", "other"), ("implementation", "file", "../catalog.native.ts"),
    ("declaration", "end_byte", 12), ("implementation", "name", "other"),
    ("implementation", "package", {"name": "catalog", "version": "9.9.9"}),
])
def test_unmatched_compiler_evidence_preserves_the_static_scan(section, key, value):
    report = fixture()
    receipt = report["typescript_evidence"]
    row = receipt["calls"][0]
    sections = {"report": report, **report, **receipt, **row, "row": row}
    sections[section][key] = value
    assert scan(report) == ([], [])


def test_repository_file_cannot_supply_compiler_receipt():
    assert scan(fixture(), trusted=False) == ([], [])
