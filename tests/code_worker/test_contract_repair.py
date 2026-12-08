"""One part the contract rejects leaves an issue and is left out; the rest of the scan stays (in a scan with
Python / Rust output)."""

from sade_code_worker.scan.artifact_builder import _drop_invalid
from sade_code_worker.scan.contract_validation import repair_type_node, validate_flow, validate_inventory
from sade_code_worker.scan.model import Analysis


def _api(path, schema, line):
    return {"service": {"name": "svc"}, "method": "GET", "path": path,
            "fields": {"request": {"parameters": [], "body": {"state": "absent"}},
                       "responses": [{"status_code": "200", "headers": [],
                                      "body": {"content": [{"media_type": "application/json", "schema": schema}]}}]},
            "code": {"file": "app.py", "line": line, "handler": "h", "access": None, "language": "python"}}


def _edge(line, **extra):
    return {"from": "svc", "to": "db", "kind": "database_access", "resolution": "resolved",
            "evidence": [{"file": "app.py", "line": line}], "database": {"operation": "read"}, **extra}


def test_a_valid_type_node_comes_back_unchanged():
    node = {"type": "object", "properties": {"a": {"type": "string"}, "b": {"$ref": "#/$defs/B"}}}
    issues = []
    assert repair_type_node(node, "/x", {"B": {}}, issues) is node and issues == []


def test_only_the_invalid_node_becomes_unresolved():
    node = {"type": "object", "properties": {"ok": {"type": "string"}, "bad": {"anyOf": [{"type": "string"}]},
                                             "ref": {"$ref": "#/$defs/Missing"}}}
    issues = []
    fixed = repair_type_node(node, "/x", {}, issues)
    assert fixed["properties"] == {"ok": {"type": "string"}, "bad": {"state": "unresolved"},
                                   "ref": {"state": "unresolved"}}
    assert [issue["at"] for issue in issues] == ["/x/properties/bad", "/x/properties/ref"]


def test_a_bad_part_is_left_out_with_an_issue_and_the_rest_is_kept():
    defs = {"Good": {"type": "object", "properties": {}}, "Bad": {"type": "dict"}}
    apis = [_api("/a", {"$ref": "#/$defs/Bad"}, 1), {**_api("/b", {"type": "string"}, 2), "method": 7},
            _api("/c", {"anyOf": [{"type": "string"}]}, 3)]
    nodes = {"svc": {"kind": "service", "name": "svc", "evidence": [{"file": "app.py", "line": 1}]},
             "db": {"kind": "database", "host": "db", "port": 5432, "system": "postgresql", "name": "x",
                    "evidence": [{"file": "app.py", "line": 1}]},
             "broken": {"kind": "database", "evidence": []}}
    edges = [_edge(4, entry_api={"method": "GET", "path": "/b"}), _edge(5, resolution="maybe", to="broken"),
             _edge(6, entry_api={"method": "GET", "path": "/c"})]
    inventory_issues = [{"code": "X", "at": "/apis/2/fields", "detail": ""},
                        {"code": "Y", "at": "/apis/1", "detail": ""}]
    flow_issues = [{"code": "Z", "at": "/edges/2", "detail": ""}]
    analysis = Analysis(apis, defs, nodes, edges, inventory_issues, flow_issues, openapi_meta=[{1: 1}, {2: 2}, {3: 3}],
                        api_history_eligible=[True, False, True],
                        definition_sources={"Good": {"file": "app.py"}, "Bad": {"file": "app.py"}})
    _drop_invalid(analysis)

    assert defs["Bad"] == {"state": "unresolved"} and defs["Good"] == {"type": "object", "properties": {}}
    assert [api["path"] for api in analysis.apis] == ["/a", "/c"]          # /b has an invalid method
    assert analysis.apis[1]["fields"]["responses"][0]["body"]["content"][0]["schema"] == {"state": "unresolved"}
    assert analysis.openapi_meta == [{1: 1}, {3: 3}] and analysis.api_history_eligible == [True, True]
    assert set(analysis.nodes) == {"svc", "db"}
    # the edge whose resolution breaks the contract is gone; /b is no Inventory API any more
    assert [edge["evidence"][0]["line"] for edge in analysis.edges] == [4, 6]
    assert "entry_api" not in analysis.edges[0] and analysis.edges[1]["entry_api"]["path"] == "/c"
    codes = [(issue["code"], issue["at"]) for issue in analysis.inventory_issues]
    assert ("X", "/apis/1/fields") in codes and ("Y", "/apis") in codes and ("API_INVALID", "/apis") in codes
    assert ("SCHEMA_INVALID", "/$defs/Bad") in codes
    assert ("SCHEMA_INVALID", "/apis/1/fields/responses/0/body/content/0/schema") in codes   # renumbered
    flow_codes = [(issue["code"], issue["at"]) for issue in analysis.flow_issues]
    assert ("Z", "/edges/1") in flow_codes and ("EDGE_INVALID", "/edges") in flow_codes
    assert ("NODE_INVALID", "/nodes") in flow_codes and ("API_REFERENCE_INVALID", "/edges/0") in flow_codes

    common = {"schema_version": "1.0.0", "scan": {"id": "s", "status": "partial", "issues": []},
              "repo": {"name": "r", "commit": None}}
    validate_inventory({**common, "$defs": defs, "apis": analysis.apis})
    validate_flow({**common, "nodes": analysis.nodes, "edges": analysis.edges})


def test_a_valid_analysis_is_not_touched():
    apis = [_api("/a", {"type": "string"}, 1)]
    nodes = {"svc": {"kind": "service", "name": "svc", "evidence": [{"file": "app.py", "line": 1}]},
             "db": {"kind": "database", "host": "db", "port": 5432, "system": None, "name": None,
                    "evidence": [{"file": "app.py", "line": 1}]}}
    analysis = Analysis(apis, {}, nodes, [_edge(4, entry_api={"method": "GET", "path": "/a"})], [], [])
    before = repr(analysis)
    _drop_invalid(analysis)
    assert repr(analysis) == before


def test_with_the_switches_off_nothing_is_dropped(monkeypatch):
    # Spring / Node.js / PHP stay as they were: nothing is dropped unless SADE_LANG_PYTHON or SADE_LANG_RUST is on
    import pytest
    from sade_code_worker.scan import artifact_builder
    monkeypatch.setenv("SADE_LANG_PYTHON", "0")
    monkeypatch.setenv("SADE_LANG_RUST", "0")
    monkeypatch.setattr(artifact_builder, "_drop_invalid", lambda analysis: pytest.fail("dropped with switches off"))
    analysis = Analysis([{**_api("/b", {"type": "string"}, 2), "method": 7}], {}, {}, [], [], [])
    with pytest.raises(Exception):         # snapshot None: build_artifacts stops later, after the check
        artifact_builder.build_artifacts(None, "scan-1", analysis)


def _reject_post(monkeypatch):
    from sade_code_worker.scan import artifact_builder
    real = artifact_builder.check_api

    def reject_post(api, base, defs):
        if api["method"] == "POST":
            raise ValueError(f"{base}/method: rejected")
        real(api, base, defs)
    monkeypatch.setattr(artifact_builder, "check_api", reject_post)


def _spring_snapshot(extra=None):
    import textwrap
    from sade_code_worker.github_source_reader import SourceSnapshot
    from .test_code_evidence import FILES
    return SourceSnapshot("acme/demo", "https://github.com/acme/demo", "a" * 40, None,
                          {**{path: textwrap.dedent(text) for path, text in FILES.items()}, **(extra or {})})


def test_without_python_or_rust_output_nothing_is_dropped(monkeypatch):
    # stage 7: the switches are on by default, so a Spring-only scan must keep its old behaviour (nothing dropped)
    import pytest
    from sade_code_worker.scan import artifact_builder, scan_snapshot
    monkeypatch.delenv("SADE_LANG_PYTHON", raising=False)
    monkeypatch.delenv("SADE_LANG_RUST", raising=False)
    monkeypatch.setattr(artifact_builder, "_drop_invalid", lambda analysis: pytest.fail("dropped without new output"))
    assert scan_snapshot(_spring_snapshot(), "scan-1")["code_inventory.json"]["apis"]


def _reject_path(monkeypatch, path):
    from sade_code_worker.scan import artifact_builder
    real = artifact_builder.check_api

    def reject(api, base, defs):
        if api["path"] == path:
            raise ValueError(f"{base}/path: rejected")
        real(api, base, defs)
    monkeypatch.setattr(artifact_builder, "check_api", reject)


def test_an_api_left_out_makes_the_code_evidence_partial(monkeypatch):
    # a FastAPI API the contract rejects is no silent loss: issue and code_evidence partial
    from sade_code_worker.scan import scan_snapshot
    monkeypatch.setenv("SADE_LANG_PYTHON", "1")
    _reject_path(monkeypatch, "/other")
    out = scan_snapshot(_spring_snapshot(GUARD_APP), "scan-1")
    paths = [api["path"] for api in out["code_inventory.json"]["apis"]]
    assert "/other" not in paths and "/items" in paths
    assert "API_INVALID" in [issue["code"] for issue in out["code_inventory.json"]["scan"]["issues"]]
    payload = out["code_evidence.json"]["payload"]
    assert payload["status"] == "partial" and "source_partial" in payload["reasons"]


RUST_CRATE = {
    "agent/Cargo.toml": """[package]
name = "agent"
version = "0.1.0"
edition = "2021"

[dependencies]
reqwest = "0.12"
tokio = { version = "1", features = ["full"] }
""",
    "agent/src/main.rs": """#[tokio::main]
async fn main() -> Result<(), reqwest::Error> {
    reqwest::get("http://example.com/x").await?;
    Ok(())
}
""",
}


def _older(apis):
    return [api for api in apis if api["code"].get("language") not in ("python", "rust")]


def test_a_spring_row_the_contract_rejects_is_not_touched_next_to_a_rust_crate(monkeypatch):
    # review of #165: the safety net works row by row; a Spring row is never repaired or left out, Rust or not
    from sade_code_worker.scan import scan_snapshot
    monkeypatch.delenv("SADE_LANG_PYTHON", raising=False)
    monkeypatch.delenv("SADE_LANG_RUST", raising=False)
    _reject_post(monkeypatch)
    alone = scan_snapshot(_spring_snapshot(), "scan-1")["code_inventory.json"]
    mixed = scan_snapshot(_spring_snapshot(RUST_CRATE), "scan-1")["code_inventory.json"]
    assert _older(mixed["apis"]) == _older(alone["apis"])
    assert "POST" in [api["method"] for api in mixed["apis"]]
    assert "API_INVALID" not in [issue["code"] for issue in mixed["scan"]["issues"]]


def test_a_broken_spring_row_still_fails_the_scan_next_to_a_rust_crate(monkeypatch):
    import pytest
    import sade_code_worker.scan as scan
    import sade_code_worker.scan.languages  # noqa: F401 - patched below
    from sade_code_worker.scan import scan_snapshot
    real = scan.analyze

    def broken(*args, **kwargs):
        analysis = real(*args, **kwargs)
        analysis.apis[0]["method"] = 7                   # the contract refuses it
        return analysis
    monkeypatch.setattr(scan, "analyze", broken)
    monkeypatch.setattr(scan.languages, "analyze", broken)      # the path a scan with Rust / Node.js output takes
    monkeypatch.delenv("SADE_LANG_PYTHON", raising=False)
    monkeypatch.delenv("SADE_LANG_RUST", raising=False)
    with pytest.raises(Exception) as alone:
        scan_snapshot(_spring_snapshot(), "scan-1")
    with pytest.raises(Exception) as mixed:
        scan_snapshot(_spring_snapshot(RUST_CRATE), "scan-1")
    assert type(mixed.value) is type(alone.value)


def test_without_python_or_rust_output_the_classifier_check_is_not_run(monkeypatch):
    # stage 7 cost: a switch on must not make an existing-language scan pay for the classifier check
    import pytest
    from sade_code_worker.github_source_reader import SourceSnapshot
    from sade_code_worker.scan import artifact_builder, scan_snapshot
    from .test_code_evidence import FILES
    monkeypatch.setenv("SADE_LANG_PYTHON", "1")
    monkeypatch.setenv("SADE_LANG_RUST", "1")
    monkeypatch.setattr(artifact_builder, "_classifier_error", lambda result: pytest.fail("checked without new output"))
    snapshot = SourceSnapshot("acme/demo", "https://github.com/acme/demo", "a" * 40, None, dict(FILES))
    assert scan_snapshot(snapshot, "scan-1")["code_inventory.json"]["apis"]


GUARD_APP = {
    "svc/requirements.txt": "fastapi\npydantic\n",
    "svc/main.py": '''from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI()


class Item(BaseModel):
    name: str


@app.get("/items", response_model=Item)
def item():
    return Item(name="a")


@app.get("/other")
def other(q: str):
    return {}


@app.get("/third")
def third():
    return {}
''',
}


def _broken_fastapi(monkeypatch, corrupt):
    """The FastAPI adapter's analysis, then made to break the classifier's input contract in a chosen way."""
    import sade_code_worker.scan.python as python_scan

    real = python_scan.analyze_fastapi

    def broken(*args, **kwargs):
        analysis = real(*args, **kwargs)
        corrupt(analysis)
        return analysis

    monkeypatch.setattr(python_scan, "analyze_fastapi", broken)
    monkeypatch.setenv("SADE_LANG_PYTHON", "1")


def _scan_and_classify():
    from sade_code_worker.analysis.sensitive.pipeline import analyze
    from sade_code_worker.scan import scan_snapshot

    from .pyrs_fixtures import snapshot

    artifacts = scan_snapshot(snapshot(GUARD_APP), "scan-1")
    openapi = {n.removeprefix("OpenAPI/").removesuffix(".json"): d for n, d in artifacts.items()
               if n.startswith("OpenAPI/")}
    report, _ = analyze(dict(inventory=artifacts["code_inventory.json"], flow=artifacts["code_flow.json"],
                             openapi=openapi), {}, "2026-12-07T00:00:00Z")
    return artifacts["code_inventory.json"], report


def test_a_definition_the_classifier_refuses_becomes_unresolved_and_the_classifier_runs(monkeypatch):
    def corrupt(analysis):                             # an array type without items: the product contract lets it by
        analysis.definitions["Item"]["properties"]["name"] = {"type": ["array", "string"],
                                                              "anyOf": [{"type": "array", "items": {"state": "open"}},
                                                                        {"type": "string"}]}

    _broken_fastapi(monkeypatch, corrupt)
    inventory, report = _scan_and_classify()
    assert inventory["$defs"]["Item"] == {"state": "unresolved"}
    assert "SCHEMA_INVALID" in [issue["code"] for issue in inventory["scan"]["issues"]]
    assert inventory["scan"]["status"] == "partial" and report["status"] in ("complete", "partial")
    assert sorted(api["path"] for api in inventory["apis"]) == ["/items", "/other", "/third"]


def test_two_identical_rows_keep_one_and_the_classifier_runs(monkeypatch):
    def corrupt(analysis):
        analysis.apis.append(dict(analysis.apis[0]))
        analysis.openapi_meta.append(analysis.openapi_meta[0])
        analysis.api_history_eligible.append(analysis.api_history_eligible[0])

    _broken_fastapi(monkeypatch, corrupt)
    inventory, report = _scan_and_classify()
    assert sorted(api["path"] for api in inventory["apis"]) == ["/items", "/other", "/third"]
    assert "API_INVALID" in [issue["code"] for issue in inventory["scan"]["issues"]]
    assert inventory["scan"]["status"] == "partial" and report["status"] in ("complete", "partial")


def test_an_api_row_the_classifier_refuses_is_left_out_alone_and_the_classifier_runs(monkeypatch):
    def corrupt(analysis):                             # a parameter schema the classifier's contract refuses
        row = next(api for api in analysis.apis if api["path"] == "/other")
        row["fields"]["request"]["parameters"][0]["schema"] = {"type": ["array", "null"]}

    _broken_fastapi(monkeypatch, corrupt)
    inventory, report = _scan_and_classify()
    assert sorted(api["path"] for api in inventory["apis"]) == ["/items", "/third"]
    assert "API_INVALID" in [issue["code"] for issue in inventory["scan"]["issues"]]
    assert inventory["scan"]["status"] == "partial" and report["status"] in ("complete", "partial")


def test_a_semantic_refusal_the_contract_does_not_name_is_found_by_halving(monkeypatch):
    def corrupt(analysis):                             # an issue pointing into the row at nothing: only the
        index = next(i for i, api in enumerate(analysis.apis) if api["path"] == "/third")   # semantic checks see it
        analysis.inventory_issues.append({"code": "X", "at": f"/apis/{index}/fields/nowhere",
                                         "detail": "points at nothing"})

    _broken_fastapi(monkeypatch, corrupt)
    inventory, report = _scan_and_classify()
    assert sorted(api["path"] for api in inventory["apis"]) == ["/items", "/other"]
    assert inventory["scan"]["status"] == "partial" and report["status"] in ("complete", "partial")
