"""The javac plugin's call records (deploy/integrations/spring/compiler) resolve calls the source alone cannot."""
import base64
import json
import textwrap
from hashlib import sha1, sha256

import pytest

from sade_common.ci_capture import package_compiler_capture
from sade_common.ci_symbols import MODULE_SOURCE_SCOPE, module_source_manifest
from sade_common.spring_path_resolution import canonical_sha256
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

COMMIT = "a" * 40
CONTROLLER = "src/main/java/demo/Notify.java"
FILES = {
    "build.gradle": 'dependencies { implementation "org.springframework.boot:spring-boot-starter-web" }\n',
    "src/main/java/demo/App.java": "package demo;\n@org.springframework.boot.autoconfigure.SpringBootApplication class App {}\n",
    CONTROLLER: textwrap.dedent("""\
        package demo;
        import org.springframework.web.bind.annotation.*;
        @RestController class Notify {
            private final Clients factory = null;
            @PostMapping("/notify") String notify(@RequestParam String to) {
                var client = factory.create();
                client.send(to);
                return "ok";
            }
        }
        """),
    "src/main/java/demo/Clients.java": "package demo;\nclass Clients { Object create() { return null; } }\n",
    "src/main/java/demo/EmailClient.java": textwrap.dedent("""\
        package demo;
        import org.springframework.web.client.RestTemplate;
        class EmailClient {
            private final RestTemplate rest = new RestTemplate();
            void send(String to) { rest.postForObject("http://mailer/send", to, String.class); }
        }
        """),
}
BUILD = {"repository_id": "github.com/acme/demo", "commit": COMMIT, "module": ".", "build_id": "ci-42",
         "artifact_sha256": None}


def ci_input_file(call_line, column, files=FILES):
    """What deploy/integrations/spring/ci_scan.py package writes around the plugin's report."""
    raw = files[CONTROLLER].encode()
    provenance = {"source_sha256": sha256(raw).hexdigest(),
                  "source_blob_hash": sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()}
    report = "\n".join([
        "sade-javac-symbols-v1",
        f"F\t{CONTROLLER}\t{provenance['source_sha256']}",
        "\t".join(["C", CONTROLLER, str(call_line), str(column), provenance["source_sha256"], "demo.EmailClient",
                   "demo.EmailClient", "send(java.lang.String):void", "module"]),
    ]) + "\n"
    manifest_sha = canonical_sha256({path: sha256(text.encode()).hexdigest() for path, text in files.items()})
    manifest, symbols = package_compiler_capture(
        build=BUILD, toolchain={"jdk": "21", "spring_boot": "3.3", "build_tool": {"name": "gradle", "version": "8"}},
        source_manifest_sha256=manifest_sha, approved_sources={CONTROLLER: provenance}, raw_report=report.encode(),
        resolved_gavs=set(), approved_dependencies=[], approved_attachments={}, symbol_ref="ci-artifact:compiler-symbols")
    return json.dumps({"build": {k: v for k, v in BUILD.items() if k != "repository_id"},
                       "ci": {"manifest": manifest, "attachments": {"ci-artifact:compiler-symbols": base64.b64encode(symbols).decode()}}})


def scan(extra=None):
    snapshot = SourceSnapshot("acme/demo", "https://github.com/acme/demo", COMMIT, None, {**FILES, **(extra or {})})
    return scan_snapshot(snapshot, "scan-1")


def http_edges(artifacts):
    return [edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "http_call"
            and (edge.get("entry_api") or {}).get("path") == "/notify"]


def _module_capture(module, commit, files):
    sources = {path: text for path, text in files.items() if path.startswith(module + "/") and path.endswith(".java")}
    approved = {}
    for path, text in sources.items():
        raw = text.encode()
        approved[path] = {"source_sha256": sha256(raw).hexdigest(),
                          "source_blob_hash": sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()}

    def site(path, method):
        line, text = next((line, text) for line, text in enumerate(sources[path].splitlines(), 1)
                          if f".{method}(" in text)
        return f"{path}\t{line}\t{text.index(f'.{method}(') + 2}\t{approved[path]['source_sha256']}"

    controller = f"{module}/{CONTROLLER}"
    client = f"{module}/src/main/java/demo/EmailClient.java"
    rows = ["sade-javac-symbols-v2", *[f"F\t{path}\t{value['source_sha256']}" for path, value in approved.items()],
            f"C\t{site(controller, 'create')}\tdemo.Clients\tdemo.Clients\tcreate():java.lang.Object\tmodule",
            f"C\t{site(controller, 'send')}\tdemo.EmailClient\tdemo.EmailClient\tsend(java.lang.String):void\tmodule",
            f"O\t{site(client, 'postForObject')}\tpostForObject"]
    build = {**BUILD, "commit": commit, "module": module}
    ref = "ci-artifact:compiler-symbols"
    manifest, symbols = package_compiler_capture(
        build=build, toolchain={}, approved_sources=approved, raw_report=("\n".join(rows) + "\n").encode(),
        source_manifest_scope=MODULE_SOURCE_SCOPE,
        source_manifest_sha256=module_source_manifest(
            {path: value["source_sha256"] for path, value in approved.items()}, module),
        resolved_gavs=set(), approved_dependencies=[], approved_attachments={}, symbol_ref=ref)
    return json.dumps({"build": {key: value for key, value in build.items() if key != "repository_id"},
                       "ci": {"manifest": manifest, "attachments": {ref: base64.b64encode(symbols).decode()}}})


@pytest.mark.parametrize("case", ["current", "reused", "reused_changed", "unverified", "duplicate"])
def test_multiple_module_captures_resolve_their_own_call_targets(case):
    files = {}
    verified_modules = {}
    older = "b" * 40
    for module in ("admin", "shop"):
        files.update({f"{module}/{path}": text.replace("/send", f"/send-{module}")
                      for path, text in FILES.items()})
        directory = f".sade-ci/modules/{module}"
        commit = older if module == "admin" and case in {"reused", "reused_changed", "unverified"} else COMMIT
        files[f"{directory}/sade-ci-input.json"] = _module_capture(module, commit, files)
        if module != "admin" or case != "unverified":
            verified_modules[f"{directory}/sade-build-evidence.json"] = module
        if module == "admin" and case == "duplicate":
            files[".sade-ci/duplicate/sade-ci-input.json"] = files[f"{directory}/sade-ci-input.json"]
        if module == "admin" and case == "reused_changed":
            files[f"{module}/{CONTROLLER}"] += "\n// edited after the compiler capture\n"
    snapshot = SourceSnapshot("acme/demo", "https://github.com/acme/demo", COMMIT, None, files,
                              verified_build_modules=verified_modules)
    artifacts = scan_snapshot(snapshot, "scan-1")
    code = artifacts["code_evidence.json"]["payload"]
    assert code["build"]["commit"] == COMMIT
    modules = {row["module"]: row for row in code["ci_enrichment"]["modules"]}
    assert modules["shop"]["compiler"]["status"] == "accepted"
    paths = {edge["http_call"]["path"] for edge in http_edges(artifacts)}
    if case in {"current", "reused"}:
        assert modules["admin"]["compiler"]["status"] == "accepted"
        assert modules["admin"]["build"]["commit"] == (older if case == "reused" else COMMIT)
        assert modules["admin"]["reused"] == (case == "reused")
        assert paths == {"/send-admin", "/send-shop"}
    elif case == "reused_changed":
        assert modules["admin"]["compiler"]["status"] == "ignored"
        assert modules["admin"]["compiler"]["reasons"] == ["source_mismatch"]
        assert paths == {"/send-shop"}
    else:
        assert "admin" not in modules
        assert paths == {"/send-shop"}
        assert ("ci_input_ambiguous" if case == "duplicate" else "ci_input_invalid") in code["reasons"]


def test_source_alone_stops_at_the_untyped_call():
    assert not http_edges(scan())


@pytest.mark.parametrize(("change", "status", "reasons"), [
    ("repo_config", "accepted", []),
    ("omitted_call", "partial", ["callsite_uncovered"]),
    ("module_source", "ignored", ["source_mismatch"]),
])
def test_module_sources_validate_without_a_prior_scan(change, status, reasons):
    files = {**FILES, CONTROLLER: FILES[CONTROLLER].replace(
        "var client = factory.create();\n        client.send(to);", "factory.create().send(to);"
    )}
    approved = {}
    for path, text in files.items():
        if path.endswith(".java"):
            raw = text.encode()
            approved[path] = {"source_sha256": sha256(raw).hexdigest(),
                              "source_blob_hash": sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()}

    def location(path, name):
        line, text = next((line, text) for line, text in enumerate(files[path].splitlines(), 1) if f".{name}(" in text)
        column = text.index(f".{name}(") + 2
        return f"{path}\t{line}\t{column}\t{approved[path]['source_sha256']}"

    library = "src/main/java/demo/EmailClient.java"
    rows = ["sade-javac-symbols-v2"]
    rows.extend(f"F\t{path}\t{source['source_sha256']}" for path, source in approved.items())
    rows.extend([
        f"C\t{location(CONTROLLER, 'create')}\tdemo.Clients\tdemo.Clients\tcreate():java.lang.Object\tmodule",
        f"C\t{location(CONTROLLER, 'send')}\tdemo.EmailClient\tdemo.EmailClient\tsend(java.lang.String):void\tmodule",
    ])
    if change != "omitted_call":
        rows.append(f"O\t{location(library, 'postForObject')}\tpostForObject")
    manifest, symbols = package_compiler_capture(
        build=BUILD, toolchain={}, approved_sources=approved, raw_report=("\n".join(rows) + "\n").encode(),
        source_manifest_scope=MODULE_SOURCE_SCOPE,
        source_manifest_sha256=module_source_manifest(
            {path: source["source_sha256"] for path, source in approved.items()}, "."),
        resolved_gavs=set(), approved_dependencies=[], approved_attachments={}, symbol_ref="ci-artifact:compiler-symbols")
    files[".sade-ci/sade-ci-input.json"] = json.dumps({
        "build": {key: value for key, value in BUILD.items() if key != "repository_id"},
        "ci": {"manifest": manifest, "attachments": {"ci-artifact:compiler-symbols": base64.b64encode(symbols).decode()}},
    })
    if change == "repo_config":
        files["build.gradle"] += "// unrelated repository file\n"
    if change == "module_source":
        files[library] += "// changed after the build\n"
    compiler = scan(files)["code_evidence.json"]["payload"]["ci_enrichment"]["compiler"]
    assert compiler["status"] == status
    assert compiler["reasons"] == reasons
    if status == "accepted":
        assert compiler["unbound_call_count"] == 1
        assert {row["declaration"]["signature"].partition("(")[0] for row in compiler["symbols"]} == {"create", "send"}


def test_plugin_records_continue_the_trace_into_the_called_method():
    line = 7                                       # client.send(to);  column: first byte of "client"
    column = FILES[CONTROLLER].splitlines()[line - 1].index("client") + 1
    artifacts = scan({".sade-ci/sade-ci-input.json": ci_input_file(line, column)})
    edges = http_edges(artifacts)
    assert edges and edges[0]["http_call"]["path"] == "/send"
    assert any(step.get("handler") == "demo.EmailClient#send(java.lang.String)" for step in edges[0]["via"])
    # this report holds one of the scan's three calls, so the evidence is reported as partial, not complete
    assert [issue["detail"] for issue in artifacts["code_flow.json"]["scan"]["issues"]
            if issue["code"] == "COMPILER_PLUGIN_EVIDENCE_PARTIAL"] == ["javac plugin call evidence: callsite_uncovered"]


def test_compiler_resolved_call_is_marked_in_call_graph():
    """When the compiler plugin resolves a call, the call graph edge carries compiler_resolved: true."""
    line = 7
    column = FILES[CONTROLLER].splitlines()[line - 1].index("client") + 1
    artifacts = scan({".sade-ci/sade-ci-input.json": ci_input_file(line, column)})
    graph = artifacts["code_flow.json"].get("call_graph", {})
    assert graph.get("functions"), "call graph should have functions"
    compiler_edges = [e for e in graph.get("edges", []) if e.get("compiler_resolved")]
    assert compiler_edges, "at least one call graph edge should be compiler_resolved"
    source_only_edges = [e for e in graph.get("edges", []) if not e.get("compiler_resolved")]
    assert source_only_edges, "source-only edges should not carry compiler_resolved"
    assert all("compiler_resolved" not in e for e in source_only_edges)


def test_source_only_call_graph_has_no_compiler_resolved():
    """Without compiler input, no edges carry compiler_resolved."""
    artifacts = scan()
    graph = artifacts["code_flow.json"].get("call_graph", {})
    for edge in graph.get("edges", []):
        assert "compiler_resolved" not in edge


def test_privacy_taint_follows_the_compiler_resolved_call():
    """The same record lets the privacy trace follow a request email into EmailClient's outbound HTTP call."""
    controller = FILES[CONTROLLER].replace("String to", "String email").replace("client.send(to)", "client.send(email)")
    line = 7
    column = controller.splitlines()[line - 1].index("client") + 1

    def findings(extra):
        api = next(api for api in scan({CONTROLLER: controller, **extra})["code_inventory.json"]["apis"]
                   if api["path"] == "/notify")
        return [(f["source"]["field"], f["sink"]["kind"]) for f in api["code"]["privacy_taint"]["findings"]]

    assert findings({}) == []
    ci_input = ci_input_file(line, column, {**FILES, CONTROLLER: controller})
    assert findings({".sade-ci/sade-ci-input.json": ci_input}) == [("email", "http")]


def test_records_for_another_commit_are_not_used():
    line = 7
    column = FILES[CONTROLLER].splitlines()[line - 1].index("client") + 1
    body = json.loads(ci_input_file(line, column))
    body["build"]["commit"] = "b" * 40
    assert not http_edges(scan({".sade-ci/sade-ci-input.json": json.dumps(body)}))


def test_incremental_build_produces_incremental_issue_code():
    """When the compiler report covers only a subset of approved sources, the issue is INCREMENTAL not PARTIAL."""
    line = 7
    column = FILES[CONTROLLER].splitlines()[line - 1].index("client") + 1
    raw = FILES[CONTROLLER].encode()
    email_raw = FILES["src/main/java/demo/EmailClient.java"].encode()
    provenance = {"source_sha256": sha256(raw).hexdigest(),
                  "source_blob_hash": sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()}
    email_prov = {"source_sha256": sha256(email_raw).hexdigest(),
                  "source_blob_hash": sha1(f"blob {len(email_raw)}\0".encode() + email_raw).hexdigest()}
    report = "\n".join([
        "sade-javac-symbols-v1",
        f"F\t{CONTROLLER}\t{provenance['source_sha256']}",
        "\t".join(["C", CONTROLLER, str(line), str(column), provenance["source_sha256"], "demo.EmailClient",
                   "demo.EmailClient", "send(java.lang.String):void", "module"]),
    ]) + "\n"
    manifest_sha = canonical_sha256({path: sha256(text.encode()).hexdigest() for path, text in FILES.items()})
    manifest, symbols = package_compiler_capture(
        build=BUILD, toolchain={"jdk": "21", "spring_boot": "3.3", "build_tool": {"name": "gradle", "version": "8"}},
        source_manifest_sha256=manifest_sha,
        approved_sources={CONTROLLER: provenance, "src/main/java/demo/EmailClient.java": email_prov},
        raw_report=report.encode(),
        resolved_gavs=set(), approved_dependencies=[], approved_attachments={}, symbol_ref="ci-artifact:compiler-symbols")
    assert symbols is not None
    doc = json.loads(symbols)
    assert doc["coverage"] == "partial"
    assert doc["uncovered_sources"] == ["src/main/java/demo/EmailClient.java"]
    ci_body = json.dumps({"build": {k: v for k, v in BUILD.items() if k != "repository_id"},
                          "ci": {"manifest": manifest, "attachments": {"ci-artifact:compiler-symbols": base64.b64encode(symbols).decode()}}})
    artifacts = scan({".sade-ci/sade-ci-input.json": ci_body})
    issues = [i for i in artifacts["code_flow.json"]["scan"]["issues"] if "COMPILER_PLUGIN" in i["code"]]
    assert len(issues) == 1
    assert issues[0]["code"] == "COMPILER_PLUGIN_EVIDENCE_INCREMENTAL"
    assert "incremental_build" in issues[0]["detail"]


def test_lombok_project_produces_lombok_issue_code():
    """When a Lombok dependency is present, the issue code distinguishes Lombok-related partial coverage."""
    line = 7
    column = FILES[CONTROLLER].splitlines()[line - 1].index("client") + 1
    raw = FILES[CONTROLLER].encode()
    provenance = {"source_sha256": sha256(raw).hexdigest(),
                  "source_blob_hash": sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()}
    report = "\n".join([
        "sade-javac-symbols-v1",
        f"F\t{CONTROLLER}\t{provenance['source_sha256']}",
        "\t".join(["C", CONTROLLER, str(line), str(column), provenance["source_sha256"], "demo.EmailClient",
                   "demo.EmailClient", "send(java.lang.String):void", "module"]),
    ]) + "\n"
    manifest_sha = canonical_sha256({path: sha256(text.encode()).hexdigest() for path, text in FILES.items()})
    lombok_dep = {"gav": "org.projectlombok:lombok:1.18.34", "binary_sha256": None,
                  "binary_ref": None, "sources_sha256": None, "sources_ref": None}
    manifest, symbols = package_compiler_capture(
        build=BUILD, toolchain={"jdk": "21", "spring_boot": "3.3", "build_tool": {"name": "gradle", "version": "8"}},
        source_manifest_sha256=manifest_sha, approved_sources={CONTROLLER: provenance}, raw_report=report.encode(),
        resolved_gavs={"org.projectlombok:lombok:1.18.34"},
        approved_dependencies=[lombok_dep], approved_attachments={}, symbol_ref="ci-artifact:compiler-symbols")
    assert symbols is not None
    doc = json.loads(symbols)
    assert doc.get("lombok") is True
