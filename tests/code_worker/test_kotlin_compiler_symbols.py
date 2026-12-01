"""Kotlin calls have separate source-only and compiler-backed outcomes."""

import base64
import json
from hashlib import sha1, sha256
from pathlib import Path
import importlib.util

from sade_common.ci_capture import package_compiler_capture
from sade_common.spring_path_resolution import canonical_sha256
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.spring_boot.ci_enrichment import _callsite_index, _methods
from sade_code_worker.scan.spring_boot.java_mapping import _parse_classes


FILE = "src/main/kotlin/demo/Notify.kt"
SOURCE = '''package demo
import org.springframework.web.bind.annotation.*
import org.springframework.web.client.RestTemplate
@RestController class Notify(private val factory: Clients) {
    @PostMapping("/notify") fun notify(to: String): String {
        val client = factory.create("mail")
        client.send(to)
        return "ok"
    }
}
class Clients {
    fun create(name: String) = EmailClient(RestTemplate())
    fun create(id: Int) = EmailClient(RestTemplate())
}
class EmailClient(private val rest: RestTemplate) {
    fun send(to: String) { rest.postForObject("http://mailer/send", to, String::class.java) }
}
'''
FILES = {"build.gradle.kts": 'plugins { kotlin("jvm") version "2.1.21" }', FILE: SOURCE}
BUILD = {"repository_id": "github.com/acme/demo", "commit": "a" * 40, "module": ".",
         "build_id": "kotlin-ci-42", "artifact_sha256": None}


def _scan(ci=None):
    files = {**FILES, **({".sade-ci/sade-ci-input.json": ci} if ci else {})}
    snapshot = SourceSnapshot("acme/demo", "https://github.com/acme/demo", BUILD["commit"], None, files)
    return scan_snapshot(snapshot, "scan-kotlin")


def _http(artifacts):
    return [edge for edge in artifacts["code_flow.json"]["edges"]
            if edge["kind"] == "http_call" and (edge.get("entry_api") or {}).get("path") == "/notify"]


def _ci(*, type_only=False):
    raw = SOURCE.encode()
    provenance = {"source_sha256": sha256(raw).hexdigest(),
                  "source_blob_hash": sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()}
    line = 7
    column = SOURCE.splitlines()[line - 1].index("client.send") + 1
    call = "\t".join(["C", FILE, str(line), str(column), provenance["source_sha256"],
                       "demo.EmailClient", "demo.EmailClient", "send(java.lang.String):void", "module"])
    local_line = 6
    local_column = SOURCE.splitlines()[local_line - 1].index("client =") + 1
    inferred = "\t".join(["T", FILE, str(local_line), str(local_column),
                           provenance["source_sha256"], "client", "demo.EmailClient"])
    report = "\n".join([
        "sade-kotlin-symbols-v2" if type_only else "sade-kotlin-symbols-v1",
        f"F\t{FILE}\t{provenance['source_sha256']}",
        inferred if type_only else call,
    ]) + "\n"
    manifest_sha = canonical_sha256({path: sha256(text.encode()).hexdigest() for path, text in FILES.items()})
    manifest, symbols = package_compiler_capture(
        build=BUILD, toolchain={"jdk": "21", "spring_boot": "3.3",
                                "build_tool": {"name": "gradle", "version": "8"}},
        source_manifest_sha256=manifest_sha, approved_sources={FILE: provenance}, raw_report=report.encode(),
        resolved_gavs=set(), approved_dependencies=[], approved_attachments={}, symbol_ref="ci:kotlin")
    assert symbols is not None
    assert json.loads(symbols)["language"] == "kotlin"
    return json.dumps({"build": {key: value for key, value in BUILD.items() if key != "repository_id"},
                       "ci": {"manifest": manifest,
                              "attachments": {"ci:kotlin": base64.b64encode(symbols).decode()}}})


def test_kotlin_source_only_and_compiler_backed_flow_are_distinct():
    source_only = _scan()
    compiler_backed = _scan(_ci())
    assert not _http(source_only)
    assert _http(compiler_backed)
    assert any(edge.get("compiler_resolved") for edge in compiler_backed["code_flow.json"]["call_graph"]["edges"])


def test_kotlin_verified_local_type_recovers_ambiguous_factory_return():
    source_only = _scan()
    typed = _scan(_ci(type_only=True))
    assert not _http(source_only)
    assert _http(typed)


def test_kotlin_local_type_rejects_a_record_for_another_source_variable():
    body = json.loads(_ci(type_only=True))
    attachment = body["ci"]["manifest"]["payload"]["attachments"][0]
    document = json.loads(base64.b64decode(body["ci"]["attachments"]["ci:kotlin"]))
    document["inferred_types"][0]["name"] = "another"
    raw = json.dumps(document).encode()
    attachment["sha256"] = sha256(raw).hexdigest()
    body["ci"]["attachments"]["ci:kotlin"] = base64.b64encode(raw).decode()
    artifacts = _scan(json.dumps(body))
    assert not _http(artifacts)
    assert any("type_unverified" in issue["detail"]
               for issue in artifacts["code_flow.json"]["scan"]["issues"])


def test_kotlin_same_line_calls_and_top_level_function_have_distinct_ci_anchors():
    path = "src/main/kotlin/demo/Calls.kt"
    source = '''package demo
fun top() = "ok"
class Calls {
    fun run(a: Sender, b: Sender) { a.send(); b.send(); top() }
}
class Sender { fun send() = "ok" }
'''
    snapshot = SourceSnapshot("acme/demo", "https://example.test/acme/demo", None, None, {path: source})
    classes, issues = _parse_classes(snapshot)
    assert not issues
    anchors, _, _ = _callsite_index(snapshot, _methods(classes), ".")
    line = source.splitlines()[3]
    columns = {column for file, number, column in anchors if file == path and number == 4}
    assert columns == {line.index("a.send") + 1, line.index("b.send") + 1,
                       line.index("top()") + 1}


def test_kotlin_compiler_symbol_resolves_a_top_level_call():
    path = "src/main/kotlin/demo/Greeting.kt"
    source = '''package demo
@RestController class Greeting {
    @GetMapping("/greet") fun get(): String = greet()
}
fun greet(): String = "hello"
'''
    raw = source.encode()
    provenance = {"source_sha256": sha256(raw).hexdigest(),
                  "source_blob_hash": sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()}
    line = 3
    column = source.splitlines()[line - 1].index("greet()") + 1
    report = "\n".join(["sade-kotlin-symbols-v2", f"F\t{path}\t{provenance['source_sha256']}",
                        "\t".join(["C", path, str(line), str(column), provenance["source_sha256"],
                                   "demo.GreetingKt", "demo.GreetingKt", "greet():java.lang.String", "module"])]) + "\n"
    files = {path: source}
    manifest, attachment = package_compiler_capture(
        build=BUILD, toolchain={"jdk": "21", "spring_boot": "3.3",
                                "build_tool": {"name": "gradle", "version": "8"}},
        source_manifest_sha256=canonical_sha256({path: provenance["source_sha256"]}),
        approved_sources={path: provenance}, raw_report=report.encode(), resolved_gavs=set(),
        approved_dependencies=[], approved_attachments={}, symbol_ref="ci:kotlin")
    assert attachment
    ci = json.dumps({"build": {key: value for key, value in BUILD.items() if key != "repository_id"},
                     "ci": {"manifest": manifest,
                            "attachments": {"ci:kotlin": base64.b64encode(attachment).decode()}}})
    artifacts = scan_snapshot(SourceSnapshot("acme/demo", "https://github.com/acme/demo", BUILD["commit"],
                                             None, {**files, ".sade-ci/sade-ci-input.json": ci}), "scan")
    graph = artifacts["code_flow.json"]["call_graph"]
    assert any(edge.get("compiler_resolved") for edge in graph["edges"])
    assert "GreetingKt.greet" in {item["function"] for item in graph["functions"]}


def test_kotlin_compiler_record_for_changed_source_is_ignored():
    body = json.loads(_ci())
    body["ci"]["manifest"]["payload"]["modules"][0]["source_manifest_sha256"] = "0" * 64
    artifacts = _scan(json.dumps(body))
    assert not _http(artifacts)
    assert any("Kotlin compiler call evidence" in issue["detail"]
               for issue in artifacts["code_flow.json"]["scan"]["issues"]
               if issue["code"] == "COMPILER_PLUGIN_EVIDENCE_PARTIAL")


def test_source_and_build_scans_can_be_measured_separately(tmp_path):
    for folder, artifacts in (("source", _scan()), ("build", _scan(_ci()))):
        root = tmp_path / folder
        root.mkdir()
        for name in ("code_inventory.json", "code_flow.json"):
            (root / name).write_text(json.dumps(artifacts[name]))
    script = Path(__file__).parents[2] / "deploy/integrations/spring/compare_kotlin_scans.py"
    spec = importlib.util.spec_from_file_location("compare_kotlin_scans", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    result = module.compare(tmp_path / "source", tmp_path / "build",
                            {"apis": [["POST", "/notify"]],
                             "calls": [["Notify.notify", "EmailClient.send"]]})
    assert result["source_only"]["api_recall"] == 1
    assert result["source_only"]["call_recall"] == 0
    assert result["build_enriched"]["call_recall"] == 1
    assert result["build_enriched"]["compiler_resolved_calls"] == 1


def test_ci_packager_keeps_java_and_kotlin_compiler_reports(tmp_path):
    script = Path(__file__).parents[2] / "deploy/integrations/spring/ci_scan.py"
    spec = importlib.util.spec_from_file_location("ci_scan", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    java = "src/main/java/demo/Other.java"
    java_source = b"package demo; class Other { void run() {} }\n"
    kotlin_source = SOURCE.encode()
    sources = {java: java_source, FILE: kotlin_source}
    approved = {path: {"source_sha256": sha256(raw).hexdigest(),
                       "source_blob_hash": sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()}
                for path, raw in sources.items()}
    conf = {"repo": "acme/demo", "branch": "main", "source_manifest_sha256": "1" * 64,
            "toolchain": {"jdk": "21", "spring_boot": "3.3", "build_tool": {"name": "gradle", "version": "8"}},
            "approved_sources": approved}
    java_report = tmp_path / "java.tsv"
    java_report.write_text(f"sade-javac-symbols-v1\nF\t{java}\t{approved[java]['source_sha256']}\n")
    kotlin_report = tmp_path / "kotlin.tsv"
    kotlin_report.write_text(
        f"sade-kotlin-symbols-v2\nF\t{FILE}\t{approved[FILE]['source_sha256']}\n"
        f"T\t{FILE}\t6\t13\t{approved[FILE]['source_sha256']}\tclient\tdemo.EmailClient\n")
    resolved = tmp_path / "resolved.json"
    resolved.write_text("[]")
    body = module.scan_request(conf, BUILD, java_report, resolved, kotlin_report)
    docs = [json.loads(base64.b64decode(body["ci"]["attachments"][row["ref"]]))
            for row in body["ci"]["manifest"]["payload"]["attachments"] if row["kind"] == "compiler_symbols"]
    assert {doc["language"] for doc in docs} == {"java", "kotlin"}
    assert all(doc["coverage"] == "complete" for doc in docs)
    assert next(doc for doc in docs if doc["language"] == "kotlin")["inferred_types"][0]["name"] == "client"
    kotlin_only = module.scan_request(conf, BUILD, tmp_path / "missing-java.tsv", resolved, kotlin_report)
    assert kotlin_only["ci"]["manifest"]["payload"]["coverage"] == "partial"
