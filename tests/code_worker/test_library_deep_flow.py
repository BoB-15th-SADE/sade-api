"""Pinned Java dependency sources can extend an API flow into HTTP and database sinks."""

import base64
import json
from struct import pack
from hashlib import sha1, sha256
from io import BytesIO
from zipfile import ZipFile, ZipInfo

from sade_common.ci_capture import package_compiler_capture
from sade_common.spring_path_resolution import canonical_sha256
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts
from sade_code_worker.scan.spring_boot.analyzer import _call_targets
from sade_code_worker.scan.spring_boot.java_mapping import _parse_classes, _walk


COMMIT = "a" * 40
BUILD = {"repository_id": "github.com/acme/app", "commit": COMMIT, "module": ".",
         "build_id": "build-1", "artifact_sha256": None}
APP_PATH = "src/main/java/demo/App.java"
APP = '''package demo;
import corp.Client;
@RestController class App {
  private Client client;
  @GetMapping("/start") String start() { client.send(); return "ok"; }
}'''
GAV = "corp:client:1.2.3"
LIB_SOURCES = {
    "corp/Client.java": '''package corp;
public class Client {
  private Internal internal;
  public void send() { internal.go(); }
}''',
    "corp/Internal.java": '''package corp;
import org.springframework.web.client.RestClient;
import org.springframework.jdbc.core.JdbcTemplate;
public class Internal {
  private RestClient rest;
  private JdbcTemplate jdbc;
  public void go() {
    rest.get().uri("http://remote.example/items").retrieve().body(String.class);
    jdbc.queryForList("SELECT id FROM orders", String.class);
  }
}''',
}


def _jar(entries):
    data = BytesIO()
    with ZipFile(data, "w") as archive:
        for name, content in entries.items():
            # a fixed entry time and creator OS (zipfile writes the running one): the jar's sha256 reaches the scan
            # result, which SADE_GOLDEN compares across runs and between Windows and Linux
            info = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            archive.writestr(info, content)
    return data.getvalue()


def _class_bytes(owner, method, *, interface=False):
    """A tiny JVM class with one concrete void method; enough to verify selected bytecode members."""
    pool = [owner, "java/lang/Object", method, "()V", "Code"]
    def utf8(value):
        raw = value.encode()
        return b"\x01" + pack(">H", len(raw)) + raw
    constant_pool = b"".join((utf8(pool[0]), b"\x07" + pack(">H", 1),
                              utf8(pool[1]), b"\x07" + pack(">H", 3),
                              utf8(pool[2]), utf8(pool[3]), utf8(pool[4])))
    code = pack(">HHI", 0, 1, 1) + b"\xb1" + pack(">HH", 0, 0)
    member = (pack(">HHHH", 0x401, 5, 6, 0) if interface else
              pack(">HHHH", 1, 5, 6, 1) + pack(">HI", 7, len(code)) + code)
    return b"\xca\xfe\xba\xbe" + pack(">HHH", 0, 52, 8) + constant_pool + \
        pack(">HHHHH", 0x601 if interface else 0x21, 2, 4, 0, 0) + pack(">H", 1) + member + pack(">H", 0)


def _scan(*, binary=True, source=True, matching=True, invalid_binary=False,
          missing_internal_method=False, wrong_source_version=False, second_version=False,
          no_call_record=False, interface_entry=False, missing_implementation_method=False):
    files = {
        APP_PATH: APP,
        "src/main/resources/application.properties": "spring.datasource.url=jdbc:postgresql://db:5432/shop\n",
    }
    raw = APP.encode()
    provenance = {"source_sha256": sha256(raw).hexdigest(),
                  "source_blob_hash": sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()}
    library_sources = LIB_SOURCES if not interface_entry else {
        **LIB_SOURCES,
        "corp/Client.java": "package corp; public interface Client { void send(); }",
        "corp/DefaultClient.java": '''package corp;
            @Service public class DefaultClient implements Client {
              private Internal internal;
              public void send() { internal.go(); }
            }''',
    }
    binary_entries = {
        "corp/Client.class": b"class" if invalid_binary else _class_bytes("corp/Client", "send", interface=interface_entry),
        "corp/Internal.class": _class_bytes("corp/Internal", "other" if missing_internal_method else "go"),
    }
    if interface_entry:
        binary_entries["corp/DefaultClient.class"] = _class_bytes(
            "corp/DefaultClient", "other" if missing_implementation_method else "send")
    binary_data = _jar(binary_entries)
    source_entries = {name: content.encode() for name, content in library_sources.items()}
    source_entries["META-INF/maven/corp/client/pom.properties"] = (
        "groupId=corp\nartifactId=client\nversion=" + ("9.9.9" if wrong_source_version else "1.2.3") + "\n").encode()
    sources_data = _jar(source_entries)
    binary_hash, source_hash = sha256(binary_data).hexdigest(), sha256(sources_data).hexdigest()
    dep = {"gav": GAV, "binary_sha256": binary_hash, "binary_ref": "ci:binary" if binary else None,
           "sources_sha256": source_hash, "sources_ref": "ci:sources" if source else None}
    attachments = {"ci:binary": binary_data, "ci:sources": sources_data}
    dependencies = [dep]
    resolved = {GAV}
    if second_version:
        other_binary = _jar({"corp/Client.class": _class_bytes("corp/Client", "send"),
                             "corp/Internal.class": _class_bytes("corp/Internal", "go"),
                             "META-INF/version.txt": b"2"})
        other_sources = _jar({**{name: content.replace("/items", "/wrong").replace("FROM orders", "FROM wrong")
                                   .encode() for name, content in LIB_SOURCES.items()},
                              "META-INF/maven/corp/client/pom.properties":
                                  b"groupId=corp\nartifactId=client\nversion=2.0.0\n"})
        dependencies.append({"gav": "corp:client:2.0.0", "binary_sha256": sha256(other_binary).hexdigest(),
                             "binary_ref": "ci:binary2", "sources_sha256": sha256(other_sources).hexdigest(),
                             "sources_ref": "ci:sources2"})
        attachments.update({"ci:binary2": other_binary, "ci:sources2": other_sources})
        resolved.add("corp:client:2.0.0")
    if not binary:
        attachments.pop("ci:binary")
    if not source:
        attachments.pop("ci:sources")
    line = 5
    column = APP.splitlines()[line - 1].index("client.send") + 1
    report_rows = ["sade-javac-symbols-v1", f"F\t{APP_PATH}\t{provenance['source_sha256']}"]
    if not no_call_record:
        report_rows.append("\t".join(["C", APP_PATH, str(line), str(column), provenance["source_sha256"],
                                      "corp.Client", "corp.Client", "send():void", "sha256:" + binary_hash]))
    report = "\n".join(report_rows) + "\n"
    manifest_sha = canonical_sha256({path: sha256(text.encode()).hexdigest() for path, text in files.items()})
    manifest, symbols = package_compiler_capture(
        build=BUILD, toolchain={"jdk": "21", "spring_boot": "3.3",
                                "build_tool": {"name": "gradle", "version": "8"}},
        source_manifest_sha256=manifest_sha, approved_sources={APP_PATH: provenance},
        raw_report=report.encode(), resolved_gavs=resolved, approved_dependencies=dependencies,
        approved_attachments=attachments, symbol_ref="ci:compiler")
    assert symbols is not None
    if not matching:
        manifest["payload"]["build"] = {**BUILD, "commit": "b" * 40}
    files[".sade-ci/sade-ci-input.json"] = json.dumps({
        "build": {key: value for key, value in BUILD.items() if key != "repository_id"},
        "ci": {"manifest": manifest,
               "attachments": {ref: base64.b64encode(value).decode() for ref, value in
                               {**attachments, "ci:compiler": symbols}.items()}},
    })
    result = scan_snapshot(SourceSnapshot("acme/app", "https://github.com/acme/app", COMMIT, None, files), "scan-1")
    validate_artifacts(result)
    return result


def _sinks(artifacts):
    return [edge for edge in artifacts["code_flow.json"]["edges"]
            if edge["kind"] in {"http_call", "database_access"}
            and edge.get("entry_api", {}).get("path") == "/start"]


def test_pinned_library_call_reaches_internal_http_and_db():
    artifacts = _scan()
    edges = _sinks(artifacts)
    assert {edge["kind"] for edge in edges} == {"http_call", "database_access"}
    assert next(edge for edge in edges if edge["kind"] == "http_call")["http_call"]["path"] == "/items"
    db = next(edge for edge in edges if edge["kind"] == "database_access")
    assert db["database"]["tables"] == [{"name": "orders"}]
    assert any(source.get("handler") == "go" and source["file"].endswith("corp/Internal.java")
               for source in db["via"])
    enrichment = artifacts["code_evidence.json"]["payload"]["ci_enrichment"]
    assert enrichment["compiler"]["status"] == "accepted"
    selected = next(dep for dep in enrichment["dependencies"] if dep["gav"] == GAV)
    assert all("/corp/client/1.2.3/" in source["file"] and selected["binary_sha256"] in source["file"]
               for source in db["via"]
               if source["file"].startswith("dependency/"))


def test_library_flow_requires_selected_binary_and_sources():
    assert not _sinks(_scan(binary=False))
    missing_source = _scan(source=False)
    assert not _sinks(missing_source)
    assert "LIBRARY_FLOW_UNVERIFIED" in {issue["code"] for issue in
                                         missing_source["code_flow.json"]["scan"]["issues"]}
    assert not _sinks(_scan(matching=False))


def test_library_flow_requires_valid_class_and_matching_internal_method():
    assert not _sinks(_scan(invalid_binary=True))
    assert not _sinks(_scan(missing_internal_method=True))


def test_library_flow_rejects_wrong_source_version_and_selects_binary_version():
    assert not _sinks(_scan(wrong_source_version=True))
    edges = _sinks(_scan(second_version=True))
    assert {edge["kind"] for edge in edges} == {"http_call", "database_access"}
    assert next(edge for edge in edges if edge["kind"] == "http_call")["http_call"]["path"] == "/items"
    assert next(edge for edge in edges if edge["kind"] == "database_access")["database"]["tables"] == [
        {"name": "orders"}]


def test_approved_library_without_verified_call_adds_no_orphan_sinks():
    artifacts = _scan(no_call_record=True)
    assert not [edge for edge in artifacts["code_flow.json"]["edges"]
                if edge["kind"] in {"http_call", "database_access"}]


def test_unverified_external_call_is_not_followed_by_privacy_trace():
    source = {APP_PATH: APP, "dependency/sha/src/main/java/corp/Client.java": LIB_SOURCES["corp/Client.java"]}
    classes, _ = _parse_classes(SourceSnapshot("acme/app", "https://github.com/acme/app", COMMIT, None, source))
    app = next(clazz for clazz in classes.values() if clazz.name == "App")
    client = next(clazz for clazz in classes.values() if clazz.name == "Client")
    client.dependency = {"gav": GAV, "binary_sha256": "a" * 64, "sources_sha256": "b" * 64}
    method = app.methods["start"][0]
    call = next(node for node in _walk(method.node.child_by_field_name("body"))
                if node.type == "method_invocation" and app.source[node.start_byte:node.end_byte] == b"client.send()")
    assert _call_targets(classes, {".", "dependency/sha"}, app, method, call, {}) == []


def test_pinned_library_interface_reaches_single_implementation():
    edges = _sinks(_scan(interface_entry=True))
    assert {edge["kind"] for edge in edges} == {"http_call", "database_access"}
    assert not _sinks(_scan(interface_entry=True, missing_implementation_method=True))
