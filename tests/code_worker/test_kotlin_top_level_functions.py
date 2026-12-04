"""Kotlin top-level functions: the JVM class that holds them is named as the compiler names it (EmailClient.kt ->
EmailClientKt, @file:JvmName("X") -> X), and a call written without a receiver reaches them by Kotlin's lookup order
when no implicit receiver has that member. The Java program with a static helper gives the same result."""
import base64
import json
from hashlib import sha1, sha256

import pytest
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.spring_boot.kotlin_native import parse_file
from sade_common.ci_capture import package_compiler_capture
from sade_common.spring_path_resolution import canonical_sha256

BUILD = 'dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }'


@pytest.mark.parametrize("path, source, expected", [
    ("src/main/kotlin/t/EmailClient.kt", "package t\nfun send() {}\n", "EmailClientKt"),
    ("src/main/kotlin/t/greeting.kt", "package t\nfun send() {}\n", "GreetingKt"),
    ("src/main/kotlin/t/email-client.kt", "package t\nfun send() {}\n", "Email_clientKt"),
    ("src/main/kotlin/t/HTTPUtils.kt", "package t\nfun send() {}\n", "HTTPUtilsKt"),
    ("src/main/kotlin/t/Mail.kt", '@file:JvmName("MailUtil")\npackage t\nfun send() {}\n', "MailUtil"),
    ("src/main/kotlin/t/Mail.kt", '@file:kotlin.jvm.JvmName(name = "MailUtil")\npackage t\nfun send() {}\n',
     "MailUtil"),
    ("src/main/kotlin/t/Mail.kt", '@file:[JvmName("MailUtil") JvmMultifileClass]\npackage t\nfun send() {}\n',
     "MailUtil"),
])
def test_the_file_class_is_named_as_the_kotlin_compiler_names_it(path, source, expected):
    classes, _ = parse_file(path, source)
    assert [clazz.name for clazz in classes] == [expected]


JAVA = {
    "src/main/java/t/audit/AuditLog.java": '''package t.audit;
public final class AuditLog {
    private static final org.slf4j.Logger audit = org.slf4j.LoggerFactory.getLogger("audit");
    public static void auditEmail(String email) { audit.info("e={}", email); }
}
''',
    "src/main/java/t/C.java": '''package t;
import org.springframework.web.bind.annotation.*;
import t.audit.AuditLog;
class Req { public String email; }
@RestController class C {
    @PostMapping("/x") String x(@RequestBody Req r) { AuditLog.auditEmail(r.email); return "ok"; }
}
''',
}


def _kotlin(import_line, call="auditEmail(r.email)", helper_package="t.audit", private=""):
    return {
        f"src/main/kotlin/{helper_package.replace('.', '/')}/AuditLog.kt": f'''package {helper_package}
import org.slf4j.LoggerFactory
private val audit = LoggerFactory.getLogger("audit")
{private}fun auditEmail(email: String) {{ audit.info("e={{}}", email) }}
''',
        "src/main/kotlin/t/C.kt": f'''package t
import org.springframework.web.bind.annotation.*
{import_line}
data class Req(val email: String)
@RestController class C {{
    @PostMapping("/x") fun x(@RequestBody r: Req): String {{ {call}; return "ok" }}
}}
'''}


def _scan(files):
    artifacts = scan_snapshot(SourceSnapshot("local/demo", "https://example.invalid/demo", "a" * 40, None,
                                             {"build.gradle.kts": BUILD, **files}), "pair")
    api = next(api for api in artifacts["code_inventory.json"]["apis"] if api["path"] == "/x")
    taint = api["code"]["privacy_taint"]
    graph = artifacts["code_flow.json"]["call_graph"]
    names = {item["id"]: item["function"] for item in graph["functions"]}
    calls = sorted((names[edge["from"]].split(".")[-1], names[edge["to"]].split(".")[-1]) for edge in graph["edges"])
    return (taint["status"], sorted(taint["unresolved"]),
            sorted((f["source"]["field"], f["sink"]["kind"]) for f in taint["findings"]), calls)


EXPECTED = ("complete", [], [("email", "log")], [("x", "auditEmail")])


@pytest.mark.parametrize("files", [
    pytest.param(JAVA, id="java-static-helper"),
    pytest.param(_kotlin("import t.audit.auditEmail"), id="kotlin-explicit-import"),
    pytest.param(_kotlin("import t.audit.*"), id="kotlin-star-import"),
    pytest.param(_kotlin("import t.audit.auditEmail as audited", call="audited(r.email)"), id="kotlin-import-alias"),
    pytest.param(_kotlin("", helper_package="t"), id="kotlin-same-package"),
])
def test_a_top_level_function_call_is_followed_as_the_java_static_call(files):
    assert _scan(files) == EXPECTED


def test_a_member_of_the_class_wins_over_a_top_level_function():
    files = _kotlin("", helper_package="t")
    files["src/main/kotlin/t/C.kt"] = files["src/main/kotlin/t/C.kt"].replace(
        "@RestController class C {", "@RestController class C {\n    fun auditEmail(email: String) = Unit")
    status, _, findings, calls = _scan(files)
    assert findings == [] and calls == [("x", "auditEmail")]
    assert status == "complete"                             # the member, which drops the value, is followed


def test_a_private_top_level_function_of_another_file_is_not_taken():
    status, unresolved, findings, calls = _scan(_kotlin("", helper_package="t", private="private "))
    assert (status, unresolved, findings, calls) == ("partial", ["call_target_unresolved"], [], [])


def test_two_imported_functions_of_that_name_stay_unresolved():
    files = {**_kotlin("import t.audit.*\nimport t.other.*"),
             "src/main/kotlin/t/other/More.kt": "package t.other\nfun auditEmail(email: String) {}\n"}
    status, unresolved, findings, calls = _scan(files)
    assert (status, unresolved, findings, calls) == ("partial", ["call_target_unresolved"], [], [])


def test_a_class_with_a_supertype_outside_the_scan_is_a_guess():
    files = _kotlin("import t.audit.auditEmail")
    files["src/main/kotlin/t/C.kt"] = files["src/main/kotlin/t/C.kt"].replace(
        "@RestController class C {", "@RestController class C : org.example.lib.Base() {")
    status, unresolved, findings, calls = _scan(files)
    assert findings == [("email", "log")] and calls == [("x", "auditEmail")]
    assert (status, unresolved) == ("partial", ["call_target_unresolved"])   # Base may have auditEmail


def test_a_camel_case_file_links_with_the_compiler_record():
    helper, caller = "src/main/kotlin/demo/EmailClient.kt", "src/main/kotlin/demo/Notify.kt"
    files = {helper: 'package demo\nfun sendMail(to: String): String = to\n',
             caller: '''package demo
import org.springframework.web.bind.annotation.*
@RestController class Notify {
    @PostMapping("/notify") fun notify(to: String): String = sendMail(to)
}
'''}
    build = {"repository_id": "github.com/acme/demo", "commit": "a" * 40, "module": ".",
             "build_id": "kotlin-ci-42", "artifact_sha256": None}
    provenance = {}
    for path, source in files.items():
        raw = source.encode()
        provenance[path] = {"source_sha256": sha256(raw).hexdigest(),
                            "source_blob_hash": sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()}
    line = 4
    column = files[caller].splitlines()[line - 1].index("sendMail(") + 1
    report = "\n".join(["sade-kotlin-symbols-v2",
                        *(f"F\t{path}\t{item['source_sha256']}" for path, item in provenance.items()),
                        "\t".join(["C", caller, str(line), str(column), provenance[caller]["source_sha256"],
                                   "demo.EmailClientKt", "demo.EmailClientKt",
                                   "sendMail(java.lang.String):java.lang.String", "module"])]) + "\n"
    manifest, attachment = package_compiler_capture(
        build=build, toolchain={"jdk": "21", "spring_boot": "3.3", "build_tool": {"name": "gradle", "version": "8"}},
        source_manifest_sha256=canonical_sha256({path: item["source_sha256"] for path, item in provenance.items()}),
        approved_sources=provenance, raw_report=report.encode(), resolved_gavs=set(),
        approved_dependencies=[], approved_attachments={}, symbol_ref="ci:kotlin")
    assert attachment
    ci = json.dumps({"build": {key: value for key, value in build.items() if key != "repository_id"},
                     "ci": {"manifest": manifest, "attachments": {"ci:kotlin": base64.b64encode(attachment).decode()}}})
    artifacts = scan_snapshot(SourceSnapshot("acme/demo", "https://github.com/acme/demo", build["commit"], None,
                                             {**files, ".sade-ci/sade-ci-input.json": ci}), "scan")
    graph = artifacts["code_flow.json"]["call_graph"]
    names = {item["id"]: item["function"] for item in graph["functions"]}
    assert [(names[edge["to"]], edge.get("compiler_resolved")) for edge in graph["edges"]] == [
        ("EmailClientKt.sendMail", True)]


def test_an_explicit_import_comes_before_the_files_own_function():
    files = {"src/main/kotlin/t/web/Responses.kt": '''package t.web
import java.net.URI
import org.springframework.web.reactive.function.server.ServerResponse.seeOther
fun seeOther(uri: String) = seeOther(URI(uri)).build()
''', "src/main/kotlin/t/C.kt": '''package t
import org.springframework.web.bind.annotation.*
import t.web.seeOther
data class Req(val email: String)
@RestController class C {
    @PostMapping("/x") fun x(@RequestBody r: Req) = seeOther("/done")
}
'''}
    status, unresolved, findings, calls = _scan(files)
    # the inner seeOther(URI) is ServerResponse's, not the file's own seeOther(String) calling itself
    assert (status, unresolved, findings, calls) == ("complete", [], [], [("x", "seeOther")])


def test_top_level_functions_take_only_what_is_left_of_the_call_limit():
    chain = "\n".join(f"    fun m{i}(r: Req) {{ {'m' + str(i + 1) + '(r)' if i < 89 else 'repository.save(Member(r.email))'} }}"
                      for i in range(90))
    helpers = "\n".join(f"fun h{i}() {{ {'h' + str(i + 1) + '()' if i < 29 else ''} }}" for i in range(30))
    files = {"src/main/kotlin/t/Helpers.kt": f"package t\n{helpers}\n", "src/main/kotlin/t/C.kt": f'''package t
import org.springframework.web.bind.annotation.*
import org.springframework.data.jpa.repository.JpaRepository
data class Req(val email: String)
@jakarta.persistence.Entity class Member(@jakarta.persistence.Id val email: String)
interface MemberRepository : JpaRepository<Member, String>
@org.springframework.stereotype.Service class S(private val repository: MemberRepository) {{
{chain}
}}
@RestController class C(private val s: S) {{
    @PostMapping("/x") fun x(@RequestBody r: Req): String {{ h0(); s.m0(r); return "ok" }}
}}
'''}
    artifacts = scan_snapshot(SourceSnapshot("local/demo", "https://example.invalid/demo", "a" * 40, None,
                                             {"build.gradle.kts": BUILD, **files}), "pair")
    edges = artifacts["code_flow.json"]["edges"]
    # the 90 service methods were walked before the helpers came in, so the save at the end is still found
    assert [edge["database"]["operation"] for edge in edges if edge["kind"] == "database_access"] == ["write"]
    functions = {item["function"] for item in artifacts["code_flow.json"]["call_graph"]["functions"]}
    assert "HelpersKt.h0" in functions and "S.m89" in functions
