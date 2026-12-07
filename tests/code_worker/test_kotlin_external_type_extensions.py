"""Extension functions on a type outside the scan (`fun String.normalized()`): the call graph and the personal data
flow reach them as they reach the Java static helper the extension compiles to."""
import pytest
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

BUILD = 'dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }'

JAVA = {
    "src/main/java/t/text/Text.java": '''package t.text;
public final class Text {
    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger("t");
    public static String normalized(String value) { return value.trim().toLowerCase(); }
    public static String audited(String value) { log.info("e={}", value); return value; }
    public static String both(String value) { return audited(normalized(value)); }
}
''',
    "src/main/java/t/C.java": '''package t;
import org.springframework.web.bind.annotation.*;
import t.text.Text;
class Req { public String email; }
@RestController class C {
    @PostMapping("/x") String x(@RequestBody Req r) { return Text.normalized(r.email); }
    @PostMapping("/y") String y(@RequestBody Req r) { Text.audited(r.email); return "ok"; }
    @PostMapping("/z") String z(@RequestBody Req r) { return Text.both(r.email); }
}
''',
}


def _kotlin(import_line="import t.text.*"):
    return {
        "src/main/kotlin/t/text/Text.kt": '''package t.text
private val log = org.slf4j.LoggerFactory.getLogger("t")
fun String.normalized(): String = trim().lowercase()
fun String.audited(): String { log.info("e={}", this); return this }
fun String.both(): String = normalized().audited()
''',
        "src/main/kotlin/t/C.kt": f'''package t
import org.springframework.web.bind.annotation.*
{import_line}
data class Req(val email: String)
@RestController class C {{
    @PostMapping("/x") fun x(@RequestBody r: Req): String = r.email.normalized()
    @PostMapping("/y") fun y(@RequestBody r: Req): String {{ r.email.audited(); return "ok" }}
    @PostMapping("/z") fun z(@RequestBody r: Req): String = r.email.both()
}}
'''}


def _scan(files):
    artifacts = scan_snapshot(SourceSnapshot("local/demo", "https://example.invalid/demo", "a" * 40, None,
                                             {"build.gradle.kts": BUILD, **files}), "pair")
    taint = {}
    for api in artifacts["code_inventory.json"]["apis"]:
        result = api["code"]["privacy_taint"]
        taint[api["path"]] = (result["status"], sorted((f["source"]["field"], f["sink"]["kind"])
                                                       for f in result["findings"]))
    graph = artifacts["code_flow.json"]["call_graph"]
    names = {item["id"]: item["function"].split(".")[-1] for item in graph["functions"]}
    return taint, sorted((names[edge["from"]], names[edge["to"]]) for edge in graph["edges"])


EXPECTED = ({"/x": ("complete", [("email", "response")]), "/y": ("complete", [("email", "log")]),
             "/z": ("complete", [("email", "log"), ("email", "response")])},
            [("both", "audited"), ("both", "normalized"), ("x", "normalized"), ("y", "audited"), ("z", "both")])


@pytest.mark.parametrize("files", [
    pytest.param(JAVA, id="java-static-helper"),
    pytest.param(_kotlin(), id="kotlin-star-import"),
    pytest.param(_kotlin("import t.text.normalized\nimport t.text.audited\nimport t.text.both"), id="kotlin-import"),
])
def test_extensions_of_an_outside_type_are_followed_as_java_static_helpers(files):
    assert _scan(files) == EXPECTED


def test_two_visible_extensions_of_the_same_name_are_not_guessed_between():
    files = {**_kotlin("import t.text.*\nimport t.other.*"),
             "src/main/kotlin/t/other/More.kt": "package t.other\nfun String.normalized(): String = this\n"}
    _, calls = _scan(files)
    assert ("x", "normalized") not in calls
    assert ("y", "audited") in calls


def test_an_extension_of_another_type_is_not_taken():
    files = _kotlin()
    files["src/main/kotlin/t/text/Text.kt"] = files["src/main/kotlin/t/text/Text.kt"].replace(
        "fun String.normalized()", "fun Int.normalized()")
    _, calls = _scan(files)
    assert ("x", "normalized") not in calls
