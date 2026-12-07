"""Kotlin 2.x syntax tree-sitter-kotlin 1.1.0 does not read (#87): a multi-dollar string ($$"..") or a context
parameter (context(ctx: Foo)) in a file used to drop every class in it, so @EnableMethodSecurity was lost and
@PreAuthorize APIs went from "authentication declared" to unknown. The file is now read: a multi-dollar string as the
string it means, a context clause blanked and reported as KOTLIN_SYNTAX_UNREAD. Each result is compared with Java."""
import pytest
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

BUILD = ('dependencies { implementation("org.springframework.boot:spring-boot-starter-web")\n'
         '    implementation("org.springframework.boot:spring-boot-starter-security") }')
KOTLIN_CONTROLLER = '''package t
import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.security.access.prepost.PreAuthorize
import org.springframework.web.bind.annotation.*
@SpringBootApplication class App
@RestController class AdminController {
    @PreAuthorize("hasRole('ADMIN')") @GetMapping("/admin/users") fun users(): String = "ok"
    @GetMapping("/open") fun open(): String = "ok"
}
'''
JAVA = {"src/main/java/t/AdminController.java": '''package t;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
@SpringBootApplication class App {}
@RestController class AdminController {
    @PreAuthorize("hasRole('ADMIN')") @GetMapping("/admin/users") String users() { return "ok"; }
    @GetMapping("/open") String open() { return "ok"; }
}
''', "src/main/java/t/SecurityConfiguration.java": '''package t;
import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
@Configuration @EnableMethodSecurity class SecurityConfiguration {
    private final String pattern = "/api/${id}";
}
'''}
SECURITY_HEAD = '''package t
import org.springframework.context.annotation.*
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity
'''
KOTLIN_SECURITY = {
    "multi_dollar": SECURITY_HEAD + '''@Configuration
@EnableMethodSecurity
class SecurityConfiguration {
    private val pattern = $$"/api/${id}"
    private val text = $$"""
        value: $${pattern} and ${literal}
    """
}
''',
    "context_parameters": SECURITY_HEAD + '''interface Raise<E>
class Foo
context(_: Raise<String>)
fun check(): Int = 1
@Configuration
@EnableMethodSecurity
class SecurityConfiguration {
    context(ctx: Foo)
    fun helper(): String = "x"
}
''',
}


def _scan(files):
    artifacts = scan_snapshot(SourceSnapshot("local/demo", "https://example.invalid/demo", "a" * 40, None,
                                             {"build.gradle.kts": BUILD, **files}), "demo")
    inventory = artifacts["code_inventory.json"]
    auth = {api["path"]: api["code"].get("auth_evidence") for api in inventory["apis"]
            if api["path"] in ("/admin/users", "/open")}
    for evidence in auth.values():
        for item in (evidence or {}).get("declarations", []):
            item["source"].pop("line")
            item["source"]["file"] = item["source"]["file"].rsplit("/", 1)[-1].split(".")[0]
    return auth, [(issue["code"], issue["detail"]) for issue in inventory["scan"]["issues"]
                  if issue["code"].startswith("KOTLIN")]


@pytest.mark.parametrize("name", sorted(KOTLIN_SECURITY))
def test_the_method_security_file_is_read_as_java_reads_it(name):
    java, _ = _scan(JAVA)
    kotlin, issues = _scan({"src/main/kotlin/t/AdminController.kt": KOTLIN_CONTROLLER,
                            "src/main/kotlin/t/SecurityConfiguration.kt": KOTLIN_SECURITY[name]})
    assert kotlin == java
    assert kotlin["/admin/users"]["mode"] == "required"
    assert not [code for code, _ in issues if code == "KOTLIN_PARSE"]


def test_context_parameters_are_reported_where_they_are_not_read():
    _, issues = _scan({"src/main/kotlin/t/AdminController.kt": KOTLIN_CONTROLLER,
                       "src/main/kotlin/t/SecurityConfiguration.kt": KOTLIN_SECURITY["context_parameters"]})
    assert issues == [("KOTLIN_SYNTAX_UNREAD", "Kotlin context parameters in src/main/kotlin/t/SecurityConfiguration.kt "
                                               "are not read (lines 6, 11): context(_: Raise<String>) and 1 more")]


def test_without_the_security_file_the_api_is_unknown_as_before():
    # the case #87 saw: method security not known to be on, so the @PreAuthorize verdict is held back
    auth, _ = _scan({"src/main/kotlin/t/AdminController.kt": KOTLIN_CONTROLLER})
    assert auth["/admin/users"]["mode"] == "unknown"


def _paths(files):
    artifacts = scan_snapshot(SourceSnapshot("local/demo", "https://example.invalid/demo", "a" * 40, None,
                                             {"build.gradle.kts": BUILD, **files}), "demo")
    return sorted(api["path"] for api in artifacts["code_inventory.json"]["apis"]
                  if api["code"]["file"].rsplit("/", 1)[-1] in ("C.kt", "C.java"))


def test_a_multi_dollar_string_reads_as_the_value_kotlin_builds():
    kotlin = _paths({"src/main/kotlin/t/C.kt": '''package t
import org.springframework.web.bind.annotation.*
const val BASE = "/v1"
@RestController class C {
    @GetMapping($$"$$BASE/items") fun items() = "ok"
    @GetMapping($$"$BASE/text") fun text() = "ok"
    @GetMapping($$"""$$BASE/raw/${x}""") fun raw() = "ok"
    @GetMapping($$"$$$BASE/money") fun money() = "ok"
}
'''})
    java = _paths({"src/main/java/t/C.java": '''package t;
import org.springframework.web.bind.annotation.*;
@RestController class C {
    static final String BASE = "/v1";
    @GetMapping(BASE + "/items") String items() { return "ok"; }
    @GetMapping("$BASE/text") String text() { return "ok"; }
    @GetMapping(BASE + "/raw/${x}") String raw() { return "ok"; }
    @GetMapping("$" + BASE + "/money") String money() { return "ok"; }
}
'''})
    assert kotlin == java == ["/$/v1/money", "/$BASE/text", "/v1/items", "/v1/raw/${x}"]


def test_a_file_still_unreadable_is_reported_as_before():
    _, issues = _scan({"src/main/kotlin/t/AdminController.kt": KOTLIN_CONTROLLER,
                       "src/main/kotlin/t/Broken.kt": 'package t\nval s = $$"never closed\nclass X {\n'})
    assert ("KOTLIN_PARSE", "Kotlin parse error in src/main/kotlin/t/Broken.kt") in issues
