"""A Kotlin controller can name its paths with Java `static final String` constants (`@GetMapping(Routes.ITEMS)` with
Routes written in Java). Kotlin reads them as the Java controller does; the Java controller's result stays the same."""
import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

BUILD = 'dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }'
ROUTES = '''package t.web;
public final class Routes {
    public static final String BASE = "/api";
    public static final String ITEMS = "/items";
    public static final String DETAIL = ITEMS + "/{id}";
    public interface Admin { String USERS = "/admin/users"; }
}
'''

JAVA = '''package t;
import org.springframework.web.bind.annotation.*;
import t.web.Routes;
import static t.web.Routes.DETAIL;
@RestController
@RequestMapping(Routes.BASE)
class C {
    @GetMapping(Routes.ITEMS) String items() { return "ok"; }
    @GetMapping(DETAIL) String detail() { return "ok"; }
    @PostMapping({Routes.ITEMS + "/bulk", Routes.Admin.USERS}) String bulk() { return "ok"; }
}
'''
KOTLIN = '''package t
import org.springframework.web.bind.annotation.*
import t.web.Routes
import t.web.Routes.DETAIL
@RestController
@RequestMapping(Routes.BASE)
class C {
    @GetMapping(Routes.ITEMS) fun items(): String = "ok"
    @GetMapping(DETAIL) fun detail(): String = "ok"
    @PostMapping(Routes.ITEMS + "/bulk", Routes.Admin.USERS) fun bulk(): String = "ok"
}
'''
EXPECTED = [("GET", "/api/items"), ("GET", "/api/items/{id}"),
            ("POST", "/api/admin/users"), ("POST", "/api/items/bulk")]


def _apis(files):
    artifacts = scan_snapshot(SourceSnapshot("local/demo", "https://example.invalid/demo", "a" * 40, None,
                                             {"build.gradle.kts": BUILD, **files}), "pair")
    return sorted((api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]
                  if api["path"] != "/error")


@pytest.mark.parametrize("language", ["java", "kotlin"])
def test_paths_from_java_constants_are_read_in_java_and_kotlin(language):
    controller = ({"src/main/java/t/C.java": JAVA} if language == "java" else {"src/main/kotlin/t/C.kt": KOTLIN})
    assert _apis({"src/main/java/t/web/Routes.java": ROUTES, **controller}) == sorted(EXPECTED)


def test_a_kotlin_const_built_from_a_java_constant():
    kotlin = '''package t
import org.springframework.web.bind.annotation.*
import t.web.Routes
const val V2 = Routes.BASE + "/v2"
@RestController
class C { @GetMapping("$V2/items") fun items(): String = "ok" }
'''
    assert _apis({"src/main/java/t/web/Routes.java": ROUTES, "src/main/kotlin/t/C.kt": kotlin}) == [
        ("GET", "/api/v2/items")]


def test_a_kotlin_constant_wins_over_a_java_one_of_the_same_name():
    kotlin_routes = '''package t.web
object Routes { const val BASE = "/kt" ; const val ITEMS = "/kt-items" }
'''
    files = {"src/main/java/t/web/Routes.java": ROUTES, "src/main/kotlin/t/web/KtRoutes.kt": kotlin_routes,
             "src/main/kotlin/t/C.kt": '''package t
import org.springframework.web.bind.annotation.*
import t.web.Routes
@RestController
class C { @GetMapping(Routes.ITEMS) fun items(): String = "ok" }
'''}
    assert _apis(files) == [("GET", "/kt-items")]


def test_an_unknown_constant_stays_unresolved():
    kotlin = '''package t
import org.springframework.web.bind.annotation.*
@RestController
class C { @GetMapping(Missing.ITEMS) fun items(): String = "ok" }
'''
    assert _apis({"src/main/kotlin/t/C.kt": kotlin}) == [("GET", None)]
