"""A Kotlin file or API the scan fails on, with any exception, costs only that file or API: the file is left as a
KOTLIN_PARSE issue, an API's flow review is partial, a router or call walk is reported, and every other file and API
comes out as it does when nothing fails. The scan is partial, never SCAN_FAILED."""
import pytest
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.spring_boot import (
    functional_routes,
    kotlin_native,
    kotlin_privacy,
)

BUILD = 'dependencies { implementation("org.springframework.boot:spring-boot-starter-webflux") }'
GOOD = '''package t
import org.springframework.web.bind.annotation.*
data class Req(val email: String)
private val log = org.slf4j.LoggerFactory.getLogger("t")
@RestController class Good {
    @PostMapping("/good") fun good(@RequestBody r: Req): String { log.info("e={}", r.email); return r.email }
}
'''
BAD = '''package t
import org.springframework.web.bind.annotation.*
import org.springframework.web.reactive.function.server.*
@RestController class Bad {
    @PostMapping("/bad") fun bad(@RequestBody r: Req): String = r.email
}
class BadRoutes { fun routes() = router { GET("/routed") { ServerResponse.ok().build() } } }
'''
FILES = {"build.gradle.kts": BUILD, "src/main/kotlin/t/Good.kt": GOOD, "src/main/kotlin/t/Bad.kt": BAD}
ERRORS = [RecursionError("deep"), AttributeError("x"), KeyError("k"), IndexError("i")]


def _scan():
    artifacts = scan_snapshot(SourceSnapshot("local/demo", "https://example.invalid/demo", "a" * 40, None, FILES),
                              "demo")
    inventory, flow = artifacts["code_inventory.json"], artifacts["code_flow.json"]
    apis = {api["path"]: api for api in inventory["apis"]}
    edges = [edge for edge in flow["edges"] if any("Good.kt" in step["file"] for step in edge.get("via", []))]
    return apis, edges, {"status": inventory["scan"]["status"],
                         "issues": [*inventory["scan"]["issues"], *flow["scan"]["issues"]]}


def _issues(scan, code):
    return [issue["detail"] for issue in scan["issues"] if issue["code"] == code]


@pytest.fixture(scope="module")
def clean():
    return _scan()


def test_nothing_fails_in_the_clean_scan(clean):
    apis, edges, scan = clean
    assert set(apis) == {"/good", "/bad", "/routed"}
    assert apis["/good"]["code"]["privacy_taint"]["status"] == "complete"
    assert not _issues(scan, "KOTLIN_PARSE") and not _issues(scan, "KOTLIN_ANALYSIS_ERROR")


@pytest.mark.parametrize("error", ERRORS, ids=lambda error: type(error).__name__)
def test_a_file_that_fails_to_parse_costs_only_that_file(monkeypatch, clean, error):
    parse = kotlin_native.parse_file

    def failing(path, content):
        if path.endswith("Bad.kt"):
            raise error
        return parse(path, content)

    monkeypatch.setattr(kotlin_native, "parse_file", failing)
    apis, edges, scan = _scan()
    assert set(apis) == {"/good"}
    assert apis["/good"] == clean[0]["/good"] and edges == clean[1]
    assert [detail.split(":")[0] for detail in _issues(scan, "KOTLIN_PARSE")] == [
        "Kotlin parse error in src/main/kotlin/t/Bad.kt"]
    assert scan["status"] == "partial"


@pytest.mark.parametrize("error", ERRORS, ids=lambda error: type(error).__name__)
def test_an_api_whose_flow_review_fails_alone_is_partial(monkeypatch, clean, error):
    analyze = kotlin_privacy.KotlinPrivacy.analyze

    def failing(self, owner, method, route, controller):
        if method.name == "bad":
            raise error
        return analyze(self, owner, method, route, controller)

    monkeypatch.setattr(kotlin_privacy.KotlinPrivacy, "analyze", failing)
    apis, edges, scan = _scan()
    assert apis["/bad"]["code"]["privacy_taint"] == {"status": "partial", "findings": [],
                                                     "unresolved": ["kotlin_analysis_error"]}
    assert apis["/good"] == clean[0]["/good"] and apis["/routed"] == clean[0]["/routed"] and edges == clean[1]


@pytest.mark.parametrize("error", ERRORS, ids=lambda error: type(error).__name__)
def test_a_router_that_fails_to_read_is_reported(monkeypatch, clean, error):
    routes = functional_routes._kotlin_routes

    def failing(owner, classes, constants):
        if owner.name == "BadRoutes":
            raise error
        return routes(owner, classes, constants)

    monkeypatch.setattr(functional_routes, "_kotlin_routes", failing)
    apis, edges, scan = _scan()
    assert set(apis) == {"/good", "/bad"}
    assert apis["/good"] == clean[0]["/good"] and apis["/bad"] == clean[0]["/bad"] and edges == clean[1]
    assert any("BadRoutes" in detail for detail in _issues(scan, "FUNCTIONAL_ROUTE_UNRESOLVED"))
    assert scan["status"] == "partial"


@pytest.mark.parametrize("error", ERRORS, ids=lambda error: type(error).__name__)
def test_a_call_walk_that_fails_costs_only_that_function(monkeypatch, clean, error):
    calls = kotlin_native.calls

    def failing(node, source):
        if b"fun bad(" in source[node.parent.start_byte:node.parent.end_byte] if node.parent else False:
            raise error
        return calls(node, source)

    monkeypatch.setattr(kotlin_native, "calls", failing)
    apis, edges, scan = _scan()
    assert set(apis) == set(clean[0])
    assert apis["/good"] == clean[0]["/good"] and edges == clean[1]
    assert any("Bad.kt" in detail for detail in _issues(scan, "KOTLIN_ANALYSIS_ERROR"))
    assert scan["status"] == "partial"
