"""Tests for environment-specific library API build_status and issue code distinction."""
from dataclasses import dataclass, field
from sade_code_worker.scan.library_routes import apply_library_routes


@dataclass
class FakeAnalysis:
    apis: list = field(default_factory=list)
    inventory_issues: list = field(default_factory=list)
    openapi_meta: list = field(default_factory=list)
    api_history_eligible: list = field(default_factory=list)


def _api(service, method, path, registration=None):
    return {"service": {"name": service}, "method": method, "path": path,
            "code": {"file": "src/main/java/X.java", "line": 1, "handler": "X#m",
                     "access": None, **({"registration": registration} if registration else {})},
            "fields": {"request": {"parameters": None, "body": {"state": "unresolved"}}, "responses": None}}


def _report(service, routes, capture_sha=None):
    report = {"service": service, "library_routes": routes, "dependencies": [],
              "build": {"sha256": "abc"}}
    if capture_sha:
        report["capture"] = {"mappings_sha256": capture_sha}
    return report


def test_confirmed_api_gets_build_status():
    """An API inferred from source that also appears in the build capture gets build_status=confirmed."""
    analysis = FakeAnalysis(
        apis=[_api("svc", "GET", "/actuator/health",
                   registration={"kind": "library-generated", "library": "spring-boot-error"})],
        openapi_meta=[{}],
        api_history_eligible=[False],
    )
    reports = [("report.json", _report("svc", [
        {"method": "GET", "path": "/actuator/health", "handler": "X#m", "archive": "dep.jar"},
    ], capture_sha="sha256hash"))]
    apply_library_routes(analysis, reports, revision_match="match")
    assert analysis.apis[0]["code"]["build_status"] == "confirmed"
    assert analysis.apis[0]["code"]["library"]["archive"] == "dep.jar"


def test_unconfirmed_api_gets_build_status_and_issue():
    """An API inferred from source but missing from build capture gets build_status=unconfirmed."""
    analysis = FakeAnalysis(
        apis=[_api("svc", "GET", "/actuator/health",
                   registration={"kind": "library-generated", "library": "spring-boot-error"})],
        openapi_meta=[{}],
        api_history_eligible=[False],
    )
    reports = [("report.json", _report("svc", [], capture_sha="sha256hash"))]
    apply_library_routes(analysis, reports, revision_match="match")
    assert analysis.apis[0]["code"]["build_status"] == "unconfirmed"
    codes = {i["code"] for i in analysis.inventory_issues}
    assert "LIBRARY_API_NOT_IN_BUILD" in codes


def test_profile_dependent_api_gets_distinct_issue_code():
    """An unconfirmed API whose registration has profile settings gets LIBRARY_API_PROFILE_DEPENDENT."""
    analysis = FakeAnalysis(
        apis=[_api("svc", "GET", "/actuator/health",
                   registration={"kind": "library-generated", "library": "spring-boot-error",
                                 "settings": [{"key": "spring.profiles.active", "value": "prod"}]})],
        openapi_meta=[{}],
        api_history_eligible=[False],
    )
    reports = [("report.json", _report("svc", [], capture_sha="sha256hash"))]
    apply_library_routes(analysis, reports, revision_match="match")
    assert analysis.apis[0]["code"]["build_status"] == "unconfirmed"
    codes = {i["code"] for i in analysis.inventory_issues}
    assert "LIBRARY_API_PROFILE_DEPENDENT" in codes
    assert "LIBRARY_API_NOT_IN_BUILD" not in codes


def test_profile_in_settings_via_on_profile():
    """Registration with spring.config.activate.on-profile is also profile-dependent."""
    analysis = FakeAnalysis(
        apis=[_api("svc", "GET", "/actuator/health",
                   registration={"kind": "library-generated", "library": "spring-boot-error",
                                 "settings": [{"key": "spring.config.activate.on-profile", "value": "dev"}]})],
        openapi_meta=[{}],
        api_history_eligible=[False],
    )
    reports = [("report.json", _report("svc", [], capture_sha="sha256hash"))]
    apply_library_routes(analysis, reports, revision_match="match")
    codes = {i["code"] for i in analysis.inventory_issues}
    assert "LIBRARY_API_PROFILE_DEPENDENT" in codes


def test_profile_in_settings_via_profile_key():
    """Registration with a profile key on the setting itself is profile-dependent."""
    analysis = FakeAnalysis(
        apis=[_api("svc", "GET", "/actuator/health",
                   registration={"kind": "library-generated", "library": "spring-boot-error",
                                 "settings": [{"key": "management.endpoints.web.exposure.include",
                                               "profile": "staging"}]})],
        openapi_meta=[{}],
        api_history_eligible=[False],
    )
    reports = [("report.json", _report("svc", [], capture_sha="sha256hash"))]
    apply_library_routes(analysis, reports, revision_match="match")
    codes = {i["code"] for i in analysis.inventory_issues}
    assert "LIBRARY_API_PROFILE_DEPENDENT" in codes


def test_no_capture_means_no_build_status():
    """Without a build capture, no build_status is set at all."""
    analysis = FakeAnalysis(
        apis=[_api("svc", "GET", "/actuator/health",
                   registration={"kind": "library-generated", "library": "spring-boot-error"})],
        openapi_meta=[{}],
        api_history_eligible=[False],
    )
    reports = [("report.json", _report("svc", []))]
    apply_library_routes(analysis, reports, revision_match="match")
    assert "build_status" not in analysis.apis[0]["code"]
    assert not analysis.inventory_issues


def test_new_api_from_capture_only_gets_library_field():
    """An API present only in the build capture (not inferred from source) is appended with library data."""
    analysis = FakeAnalysis()
    reports = [("report.json", _report("svc", [
        {"method": "POST", "/error": "/error", "path": "/error", "handler": "ErrorCtrl#handle", "archive": "boot.jar"},
    ], capture_sha="sha256hash"))]
    apply_library_routes(analysis, reports, revision_match="match")
    assert len(analysis.apis) == 1
    assert analysis.apis[0]["code"]["library"]["archive"] == "boot.jar"
    codes = {i["code"] for i in analysis.inventory_issues}
    assert "LIBRARY_MAPPING_SCOPE_LIMITED" in codes


def test_basic_error_controller_confirms_the_error_api():
    """BasicErrorController maps /error with no methods, once plain (error) and once for text/html (errorHtml):
    the build confirms the source's /error and adds no API for the other methods."""
    from sade_code_worker.scan.library_routes import extract_library_routes

    controller = "org.springframework.boot.autoconfigure.web.servlet.error.BasicErrorController"

    def mapping(name, produces):
        return {"handler": f"{controller}#{name}", "details": {
            "handlerMethod": {"className": controller, "name": name},
            "requestMappingConditions": {"consumes": [], "headers": [], "methods": [], "params": [],
                                         "patterns": ["/error"], "produces": produces}}}

    mappings = {"contexts": {"application": {"parentId": None, "mappings": {"dispatcherServlets": {
        "dispatcherServlet": [mapping("errorHtml", [{"mediaType": "text/html", "negated": False}]),
                              mapping("error", [])]}}}}}
    routes = extract_library_routes(mappings, {controller: "BOOT-INF/lib/spring-boot-autoconfigure.jar"})
    assert ("GET", "/error", f"{controller}#error") in {(r["method"], r["path"], r["handler"]) for r in routes}
    assert {r["method"] for r in routes} == {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}

    analysis = FakeAnalysis(
        apis=[_api("svc", "GET", "/error", registration={"kind": "library-generated", "library": "spring-boot-error",
                                                          "all_methods": True})],
        openapi_meta=[{}], api_history_eligible=[False])
    apply_library_routes(analysis, [("report.json", _report("svc", routes, capture_sha="sha256hash"))],
                         revision_match="match")
    assert len(analysis.apis) == 1
    assert analysis.apis[0]["code"]["build_status"] == "confirmed"
    assert analysis.apis[0]["code"]["library"]["handler"] == f"{controller}#error"
    assert not {i["code"] for i in analysis.inventory_issues} & {"LIBRARY_API_NOT_IN_BUILD", "LIBRARY_MAPPING_SCOPE_LIMITED"}


def test_library_and_application_handlers_on_one_route_stay_unattributed():
    """Narrowed variants count as one route only within one library class; another class on the key is a collision."""
    from sade_code_worker.scan.library_routes import extract_library_routes

    def mapping(cls, name, produces):
        return {"details": {"handlerMethod": {"className": cls, "name": name},
                            "requestMappingConditions": {"methods": ["GET"], "patterns": ["/docs"], "produces": produces}}}

    mappings = {"contexts": {"application": {"parentId": None, "mappings": {"dispatcherServlets": {
        "dispatcherServlet": [mapping("lib.Docs", "get", []), mapping("app.Docs", "html", ["text/html"])]}}}}}
    assert extract_library_routes(mappings, {"lib.Docs": "BOOT-INF/lib/lib.jar"}) == []


def test_actuator_endpoints_from_a_real_capture_are_kept_and_only_mappings_is_dropped():
    """Every actuator endpoint is served by one OperationHandler class; only the mappings export itself is left out."""
    from sade_code_worker.scan.library_routes import extract_library_routes, extract_registered_routes

    handler = "org.springframework.boot.actuate.endpoint.web.servlet.AbstractWebMvcEndpointHandlerMapping$OperationHandler"

    def endpoint(name):
        return {"handler": f"Actuator web endpoint '{name}'", "details": {
            "handlerMethod": {"className": handler, "name": "handle"},
            "requestMappingConditions": {"methods": ["GET"], "patterns": [f"/actuator/{name}"],
                                         "produces": [{"mediaType": "application/json", "negated": False}]}}}

    mappings = {"contexts": {"application": {"parentId": None, "mappings": {"dispatcherServlets": {
        "dispatcherServlet": [endpoint("health"), endpoint("env"), endpoint("mappings")]}}}}}
    routes = extract_library_routes(mappings, {handler: "BOOT-INF/lib/spring-boot-actuator.jar"})
    assert {r["path"] for r in routes} == {"/actuator/health", "/actuator/env"}
    assert {r["path"] for r in extract_registered_routes(mappings)} == {"/actuator/health", "/actuator/env"}

    analysis = FakeAnalysis(
        apis=[_api("svc", "GET", "/actuator/health", registration={"kind": "library-generated", "library": "actuator"})],
        openapi_meta=[{}], api_history_eligible=[False])
    apply_library_routes(analysis, [("report.json", _report("svc", routes, capture_sha="sha256hash"))],
                         revision_match="match")
    assert analysis.apis[0]["code"]["build_status"] == "confirmed"


def test_captures_that_disagree_on_a_source_inferred_handler_are_reported():
    route = {"method": "GET", "path": "/actuator/health", "archive": "BOOT-INF/lib/a.jar"}
    analysis = FakeAnalysis(
        apis=[_api("svc", "GET", "/actuator/health", registration={"kind": "library-generated", "library": "actuator"})],
        openapi_meta=[{}], api_history_eligible=[False])
    apply_library_routes(analysis, [("a.json", _report("svc", [{**route, "handler": "a.A#h"}], capture_sha="s1")),
                                    ("b.json", _report("svc", [{**route, "handler": "b.B#h"}], capture_sha="s2"))],
                         revision_match="match")
    assert "build_status" not in analysis.apis[0]["code"]
    assert "LIBRARY_MAPPING_AMBIGUOUS" in {issue["code"] for issue in analysis.inventory_issues}


def test_another_version_of_the_same_library_in_another_environment_still_confirms():
    route = {"method": "GET", "path": "/actuator/health", "handler": "a.A#h"}
    analysis = FakeAnalysis(
        apis=[_api("svc", "GET", "/actuator/health", registration={"kind": "library-generated", "library": "actuator"})],
        openapi_meta=[{}], api_history_eligible=[False])
    apply_library_routes(analysis, [("a.json", _report("svc", [{**route, "archive": "BOOT-INF/lib/a-1.0.jar"}], capture_sha="s1")),
                                    ("b.json", _report("svc", [{**route, "archive": "BOOT-INF/lib/a-1.1.jar"}], capture_sha="s2"))],
                         revision_match="match")
    assert analysis.apis[0]["code"]["build_status"] == "confirmed"
