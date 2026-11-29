"""Build mappings and privacy findings through the dashboard code scan path."""

from hashlib import sha256
from io import BytesIO
import json
from zipfile import ZipFile

import pytest

from sade_analysis_worker.mapping import MappingInputs, build_results
from sade_backend.models import ApiCode
from sade_code_worker.analysis.sensitive.validation import validate
from sade_code_worker.github_source_reader import GitHubSourceReader, SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.build_evidence import collect_build_evidence


JAVA = "src/main/java/sample/ContactController.java"
REPORT = "sade-build-evidence.json"
COMMIT = "a" * 40
LIBRARY = "BOOT-INF/lib/catalog-spring-1.0.jar"


def _archive(entries: dict[str, str | bytes]) -> bytes:
    out = BytesIO()
    with ZipFile(out, "w") as jar:
        for path, data in entries.items():
            jar.writestr(path, data)
    return out.getvalue()


def _mapping(class_name: str, path: str, method: str = "GET") -> dict:
    return {"details": {
        "handlerMethod": {"className": class_name, "name": "handle", "descriptor": "()V"},
        "requestMappingConditions": {"methods": [method], "patterns": [path]},
    }}


def _export(*mappings, flux: bool = False) -> dict:
    kind, dispatcher = ("dispatcherHandlers", "webHandler") if flux else ("dispatcherServlets", "dispatcherServlet")
    return {"contexts": {
        "application": {"mappings": {kind: {dispatcher: list(mappings)}}},
        "management": {
            "parentId": "application",
            "mappings": {kind: {dispatcher: [_mapping("lib.Catalog", "/manage")]}}
        },
    }}


def _build_file(tmp_path):
    nested = _archive({
        "lib/Catalog.class": b"class entry",
        "lib/Ambiguous.class": b"class entry",
        "META-INF/maven/demo/catalog-spring/pom.properties":
            "groupId=demo\nartifactId=catalog-spring\nversion=1.0\n",
    })
    app = tmp_path / "app.jar"
    app.write_bytes(_archive({
        "BOOT-INF/classes/sample/ContactController.class": b"app class",
        "BOOT-INF/classes/lib/Ambiguous.class": b"app class",
        "BOOT-INF/classes/META-INF/build-info.properties":
            "build.group=demo\nbuild.artifact=shop\nbuild.version=2.3\n",
        LIBRARY: nested,
    }))
    return app, nested


def _scan(files: dict):
    snapshot = SourceSnapshot("example/shop", "https://github.com/example/shop", COMMIT, None, files)
    artifacts = scan_snapshot(snapshot, "s1")
    validate("inventory", artifacts["code_inventory.json"])
    return artifacts


def _mapped(artifacts):
    inventory, _ = build_results(MappingInputs(
        "run", code_inventory=artifacts["code_inventory.json"], code_flow=artifacts["code_flow.json"],
    ))
    return {api["sade.path_template"]: api["sade.code"] for api in inventory["sade.apis"]}


@pytest.mark.parametrize("flux", [False, True])
def test_build_metadata_and_unique_library_mapping_flow_into_inventory(tmp_path, flux):
    jar, nested = _build_file(tmp_path)
    report = collect_build_evidence(jar, "shop", _export(
        _mapping("lib.Catalog", "/catalog/{id}"),
        _mapping("lib.Catalog", "/health"),
        _mapping("lib.Ambiguous", "/ambiguous"),
        _mapping("sample.ContactController", "/application"),
        _mapping("lib.Catalog", "/ambiguous-handler"),
        _mapping("lib.AnotherHandler", "/ambiguous-handler"),
        _mapping("lib.Catalog", "/wild/**"),
    flux=flux), revision=COMMIT)
    assert report["build"] == {"sha256": sha256(jar.read_bytes()).hexdigest(), "revision": COMMIT,
                               "group": "demo", "artifact": "shop", "version": "2.3"}
    assert report["dependencies"] == [{"archive": LIBRARY, "sha256": sha256(nested).hexdigest(),
                                       "group": "demo", "artifact": "catalog-spring", "version": "1.0"}]
    artifacts = _scan({
        REPORT: json.dumps(report),
        "src/main/resources/application.yml": "spring:\n  application:\n    name: shop\n",
        JAVA: '@RestController class ContactController { @GetMapping("/health") String health() { return "ok"; } }',
    })
    inventory = artifacts["code_inventory.json"]
    apis = {entry["path"]: entry for entry in inventory["apis"]}
    assert set(apis) == {"/catalog/{id}", "/health"}
    assert "library" not in apis["/health"]["code"]
    code = apis["/catalog/{id}"]["code"]
    assert code["file"] == REPORT and code["line"] is None
    assert code["library"] == {"archive": LIBRARY, "handler": "lib.Catalog#handle", "revision_match": "match",
                               "build_sha256": report["build"]["sha256"], "captures": [report["capture"]]}
    assert inventory["build_evidence"][0]["revision_match"] == "match"
    assert "get" in artifacts["OpenAPI/shop.json"]["paths"]["/catalog/{id}"]
    mapped = ApiCode.model_validate(_mapped(artifacts)["/catalog/{id}"])
    assert mapped.library and mapped.library.archive == LIBRARY


def test_bad_build_report_keeps_source_scan_and_checks_scan_scope():
    assert GitHubSourceReader._wanted("catalog/" + REPORT, "catalog")
    assert not GitHubSourceReader._wanted("catalog/" + REPORT, "orders")
    assert not GitHubSourceReader._wanted("catalog/build/" + REPORT, "catalog")
    artifacts = _scan({
        REPORT: '{"schema_version":1,"bad":"sample-input-should-not-be-echoed"}',
        JAVA: '@RestController class ContactController { @GetMapping("/health") String health() { return "ok"; } }',
    })
    inventory = artifacts["code_inventory.json"]
    assert [api["path"] for api in inventory["apis"]] == ["/health"]
    assert "build_evidence" not in inventory
    assert "BUILD_EVIDENCE_INVALID" in {issue["code"] for issue in inventory["scan"]["issues"]}
    assert "sample-input-should-not-be-echoed" not in json.dumps(inventory)


def test_profiles_preserve_registration_and_join_only_an_exact_deployment_observation(tmp_path):
    jar, _ = _build_file(tmp_path)
    reports = [collect_build_evidence(jar, "shop", export, revision=COMMIT, profile=profile,
                                      deployment_version=version, environment="test", context_path="/shop")
               for profile, version, export in (("off", "1-off", _export()),
                                                 ("on", "1-on", _export(_mapping("lib.Catalog", "/catalog/{id}"))))]
    artifacts = _scan({f"{report['capture']['profile']}/{REPORT}": json.dumps(report) for report in reports})
    inventory = artifacts["code_inventory.json"]
    assert len(inventory["build_evidence"]) == 2
    assert len(inventory["apis"]) == 1
    observations = [
        {"service": "shop", "method": "GET", "path": "/shop/catalog/{id}", "version": version,
         "environment": environment, "log_entries": count, "first_seen": "2026-01-01T00:00:00Z",
         "last_seen": "2026-01-01T00:10:00Z"}
        for version, environment, count in (("1-on", "test", 3), ("1-on", "prod", 7), ("1-off", "test", 5))
    ]
    mapped, _ = build_results(MappingInputs(
        "run", code_inventory=inventory, code_flow=artifacts["code_flow.json"],
        log_inventory={"sade.apis": [], "sade.route_observations": observations},
    ))
    code = ApiCode.model_validate(mapped["sade.apis"][0]["sade.code"])
    assert len(code.library.captures) == 1
    capture = code.library.captures[0]
    assert capture.profile == "on" and capture.observation.log_entries == 3


def test_legacy_report_and_conflicting_captures_remain_distinguishable(tmp_path):
    jar, _ = _build_file(tmp_path)
    report = collect_build_evidence(jar, "shop", _export(_mapping("lib.Catalog", "/catalog")), revision=COMMIT)
    v1 = {key: report[key] for key in ("service", "build", "dependencies", "library_routes")}
    v1["schema_version"] = 1
    inventory = _scan({REPORT: json.dumps(v1)})["code_inventory.json"]
    assert inventory["apis"][0]["code"]["library"]["revision_match"] == "match"

    duplicate = _scan({REPORT: json.dumps(report), f"rebuild/{REPORT}": json.dumps(report)})["code_inventory.json"]
    assert len(duplicate["build_evidence"]) == 1 and len(duplicate["apis"]) == 1

    other = {**report, "capture": {**report["capture"], "mappings_sha256": "0" * 64}}
    conflicting = _scan({REPORT: json.dumps(report), f"rebuild/{REPORT}": json.dumps(other)})["code_inventory.json"]
    assert len(conflicting["build_evidence"]) == 2
    assert not conflicting["apis"]
    assert "BUILD_EVIDENCE_AMBIGUOUS" in {issue["code"] for issue in conflicting["scan"]["issues"]}


def test_stale_build_capture_stays_available_without_registering_an_api(tmp_path):
    jar, _ = _build_file(tmp_path)
    report = collect_build_evidence(jar, "shop", _export(_mapping("lib.Catalog", "/old-catalog")), revision="b" * 40)
    inventory = _scan({REPORT: json.dumps(report)})["code_inventory.json"]
    assert inventory["build_evidence"][0]["revision_match"] == "different"
    assert inventory["build_evidence"][0]["library_routes"][0]["path"] == "/old-catalog"
    assert not inventory["apis"]
    assert "BUILD_EVIDENCE_REVISION_UNVERIFIED" in {issue["code"] for issue in inventory["scan"]["issues"]}


def test_privacy_tracks_values_through_calls_and_distinguishes_a_constant_log():
    artifacts = _scan({JAVA: """
        package sample;
        import org.slf4j.Logger;
        @RestController class ContactController {
          Logger log;
          record Contact(String email, String displayName) {}
          record Receipt(String contact) {}
          @PostMapping("/review") Receipt review(@RequestBody Contact input) {
            String address = input.email();
            writeLog(address);
            return new Receipt(address);
          }
          @PostMapping("/clean") void clean(@RequestBody Contact input) {
            writeLog("sample-fixed-value");
          }
          @PostMapping("/unknown") String unknown(@RequestBody Contact input) {
            return external.format(input.email());
          }
          private void writeLog(String content) { log.info("{}", content); }
        }
    """})
    inventory = artifacts["code_inventory.json"]
    api_code = {api["path"]: api["code"] for api in inventory["apis"]}
    privacy = api_code["/review"]["privacy_taint"]
    assert privacy["status"] == "complete"
    assert {(trace["source"]["field"], trace["sink"]["kind"]) for trace in privacy["findings"]} == {
        ("email", "log"), ("email", "response"),
    }
    log = next(trace for trace in privacy["findings"] if trace["sink"]["kind"] == "log")
    assert log["via"] and log["sink"]["line"] > log["source"]["line"]
    assert api_code["/clean"]["privacy_taint"] == {"status": "complete", "findings": [], "unresolved": []}
    assert api_code["/unknown"]["privacy_taint"]["status"] == "partial"
    assert not api_code["/unknown"]["privacy_taint"]["findings"]
    mapped = ApiCode.model_validate(_mapped(artifacts)["/review"])
    assert mapped.privacy_taint and mapped.privacy_taint.model_dump(exclude_none=True) == privacy
    assert "sample-fixed-value" not in json.dumps(inventory)
