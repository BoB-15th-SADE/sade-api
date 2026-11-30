"""A library API's registration per deployment environment, from each deployment's mapping snapshot of one build."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import BytesIO
from zipfile import ZipFile

from sade_analysis_worker.mapping import MappingInputs, build_results
from sade_backend.models import ApiCode
from sade_code_worker.analysis.sensitive.validation import validate
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.build_evidence import collect_build_evidence, main

COMMIT = "a" * 40
REPORT = "sade-build-evidence.json"


def _archive(entries: dict) -> bytes:
    out = BytesIO()
    with ZipFile(out, "w") as jar:
        for path, data in entries.items():
            jar.writestr(path, data)
    return out.getvalue()


def _build_file(tmp_path):
    """A Boot JAR whose common-web library holds the handler class lib.Catalog."""
    library = _archive({"lib/Catalog.class": b"class entry",
                        "META-INF/maven/demo/common-web/pom.properties": "groupId=demo\nartifactId=common-web\nversion=1.0\n"})
    jar = tmp_path / "app.jar"
    jar.write_bytes(_archive({"BOOT-INF/lib/common-web-1.0.jar": library}))
    return jar, library


def _mapping(class_name: str, path: str, method: str = "GET") -> dict:
    return {"details": {"handlerMethod": {"className": class_name, "name": "handle", "descriptor": "()V"},
                        "requestMappingConditions": {"methods": [method], "patterns": [path]}}}


def _export(*mappings) -> dict:
    return {"contexts": {"application": {"mappings": {"dispatcherServlets": {"dispatcherServlet": list(mappings)}}}}}


def _scan(files: dict):
    artifacts = scan_snapshot(SourceSnapshot("example/shop", "https://github.com/example/shop", COMMIT, None, files), "s1")
    validate("inventory", artifacts["code_inventory.json"])
    return artifacts


def _deploy(jar, service, environment, *paths, run=11):
    report = collect_build_evidence(jar, service, _export(*(_mapping("lib.Catalog", path) for path in paths)),
                                    revision=COMMIT, deployment_version="1.0", environment=environment)
    return f".sade-ci/deploy-{run}/{service}/{REPORT}", json.dumps(report)


def _apis(artifacts):
    inventory = artifacts["code_inventory.json"]
    return ({(api["service"]["name"], api["path"]): api for api in inventory["apis"]},
            {issue["code"]: issue["detail"] for issue in inventory["scan"]["issues"]})


def test_an_api_registered_only_in_dev_is_listed_for_dev_only(tmp_path):
    jar, _ = _build_file(tmp_path)
    artifacts = _scan(dict([_deploy(jar, "shop", "dev", "/status", run=11),
                            _deploy(jar, "shop", "prod", run=12)]))
    apis, issues = _apis(artifacts)
    assert apis[("shop", "/status")]["code"]["environments"] == {"dev": "registered", "prod": "not_registered"}
    assert issues["LIBRARY_API_NOT_IN_ENVIRONMENT"] == "GET /status is registered in dev but not in prod."
    mapped, _ = build_results(MappingInputs("run", code_inventory=artifacts["code_inventory.json"],
                                            code_flow=artifacts["code_flow.json"]))
    code = ApiCode.model_validate(mapped["sade.apis"][0]["sade.code"])
    assert code.environments == {"dev": "registered", "prod": "not_registered"}


def test_an_environment_without_a_snapshot_is_unconfirmed(tmp_path):
    jar, _ = _build_file(tmp_path)
    artifacts = _scan(dict([_deploy(jar, "shop", "dev", "/status", run=11),
                            _deploy(jar, "shop", "prod", "/status", run=12),
                            _deploy(jar, "payments", "dev", "/pay", run=13)]))
    apis, issues = _apis(artifacts)
    assert apis[("shop", "/status")]["code"]["environments"] == {"dev": "registered", "prod": "registered"}
    assert apis[("payments", "/pay")]["code"]["environments"] == {"dev": "registered", "prod": "unconfirmed"}
    assert "payments in prod" in issues["LIBRARY_API_ENVIRONMENT_UNCONFIRMED"]


def test_a_redeployment_to_the_same_environment_uses_the_newest_snapshot(tmp_path):
    jar, _ = _build_file(tmp_path)
    artifacts = _scan(dict([_deploy(jar, "shop", "dev", "/old", run=11),
                            _deploy(jar, "shop", "dev", "/status", run=15)]))
    apis, issues = _apis(artifacts)
    assert [path for _, path in apis] == ["/status"]
    assert "BUILD_EVIDENCE_AMBIGUOUS" not in issues


def test_the_cli_reads_the_deployed_applications_mappings_url(tmp_path, monkeypatch):
    jar, _ = _build_file(tmp_path)
    seen = {}

    class Actuator(BaseHTTPRequestHandler):
        def do_GET(self):
            seen["authorization"] = self.headers.get("Authorization")
            body = json.dumps(_export(_mapping("lib.Catalog", "/status"))).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Actuator)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("SADE_MAPPINGS_AUTHORIZATION", "Bearer deploy-token")
    out = tmp_path / REPORT
    gateway = tmp_path / "gateway.json"
    gateway.write_text('[{"host":"shop.example.com","method":"GET","path":"/shop/status"}]')
    try:
        main(["--jar", str(jar), "--service", "shop", "--revision", COMMIT, "--environment", "prod",
              "--deployment-version", "1.0", "--out", str(out),
              "--image-digest", "sha256:" + "b" * 64, "--config-revision", "release-7",
              "--observed-at", "2026-11-30T12:00:00Z", "--gateway-routes", str(gateway),
              "--mappings-url", f"http://127.0.0.1:{server.server_port}/actuator/mappings"])
    finally:
        server.shutdown()
    report = json.loads(out.read_text())
    assert report["capture"]["environment"] == "prod"
    assert report["capture"]["image_digest"] == "sha256:" + "b" * 64
    assert report["capture"]["config_revision"] == "release-7"
    assert report["capture"]["observed_at"] == "2026-11-30T12:00:00Z"
    assert report["gateway_routes"] == json.loads(gateway.read_text())
    assert [(route["method"], route["path"]) for route in report["library_routes"]] == [("GET", "/status")]
    assert seen["authorization"] == "Bearer deploy-token"
