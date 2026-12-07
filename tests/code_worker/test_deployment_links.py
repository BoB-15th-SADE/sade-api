"""An outside URL is joined to the deployment its gateway rule forwards to, by environment and forwarded address."""

import json
from io import BytesIO
from zipfile import ZipFile

import pytest

from sade_code_worker.analysis.sensitive.validation import validate
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.build_evidence import collect_build_evidence

COMMIT = "a" * 40
SOURCE = {
    "src/main/resources/application.yml": "spring:\n  application:\n    name: order-service\n",
    "src/main/java/shop/App.java": "package shop;\n@org.springframework.boot.autoconfigure.SpringBootApplication\npublic class App {}\n",
    "src/main/java/shop/OrderController.java": (
        "package shop;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class OrderController {\n"
        '  @GetMapping("/orders/{id}") public String get(@PathVariable String id) { return id; }\n}\n'),
}


def nginx(upstream):
    return ("server {\n  listen 443 ssl;\n  server_name shop.example.com;\n"
            f"  location /shop/ {{ proxy_pass http://{upstream}/; }}\n}}\n")


def deploy(tmp_path, environment, run, *paths, target=None, version="7", build=b"class"):
    jar = tmp_path / "app.jar"
    with ZipFile(jar, "w") as archive:
        archive.writestr("BOOT-INF/classes/shop/OrderController.class", build)
        archive.writestr("BOOT-INF/lib/common-web-1.0.jar", _empty_jar())
    mappings = {"contexts": {"application": {"mappings": {"dispatcherServlets": {"dispatcherServlet": [
        {"details": {"handlerMethod": {"className": "shop.OrderController", "name": "get", "descriptor": "()V"},
                     "requestMappingConditions": {"methods": ["GET"], "patterns": [path]}}} for path in paths]}}}}}
    report = collect_build_evidence(jar, "order-service", mappings, revision=COMMIT, deployment_version=version,
                                    environment=environment, target=target)
    return f".sade-ci/deploy-{run}/{'sade-build-evidence.json'}", json.dumps(report)


def _empty_jar():
    out = BytesIO()
    with ZipFile(out, "w") as archive:
        archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
    return out.getvalue()


def url_of(files):
    artifacts = scan_snapshot(SourceSnapshot("acme/shop", "https://github.com/acme/shop", COMMIT, None, files), "s1")
    validate("inventory", artifacts["code_inventory.json"])
    inventory = artifacts["code_inventory.json"]
    api = next(api for api in inventory["apis"] if api["path"] == "/orders/{id}")
    return api["exposure"]["urls"][0], {issue["code"] for issue in inventory["scan"]["issues"]}


def test_the_prod_rule_reaches_the_prod_deployment_that_registers_the_api(tmp_path):
    files = {**SOURCE, "deploy/prod/nginx.conf": nginx("order-service.shop.svc.cluster.local:8080"),
             **dict([deploy(tmp_path, "dev", 11, "/orders/{id}", target={"namespace": "shop-dev"}),
                     deploy(tmp_path, "prod", 12, "/orders/{id}", target={"namespace": "shop", "port": 8080})])}
    url, _ = url_of(files)
    assert url["route_status"] == "deployed"
    assert url["deployment"]["environment"] == "prod"
    assert url["forward"]["upstream"] == {"host": "order-service.shop.svc.cluster.local", "port": 8080, "namespace": "shop"}


def test_a_deployment_that_does_not_register_the_api_is_reported(tmp_path):
    files = {**SOURCE, "deploy/prod/nginx.conf": nginx("order-service:8080"),
             **dict([deploy(tmp_path, "prod", 12, "/health")])}
    url, issues = url_of(files)
    assert url["route_status"] == "not_deployed"
    assert "GATEWAY_TARGET_NOT_REGISTERED" in issues


def test_without_an_environment_the_forwarded_address_picks_the_deployment(tmp_path):
    files = {**SOURCE, "nginx.conf": nginx("order-service.shop.svc.cluster.local:8080"),
             **dict([deploy(tmp_path, "dev", 11, "/orders/{id}", target={"namespace": "shop-dev"}),
                     deploy(tmp_path, "prod", 12, target={"namespace": "shop"})])}
    url, _ = url_of(files)
    assert (url["route_status"], url["deployment"]["environment"]) == ("not_deployed", "prod")


def test_when_the_deployment_is_not_known_the_path_stands_on_configuration(tmp_path):
    files = {**SOURCE, "nginx.conf": nginx("order-service:8080"),
             **dict([deploy(tmp_path, "dev", 11, "/orders/{id}"), deploy(tmp_path, "prod", 12, "/orders/{id}")])}
    url, _ = url_of(files)
    assert url["route_status"] == "configuration"
    assert "deployment" not in url
    assert url["route_status_reason"] == "the rule names no environment and its address matches no deployment"


def test_the_dashboard_outside_path_carries_the_deployment_status(tmp_path):
    from sade_analysis_worker.mapping import MappingInputs, build_results
    from sade_backend.models import ExternalPath

    files = {**SOURCE, "deploy/prod/nginx.conf": nginx("order-service:8080"),
             **dict([deploy(tmp_path, "prod", 12, "/orders/{id}")])}
    artifacts = scan_snapshot(SourceSnapshot("acme/shop", "https://github.com/acme/shop", COMMIT, None, files), "s1")
    mapped, _ = build_results(MappingInputs("run", code_inventory=artifacts["code_inventory.json"],
                                            code_flow=artifacts["code_flow.json"]))
    api = next(api for api in mapped["sade.apis"] if api["sade.path_template"] == "/orders/{id}")
    paths = [ExternalPath.model_validate(item).model_dump(by_alias=True) for item in api["sade.external_paths"]]
    assert {"path": "/shop/orders/{id}", "from": "code_route", "route_status": "deployed", "environment": "prod"} in paths


def test_a_redeployment_to_the_same_environment_replaces_the_older_one(tmp_path):
    files = {**SOURCE, "deploy/prod/nginx.conf": nginx("order-service:8080"),
             **dict([deploy(tmp_path, "prod", 12, "/health", version="7"),
                     deploy(tmp_path, "prod", 13, "/orders/{id}", version="8")])}
    url, _ = url_of(files)
    assert (url["route_status"], url["deployment"]["deployment_version"]) == ("deployed", "8")


def test_each_environment_may_run_its_own_build_of_the_commit(tmp_path):
    files = {**SOURCE, "deploy/prod/nginx.conf": nginx("order-service:8080"),
             **dict([deploy(tmp_path, "dev", 11, "/orders/{id}", build=b"dev build"),
                     deploy(tmp_path, "prod", 12, "/orders/{id}", build=b"prod build")])}
    url, issues = url_of(files)
    assert url["route_status"] == "deployed"
    assert "BUILD_EVIDENCE_AMBIGUOUS" not in issues


def test_cd_evidence_links_only_to_the_same_ci_jar(tmp_path):
    path, raw = deploy(tmp_path, "prod", 12, "/orders/{id}")
    cd = json.loads(raw)
    ci = collect_build_evidence(tmp_path / "app.jar", "order-service", revision=COMMIT)
    cd["capture"].update(image_digest="sha256:" + "b" * 64, config_revision="release-7",
                         observed_at="2026-11-30T12:00:00Z")
    cd["gateway_routes"] = [{"host": "shop.example.com", "method": "GET", "path": "/shop/orders/{id}"}]
    files = {**SOURCE, "deploy/prod/nginx.conf": nginx("order-service:8080"),
             ".sade-ci/sade-build-evidence.json": json.dumps(ci), path: json.dumps(cd)}

    snapshot = SourceSnapshot("acme/shop", "https://github.com/acme/shop", COMMIT, None, files)
    inventory = scan_snapshot(snapshot, "s1")["code_inventory.json"]
    validate("inventory", inventory)
    evidence = next(item for item in inventory["build_evidence"] if item["file"] == path)
    assert evidence["ci_build_match"] == "match"
    assert evidence["registered_routes"] == [{"method": "GET", "path": "/orders/{id}"}]
    assert evidence["gateway_routes"] == cd["gateway_routes"]
    url = next(api for api in inventory["apis"] if api["path"] == "/orders/{id}")["exposure"]["urls"][0]
    assert url["route_status"] == "deployed"
    assert url["gateway_observation"] == {"host": "shop.example.com", "observed_at": "2026-11-30T12:00:00Z"}

    cd["gateway_routes"][0]["host"] = "another.example.com"
    unrelated_url, _ = url_of({**files, path: json.dumps(cd)})
    assert unrelated_url["route_status"] == "deployed"
    assert "gateway_observation" not in unrelated_url

    cd["build"]["sha256"] = "c" * 64
    url, issues = url_of({**files, path: json.dumps(cd)})
    assert url["route_status"] == "configuration"
    assert "gateway_observation" not in url
    assert "DEPLOYMENT_BUILD_MISMATCH" in issues

    url, issues = url_of({name: text for name, text in files.items() if name != ".sade-ci/sade-build-evidence.json"})
    assert url["route_status"] == "configuration"
    assert "DEPLOYMENT_BUILD_UNVERIFIED" in issues


def test_a_scoped_scan_ignores_another_services_workflow_report(tmp_path):
    path, report = deploy(tmp_path, "prod", 12, "/orders/{id}", "/pay")
    other = json.loads(report)
    other["service"] = "payment-service"
    files = {**{f"order/{name}": text for name, text in SOURCE.items()},
             path: report, ".sade-ci/deploy-13/sade-build-evidence.json": json.dumps(other)}
    artifacts = scan_snapshot(SourceSnapshot("acme/shop", "https://github.com/acme/shop", COMMIT, "order", files), "s2")
    inventory = artifacts["code_inventory.json"]
    assert {api["service"]["name"] for api in inventory["apis"]} == {"order-service"}
    assert "BUILD_EVIDENCE_OUT_OF_SCOPE" in {issue["code"] for issue in inventory["scan"]["issues"]}


@pytest.mark.parametrize("case", ["declared_alias", "scoped_alias", "unrelated_name", "shared_module", "shared_build",
                                  "exact_shared_module", "exact_shared_build", "wrong_jar", "unverified_module"])
def test_indexed_deployment_links_a_declared_alias_to_its_application(tmp_path, case):
    evidence_name = ("warehouse" if case == "unrelated_name" else
                     "orders-observed" if case.startswith("exact_") else "order-service")
    path, raw = deploy(tmp_path, "prod", 12, "/orders/{id}")
    cd = json.loads(raw)
    cd["service"] = evidence_name
    ci = collect_build_evidence(tmp_path / "app.jar", evidence_name, revision=COMMIT)
    if case == "wrong_jar":
        cd["build"]["sha256"] = "b" * 64
    ci_path = ".sade-ci/modules/order/sade-build-evidence.json"
    files = {**{f"order/{name}": text for name, text in SOURCE.items()},
             "docker-compose.yml": "services:\n  orders:\n    build: ./order\n    environment:\n      OTEL_SERVICE_NAME: orders-observed\n",
             "deploy/prod/nginx.conf": nginx("orders:8080"), ci_path: json.dumps(ci), path: json.dumps(cd)}
    if case.endswith("shared_module"):
        files["order/src/main/java/shop/Other.java"] = SOURCE["src/main/java/shop/App.java"].replace("class App", "class Other")
    modules = {} if case == "unverified_module" else {ci_path: "order"}
    if case.endswith("shared_build"):
        duplicate_ci = ".sade-ci/modules/warehouse/sade-build-evidence.json"
        files[duplicate_ci] = files[ci_path]
        modules[duplicate_ci] = "warehouse"
    snapshot = SourceSnapshot("acme/shop", "https://github.com/acme/shop", COMMIT,
                              "order" if case == "scoped_alias" else None, files,
                              verified_build_modules=modules)
    inventory = scan_snapshot(snapshot, "s1")["code_inventory.json"]
    validate("inventory", inventory)
    api = next(api for api in inventory["apis"] if api["path"] == "/orders/{id}" and api["service"]["name"] == "orders-observed")
    evidence = next(row for row in inventory["build_evidence"] if row["file"] == path)
    assert evidence["service"] == evidence_name
    assert evidence["ci_build_match"] == ("different" if case == "wrong_jar" else "match")
    registered = case in {"declared_alias", "scoped_alias"} or case.startswith("exact_")
    assert evidence.get("resolved_service") == ("orders-observed" if case.endswith("_alias") else None)
    unresolved = "BUILD_EVIDENCE_SERVICE_UNRESOLVED" in {issue["code"] for issue in inventory["scan"]["issues"]}
    assert unresolved is (case in {"shared_module", "shared_build", "unrelated_name"})
    assert (api["code"].get("environments", {}).get("prod") == "registered") is registered
    assert (api["exposure"]["urls"][0].get("route_status") == "deployed") is registered
