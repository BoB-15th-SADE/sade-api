"""A8: an application read with its external configuration repository (Spring Cloud Config git backend)."""

import json
from dataclasses import dataclass, field

from sade_code_worker.config_repository import attach_config_repository
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

APP = {
    "order-service/pom.xml": ("<project><artifactId>order-service</artifactId><dependencies><dependency>"
                              "<groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId>"
                              "</dependency></dependencies></project>"),
    "order-service/src/main/resources/application.yml": (
        "spring:\n  application:\n    name: order-service\nserver:\n  servlet:\n    context-path: /local\n"),
    "order-service/src/main/java/shop/App.java": (
        "package shop;\n@org.springframework.boot.autoconfigure.SpringBootApplication\npublic class App {}\n"),
    "order-service/src/main/java/shop/Orders.java": (
        "package shop;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class Orders {\n"
        "  @GetMapping(\"/orders\") public String list() { return \"\"; }\n}\n"),
}
CONFIG = {
    "config/application.yml": "server:\n  servlet:\n    context-path: /shared\n",
    "config/order-service.yml": (
        "server:\n  servlet:\n    context-path: /remote\nspring:\n  datasource:\n"
        "    url: jdbc:postgresql://shop:s3cretpw@db:5432/shop\n    password: s3cretpw\n"),
    "config/order-service-prod.yml": "server:\n  servlet:\n    context-path: /prod\n",
    "config/payment-service.yml": "server:\n  servlet:\n    context-path: /payments\n",
    "config/README.md": "README-MARKER-NOT-A-CONFIG-FILE",
}


@dataclass
class FakeReader:
    """GitHub reader for the configuration repository: what it was asked and what it gives back."""
    files: dict
    fail: Exception | None = None
    asked: list = field(default_factory=list)

    def resolve_branch(self, repo, branch):
        if self.fail:
            raise self.fail
        return "c" * 40

    def read(self, repo, commit, scan_root=None, *, only=None, **_):
        self.asked.append((repo, commit, scan_root))
        files = {path: text for path, text in self.files.items() if only is None or only(path)}
        return SourceSnapshot(repo, "https://github.com/" + repo, commit, scan_root, files)


def _scan(config=None, reader=None, profiles=None):
    snapshot = SourceSnapshot("acme/shop", "https://github.com/acme/shop", "a" * 40, None, dict(APP))
    if config:
        snapshot = attach_config_repository(reader or FakeReader(dict(CONFIG)), snapshot, config)
    return scan_snapshot(snapshot, "scan-config", profiles=profiles)


def _paths(artifacts):
    """The order API's outside path: server.servlet.context-path (OpenAPI servers) + the mapping."""
    servers = artifacts["OpenAPI/order-service.json"].get("servers") or [{"url": ""}]
    return sorted(server["url"].rstrip("/") + "/orders" for server in servers)


def test_remote_configuration_comes_before_the_application_s_own_and_says_where_it_is_from():
    assert _paths(_scan()) == ["/local/orders"]
    reader = FakeReader(dict(CONFIG))
    artifacts = _scan({"repo": "acme/config", "ref": "main", "path": "config"}, reader)
    assert _paths(artifacts) == ["/remote/orders"]              # {application}.yml over application.yml and the app's own
    assert reader.asked == [("acme/config", "c" * 40, "config")]
    for name in ("code_inventory.json", "code_flow.json"):
        source = artifacts[name]["repo"]["config_source"]
        assert (source["repo"], source["ref"], source["commit"], source["path"], source["readable"]) == (
            "acme/config", "main", "c" * 40, "config", True)
    assert artifacts["code_inventory.json"]["repo"]["commit"] == "a" * 40      # the application's commit, apart


def test_the_profiles_pick_the_environment_and_are_kept_with_the_result():
    artifacts = _scan({"repo": "acme/config", "ref": "main", "path": "config"}, profiles={"order-service": ["prod"]})
    assert _paths(artifacts) == ["/prod/orders"]
    assert artifacts["code_inventory.json"]["repo"]["config_source"]["profiles"] == {"order-service": ["prod"]}


def test_an_unreadable_configuration_repository_is_said_and_the_app_s_settings_are_used():
    artifacts = _scan({"repo": "acme/config", "ref": "nope"}, FakeReader({}, fail=KeyError("ref")))
    assert _paths(artifacts) == ["/local/orders"]
    source = artifacts["code_inventory.json"]["repo"]["config_source"]
    assert (source["commit"], source["readable"]) == (None, False)
    assert "CONFIG_REPO_UNREADABLE" in {issue["code"] for issue in artifacts["code_inventory.json"]["scan"]["issues"]}
    empty = _scan({"repo": "acme/config", "ref": "main", "path": "missing"}, FakeReader(dict(CONFIG)))
    assert "CONFIG_REPO_UNREADABLE" in {issue["code"] for issue in empty["code_inventory.json"]["scan"]["issues"]}


def test_only_configuration_files_are_read_and_secrets_do_not_reach_the_artifacts():
    reader = FakeReader({**CONFIG, "config/order-service.yml": CONFIG["config/order-service.yml"].replace(
        "/remote", "'{cipher}AQBsealed'")})
    artifacts = _scan({"repo": "acme/config", "ref": "main", "path": "config"}, reader)
    text = json.dumps(artifacts)
    assert "s3cretpw" not in text and "AQBsealed" not in text and "README-MARKER" not in text
    # an encrypted value is filled in at runtime: not taken as the path (unresolved), not the app's own either
    assert "/AQBsealed/orders" not in _paths(artifacts)
    assert "SERVER_PATH_UNRESOLVED" in {issue["code"] for issue in
                                        artifacts["OpenAPI/order-service.json"]["x-sade"]["scan"]["issues"]}


def test_a_plain_secret_of_the_configuration_repository_is_not_put_into_a_uri():
    """A gateway route URI built from spring.datasource.password would carry it into the flow (node id, host)."""
    app = {**APP, "gateway/src/main/resources/application.yml": "spring:\n  application:\n    name: gateway\n"}
    remote = {"config/gateway.yml": (
        "spring:\n  datasource:\n    password: PwValue3\n  cloud:\n    gateway:\n      routes:\n        - id: r\n"
        "          uri: http://${spring.datasource.password}.example.com\n          predicates:\n            - Path=/r/**\n"
        "        - id: s\n          uri: http://${app.api-token}.example.com\n          predicates:\n            - Path=/s/**\n"
        "app:\n  api-token: 12345\n")}
    snapshot = attach_config_repository(FakeReader(remote), SourceSnapshot(
        "acme/shop", "https://github.com/acme/shop", "a" * 40, None, app), {"repo": "acme/config", "path": "config"})
    text = json.dumps(scan_snapshot(snapshot, "scan-config")).lower()
    assert "pwvalue3" not in text and "12345" not in text


def test_a_new_configuration_revision_is_another_result():
    first = _scan({"repo": "acme/config", "ref": "a1" * 20, "path": "config"})
    second = _scan({"repo": "acme/config", "ref": "b2" * 20, "path": "config"})
    assert first["code_inventory.json"]["repo"]["commit"] == second["code_inventory.json"]["repo"]["commit"]
    assert first["code_inventory.json"]["repo"]["config_source"]["commit"] != \
        second["code_inventory.json"]["repo"]["config_source"]["commit"]
    # the inventory documents differ, so the mapping input digest (used.input_scope) does and the mapping runs again
    assert json.dumps(first["code_inventory.json"], sort_keys=True) != json.dumps(second["code_inventory.json"], sort_keys=True)
