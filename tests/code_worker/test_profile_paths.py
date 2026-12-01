"""Mapping paths and request parameter names that read ${...} follow the service's active profiles."""
import textwrap

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

BASE = {
    "build.gradle": 'dependencies { implementation "org.springframework.boot:spring-boot-starter-web" }\n',
    "src/main/java/demo/App.java": "package demo;\n@org.springframework.boot.autoconfigure.SpringBootApplication class App {}\n",
    "src/main/java/demo/Orders.java": textwrap.dedent("""\
        package demo;
        import org.springframework.web.bind.annotation.*;
        @RestController class Orders {
            @GetMapping("${orders.path}") String list(@RequestParam("${orders.key}") String key) { return key; }
        }
        """),
    "src/main/resources/application.yml": "spring:\n  application:\n    name: orders\norders:\n  path: /orders\n  key: id\n",
    "src/main/resources/application-dev.yml": "orders:\n  path: /dev/orders\n  key: devId\n",
}


def orders_api(files=None, profiles=None):
    artifacts = scan_snapshot(SourceSnapshot("acme/shop", "https://github.com/acme/shop", "a" * 40, None,
                                             {**BASE, **(files or {})}), "scan-1", profiles=profiles)
    inventory = artifacts["code_inventory.json"]
    api = next(api for api in inventory["apis"] if api["code"]["handler"] == "list")
    return api, inventory["scan"]["issues"]


def test_dev_and_prod_profiles_give_their_own_path_and_parameter():
    dev, _ = orders_api(profiles={"orders": ["dev"]})
    prod, _ = orders_api(profiles={"orders": ["prod"]})
    assert (dev["path"], dev["fields"]["request"]["parameters"][0]["name"]) == ("/dev/orders", "devId")
    assert (prod["path"], prod["fields"]["request"]["parameters"][0]["name"]) == ("/orders", "id")


def test_without_known_profiles_a_profile_dependent_path_stays_unresolved():
    api, issues = orders_api()
    assert api["path"] is None
    assert {"MAPPING_CONFIG_UNRESOLVED", "PARAMETER_CONFIG_UNRESOLVED"} <= {issue["code"] for issue in issues}


def test_profile_declared_in_configuration_is_used():
    files = {"src/main/resources/application.yml":
             "spring:\n  application:\n    name: orders\n  profiles:\n    active: dev\norders:\n  path: /orders\n  key: id\n"}
    api, _ = orders_api(files)
    assert api["path"] == "/dev/orders"


def test_the_profile_listed_last_wins():
    files = {"src/main/resources/application-local.yml": "orders:\n  path: /local/orders\n"}
    assert orders_api(files, {"orders": ["dev", "local"]})[0]["path"] == "/local/orders"
    assert orders_api(files, {"orders": ["local", "dev"]})[0]["path"] == "/dev/orders"


def test_properties_win_over_yaml_in_the_same_profile():
    files = {"src/main/resources/application-dev.properties": "orders.path=/dev/v2/orders\n"}
    assert orders_api(files, {"orders": ["dev"]})[0]["path"] == "/dev/v2/orders"


def test_profile_group_members_follow_the_group():
    files = {"src/main/resources/application.yml":
             "spring:\n  application:\n    name: orders\n  profiles:\n    active: prod\n    group:\n      prod: dev\n"
             "orders:\n  path: /orders\n  key: id\n"}
    assert orders_api(files)[0]["path"] == "/dev/orders"


def test_group_does_not_move_an_explicitly_ordered_member():
    files = {**BASE, "src/main/resources/application.properties":
             "spring.profiles.group.release[0]=dev\nspring.profiles.active=release,preview,dev\n",
             "src/main/resources/application-preview.yml": "orders:\n  path: /preview\n  key: preview\n"}
    snapshot = SourceSnapshot("example/shop", "https://github.com/example/shop", "a" * 40, None, files)
    for requested in (None, {"orders": ["release", "preview", "dev"]}):
        result = scan_snapshot(snapshot, "order", profiles=requested)["code_inventory.json"]
        assert result["active_profiles"]["."]["profiles"] == ["release", "preview", "dev"]
        assert result["apis"][0]["path"] == "/dev/orders"


def test_profile_preview_uses_scanner_names_and_keeps_incomplete_service_unknown():
    from sade_common.spring_profiles import candidate_file, discover

    files = {**{"app/" + path: text for path, text in BASE.items()},
             "compose.yml": "services:\n  web:\n    build: app\n    environment:\n      OTEL_SERVICE_NAME: telemetry-app\n",
             "other/src/main/resources/application-separate.properties": "spring.application.name=other"}
    selected = {path: text for path, text in files.items() if candidate_file(path, "app")}
    rows, partial = discover(list(files), selected, "app")
    assert not partial
    assert len(rows) == 1 and rows[0]["service"] == "telemetry-app"
    assert rows[0]["profiles"] == [{"name": "dev", "sources": ["app/src/main/resources/application-dev.yml"]}]
    assert discover(list(files), selected, "app", tree_truncated=True)[0][0]["service"] is None
    for omitted in ("app/src/main/resources/application.yml", "compose.yml"):
        assert discover(list(files), {k:v for k,v in selected.items() if k != omitted}, "app")[0][0]["service"] is None
    selected["compose.yml"] = "services:\n  web:\n    build: app\n    env_file: build.env\n"
    assert discover(list(files), selected, "app")[0][0]["service"] is None


def test_malformed_profile_config_only_invalidates_its_own_service():
    from sade_common.spring_profiles import discover

    paths = {"broken/src/main/resources/application.yml": "spring: [",
             "broken/src/main/resources/application-dev.yml": "page: dev",
             "ok/src/main/resources/application.yml": "spring.application.name: working"}
    for invalid in ("spring: [", "scalar", "[" * 150 + "x" + "]" * 150, "[" * 1500 + "x" + "]" * 1500):
        paths["broken/src/main/resources/application.yml"] = invalid
        services, partial = discover(list(paths), paths)
        assert partial and [(row["module"], row["service"]) for row in services] == [("broken", None), ("ok", "working")]
        assert services[0]["profiles"] == [{"name":"dev", "sources":["broken/src/main/resources/application-dev.yml"]}]
    for invalid in ("services: [", "services: {app: {build: ok, networks: 3}}"):
        with_compose = {**paths, "compose.yml": invalid}
        services, partial = discover(list(with_compose), with_compose)
        assert partial and all(row["service"] is None for row in services)


def test_yaml_line_reader_bounds_expanded_aliases_and_supports_normal_reuse():
    from sade_common.source_yaml import documents
    import pytest

    assert documents("a: &base [value]\nb: *base")[0][0]["b"] == ["value"]
    text = "a0: &a0 [x]\n" + "\n".join(f"a{i}: &a{i} [*a{i-1}, *a{i-1}]" for i in range(1, 18))
    with pytest.raises(ValueError, match="expansion limit"):
        documents(text)


def test_bad_compose_service_is_local_and_empty_override_is_a_noop():
    from sade_common.compose_config import analyze_compose
    from sade_common.spring_profiles import discover

    valid = "  orders:\n    build: orders\n    environment:\n      SPRING_PROFILES_ACTIVE: prod\n"
    files = {"orders/src/main/resources/application.properties": "spring.application.name=orders",
             "compose.override.yml": "services:\n  # no overrides"}
    assert not analyze_compose(files).issues
    for bad in ("  cache:\n", "  cache: {build: cache, networks: 3}\n"):
        for order in (bad + valid, valid + bad):
            files["compose.yml"] = "services:\n" + order
            index = analyze_compose(files)
            assert len(index.issues) == 1 and "cache" in index.issues[0]["detail"]
            assert index.services["orders"].environment["SPRING_PROFILES_ACTIVE"] == "prod"
            rows, partial = discover(list(files), files)
            assert partial and rows[0]["service"] == "orders"
            assert rows[0]["profiles"] == [{"name": "prod", "sources": ["compose.yml"]}]


def test_valid_spring_documents_survive_non_mapping_sibling():
    from sade_common.spring_project import analyze_application_config

    p = "src/main/resources/application.yml"
    index = analyze_application_config({p: "spring.application.name: orders\n---\n- invalid\n---\nspring.profiles.active: prod"})
    assert index.unread_modules == {"."} and [i["code"] for i in index.issues] == ["CONFIG_PARSE"]
    assert [(f.key, f.value, f.line) for f in index.facts] == [
        ("spring.application.name", "orders", 1), ("spring.profiles.active", "prod", 5)]
