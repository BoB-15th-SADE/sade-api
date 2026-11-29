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
