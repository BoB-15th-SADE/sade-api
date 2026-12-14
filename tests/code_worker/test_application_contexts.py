"""Application ownership of Spring controllers in shared Gradle modules."""

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.spring_boot.application_context import (
    _without_gradle_comments, gradle_runtime_modules,
)


def _scan(files):
    return scan_snapshot(SourceSnapshot("example/repo", "https://github.com/example/repo",
                                        "a" * 40, None, files), "app-context")


def _files(admin_scan='"x.shared"', web_scan='"x.shared"', web_dependency='api'):
    return {
        "settings.gradle.kts": 'include("admin", "web", "shared")\n',
        "admin/build.gradle.kts": 'dependencies { api(project(":shared")) }\n',
        "web/build.gradle.kts": f'dependencies {{ {web_dependency}(project(":shared")) }}\n',
        "admin/src/main/java/x/admin/Application.java": f'''package x.admin;
            @SpringBootApplication(scanBasePackages = {{{admin_scan}}})
            class Application {{ public static void main(String[] args) {{ SpringApplication.run(Application.class, args); }} }}''',
        "web/src/main/java/x/web/Application.java": f'''package x.web;
            @SpringBootApplication(scanBasePackages = {{{web_scan}}})
            class Application {{ public static void main(String[] args) {{ SpringApplication.run(Application.class, args); }} }}''',
        "shared/src/main/java/x/shared/TokenController.java": '''package x.shared;
            @RestController @RequestMapping("${feature.base-path:/idempotent}")
            class TokenController {
              private RestClient client;
              @GetMapping("/token") String token() {
                return client.get().uri("https://api.example.test/ping").retrieve().body(String.class);
              }
            }''',
        "admin/src/main/resources/application.yaml": '''spring:
  application:
    name: admin-service
feature:
  base-path: /admin/idempotent
''',
        "web/src/main/resources/application.yaml": '''spring:
  application:
    name: web-service
feature:
  base-path: /web/idempotent
''',
    }


def test_shared_controller_uses_each_application_path_service_and_flow():
    artifacts = _scan(_files())
    apis = artifacts["code_inventory.json"]["apis"]
    assert {(api["service"]["name"], api["method"], api["path"]) for api in apis} == {
        ("admin-service", "GET", "/admin/idempotent/token"),
        ("web-service", "GET", "/web/idempotent/token"),
    }
    assert {api["code"]["file"] for api in apis} == {
        "shared/src/main/java/x/shared/TokenController.java"}
    assert "/admin/idempotent/token" in artifacts["OpenAPI/admin-service.json"]["paths"]
    assert "/web/idempotent/token" in artifacts["OpenAPI/web-service.json"]["paths"]
    flow = artifacts["code_flow.json"]
    services = {node_id: node["name"] for node_id, node in flow["nodes"].items()
                if node["kind"] == "service"}
    assert set(services.values()) == {"admin-service", "web-service"}
    calls = [edge for edge in flow["edges"] if edge["kind"] == "http_call"]
    assert {(services[edge["from"]], edge["entry_api"]["path"]) for edge in calls} == {
        ("admin-service", "/admin/idempotent/token"),
        ("web-service", "/web/idempotent/token"),
    }


def test_dependency_without_component_scan_does_not_register_controller():
    artifacts = _scan(_files(web_scan='"x.web"'))
    assert {(api["service"]["name"], api["path"])
            for api in artifacts["code_inventory.json"]["apis"]} == {
                ("admin-service", "/admin/idempotent/token")}
    assert {node["name"] for node in artifacts["code_flow.json"]["nodes"].values()
            if node["kind"] == "service"} == {"admin-service"}


@pytest.mark.parametrize("component_scan", [
    '@ComponentScan("x.shared")',
    '@ComponentScan({"x.shared", "x.other"})',
    # reservations-api: one package per line used to leave inner commas and make the scope "unresolved".
    '@ComponentScan({"x.shared",\n\t"x.other",\n\t"x.more"})',
    # GitHub may serve CRLF files; the old check left the \r behind.
    '@ComponentScan({"x.shared",\r\n\t"x.other"})',
    # RODA: Ant-style wildcard package.
    '@ComponentScan(basePackages = {"x.*"})',
])
def test_component_scan_shorthand_registers_shared_controller(component_scan):
    files = _files(web_scan='"x.web"')
    files["admin/src/main/java/x/admin/Application.java"] = (
        f'package x.admin; @SpringBootApplication {component_scan} class Application {{}}')
    artifacts = _scan(files)
    assert {(api["service"]["name"], api["path"])
            for api in artifacts["code_inventory.json"]["apis"]} == {
                ("admin-service", "/admin/idempotent/token")}


def test_missing_module_graph_does_not_guess_shared_controller_ownership():
    files = _files()
    del files["admin/build.gradle.kts"]
    artifacts = _scan(files)
    assert {api["service"]["name"] for api in artifacts["code_inventory.json"]["apis"]} == {
        "web-service"}
    assert any(issue["code"] == "APPLICATION_SCAN_UNRESOLVED"
               for issue in artifacts["code_inventory.json"]["scan"]["issues"])


def test_pre_gradle_7_compile_dependency_registers_shared_controller():
    # nakadi: app/build.gradle links the API modules with compile project(':api-...').
    artifacts = _scan(_files(web_dependency="compile"))
    assert {api["service"]["name"] for api in artifacts["code_inventory.json"]["apis"]} == {
        "admin-service", "web-service"}


def _nested_settings_files():
    # The root build includes every module, and each module also has a settings.gradle naming only itself so it
    # can be built alone. Building from the root ignores those nested files.
    return {
        "settings.gradle": "rootProject.name = 'shop'\ninclude 'app'\ninclude 'orders-api', 'orders-core'\n",
        "app/settings.gradle": "rootProject.name = 'app'\n",
        "orders-api/settings.gradle": "rootProject.name = 'orders-api'\n",
        "orders-core/settings.gradle.kts": 'rootProject.name = "orders-core"\n',
        "app/build.gradle": "dependencies {\n    compile project(':orders-api')\n}\n",
        "orders-api/build.gradle": "dependencies { implementation project(':orders-core') }\n",
        "orders-core/build.gradle": "",
        "app/src/main/java/x/app/Application.java": '''package x.app;
            @SpringBootApplication(scanBasePackages = "x")
            class Application { public static void main(String[] args) { SpringApplication.run(Application.class, args); } }''',
        "orders-api/src/main/java/x/orders/OrdersController.java": '''package x.orders;
            @RestController @RequestMapping("/orders")
            class OrdersController { @GetMapping("/{id}") String get(@PathVariable String id) { return id; } }''',
    }


def test_module_settings_naming_only_itself_stays_in_the_including_root_build():
    files = _nested_settings_files()
    runtime = gradle_runtime_modules(files)
    assert runtime["app"] == {"app", "orders-api", "orders-core"}
    assert runtime["orders-api"] == {"orders-api", "orders-core"}
    inventory = _scan(files)["code_inventory.json"]
    assert {(api["method"], api["path"]) for api in inventory["apis"]} == {("GET", "/orders/{id}")}
    assert not any(issue["code"] == "CONTROLLER_NOT_IN_APPLICATION" for issue in inventory["scan"]["issues"])


def test_separate_gradle_builds_keep_their_own_settings():
    files = {
        "settings.gradle": "include 'app', 'shared'\nincludeBuild 'plugin'\n",
        "app/build.gradle": "dependencies { implementation project(':shared') }\n",
        # composite build: plugin is not a project of the root build, so ':shared' is its own module
        "plugin/settings.gradle": "include 'core', 'shared'\n",
        "plugin/core/build.gradle": "dependencies { implementation project(':shared') }\n",
        # a folder with its own settings that the root build does not include is an independent build
        "tools/settings.gradle": "rootProject.name = 'tools'\n",
        "tools/build.gradle": "dependencies { implementation project(':shared') }\n",
    }
    runtime = gradle_runtime_modules(files)
    assert runtime["app"] == {"app", "shared"}
    assert runtime["plugin/core"] == {"plugin/core", "plugin/shared"}
    assert runtime["tools"] == {"tools"}


def test_controller_outside_every_application_is_reported():
    artifacts = _scan(_files(admin_scan='"x.admin"', web_scan='"x.web"'))
    assert artifacts["code_inventory.json"]["apis"] == []
    assert any(issue["code"] == "CONTROLLER_NOT_IN_APPLICATION"
               for issue in artifacts["code_inventory.json"]["scan"]["issues"])


def test_compile_only_module_is_not_registered_in_application():
    artifacts = _scan(_files(web_dependency="compileOnly"))
    assert {api["service"]["name"] for api in artifacts["code_inventory.json"]["apis"]} == {
        "admin-service"}


def test_gradle_comments_do_not_hide_runtime_dependencies():
    files = {
        "settings.gradle.kts": 'include("admin", "infra", "task", "fake", "compile")',
        "admin/build.gradle.kts": '''val url = "https://example.test/a/*/b"
            /* api(project(":fake")) */
            fileTree("scripts") { include("**/*.sh") }
            dependencies {
              api(project(":infra"))
              implementation(project(":task"))
              compileOnly(project(":compile"))
            }
            // A later comment contains the other half of the glob: */''',
    }
    assert gradle_runtime_modules(files)["admin"] == {"admin", "infra", "task"}
    clean = _without_gradle_comments(files["admin/build.gradle.kts"])
    assert clean.count("\n") == files["admin/build.gradle.kts"].count("\n")
    assert "https://example.test/a/*/b" in clean
    assert 'api(project(":fake"))' not in clean


def test_missing_application_value_uses_mapping_placeholder_default():
    files = _files()
    files["admin/src/main/resources/application.yaml"] = "spring.application.name: admin-service\n"
    artifacts = _scan(files)
    assert {(api["service"]["name"], api["path"])
            for api in artifacts["code_inventory.json"]["apis"]} == {
                ("admin-service", "/idempotent/token"),
                ("web-service", "/web/idempotent/token"),
            }


def test_conflicting_profile_value_uses_the_default_profile_path_of_its_application_only():
    files = _files()
    files["admin/src/main/resources/application-prod.yaml"] = '''feature:
  base-path: /prod/idempotent
'''
    artifacts = _scan(files)
    by_service = {api["service"]["name"]: api for api in artifacts["code_inventory.json"]["apis"]}
    assert by_service["admin-service"]["path"] == "/admin/idempotent/token"
    assert by_service["admin-service"]["code"]["path_profile"]["settings"][0]["profiles"] == [{
        "profile": "prod", "value": "/prod/idempotent",
        "file": "admin/src/main/resources/application-prod.yaml", "line": 2}]
    assert by_service["web-service"]["path"] == "/web/idempotent/token"
    assert "path_profile" not in by_service["web-service"]["code"]
    issues = artifacts["code_inventory.json"]["scan"]["issues"]
    assert not any(issue["code"] in ("API_MAPPING_UNRESOLVED", "MAPPING_CONFIG_UNRESOLVED") for issue in issues)
    admin = artifacts["code_inventory.json"]["apis"].index(by_service["admin-service"])
    assert [issue["at"] for issue in issues if issue["code"] == "MAPPING_PROFILE_DEPENDENT"] == [f"/apis/{admin}/path"]
    assert "/admin/idempotent/token" in artifacts["OpenAPI/admin-service.json"]["paths"]


def test_conditional_controller_remains_declared_in_both_applications():
    files = _files()
    files["shared/src/main/java/x/shared/TokenController.java"] = files[
        "shared/src/main/java/x/shared/TokenController.java"].replace(
            "@RestController", '@RestController @ConditionalOnProperty(prefix="feature", name="enabled", havingValue="true", matchIfMissing=true)')
    files["admin/src/main/resources/application.yaml"] += "  enabled: ${STRIPE_ENABLED:false}\n"
    artifacts = _scan(files)
    assert {(api["service"]["name"], api["path"])
            for api in artifacts["code_inventory.json"]["apis"]} == {
                ("admin-service", "/admin/idempotent/token"),
                ("web-service", "/web/idempotent/token")}
    assert {issue["at"] for issue in artifacts["code_inventory.json"]["scan"]["issues"]
            if issue["code"] == "API_CONDITIONAL"} == {"/apis/0", "/apis/1"}


def test_profile_controller_remains_in_declared_api_list():
    files = _files()
    files["shared/src/main/java/x/shared/TokenController.java"] = files[
        "shared/src/main/java/x/shared/TokenController.java"].replace(
            "@RestController", '@RestController @Profile("prod")')
    artifacts = _scan(files)
    assert len(artifacts["code_inventory.json"]["apis"]) == 2
    assert {issue["at"] for issue in artifacts["code_inventory.json"]["scan"]["issues"]
            if issue["code"] == "API_CONDITIONAL"} == {"/apis/0", "/apis/1"}


def test_method_profile_is_reported_without_dropping_declared_api():
    files = _files()
    files["shared/src/main/java/x/shared/TokenController.java"] = files[
        "shared/src/main/java/x/shared/TokenController.java"].replace(
            '@GetMapping("/token")', '@GetMapping("/token") @Profile("dev")')
    artifacts = _scan(files)
    assert len(artifacts["code_inventory.json"]["apis"]) == 2
    assert {issue["at"] for issue in artifacts["code_inventory.json"]["scan"]["issues"]
            if issue["code"] == "API_CONDITIONAL"} == {"/apis/0", "/apis/1"}


def test_shared_controller_without_http_or_database_call_has_no_flow_edge():
    files = _files()
    files["shared/src/main/java/x/shared/TokenController.java"] = '''package x.shared;
        @RestController @RequestMapping("${feature.base-path:/idempotent}")
        class TokenController {
          private RedissonClient redissonClient;
          @GetMapping("/token") String token() { redissonClient.getBucket("key"); return "ok"; }
        }'''
    artifacts = _scan(files)
    assert len(artifacts["code_inventory.json"]["apis"]) == 2
    assert not artifacts["code_flow.json"]["edges"]


def test_unreachable_shared_http_call_does_not_create_fake_service():
    files = _files()
    files["shared/src/main/java/x/shared/Client.java"] = '''package x.shared;
        class Client {
          private RestClient client;
          String ping() { return client.get().uri("https://api.example.test/ping").retrieve().body(String.class); }
        }'''
    artifacts = _scan(files)
    flow = artifacts["code_flow.json"]
    assert {node["name"] for node in flow["nodes"].values() if node["kind"] == "service"} == {
        "admin-service", "web-service"}
    assert len([edge for edge in flow["edges"] if edge["kind"] == "http_call"]) == 2
    assert any(issue["code"] == "ENTRY_APP_UNRESOLVED" for issue in flow["scan"]["issues"])


def test_shared_controller_database_flow_uses_each_application():
    files = _files()
    files["shared/src/main/java/x/shared/TokenController.java"] = '''package x.shared;
        @RestController @RequestMapping("${feature.base-path:/idempotent}")
        class TokenController {
          private ItemRepository repository;
          @GetMapping("/token") String token() { repository.findAll(); return "ok"; }
        }'''
    files["shared/src/main/java/x/shared/ItemRepository.java"] = '''package x.shared;
        interface ItemRepository extends JpaRepository<Item, Long> {}'''
    files["shared/src/main/java/x/shared/Item.java"] = '''package x.shared;
        @Entity @Table(name="items") class Item {}'''
    files["admin/src/main/resources/application.yaml"] += "spring.datasource.url: jdbc:postgresql://admin-db:5432/admin\n"
    files["web/src/main/resources/application.yaml"] += "spring.datasource.url: jdbc:postgresql://web-db:5432/web\n"
    flow = _scan(files)["code_flow.json"]
    services = {node_id: node["name"] for node_id, node in flow["nodes"].items()
                if node["kind"] == "service"}
    databases = {node_id: node["host"] for node_id, node in flow["nodes"].items()
                 if node["kind"] == "database"}
    assert {(services[edge["from"]], edge["entry_api"]["path"], databases[edge["to"]])
            for edge in flow["edges"] if edge["kind"] == "database_access"} == {
                ("admin-service", "/admin/idempotent/token", "admin-db"),
                ("web-service", "/web/idempotent/token", "web-db"),
            }


def test_shared_controller_uses_each_applicable_advice():
    files = _files(admin_scan='"x.shared", "x.admin"', web_scan='"x.shared", "x.web"')
    files["shared/src/main/java/x/shared/TokenController.java"] = '''package x.shared;
        @RestController @RequestMapping("${feature.base-path:/idempotent}")
        class TokenController {
          @GetMapping("/token") String token() { throw new MissingItem(); }
        }
        class MissingItem extends RuntimeException {}'''
    files["admin/src/main/java/x/admin/Errors.java"] = '''package x.admin;
        @RestControllerAdvice class Errors {
          @ExceptionHandler(MissingItem.class) @ResponseStatus(HttpStatus.NOT_FOUND)
          String missing(MissingItem error) { return "missing"; }
        }'''
    files["web/src/main/java/x/web/Errors.java"] = '''package x.web;
        @RestControllerAdvice class Errors {
          @ExceptionHandler(MissingItem.class) @ResponseStatus(HttpStatus.CONFLICT)
          String missing(MissingItem error) { return "conflict"; }
        }'''
    apis = _scan(files)["code_inventory.json"]["apis"]
    assert {api["service"]["name"]: {item["status_code"] for item in api["fields"]["responses"]}
            for api in apis} == {"admin-service": {"200", "404"}, "web-service": {"200", "409"}}


def _pom(artifact, dependencies=""):
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
  <parent><groupId>x</groupId><artifactId>parent</artifactId><version>1</version></parent>
  <artifactId>{artifact}</artifactId>
  <dependencies>{dependencies}</dependencies>
</project>'''


def _maven_files(dependency):
    # OCVN, sism-backend, quartz-manager: the application module pulls the controller module in through Maven.
    return {
        "pom.xml": _pom("parent").replace("<parent><groupId>x</groupId><artifactId>parent</artifactId>"
                                           "<version>1</version></parent>", "<groupId>x</groupId>"),
        "app/pom.xml": _pom("app", dependency),
        "web/pom.xml": _pom("web"),
        "app/src/main/java/x/Application.java": '''package x;
            @SpringBootApplication class Application {}''',
        "web/src/main/java/x/web/ItemController.java": '''package x.web;
            @RestController class ItemController { @GetMapping("/items") String items() { return ""; } }''',
    }


def test_maven_dependency_registers_controller_from_another_module():
    dependency = "<dependency><groupId>${project.groupId}</groupId><artifactId>web</artifactId></dependency>"
    artifacts = _scan(_maven_files(dependency))
    assert [(api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]] == [
        ("GET", "/items")]


def test_maven_test_scope_dependency_does_not_register_controller():
    dependency = "<dependency><groupId>x</groupId><artifactId>web</artifactId><scope>test</scope></dependency>"
    artifacts = _scan(_maven_files(dependency))
    assert artifacts["code_inventory.json"]["apis"] == []
    assert any(issue["code"] == "CONTROLLER_NOT_IN_APPLICATION"
               for issue in artifacts["code_inventory.json"]["scan"]["issues"])
