"""Spring forms beyond annotated controllers: addPathPrefix, RouterFunction beans, interfaces an OpenAPI generator writes
at build time, Data REST base-path controllers, @HttpExchange, composed controller stereotypes,
spring.webflux.base-path, and Gradle projects whose settings file is not at the repository root."""
import textwrap


from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

APP = "package com.x;\nimport org.springframework.boot.autoconfigure.SpringBootApplication;\n@SpringBootApplication public class App {}\n"
WEB = 'dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }\n'


def scan(files, build=WEB):
    files = {"build.gradle.kts": build, "src/main/java/com/x/App.java": APP,
             **{path: textwrap.dedent(source) for path, source in files.items()}}
    snapshot = SourceSnapshot(repo="acme/demo", url="https://github.com/acme/demo", commit="a" * 40, scan_root=None, files=files)
    return scan_snapshot(snapshot, "scan-1")


def declared(artifacts):
    return {(api["method"], api["path"]): api for api in artifacts["code_inventory.json"]["apis"]
            if (api["code"].get("registration") or {}).get("kind") != "library-generated"}


def codes(artifacts):
    return {issue["code"] for issue in artifacts["code_inventory.json"]["scan"]["issues"]}


def test_add_path_prefix_applies_to_controllers_its_predicate_matches():
    found = declared(scan({
        "src/main/java/com/x/WebConfig.java": """
            package com.x;
            import org.springframework.web.method.HandlerTypePredicate;
            import org.springframework.web.servlet.config.annotation.*;
            @org.springframework.context.annotation.Configuration
            public class WebConfig implements WebMvcConfigurer {
              public void configurePathMatch(PathMatchConfigurer c) {
                c.addPathPrefix("/v1", HandlerTypePredicate.forBasePackage("com.x.api"));
              }
            }""",
        "src/main/java/com/x/api/A.java": """
            package com.x.api;
            import org.springframework.web.bind.annotation.*;
            @RestController @RequestMapping("/compaction")
            public class A { @GetMapping("/status") public String s() { return ""; } }""",
        "src/main/java/com/x/other/B.java": """
            package com.x.other;
            import org.springframework.web.bind.annotation.*;
            @RestController public class B { @GetMapping("/b") public String b() { return ""; } }""",
    }))
    assert ("GET", "/v1/compaction/status") in found
    assert found[("GET", "/v1/compaction/status")]["code"]["path_prefix"]["prefix"] == "/v1"
    assert ("GET", "/b") in found                  # outside the predicate's package: no prefix


def test_unreadable_path_prefix_is_reported_not_guessed():
    artifacts = scan({
        "src/main/java/com/x/WebConfig.java": """
            package com.x;
            import org.springframework.web.servlet.config.annotation.*;
            public class WebConfig implements WebMvcConfigurer {
              public void configurePathMatch(PathMatchConfigurer c) { c.addPathPrefix(prefix(), t -> true); }
            }""",
        "src/main/java/com/x/A.java": """
            package com.x;
            import org.springframework.web.bind.annotation.*;
            @RestController public class A { @GetMapping("/a") public String a() { return ""; } }""",
    })
    assert ("GET", "/a") in declared(artifacts)
    assert "PATH_PREFIX_UNRESOLVED" in codes(artifacts)


def test_router_function_builder_and_predicate_forms():
    found = declared(scan({
        "src/main/java/com/x/Routes.java": """
            package com.x;
            import org.springframework.context.annotation.*;
            import org.springframework.web.servlet.function.*;
            @Configuration
            public class Routes {
              @Bean RouterFunction<ServerResponse> keys(KeyHandler handler) {
                return RouterFunctions.route()
                    .GET("/api/keys", handler::list)
                    .DELETE("/api/keys/{id}", handler::revoke)
                    .path("/api/docs", b -> b.GET("/{*path}", handler::read))
                    .filter((r, n) -> n.handle(r))
                    .build();
              }
            }""",
        # the handler in its own file: its method must be read with its own source, not the router's
        "src/main/java/com/x/KeyHandler.java": """
            package com.x;
            import org.springframework.web.servlet.function.*;
            import org.springframework.jdbc.core.JdbcTemplate;
            class KeyHandler {
              private final JdbcTemplate jdbc = null;
              ServerResponse list(ServerRequest r) { jdbc.queryForList("select * from api_keys"); return null; }
              ServerResponse revoke(ServerRequest r) { return null; }
              ServerResponse read(ServerRequest r) { return null; }
            }""",
        "src/main/java/com/x/Swagger.java": """
            package com.x;
            import org.springframework.context.annotation.*;
            import org.springframework.web.reactive.function.server.*;
            import static org.springframework.web.reactive.function.server.RequestPredicates.GET;
            @Configuration
            public class Swagger {
              @Bean RouterFunction<ServerResponse> redirect() {
                return RouterFunctions.route(GET("/swagger-ui.html"), request -> ServerResponse.ok().build());
              }
            }""",
    }))
    assert {("GET", "/api/keys"), ("DELETE", "/api/keys/{id}"), ("GET", "/api/docs/{path}"),
            ("GET", "/swagger-ui.html")} <= set(found)
    route = found[("DELETE", "/api/keys/{id}")]["code"]
    assert route["file"] == "src/main/java/com/x/Routes.java" and route["line"] == 10
    assert route["registration"]["kind"] == "functional-route" and route["registration"]["handler"]["name"] == "revoke"
    assert route["registration"]["handler"]["file"] == "src/main/java/com/x/KeyHandler.java"


def test_webflux_router_builder_held_in_a_variable():
    found = declared(scan({
        "src/main/java/com/x/Routes.java": """
            package com.x;
            import org.springframework.context.annotation.*;
            import org.springframework.web.reactive.function.server.*;
            import static org.springframework.web.reactive.function.server.RouterFunctions.route;
            @Configuration
            public class Routes {
              private final ItemHandler handler;
              public Routes(ItemHandler handler) { this.handler = handler; }
              @Bean RouterFunction<ServerResponse> items() {
                RouterFunctions.Builder builder = route();
                builder.GET("/items", handler::list);
                builder.path("/admin", b -> b.DELETE("/items/{id}", handler::remove));
                return builder.build();
              }
            }""",
        "src/main/java/com/x/ItemHandler.java": """
            package com.x;
            import org.springframework.web.reactive.function.server.*;
            import reactor.core.publisher.Mono;
            @org.springframework.stereotype.Component
            class ItemHandler {
              Mono<ServerResponse> list(ServerRequest r) { return ServerResponse.ok().build(); }
              Mono<ServerResponse> remove(ServerRequest r) { return ServerResponse.ok().build(); }
            }""",
    }, 'dependencies { implementation("org.springframework.boot:spring-boot-starter-webflux") }\n'))
    assert {("GET", "/items"), ("DELETE", "/admin/items/{id}")} <= set(found)
    assert found[("DELETE", "/admin/items/{id}")]["code"]["registration"]["handler"]["name"] == "remove"


def test_springdoc_route_builder_reads_like_the_router_functions_builder():
    found = declared(scan({
        "src/main/java/com/x/Api.java": """
            package com.x;
            import org.springframework.web.reactive.function.server.*;
            public interface Api { RouterFunction<ServerResponse> endpoint(); }""",
        "src/main/java/com/x/ItemApi.java": """
            package com.x;
            import org.springdoc.webflux.core.fn.SpringdocRouteBuilder;
            import org.springframework.web.reactive.function.server.*;
            import static org.springframework.web.reactive.function.server.RequestPredicates.accept;
            @org.springframework.stereotype.Component
            public class ItemApi implements Api {
              private final ItemHandler handler;
              public ItemApi(ItemHandler handler) { this.handler = handler; }
              @Override public RouterFunction<ServerResponse> endpoint() {
                return SpringdocRouteBuilder.route()
                    .GET("/items", handler::list, ops -> ops.operationId("listItems"))
                    .POST("/items", accept(org.springframework.http.MediaType.APPLICATION_JSON), handler::create,
                          ops -> ops.operationId("createItem"))
                    .build();
              }
            }""",
        "src/main/java/com/x/ItemHandler.java": """
            package com.x;
            import org.springframework.web.reactive.function.server.*;
            import reactor.core.publisher.Mono;
            @org.springframework.stereotype.Component
            class ItemHandler {
              Mono<ServerResponse> list(ServerRequest r) { return ServerResponse.ok().build(); }
              Mono<ServerResponse> create(ServerRequest r) { return ServerResponse.ok().build(); }
            }""",
    }, 'dependencies { implementation("org.springframework.boot:spring-boot-starter-webflux") }\n'))
    assert {("GET", "/items"), ("POST", "/items")} <= set(found)
    assert found[("POST", "/items")]["code"]["registration"]["handler"]["name"] == "create"


SPEC = """\
openapi: 3.0.1
info:
  title: API Documentation
  version: 1.0.0
servers:
  - url: "http://localhost:8080/bff"
paths:
  /organizations:
    get:
      tags: [Organizations]
      operationId: getOrganizations
      responses: {'200': {description: ok}}
  /organizations/{organizationId}:
    delete:
      tags: [Organizations]
      operationId: deleteOrganization
      parameters:
        - $ref: '#/components/parameters/Id'
      responses: {'204': {description: ok}}
components:
  parameters:
    Id: {name: organizationId, in: path, required: true, schema: {type: string}}
"""


def generator(options, version="7.27.0"):
    return (f'plugins {{ id("org.openapi.generator") version "{version}" }}\n' + WEB +
            'tasks.register<org.openapitools.generator.gradle.plugin.tasks.GenerateTask>("openApiGenerateBFF") {\n'
            '  generatorName.set("spring")\n  inputSpec.set("$rootDir/openapi/api.yaml")\n'
            '  apiPackage.set("com.x.generated")\n'
            f'  configOptions.set(mapOf({options}))\n}}\n'
            'tasks.register<org.openapitools.generator.gradle.plugin.tasks.GenerateTask>("CLIENT") {\n'
            '  generatorName.set("java")\n  remoteInputSpec.set("https://example.invalid/x.yaml")\n}\n')


CONTROLLER = """
    package com.x;
    import com.x.generated.OrganizationsApi;
    import org.springframework.web.bind.annotation.RestController;
    @RestController
    public class OrganizationController implements OrganizationsApi {
      @Override public Object getOrganizations(org.springframework.data.domain.Pageable page) { return null; }
      @Override public Object deleteOrganization(String organizationId) { return null; }
    }"""


def test_controller_implementing_a_generated_interface():
    found = declared(scan({"openapi/api.yaml": SPEC, "src/main/java/com/x/OrganizationController.java": CONTROLLER},
                          build=generator('"requestMappingMode" to "api_interface", "interfaceOnly" to "true", "useTags" to "true"')))
    assert set(found) == {("GET", "/bff/organizations"), ("DELETE", "/bff/organizations/{organizationId}")}
    api = found[("DELETE", "/bff/organizations/{organizationId}")]
    assert api["code"]["file"] == "src/main/java/com/x/OrganizationController.java"
    assert api["code"]["registration"] == {"kind": "openapi-generated", "spec": {"file": "openapi/api.yaml", "line": 16}}
    assert [(p["in"], p["name"]) for p in api["fields"]["request"]["parameters"]] == [("path", "organizationId")]


def test_generated_controllers_register_the_spec_without_a_source_controller():
    # interfaceOnly off (the default): the generator writes OrganizationsApiController itself
    found = declared(scan({"openapi/api.yaml": SPEC}, build=generator('"useTags" to "true"')))
    assert set(found) == {("GET", "/bff/organizations"), ("DELETE", "/bff/organizations/{organizationId}")}


def test_data_rest_controllers_exchange_and_composed_stereotypes():
    found = declared(scan({
        "src/main/resources/application.yml": "spring:\n  data:\n    rest:\n      base-path: /rest\n",
        "src/main/java/com/x/C.java": """
            package com.x;
            import org.springframework.web.bind.annotation.*;
            @org.springframework.data.rest.webmvc.RepositoryRestController
            public class C { @GetMapping("/people/search/x") @ResponseBody public String x() { return ""; } }""",
        "src/main/java/com/x/E.java": """
            package com.x;
            import org.springframework.web.bind.annotation.*;
            import org.springframework.web.service.annotation.*;
            @RestController @HttpExchange("/ex")
            public class E { @GetExchange("/{id}") public String g(@PathVariable String id) { return id; }
                             @HttpExchange(method = "PUT", url = "/{id}") public String p(@PathVariable String id) { return id; } }""",
        "src/main/java/com/x/ApiController.java": """
            package com.x;
            import org.springframework.web.bind.annotation.*;
            @RestController @RequestMapping("/api")
            public @interface ApiController {}""",
        "src/main/java/com/x/D.java": """
            package com.x;
            import org.springframework.web.bind.annotation.*;
            @ApiController public class D { @GetMapping("/d") public String d() { return ""; } }""",
    }))
    assert {("GET", "/rest/people/search/x"), ("GET", "/ex/{id}"), ("PUT", "/ex/{id}"), ("GET", "/api/d")} <= set(found)


def test_webflux_base_path_is_the_server_url():
    artifacts = scan({
        "src/main/resources/application.yml": "spring:\n  webflux:\n    base-path: /wf\n",
        "src/main/java/com/x/W.java": """
            package com.x;
            import org.springframework.web.bind.annotation.*;
            @RestController public class W { @GetMapping("/w") public String w() { return ""; } }""",
    }, build='dependencies { implementation("org.springframework.boot:spring-boot-starter-webflux") }\n')
    spec = next(doc for key, doc in artifacts.items() if key.startswith("OpenAPI"))
    assert spec["servers"][0]["url"] == "/wf"


def test_gradle_settings_below_the_repository_root():
    # backend/settings.gradle includes 'starter' and 'launcher'; the launcher app picks up starter's controller
    files = {
        "backend/settings.gradle": "include 'starter'\ninclude 'launcher'\n",
        "backend/launcher/build.gradle": "dependencies { implementation project(':starter') }\n",
        "backend/starter/build.gradle": WEB,
        "backend/launcher/src/main/java/com/x/App.java": APP,
        "backend/starter/src/main/java/com/x/sse/S.java": """
            package com.x.sse;
            import org.springframework.web.bind.annotation.*;
            @RestController public class S { @GetMapping("/api/events") public String e() { return ""; } }""",
    }
    snapshot = SourceSnapshot(repo="acme/demo", url="https://github.com/acme/demo", commit="a" * 40, scan_root=None,
                              files={path: textwrap.dedent(source) for path, source in files.items()})
    artifacts = scan_snapshot(snapshot, "scan-1")
    assert ("GET", "/api/events") in declared(artifacts)
    assert "CONTROLLER_NOT_IN_APPLICATION" not in codes(artifacts)


def test_gradle_expand_resources_are_read_as_built():
    # processResources { expand(..) }: `\$` is Gradle's escape and ${artifactId} its value; read raw, YAML rejects the file
    build = (WEB + 'dependencies { implementation("org.springframework.boot:spring-boot-starter-actuator") }\n'
             'version = "0.0.1"\n'
             'val projectInfo = mapOf(\n  "artifactId" to project.name,\n  "version" to project.version\n)\n'
             'tasks { val processResources by getting(ProcessResources::class) {\n'
             '  filesMatching("**/application.yml") { expand(projectInfo) } } }\n')
    artifacts = scan({
        "settings.gradle.kts": 'rootProject.name = "p4pa-pu-bff"\n',
        "src/main/resources/application.yml": (
            'spring:\n  application:\n    name: ${artifactId}\n    version: ${version}\nserver:\n  port: "\\${SERVER_PORT:8080}"\n'
            'management:\n  endpoints:\n    web:\n      exposure:\n        include: health, info, caches\n'),
        "src/main/java/com/x/A.java": """
            package com.x;
            import org.springframework.web.bind.annotation.*;
            @RestController public class A { @GetMapping("/a") public String a() { return ""; } }""",
    }, build=build)
    apis = artifacts["code_inventory.json"]["apis"]
    assert "CONFIG_PARSE" not in codes(artifacts)
    assert {api["service"]["name"] for api in apis} == {"p4pa-pu-bff"}
    assert "CONFIG_PARSE" not in {issue["code"] for issue in artifacts["code_flow.json"]["scan"]["issues"]}
    assert {("GET", "/actuator/info"), ("GET", "/actuator/caches")} <= {(api["method"], api["path"]) for api in apis}


def test_plain_auto_configuration_entry_interface_defaults_and_interface_constants():
    found = declared(scan({
        "src/main/java/com/x/App.java": """
            package com.x;
            import org.springframework.boot.SpringApplication;
            import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
            import org.springframework.context.annotation.*;
            @Configuration @EnableAutoConfiguration @ComponentScan
            public class App { public static void main(String[] a) { SpringApplication.run(App.class, a); } }""",
        "src/main/java/com/x/Paths.java": """
            package com.x;
            public interface Paths { String USERS = "/users"; }""",
        "src/main/java/com/x/UserApi.java": """
            package com.x;
            import org.springframework.web.bind.annotation.*;
            public interface UserApi {
              @GetMapping(Paths.USERS + "/me") default String me() { return "me"; }
            }""",
        "src/main/java/com/x/UserController.java": """
            package com.x;
            import org.springframework.web.bind.annotation.RestController;
            @RestController public class UserController implements UserApi {}""",
    }))
    assert ("GET", "/users/me") in found
    assert found[("GET", "/users/me")]["code"]["file"] == "src/main/java/com/x/UserApi.java"
